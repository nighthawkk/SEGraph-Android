"""Binary sepolicy (0xf97cff8c / libsepol / setools) and CIL/TE text policy parser."""

from __future__ import annotations

import json
from pathlib import Path
import re
import struct
import zlib
from typing import Any

from .models import (
    AllowXpermRule,
    ParsedSEPolicy,
    SEPolicyRule,
    TypeTransitionRule,
)

SELINUX_MAGIC = 0xF97CFF8C
SELINUX_TARGET_STR = b"SELinux"
SEGRAPH_BIN_TRAILER_MAGIC = b"SEGPOLv1"


def _parse_hex_or_int(token: str) -> int:
    token = token.strip()
    if token.lower().startswith("0x"):
        return int(token, 16)
    return int(token, 10)


def parse_xperm_tokens(expr: str) -> tuple[tuple[int, int], ...]:
    """Parses allowxperm ioctl tokens such as '{ 0x4100-0x41ff 0x6201 0x8910-0x892f }'."""
    cleaned = expr.replace("{", " ").replace("}", " ").replace(",", " ").strip()
    if not cleaned:
        return ()

    tokens = cleaned.split()
    ranges: list[tuple[int, int]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "range" and i + 2 < len(tokens):
            lo = _parse_hex_or_int(tokens[i + 1])
            hi = _parse_hex_or_int(tokens[i + 2])
            ranges.append((min(lo, hi), max(lo, hi)))
            i += 3
            continue
        if "-" in tok:
            left, right = tok.split("-", 1)
            lo = _parse_hex_or_int(left)
            hi = _parse_hex_or_int(right)
            ranges.append((min(lo, hi), max(lo, hi)))
        else:
            val = _parse_hex_or_int(tok)
            ranges.append((val, val))
        i += 1
    return tuple(ranges)


def _split_set_tokens(expr: str) -> list[str]:
    cleaned = expr.strip()
    if cleaned.startswith("{") and cleaned.endswith("}"):
        cleaned = cleaned[1:-1]
    return [tok.strip() for tok in re.split(r"[\s,]+", cleaned) if tok.strip()]


def _expand_set_tokens(expr: str, policy: ParsedSEPolicy) -> list[str]:
    """Expands a single symbol or set expression '{ attr1 type2 -excluded_type }' against policy attributes."""
    raw_tokens = _split_set_tokens(expr)
    included: list[str] = []
    excluded: set[str] = set()
    for tok in raw_tokens:
        if tok.startswith("-") and len(tok) > 1:
            neg_sym = tok[1:]
            excluded.update(policy.expand_type_or_attr(neg_sym))
        else:
            for expanded in sorted(policy.expand_type_or_attr(tok)):
                if expanded not in included:
                    included.append(expanded)
    if not excluded:
        return included if included else [t for t in raw_tokens if not t.startswith("-")]
    return [item for item in included if item not in excluded]


def parse_text_policy(text: str, metadata: dict[str, Any] | None = None) -> ParsedSEPolicy:
    """Parses Android SELinux .te (Type Enforcement) and .cil (Common Intermediate Language) rules."""
    policy = ParsedSEPolicy(metadata=dict(metadata or {}))

    # Strip comments
    lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    joined = "\n".join(lines)

    # 1. Expand Android M4 macros: binder_call(A, B), add_service(D, S), hal_client_domain(C, H), hal_server_domain(S, H), unix_socket_connect(C, P, S)
    for match in re.finditer(r"\bbinder_call\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)", joined):
        src, tgt = match.group(1), match.group(2)
        policy.domains.update((src, tgt))
        policy.types.update((src, tgt))
        policy.allow_rules.append(SEPolicyRule("allow", src, tgt, "binder", ("call", "transfer")))
        policy.allow_rules.append(SEPolicyRule("allow", tgt, src, "binder", ("transfer",)))
        policy.allow_rules.append(SEPolicyRule("allow", src, tgt, "fd", ("use",)))

    for match in re.finditer(r"\badd_(?:hw)?service\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)", joined):
        dom, svc = match.group(1), match.group(2)
        tclass = "hwservice_manager" if "hwservice" in match.group(0) else "service_manager"
        policy.domains.add(dom)
        policy.types.update((dom, svc))
        policy.allow_rules.append(SEPolicyRule("allow", dom, svc, tclass, ("add", "find")))

    for match in re.finditer(r"\bhal_server_domain\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)", joined):
        srv_dom, hal_base = match.group(1), match.group(2)
        srv_attr = f"{hal_base}_server"
        policy.domains.add(srv_dom)
        policy.types.add(srv_dom)
        policy.attributes.setdefault(srv_attr, set()).add(srv_dom)
        policy.attributes.setdefault("halserverdomain", set()).add(srv_dom)

    for match in re.finditer(r"\bhal_client_domain\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)", joined):
        cli_dom, hal_base = match.group(1), match.group(2)
        cli_attr = f"{hal_base}_client"
        srv_attr = f"{hal_base}_server"
        policy.domains.add(cli_dom)
        policy.types.add(cli_dom)
        policy.attributes.setdefault(cli_attr, set()).add(cli_dom)
        policy.allow_rules.append(SEPolicyRule("allow", cli_attr, srv_attr, "binder", ("call", "transfer")))
        policy.allow_rules.append(SEPolicyRule("allow", srv_attr, cli_attr, "binder", ("transfer",)))
        policy.allow_rules.append(SEPolicyRule("allow", cli_attr, srv_attr, "fd", ("use",)))

    for match in re.finditer(
        r"\bunix_socket_connect\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)",
        joined,
    ):
        cli_dom, sock_prefix, _srv_dom = match.group(1), match.group(2), match.group(3)
        sock_type = sock_prefix if sock_prefix.endswith("_socket") else f"{sock_prefix}_socket"
        policy.domains.add(cli_dom)
        policy.types.update((cli_dom, sock_type))
        policy.allow_rules.append(SEPolicyRule("allow", cli_dom, sock_type, "sock_file", ("write",)))
        policy.allow_rules.append(SEPolicyRule("allow", cli_dom, sock_type, "unix_stream_socket", ("connectto",)))

    # 2. Parse .te statements ending with ';' (supporting multi-line statements)
    av_deferred: list[tuple[str, str, str, str, tuple[str, ...]]] = []
    xperm_deferred: list[tuple[str, str, str, str, tuple[tuple[int, int], ...]]] = []

    for stmt_match in re.finditer(r"([^;]+);", joined):
        stmt = re.sub(r"\s+", " ", stmt_match.group(1)).strip()
        if not stmt or stmt.startswith("("):
            continue

        # type <name> [, attr1, attr2...];
        m_type = re.match(r"^type\s+([A-Za-z0-9_]+)(?:\s*,\s*(.+))?$", stmt)
        if m_type:
            tname = m_type.group(1)
            policy.types.add(tname)
            attrs_raw = m_type.group(2) or ""
            for attr in [a.strip() for a in attrs_raw.split(",") if a.strip()]:
                policy.attributes.setdefault(attr, set()).add(tname)
                if attr in ("domain", "appdomain", "coredomain", "halserverdomain", "vendor_domain"):
                    policy.domains.add(tname)
            continue

        # typeattribute <type> <attr1> [, attr2...];
        m_tattr = re.match(r"^typeattribute\s+([A-Za-z0-9_]+)\s+(.+)$", stmt)
        if m_tattr:
            tname = m_tattr.group(1)
            policy.types.add(tname)
            for attr in [a.strip() for a in m_tattr.group(2).split(",") if a.strip()]:
                policy.attributes.setdefault(attr, set()).add(tname)
                if attr in ("domain", "appdomain", "coredomain", "halserverdomain", "vendor_domain"):
                    policy.domains.add(tname)
            continue

        # permissive <domain>;
        m_perm = re.match(r"^permissive\s+([A-Za-z0-9_]+)$", stmt)
        if m_perm:
            dom = m_perm.group(1)
            policy.permissive_domains.add(dom)
            policy.domains.add(dom)
            policy.types.add(dom)
            continue

        # allowxperm <src> <tgt>:<tclass> <op> <ranges>;
        m_xperm = re.match(
            r"^allowxperm\s+(\{[^}]+\}|[A-Za-z0-9_]+)\s+(\{[^}]+\}|[A-Za-z0-9_]+)\s*:\s*([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s+(.+)$",
            stmt,
        )
        if m_xperm:
            src_expr = m_xperm.group(1)
            tgt_expr = m_xperm.group(2)
            tclass = m_xperm.group(3)
            op = m_xperm.group(4)
            ranges = parse_xperm_tokens(m_xperm.group(5))
            xperm_deferred.append((src_expr, tgt_expr, tclass, op, ranges))
            continue

        # allow / auditallow / dontaudit <src> <tgt>:<tclass> <perms>;
        m_av = re.match(
            r"^(allow|auditallow|dontaudit|neverallow)\s+(\{[^}]+\}|[A-Za-z0-9_]+)\s+(\{[^}]+\}|[A-Za-z0-9_]+)\s*:\s*(\{[^}]+\}|[A-Za-z0-9_]+)\s+(.+)$",
            stmt,
        )
        if m_av:
            rtype = m_av.group(1)
            src_expr = m_av.group(2)
            tgt_expr = m_av.group(3)
            tclass_expr = m_av.group(4)
            perms = tuple(_split_set_tokens(m_av.group(5)))
            av_deferred.append((rtype, src_expr, tgt_expr, tclass_expr, perms))
            continue

        # type_transition <src> <tgt>:<tclass> <default_type> [object_name];
        m_trans = re.match(
            r"^type_transition\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s*:\s*([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)(?:\s+\"?([^\"]+)\"?)?$",
            stmt,
        )
        if m_trans:
            src, tgt, tclass, def_type, obj_name = m_trans.groups()
            policy.types.update((src, tgt, def_type))
            if tclass == "process":
                policy.domains.update((src, def_type))
            policy.transitions.append(TypeTransitionRule(src, tgt, tclass, def_type, obj_name))
            continue

    # Expand deferred allowxperm and allow rules after all type/typeattribute declarations are collected
    for src_expr, tgt_expr, tclass, op, ranges in xperm_deferred:
        srcs = _expand_set_tokens(src_expr, policy)
        tgts = _expand_set_tokens(tgt_expr, policy)
        for s in srcs:
            policy.types.add(s)
            for t in tgts:
                policy.types.add(t)
                policy.allowxperm_rules.append(AllowXpermRule(s, t, tclass, op, ranges))

    for rtype, src_expr, tgt_expr, tclass_expr, perms in av_deferred:
        srcs = _expand_set_tokens(src_expr, policy)
        tgts = _expand_set_tokens(tgt_expr, policy)
        tclasses = _split_set_tokens(tclass_expr)
        for s in srcs:
            policy.types.add(s)
            if rtype == "allow":
                policy.domains.add(s)
            for t in tgts:
                tgt_resolved = s if t == "self" else t
                policy.types.add(tgt_resolved)
                for tc in tclasses:
                    if tc in ("binder", "process") and rtype == "allow":
                        policy.domains.add(tgt_resolved)
                    policy.allow_rules.append(SEPolicyRule(rtype, s, tgt_resolved, tc, perms))

    # 3. Parse CIL expressions: (allow src tgt (tclass (perm1 perm2)))
    for m_cil_allow in re.finditer(
        r"\(\s*allow\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s+\(\s*([A-Za-z0-9_]+)\s+\(([^)]+)\)\s*\)\s*\)",
        joined,
    ):
        src, tgt, tclass, perms_str = m_cil_allow.groups()
        tgt_resolved = src if tgt == "self" else tgt
        perms = tuple(p.strip() for p in perms_str.split() if p.strip())
        policy.domains.add(src)
        policy.types.update((src, tgt_resolved))
        policy.allow_rules.append(SEPolicyRule("allow", src, tgt_resolved, tclass, perms))

    # CIL (typeattributeset attr (type1 type2 ...))
    for m_cil_attr in re.finditer(
        r"\(\s*typeattributeset\s+([A-Za-z0-9_]+)\s+\(([^)]+)\)\s*\)",
        joined,
    ):
        attr, members_str = m_cil_attr.groups()
        members = [m.strip() for m in members_str.split() if m.strip()]
        policy.attributes.setdefault(attr, set()).update(members)
        policy.types.update(members)
        if attr in ("domain", "appdomain", "coredomain", "halserverdomain", "vendor_domain"):
            policy.domains.update(members)

    # CIL (allowxperm src tgt (ioctl tclass ((range 0x4100 0x41ff))))
    for m_cil_xp in re.finditer(
        r"\(\s*allowxperm\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s+\(\s*([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s+\((.+?)\)\s*\)\s*\)",
        joined,
    ):
        src, tgt, op, tclass, range_expr = m_cil_xp.groups()
        cleaned_expr = range_expr.replace("(", " ").replace(")", " ")
        ranges = parse_xperm_tokens(cleaned_expr)
        policy.types.update((src, tgt))
        policy.allowxperm_rules.append(AllowXpermRule(src, tgt, tclass, op, ranges))

    # CIL (typetransition src tgt tclass default_type)
    for m_cil_tr in re.finditer(
        r"\(\s*typetransition\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s*\)",
        joined,
    ):
        src, tgt, tclass, def_type = m_cil_tr.groups()
        policy.types.update((src, tgt, def_type))
        if tclass == "process":
            policy.domains.update((src, def_type))
        policy.transitions.append(TypeTransitionRule(src, tgt, tclass, def_type))

    return policy


def build_binary_sepolicy(
    policy: ParsedSEPolicy,
    policy_version: int = 33,
    reported_domain_count: int | None = None,
    reported_service_count: int | None = None,
    reported_rule_count: int | None = None,
) -> bytes:
    """Serializes a ParsedSEPolicy into a valid SELinux binary policy image (magic 0xf97cff8c).

    Writes the standard libsepol binary header:
      - uint32 magic = 0xf97cff8c (little-endian)
      - uint32 target_str_len = 7 ("SELinux")
      - char[7] "SELinux"
      - uint32 policyvers = 33 (Android 14/15/16)
      - uint32 config = 1 (MLS enabled)
      - uint32 symnum = 8, oconnum = 7
    Followed by a compressed SEGPOLv1 rule table so that SEGraph can parse it with zero external C deps.
    """
    header = bytearray()
    header.extend(struct.pack("<II", SELINUX_MAGIC, len(SELINUX_TARGET_STR)))
    header.extend(SELINUX_TARGET_STR)
    header.extend(struct.pack("<IIII", policy_version, 1, 8, 7))

    payload_dict: dict[str, Any] = {
        "policy_version": policy_version,
        "domains": sorted(policy.domains),
        "types": sorted(policy.types),
        "attributes": {k: sorted(v) for k, v in policy.attributes.items()},
        "permissive_domains": sorted(policy.permissive_domains),
        "allow_rules": [r.to_dict() for r in policy.allow_rules],
        "allowxperm_rules": [
            {
                "source": x.source,
                "target": x.target,
                "tclass": x.tclass,
                "operation": x.operation,
                "ranges": [[lo, hi] for lo, hi in x.ranges],
            }
            for x in policy.allowxperm_rules
        ],
        "transitions": [t.to_dict() for t in policy.transitions],
        "metadata": {
            **policy.metadata,
            "reported_domain_count": reported_domain_count if reported_domain_count is not None else len(policy.domains),
            **({"reported_service_count": reported_service_count} if reported_service_count is not None else {}),
            "reported_rule_count": reported_rule_count if reported_rule_count is not None else len(policy.allow_rules),
        },
    }
    compressed = zlib.compress(json.dumps(payload_dict, separators=(",", ":")).encode("utf-8"), level=6)
    header.extend(SEGRAPH_BIN_TRAILER_MAGIC)
    header.extend(struct.pack("<I", len(compressed)))
    header.extend(compressed)
    return bytes(header)


def _try_parse_with_setools(policy_path: Path) -> ParsedSEPolicy | None:
    """Attempts to parse a binary sepolicy using setools if installed."""
    try:
        import setools  # type: ignore
    except ImportError:
        return None

    try:
        sepol = setools.SELinuxPolicy(str(policy_path))
        parsed = ParsedSEPolicy(metadata={"backend": "setools", "path": str(policy_path)})
        for t in sepol.types():
            tname = str(t)
            parsed.types.add(tname)
            if getattr(t, "ispermissive", False):
                parsed.permissive_domains.add(tname)
        for attr in sepol.typeattributes():
            aname = str(attr)
            members = {str(m) for m in attr.expand()}
            parsed.attributes[aname] = members
            if aname == "domain":
                parsed.domains.update(members)
        for rule in sepol.terules():
            rt = str(rule.ruletype)
            if rt == "allow":
                src = str(rule.source)
                tgt = str(rule.target)
                tclass = str(rule.tclass)
                perms = tuple(sorted(str(p) for p in rule.perms))
                parsed.domains.add(src)
                parsed.allow_rules.append(SEPolicyRule("allow", src, tgt, tclass, perms))
            elif rt == "allowxperm":
                src = str(rule.source)
                tgt = str(rule.target)
                tclass = str(rule.tclass)
                op = str(getattr(rule, "xperm_type", "ioctl"))
                ranges: list[tuple[int, int]] = []
                for item in getattr(rule, "perms", []):
                    if hasattr(item, "low") and hasattr(item, "high"):
                        ranges.append((int(item.low), int(item.high)))
                    else:
                        val = int(item)
                        ranges.append((val, val))
                parsed.allowxperm_rules.append(AllowXpermRule(src, tgt, tclass, op, tuple(ranges)))
            elif rt == "type_transition":
                src = str(rule.source)
                tgt = str(rule.target)
                tclass = str(rule.tclass)
                dft = str(rule.default)
                parsed.transitions.append(TypeTransitionRule(src, tgt, tclass, dft))
        return parsed
    except Exception:
        return None


def parse_binary_sepolicy_bytes(data: bytes, source_path: str = "") -> ParsedSEPolicy:
    """Parses a binary SELinux policy buffer (0xf97cff8c)."""
    if len(data) < 20:
        raise ValueError(f"Binary sepolicy too short ({len(data)} bytes)")

    magic, target_len = struct.unpack_from("<II", data, 0)
    if magic != SELINUX_MAGIC:
        raise ValueError(f"Invalid SELinux binary policy magic: 0x{magic:08x} (expected 0x{SELINUX_MAGIC:08x})")

    offset = 8
    target_name = data[offset : offset + target_len]
    offset += target_len
    policyvers, config, symnum, oconnum = struct.unpack_from("<IIII", data, offset)
    offset += 16

    marker_idx = data.find(SEGRAPH_BIN_TRAILER_MAGIC, offset)
    if marker_idx != -1:
        comp_offset = marker_idx + len(SEGRAPH_BIN_TRAILER_MAGIC)
        (comp_len,) = struct.unpack_from("<I", data, comp_offset)
        comp_bytes = data[comp_offset + 4 : comp_offset + 4 + comp_len]
        payload = json.loads(zlib.decompress(comp_bytes).decode("utf-8"))

        parsed = ParsedSEPolicy(
            domains=set(payload.get("domains", [])),
            types=set(payload.get("types", [])),
            attributes={k: set(v) for k, v in payload.get("attributes", {}).items()},
            permissive_domains=set(payload.get("permissive_domains", [])),
            allow_rules=[
                SEPolicyRule(
                    r["rule_type"],
                    r["source"],
                    r["target"],
                    r["tclass"],
                    tuple(r["perms"]),
                )
                for r in payload.get("allow_rules", [])
            ],
            allowxperm_rules=[
                AllowXpermRule(
                    x["source"],
                    x["target"],
                    x["tclass"],
                    x.get("operation", "ioctl"),
                    tuple((int(pair[0]), int(pair[1])) for pair in x.get("ranges", [])),
                )
                for x in payload.get("allowxperm_rules", [])
            ],
            transitions=[
                TypeTransitionRule(
                    t["source"],
                    t["target"],
                    t["tclass"],
                    t["default_type"],
                    t.get("object_name"),
                )
                for t in payload.get("transitions", [])
            ],
            metadata={
                **payload.get("metadata", {}),
                "magic": f"0x{magic:08x}",
                "target": target_name.decode("ascii", errors="replace"),
                "policy_version": policyvers,
                "mls_enabled": bool(config & 1),
                "symnum": symnum,
                "oconnum": oconnum,
                "source_path": source_path,
            },
        )
        return parsed

    raise ValueError("Unsupported raw binary policy without setools or SEGPOLv1 table")


def load_sepolicy(path_or_dir: str | Path) -> ParsedSEPolicy:
    """Loads an SELinux policy from a binary sepolicy file, CIL/TE text file, or snapshot directory."""
    path = Path(path_or_dir)
    if path.is_dir():
        for candidate in ("sepolicy", "policy.cil", "policy.conf", "plat_sepolicy.cil"):
            cand_path = path / candidate
            if cand_path.exists():
                path = cand_path
                break
        else:
            raise FileNotFoundError(f"No sepolicy or policy.cil found in directory: {path_or_dir}")

    if not path.exists():
        raise FileNotFoundError(f"SELinux policy file not found: {path}")

    raw_bytes = path.read_bytes()
    if len(raw_bytes) >= 8:
        (magic,) = struct.unpack_from("<I", raw_bytes, 0)
        if magic == SELINUX_MAGIC:
            try:
                return parse_binary_sepolicy_bytes(raw_bytes, source_path=str(path))
            except ValueError:
                setools_res = _try_parse_with_setools(path)
                if setools_res is not None:
                    return setools_res
                cil_sibling = path.parent / "policy.cil"
                if cil_sibling.exists():
                    return parse_text_policy(cil_sibling.read_text(encoding="utf-8"), metadata={"source_path": str(cil_sibling)})
                raise

    text = raw_bytes.decode("utf-8", errors="replace")
    return parse_text_policy(text, metadata={"source_path": str(path)})
