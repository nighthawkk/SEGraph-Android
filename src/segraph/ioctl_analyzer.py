"""Automated allowxperm ioctl allowlist analyzer for reachable /dev/* character devices."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from .graph_engine import SEAttackGraph, normalize_domain_name
from .models import AllowXpermRule, IoctlAuditFinding, RiskLevel
from .runtime_pruner import DEFAULT_DEVICE_NODES_DAC


def analyze_ioctl_surface(
    graph: SEAttackGraph,
    domain: str | None = None,
) -> list[IoctlAuditFinding]:
    """Audits reachable character devices and their allowxperm ioctl restrictions."""
    target_dom = normalize_domain_name(domain) if domain else None

    # Index allowxperm rules by (expanded_source, expanded_target)
    xperm_map: dict[tuple[str, str], list[AllowXpermRule]] = {}
    for xp in graph.policy.allowxperm_rules:
        if xp.tclass != "chr_file" or xp.operation != "ioctl":
            continue
        for s in graph.policy.expand_type_or_attr(xp.source):
            for t in graph.policy.expand_type_or_attr(xp.target):
                xperm_map.setdefault((s, t), []).append(xp)

    # Collect (source_domain, chr_file_type) pairs with ioctl permission
    chr_ioctl_pairs: set[tuple[str, str]] = set()
    for rule in graph.policy.allow_rules:
        if rule.rule_type != "allow" or rule.tclass != "chr_file" or "ioctl" not in rule.perms:
            continue
        for s in graph.policy.expand_type_or_attr(rule.source):
            if target_dom and s != target_dom:
                continue
            for t in graph.policy.expand_type_or_attr(rule.target):
                chr_ioctl_pairs.add((s, t))

    findings: list[IoctlAuditFinding] = []
    for src, dev_type in sorted(chr_ioctl_pairs):
        dev_dac = graph.pruner.device_nodes.get(dev_type) or DEFAULT_DEVICE_NODES_DAC.get(dev_type)
        dev_path = dev_dac.path if dev_dac else f"/dev/{dev_type}"

        # Check if DAC or mount namespace blocks access when runtime pruning is enabled
        if graph.apply_runtime_pruning and dev_dac is not None:
            proc = graph.pruner.get_process_constraint(src)
            ok_mnt, _ = (True, "")
            from .runtime_pruner import check_dac_write_access, check_mount_namespace_visibility

            ok_mnt, _ = check_mount_namespace_visibility(proc, dev_dac.path)
            ok_dac, _ = check_dac_write_access(proc, dev_dac)
            if not (ok_mnt and ok_dac):
                continue

        xperms = xperm_map.get((src, dev_type), [])
        merged_ranges: list[tuple[int, int]] = []
        for xp in xperms:
            merged_ranges.extend(xp.ranges)

        has_xperm = len(merged_ranges) > 0
        xp_combined = AllowXpermRule(src, dev_type, "chr_file", "ioctl", tuple(merged_ranges))
        cmd_count = xp_combined.total_commands if has_xperm else 65536
        ranges_str = xp_combined.format_ranges()
        subsystems = xp_combined.subsystems()
        subsystem_str = ", ".join(subsystems) if subsystems else "Unrestricted Driver Surface (0x00-0xff)"

        is_untrusted = src in ("untrusted_app", "isolated_app", "mediacodec", "webview_zygote")
        if not has_xperm:
            risk = RiskLevel.CRITICAL.value if is_untrusted else RiskLevel.HIGH.value
            rationale = (
                f"Domain '{src}' has chr_file:ioctl on {dev_path} ({dev_type}) with NO allowxperm "
                "allowlist (all 65,536 ioctl command numbers permitted)."
            )
        elif xp_combined.is_broad:
            risk = RiskLevel.HIGH.value if is_untrusted else RiskLevel.MEDIUM.value
            rationale = (
                f"Domain '{src}' has broad allowxperm range ({ranges_str}, {cmd_count} commands) "
                f"on {dev_path} ({subsystem_str})."
            )
        else:
            risk = RiskLevel.LOW.value
            rationale = (
                f"Fine-grained allowxperm allowlist ({ranges_str}, {cmd_count} commands) "
                f"enforced on {dev_path}."
            )

        findings.append(
            IoctlAuditFinding(
                domain=src,
                device_type=dev_type,
                device_path=dev_path,
                has_xperm_restriction=has_xperm,
                allowed_ranges=ranges_str,
                command_count=cmd_count,
                subsystem=subsystem_str,
                risk=risk,
                rationale=rationale,
            )
        )

    risk_order = {
        RiskLevel.CRITICAL.value: 0,
        RiskLevel.HIGH.value: 1,
        RiskLevel.MEDIUM.value: 2,
        RiskLevel.LOW.value: 3,
    }
    findings.sort(key=lambda f: (risk_order.get(f.risk, 9), -f.command_count, f.domain, f.device_type))
    return findings


def format_ioctl_audit_table(findings: Sequence[IoctlAuditFinding]) -> str:
    """Formats ioctl allowxperm audit findings into a Rich-style Unicode table."""
    col_widths = (18, 22, 32, 38, 10)
    headers = ("Domain", "Device Node", "Allowed ioctl Range", "Decoded Subsystem", "Risk")

    def _trunc(text: str, width: int) -> str:
        if len(text) <= width:
            return text.ljust(width)
        return text[: width - 2] + ".."

    top = "┏" + "┳".join("━" * (w + 2) for w in col_widths) + "┓"
    head = "┃" + "┃".join(f" {h.ljust(w)} " for h, w in zip(headers, col_widths)) + "┃"
    sep = "┡" + "╇".join("━" * (w + 2) for w in col_widths) + "┩"
    bot = "└" + "┴".join("─" * (w + 2) for w in col_widths) + "┘"

    rows = [top, head, sep]
    for f in findings:
        cells = (
            _trunc(f.domain, col_widths[0]),
            _trunc(f.device_path, col_widths[1]),
            _trunc(f.allowed_ranges, col_widths[2]),
            _trunc(f.subsystem, col_widths[3]),
            _trunc(f.risk, col_widths[4]),
        )
        rows.append("│" + "│".join(f" {c} " for c in cells) + "│")
    rows.append(bot)
    return "\n".join(rows)
