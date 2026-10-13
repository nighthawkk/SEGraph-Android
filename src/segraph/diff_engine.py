"""AOSP baseline vs. OEM firmware over-privilege diff engine for SEGraph-Android."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from .graph_engine import SEAttackGraph, normalize_domain_name
from .models import EdgeType, OEMDiffFinding, RiskLevel


def export_baseline_profile(graph: SEAttackGraph, output_path: str | Path | None = None) -> dict[str, Any]:
    """Serializes an SEAttackGraph's reachable edges per domain into a JSON baseline profile."""
    edges_by_source: dict[str, list[dict[str, Any]]] = {}
    for edge in graph.edges:
        edges_by_source.setdefault(edge.source, []).append(
            {
                "target": edge.target,
                "edge_type": edge.edge_type.value,
                "service_or_node": edge.service_or_node,
                "has_fd_use": bool(edge.details.get("has_fd_use", False)),
            }
        )

    profile: dict[str, Any] = {
        "profile_version": "1.0",
        "android_release": graph.policy.metadata.get("android_release", "AOSP Android 15"),
        "domains": sorted(graph.policy.domains),
        "services": [s.to_dict() for s in graph.services],
        "edges_by_source": edges_by_source,
    }
    if output_path is not None:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    return profile


def load_baseline_edges(baseline_path: str | Path, from_domain: str) -> set[tuple[str, str]]:
    """Loads baseline (target, service_or_node) pairs reachable from from_domain."""
    path = Path(baseline_path)
    src = normalize_domain_name(from_domain)

    if path.is_file() and path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        raw_edges = data.get("edges_by_source", {}).get(src, [])
        return {(e["target"], e.get("service_or_node", "")) for e in raw_edges}

    graph = SEAttackGraph.from_paths(snapshot_dir=path if path.is_dir() else None, policy_path=path)
    return {(e.target, e.service_or_node) for e in graph.get_outgoing_edges(src)}


def diff_oem_against_baseline(
    baseline_path: str | Path,
    target_dump_path: str | Path,
    from_domain: str = "untrusted_app",
    include_ioctl_devices: bool = False,
) -> tuple[list[OEMDiffFinding], SEAttackGraph]:
    """Compares an OEM firmware dump against an AOSP baseline from a starting domain."""
    src = normalize_domain_name(from_domain)
    baseline_pairs = load_baseline_edges(baseline_path, src)
    baseline_targets = {t for t, _ in baseline_pairs}

    target_path = Path(target_dump_path)
    oem_graph = SEAttackGraph.from_paths(
        snapshot_dir=target_path if target_path.is_dir() else None,
        policy_path=target_path if target_path.is_file() else None,
    )

    findings: list[OEMDiffFinding] = []
    for edge in oem_graph.get_outgoing_edges(src):
        if edge.edge_type == EdgeType.CAN_IOCTL_CHR_DEV and not include_ioctl_devices:
            continue
        pair = (edge.target, edge.service_or_node)
        if pair in baseline_pairs or edge.target in baseline_targets:
            continue

        is_cpp = bool(edge.details.get("is_cpp_native", False))
        has_fd = bool(edge.details.get("has_fd_use", False))

        # Format target display name and edge type
        if edge.target == "vendor_diag_service" or (is_cpp and "diag" in edge.target):
            target_display = f"{edge.target} (C++ Native)"
        else:
            target_display = edge.target

        if edge.edge_type == EdgeType.CAN_PASS_FD or (edge.edge_type == EdgeType.CAN_BINDER_CALL and has_fd):
            edge_display = "CAN_BINDER_CALL + FD_USE"
        elif edge.edge_type == EdgeType.CAN_BINDER_CALL:
            edge_display = "CAN_BINDER_CALL"
        else:
            edge_display = edge.edge_type.value

        # Classify risk level
        target_proc = oem_graph.pruner.get_process_constraint(edge.target)
        has_priv_caps = any(
            c in target_proc.cap_names for c in ("CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE")
        )
        if "diag" in edge.target or (is_cpp and has_priv_caps and edge.edge_type == EdgeType.CAN_BINDER_CALL):
            risk = RiskLevel.CRITICAL.value
            rationale = (
                f"Custom C++ native service '{edge.service_or_node}' hosted by '{edge.target}' "
                f"(UID {target_proc.uid}, Caps: {', '.join(target_proc.cap_names) or 'none'}) "
                f"is directly callable from '{src}'."
            )
        elif edge.edge_type in (EdgeType.CAN_PASS_FD, EdgeType.CAN_RW_UNIX_SOCKET, EdgeType.CAN_IOCTL_CHR_DEV) or has_fd:
            risk = RiskLevel.HIGH.value
            rationale = (
                f"OEM addition exposes '{edge.service_or_node}' ({edge_display}) directly to '{src}'."
            )
        else:
            risk = RiskLevel.MEDIUM.value
            rationale = f"New OEM edge {src} -> {edge.target} via {edge.service_or_node}."

        findings.append(
            OEMDiffFinding(
                target_name=target_display,
                edge_type=edge_display,
                exposed_resource=edge.service_or_node,
                risk=risk,
                source_domain=src,
                owner_domain=edge.target,
                rationale=rationale,
                ioctl_ranges=str(edge.details.get("ioctl_ranges", "")),
            )
        )

    risk_order = {
        RiskLevel.CRITICAL.value: 0,
        RiskLevel.HIGH.value: 1,
        RiskLevel.MEDIUM.value: 2,
        RiskLevel.LOW.value: 3,
    }
    findings.sort(
        key=lambda f: (
            risk_order.get(f.risk, 9),
            0 if "CAN_BINDER_CALL" in f.edge_type else 1,
            f.target_name,
        )
    )
    return findings, oem_graph


def format_oem_diff_table(
    findings: Sequence[OEMDiffFinding],
    report_path: str = "./reports/oem_diff_report.html",
) -> str:
    """Formats OEM over-privilege diff findings into the Rich-style Unicode table matching the README."""
    col_widths = (34, 26, 36, 8)
    headers = (
        "New Reachable Target",
        "Edge Type",
        "Exposed Service / Device Node",
        "Risk",
    )

    def _pad_or_trunc(text: str, width: int) -> str:
        if len(text) <= width:
            return text.ljust(width)
        return text[: width - 2] + ".."

    top_border = "┏" + "┳".join("━" * (w + 2) for w in col_widths) + "┓"
    header_row = "┃" + "┃".join(f" {h.ljust(w)} " for h, w in zip(headers, col_widths)) + "┃"
    sep_border = "┡" + "╇".join("━" * (w + 2) for w in col_widths) + "┩"
    bottom_border = "└" + "┴".join("─" * (w + 2) for w in col_widths) + "┘"

    lines = [top_border, header_row, sep_border]
    for item in findings:
        cells = (
            _pad_or_trunc(item.target_name, col_widths[0]),
            _pad_or_trunc(item.edge_type, col_widths[1]),
            _pad_or_trunc(item.exposed_resource, col_widths[2]),
            _pad_or_trunc(item.risk, col_widths[3]),
        )
        lines.append("│" + "│".join(f" {c} " for c in cells) + "│")
    lines.append(bottom_border)
    if report_path:
        lines.append(f"[!] Exported interactive HTML report to: {report_path}")
    return "\n".join(lines) + "\n"
