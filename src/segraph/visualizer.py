"""BloodHound-style Pitch-Carbon + Signal-Crimson interactive Web UI & standalone HTML exporter."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Sequence

from .diff_engine import diff_oem_against_baseline
from .graph_engine import SEAttackGraph, normalize_domain_name
from .ioctl_analyzer import analyze_ioctl_surface
from .models import EdgeType, NodeType, OEMDiffFinding


def build_cytoscape_elements(
    graph: SEAttackGraph,
    focus_domain: str | None = None,
    max_hops: int = 2,
    include_pruned: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    """Builds Cytoscape.js compatible elements ({nodes, edges}) for the graph or focused subgraph."""
    all_edges = list(graph.edges) + (list(graph.pruned_edges) if include_pruned else [])
    selected_edges = list(all_edges)
    selected_nodes: set[str] = set()

    if focus_domain:
        focus = normalize_domain_name(focus_domain)
        selected_nodes.add(focus)
        filtered_edges = []
        for in_e in graph.get_incoming_edges(focus):
            filtered_edges.append(in_e)
            selected_nodes.update((in_e.source, in_e.target))

        frontier = {focus}
        for _ in range(max_hops):
            next_frontier: set[str] = set()
            for dom in frontier:
                for out_e in graph.get_outgoing_edges(dom):
                    if out_e not in filtered_edges:
                        filtered_edges.append(out_e)
                    selected_nodes.update((out_e.source, out_e.target))
                    next_frontier.add(out_e.target)
                if include_pruned:
                    for pe in graph.pruned_edges:
                        if pe.source == dom and pe not in filtered_edges:
                            filtered_edges.append(pe)
                            selected_nodes.update((pe.source, pe.target))
            frontier = next_frontier
        selected_edges = filtered_edges
    else:
        for e in selected_edges:
            selected_nodes.update((e.source, e.target))

    cy_nodes: list[dict[str, Any]] = []
    for node_id in sorted(selected_nodes):
        node = graph.nodes.get(node_id)
        if node is None:
            continue
        cy_nodes.append(
            {
                "data": {
                    "id": node.node_id,
                    "label": node.label,
                    "node_type": node.node_type.value,
                    "selinux_context": node.selinux_context,
                    "is_focus": bool(focus_domain and node.node_id == normalize_domain_name(focus_domain)),
                    **node.properties,
                }
            }
        )

    cy_edges: list[dict[str, Any]] = []
    for idx, edge in enumerate(selected_edges):
        cy_edges.append(
            {
                "data": {
                    "id": f"e{idx}_{edge.source}_{edge.target}",
                    "source": edge.source,
                    "target": edge.target,
                    "edge_type": edge.edge_type.value,
                    "label": edge.label,
                    "service_or_node": edge.service_or_node,
                    "weight": edge.weight,
                    "viability_score": edge.viability_score,
                    "permissions": list(edge.permissions),
                    "details": edge.details,
                    "pruned": edge.pruned,
                    "pruned_by": edge.pruned_by,
                    "prune_reason": edge.prune_reason,
                }
            }
        )

    return {"nodes": cy_nodes, "edges": cy_edges}


def build_workbench_snapshot_payload(
    graph: SEAttackGraph,
    snapshot_id: str = "snapshot",
    label: str | None = None,
    source_path: str = "",
    default_source: str = "untrusted_app",
    default_target: str = "system_server",
    max_hops: int = 3,
    baseline_path: str | Path | None = None,
    oem_findings: Sequence[OEMDiffFinding] | None = None,
) -> dict[str, Any]:
    """Builds the rich JSON payload powering both the live `segraph ui` server and static HTML exports."""
    src_norm = normalize_domain_name(default_source)
    tgt_norm = normalize_domain_name(default_target)

    # Collect OEM diff findings if a baseline was provided and findings weren't precomputed
    diff_list: list[OEMDiffFinding] = list(oem_findings or [])
    if not diff_list and baseline_path is not None and source_path:
        try:
            bpath = Path(baseline_path)
            tpath = Path(source_path)
            if bpath.exists() and tpath.exists():
                diff_list, _ = diff_oem_against_baseline(
                    baseline_path=bpath,
                    target_dump_path=tpath,
                    from_domain="untrusted_app",
                    include_ioctl_devices=False,
                )
        except Exception:
            diff_list = []

    oem_target_map: dict[str, OEMDiffFinding] = {f.owner_domain: f for f in diff_list}
    ioctl_findings = analyze_ioctl_surface(graph)
    ioctl_by_dev_type: dict[str, list[dict[str, Any]]] = {}
    for item in ioctl_findings:
        ioctl_by_dev_type.setdefault(item.device_type, []).append(item.to_dict())

    # Index owned Binder services per domain
    services_by_domain: dict[str, list[str]] = {}
    for svc in graph.services:
        if svc.owner_domain:
            services_by_domain.setdefault(svc.owner_domain, []).append(svc.service_name)

    # Enrich nodes with full runtime, capability, service, OEM-diff, and ioctl metadata
    nodes_out: list[dict[str, Any]] = []
    for node_id in sorted(graph.nodes.keys()):
        node = graph.nodes[node_id]
        props = dict(node.properties)
        oem_f = oem_target_map.get(node_id)
        dev_ioctls = ioctl_by_dev_type.get(node_id, [])

        risk = "AOSP"
        if oem_f:
            risk = oem_f.risk
        elif any(i["risk"] == "CRITICAL" for i in dev_ioctls):
            risk = "CRITICAL"
        elif any(i["risk"] == "HIGH" for i in dev_ioctls):
            risk = "HIGH"
        elif node_id in ("system_server", "init", "vendor_init"):
            risk = "TARGET"

        owned_svcs = sorted(set(services_by_domain.get(node_id, [])))
        dev_dac = graph.pruner.device_nodes.get(node_id)
        device_path = props.get("device_path") or (dev_dac.path if dev_dac else "")

        if oem_f:
            summary = oem_f.rationale
        elif dev_ioctls:
            summary = dev_ioctls[0]["rationale"]
        elif node_id in ("system_server", "init", "vendor_init"):
            summary = f"High-value privileged Android target domain ({node.selinux_context}, UID {props.get('uid', 0)})."
        elif owned_svcs:
            summary = f"Hosts {len(owned_svcs)} Binder/AIDL service(s): {', '.join(owned_svcs[:3])}."
        else:
            summary = f"{node.node_type.value} node in SELinux context {node.selinux_context}."

        nodes_out.append(
            {
                "id": node.node_id,
                "label": node.label,
                "node_type": node.node_type.value,
                "selinux_type": node.selinux_type,
                "selinux_context": node.selinux_context,
                "uid": props.get("uid"),
                "gid": props.get("gid"),
                "user_name": props.get("user_name", ""),
                "cap_names": list(props.get("cap_names", [])),
                "seccomp_profile": props.get("seccomp_profile", "N/A"),
                "mount_namespace_id": props.get("mount_namespace_id", ""),
                "permissive": bool(props.get("permissive", node_id in graph.policy.permissive_domains)),
                "services_owned": owned_svcs,
                "device_path": device_path,
                "dac_mode": dev_dac.to_dict()["mode"] if dev_dac else "",
                "is_oem_new": bool(oem_f or any(i["risk"] in ("CRITICAL", "HIGH") and "oem" in node_id for i in dev_ioctls)),
                "oem_exposed_resource": oem_f.exposed_resource if oem_f else "",
                "risk": risk,
                "exploit_summary": summary,
            }
        )

    def _serialize_edge(idx: int, edge: Any, prefix: str) -> dict[str, Any]:
        is_oem = edge.target in oem_target_map or (
            "oem" in edge.target and edge.source in ("untrusted_app", "isolated_app")
        )
        risk = "AOSP"
        if edge.target in oem_target_map:
            risk = oem_target_map[edge.target].risk
        elif edge.edge_type == EdgeType.CAN_IOCTL_CHR_DEV:
            matching = [i for i in ioctl_findings if i.domain == edge.source and i.device_type == edge.target]
            if matching:
                risk = matching[0].risk
        return {
            "id": f"{prefix}{idx}_{edge.source}_{edge.target}",
            "source": edge.source,
            "target": edge.target,
            "edge_type": edge.edge_type.value,
            "label": edge.label,
            "service_or_node": edge.service_or_node,
            "weight": round(edge.weight, 3),
            "viability_score": edge.viability_score,
            "permissions": list(edge.permissions),
            "details": edge.details,
            "is_oem_new": is_oem,
            "risk": risk,
            "pruned": edge.pruned,
            "pruned_by": edge.pruned_by,
            "prune_reason": edge.prune_reason,
        }

    edges_out = [_serialize_edge(i, e, "e") for i, e in enumerate(graph.edges)]
    pruned_out = [_serialize_edge(i, e, "p") for i, e in enumerate(graph.pruned_edges)]

    # Compute ranked paths for the selected source -> target AND default common queries
    domain_ids = sorted(
        n.node_id for n in graph.nodes.values() if n.node_type == NodeType.DOMAIN
    )
    if src_norm not in domain_ids and domain_ids:
        src_norm = domain_ids[0]
    if tgt_norm not in domain_ids and domain_ids:
        tgt_norm = "system_server" if "system_server" in domain_ids else domain_ids[-1]

    paths = graph.find_paths(source=src_norm, target=tgt_norm, max_hops=max_hops, k=5)
    paths_out = [p.to_dict() for p in paths]

    # Also precompute key real-world pivot pairs so switching in static GitHub Pages mode has rich scores
    preset_paths: dict[str, list[dict[str, Any]]] = {f"{src_norm}->{tgt_norm}": paths_out}
    for s_cand, t_cand in (
        ("untrusted_app", "system_server"),
        ("untrusted_app", "zygote"),
        ("audioserver", "system_server"),
        ("isolated_app", "system_server"),
        ("isolated_app", "zygote"),
        ("hal_audio_default", "system_server"),
        ("shell", "zygote"),
        ("shell", "system_server"),
        ("priv_app", "zygote"),
        ("priv_app", "vold"),
        ("system_server", "zygote"),
        ("zygote", "untrusted_app"),
        ("webview_zygote", "isolated_app"),
        ("init", "zygote"),
    ):
        key = f"{s_cand}->{t_cand}"
        if key not in preset_paths and s_cand in domain_ids and t_cand in domain_ids:
            hops_q = max(max_hops, 4) if t_cand in ("zygote", "vold", "netd", "init") else max_hops
            preset_paths[key] = [p.to_dict() for p in graph.find_paths(s_cand, t_cand, max_hops=hops_q, k=5)]

    top_score = max((p["score"] for p in paths_out), default=0)
    if not top_score and diff_list:
        top_score = 95 if any(f.risk == "CRITICAL" for f in diff_list) else 85

    release_label = label or str(graph.policy.metadata.get("android_release") or snapshot_id)

    return {
        "id": snapshot_id,
        "label": release_label,
        "source_path": source_path,
        "apply_runtime_pruning": graph.apply_runtime_pruning,
        "default_source": src_norm,
        "default_target": tgt_norm,
        "max_hops": max_hops,
        "domains": domain_ids,
        "stats": {
            "domains": graph.reported_domain_count,
            "services": graph.reported_service_count,
            "rules": graph.reported_rule_count,
            "nodes": len(nodes_out),
            "viable_edges": len(edges_out),
            "pruned_edges": len(pruned_out),
            "oem_diffs": len(diff_list),
            "ioctl_critical": sum(1 for i in ioctl_findings if i.risk == "CRITICAL"),
            "top_score": top_score,
        },
        "nodes": nodes_out,
        "edges": edges_out,
        "pruned_edges": pruned_out,
        "paths": paths_out,
        "preset_paths": preset_paths,
        "oem_diff_findings": [f.to_dict() for f in diff_list],
        "ioctl_findings": [i.to_dict() for i in ioctl_findings],
    }


def render_workbench_html(
    snapshots: Sequence[dict[str, Any]],
    *,
    mode: str = "static",
    active_snapshot_id: str | None = None,
    page_title: str = "SEGraph-Android — Attack-Path Workbench",
    cytoscape_elements: dict[str, Any] | None = None,
) -> str:
    """Renders the unified Pitch-Carbon + Signal-Crimson interactive Web UI HTML document."""
    active_id = active_snapshot_id or (snapshots[0]["id"] if snapshots else "")
    bundle_json = json.dumps(
        {
            "mode": mode,
            "active_snapshot_id": active_id,
            "snapshots": list(snapshots),
        },
        indent=None,
    ).replace("</", "<\\/")

    cy_json = json.dumps(
        cytoscape_elements
        or (
            {
                "nodes": [{"data": n} for n in snapshots[0]["nodes"]],
                "edges": [{"data": e} for e in snapshots[0]["edges"]],
            }
            if snapshots
            else {"nodes": [], "edges": []}
        ),
        indent=None,
    ).replace("</", "<\\/")

    mode_badge = "LIVE" if mode == "live" else "DEMO"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(page_title)}</title>
  <style>
    :root {{
      --bg: #09090B;
      --bg-panel: #0C0C0F;
      --bg-card: #111115;
      --bg-elev: #16161B;
      --border: #27272A;
      --border-dim: #1C1C21;
      --text: #FAFAFA;
      --text-soft: #D4D4D8;
      --muted: #71717A;
      --muted-hi: #A1A1AA;
      --crimson: #FF2E4C;
      --crimson-soft: #FF6B81;
      --crimson-bg: #1B0A0F;
      --amber: #F59E0B;
      --green: #3DDC84;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, "Liberation Mono", Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; scrollbar-width: thin; scrollbar-color: #27272A #0C0C0F; }}
    ::-webkit-scrollbar {{ width: 6px; height: 6px; }}
    ::-webkit-scrollbar-track {{ background: #0C0C0F; }}
    ::-webkit-scrollbar-thumb {{ background: #27272A; }}
    ::-webkit-scrollbar-thumb:hover {{ background: #3F3F46; }}
    html, body {{
      height: 100%; width: 100%; overflow: hidden;
      background: var(--bg); color: var(--text);
      font-family: var(--sans);
      -webkit-font-smoothing: antialiased;
    }}
    .mono {{ font-family: var(--mono); }}

    /* Layout Shell */
    .app {{
      display: flex; flex-direction: column; height: 100vh; width: 100vw;
      background: var(--bg);
    }}

    /* Top Tactical Control Bar */
    .topbar {{
      height: 46px; flex-shrink: 0;
      padding: 0 14px;
      background: #0D0D10;
      border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      font-family: var(--mono); font-size: 11px;
    }}
    .brand-group {{ display: flex; align-items: center; gap: 9px; flex-shrink: 0; }}
    .brand {{
      font-size: 13.5px; font-weight: 900; letter-spacing: 0.04em; color: var(--text);
    }}
    .brand span {{ color: var(--crimson); }}
    .mode-pill {{
      padding: 2px 6px; font-size: 9px; font-weight: 700; letter-spacing: 0.1em;
      border: 1px solid #3F3F46; color: var(--muted-hi); text-transform: uppercase;
    }}
    .mode-pill.live {{ border-color: rgba(61,220,132,0.45); color: var(--green); }}

    .controls {{
      display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; min-width: 0; overflow: hidden;
    }}
    .ctrl-grp {{
      display: inline-flex; align-items: center; gap: 4px;
      background: var(--bg-card); border: 1px solid var(--border); padding: 3px 6px;
      min-width: 0;
    }}
    .ctrl-lbl {{
      font-size: 9px; letter-spacing: 0.09em; color: var(--muted); text-transform: uppercase; flex-shrink: 0;
    }}
    select, input.mini-input {{
      background: transparent; color: var(--text); border: none; outline: none;
      font-family: var(--mono); font-size: 11px; font-weight: 600; cursor: pointer;
      text-overflow: ellipsis;
    }}
    #sel-snapshot {{ max-width: 162px; }}
    #sel-source, #sel-target {{ max-width: 116px; }}
    #sel-hops {{ width: 32px; }}
    select option {{ background: #111115; color: #FAFAFA; }}

    .btn {{
      background: var(--bg-card); color: var(--text-soft);
      border: 1px solid var(--border); padding: 4px 8px;
      font-family: var(--mono); font-size: 10px; font-weight: 700; letter-spacing: 0.06em;
      text-transform: uppercase; cursor: pointer; transition: all 0.12s ease;
      white-space: nowrap; flex-shrink: 0;
    }}
    .btn:hover {{ border-color: #52525B; color: #FFF; }}
    .btn.active {{ border-color: var(--crimson); color: var(--crimson-soft); background: var(--crimson-bg); }}
    .btn.primary {{ background: var(--crimson); border-color: var(--crimson); color: #09090B; font-weight: 800; }}
    .btn.primary:hover {{ background: #FF4762; }}

    .status-badge {{
      padding: 4px 9px; font-size: 9.5px; font-weight: 800; letter-spacing: 0.09em;
      text-transform: uppercase; flex-shrink: 0; white-space: nowrap;
    }}
    .status-badge.crit {{ background: var(--crimson); color: #09090B; }}
    .status-badge.clean {{ border: 1px solid rgba(61,220,132,0.5); color: var(--green); background: rgba(61,220,132,0.08); }}

    /* Main Workspace */
    .workspace {{ flex: 1; display: flex; min-height: 0; overflow: hidden; }}

    /* Left Sidebar */
    .sidebar {{
      width: 360px; flex-shrink: 0;
      background: var(--bg-panel);
      border-right: 1px solid var(--border);
      display: flex; flex-direction: column; overflow-y: auto;
    }}
    .sb-sec {{ padding: 14px 16px; border-bottom: 1px solid var(--border-dim); }}
    .sb-hdr {{
      display: flex; justify-content: space-between; align-items: center;
      font-family: var(--mono); font-size: 10px; font-weight: 700;
      letter-spacing: 0.13em; color: var(--muted); text-transform: uppercase;
      margin-bottom: 10px;
    }}

    /* 2x2 Architectural Telemetry Grid */
    .stat-grid {{
      display: grid; grid-template-columns: 1fr 1fr;
      gap: 1px; background: var(--border); border: 1px solid var(--border);
    }}
    .stat-cell {{ background: #0D0D10; padding: 10px 12px; }}
    .stat-v {{ font-family: var(--mono); font-size: 19px; font-weight: 800; color: var(--text); }}
    .stat-v.red {{ color: var(--crimson); }}
    .stat-k {{
      font-family: var(--mono); font-size: 9.5px; letter-spacing: 0.08em;
      color: var(--muted); text-transform: uppercase; margin-top: 2px;
    }}

    /* Ranked Pivot Paths List */
    .path-list {{ display: flex; flex-direction: column; gap: 6px; }}
    .path-item {{
      padding: 8px 10px; background: #0F0F13; border: 1px solid var(--border-dim);
      border-left: 3px solid #3F3F46; cursor: pointer; transition: all 0.12s ease;
      font-family: var(--mono);
    }}
    .path-item:hover {{ border-color: #3F3F46; background: #14141A; }}
    .path-item.active {{
      background: var(--crimson-bg); border-color: rgba(255,46,76,0.45);
      border-left-color: var(--crimson);
    }}
    .path-top {{ display: flex; justify-content: space-between; align-items: center; font-size: 11px; font-weight: 700; color: var(--text); }}
    .path-score {{ color: var(--crimson); font-weight: 800; }}
    .path-chain {{ font-size: 10px; color: var(--muted-hi); margin-top: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}

    /* Node / Edge Inspector */
    .inspector {{
      flex: 1; padding: 14px 16px; display: flex; flex-direction: column; gap: 10px;
      font-family: var(--mono); font-size: 11.5px; min-height: 240px;
    }}
    .insp-title {{
      display: flex; justify-content: space-between; align-items: center; gap: 8px;
      padding-left: 10px; border-left: 3px solid var(--crimson);
    }}
    .insp-title.neutral {{ border-left-color: #FAFAFA; }}
    .insp-name {{ font-size: 13.5px; font-weight: 800; color: var(--text); word-break: break-all; }}
    .kv-list {{ display: flex; flex-direction: column; }}
    .kv {{
      display: flex; justify-content: space-between; gap: 10px;
      padding: 5px 0; border-bottom: 1px solid #18181C; font-size: 11px;
    }}
    .kv .k {{ color: var(--muted); flex-shrink: 0; }}
    .kv .v {{ color: var(--text-soft); text-align: right; word-break: break-all; }}
    .kv .v.red {{ color: var(--crimson-soft); font-weight: 700; }}
    .kv .v.green {{ color: var(--green); }}
    .cap-wrap {{ display: flex; flex-wrap: wrap; gap: 5px; margin-top: 2px; }}
    .cap-tag {{
      padding: 2px 6px; font-size: 10px;
      border: 1px solid rgba(255,46,76,0.45); background: rgba(255,46,76,0.10); color: #FF8597;
    }}
    .cap-tag.svc {{
      border-color: #3F3F46; background: #141418; color: var(--text-soft);
    }}
    .callout {{
      margin-top: 8px; padding: 10px 11px;
      background: #140A0D; border: 1px solid rgba(255,46,76,0.35);
      color: var(--text-soft); font-size: 10.8px; line-height: 1.5;
    }}
    .callout.neutral {{ background: #101014; border-color: var(--border); }}

    /* Right Main Column (Graph Canvas + Bottom Analysis Dock) */
    .main-col {{ flex: 1; display: flex; flex-direction: column; min-width: 0; overflow: hidden; }}

    .stage-wrap {{
      flex: 1; position: relative; min-height: 260px; overflow: hidden;
      background:
        radial-gradient(circle at 80% 48%, rgba(255,46,76,0.14) 0%, transparent 46%),
        linear-gradient(rgba(255,255,255,0.026) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255,255,255,0.026) 1px, transparent 1px),
        #09090B;
      background-size: 100% 100%, 48px 48px, 48px 48px, 100% 100%;
    }}
    #graph-svg {{
      width: 100%; height: 100%; display: block; cursor: grab; user-select: none;
    }}
    #graph-svg:active {{ cursor: grabbing; }}

    /* Floating Canvas HUD */
    .hud-tl {{
      position: absolute; top: 14px; left: 16px; z-index: 5;
      display: flex; align-items: center; gap: 8px;
    }}
    .search-box {{
      background: rgba(13,13,16,0.92); border: 1px solid var(--border);
      padding: 6px 10px; color: var(--text); width: 255px;
      font-family: var(--mono); font-size: 11px; outline: none;
    }}
    .search-box:focus {{ border-color: var(--crimson); }}

    .hud-tr {{
      position: absolute; top: 14px; right: 16px; z-index: 5;
      display: flex; align-items: center; gap: 14px;
      padding: 6px 12px; background: rgba(13,13,16,0.92); border: 1px solid var(--border);
      font-family: var(--mono); font-size: 10px; letter-spacing: 0.08em; color: var(--muted-hi);
    }}
    .leg-item {{ display: inline-flex; align-items: center; gap: 6px; }}
    .leg-sq {{ width: 8px; height: 8px; display: inline-block; }}

    .hud-br {{
      position: absolute; bottom: 14px; right: 16px; z-index: 5;
      display: flex; gap: 4px;
    }}
    .hud-br .btn {{ padding: 4px 9px; font-size: 10.5px; background: rgba(13,13,16,0.92); }}

    /* Edge flow animation for active kill-chain */
    @keyframes dashFlow {{
      to {{ stroke-dashoffset: -18; }}
    }}
    .kill-flow {{
      stroke-dasharray: 6 3;
      animation: dashFlow 0.9s linear infinite;
    }}

    /* Bottom Interactive Analysis Dock */
    .dock {{
      height: 214px; flex-shrink: 0;
      background: #0B0B0E; border-top: 1px solid var(--border);
      display: flex; flex-direction: column;
    }}
    .dock.collapsed {{ height: 34px; }}
    .dock-tabs {{
      height: 34px; flex-shrink: 0; padding: 0 16px;
      background: #0E0E12; border-bottom: 1px solid var(--border-dim);
      display: flex; align-items: center; justify-content: space-between;
      font-family: var(--mono); font-size: 10.5px;
    }}
    .tab-group {{ display: flex; gap: 4px; height: 100%; align-items: center; }}
    .tab-btn {{
      height: 100%; padding: 0 12px; background: transparent; border: none;
      border-bottom: 2px solid transparent; color: var(--muted);
      font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: 0.08em;
      cursor: pointer; text-transform: uppercase;
    }}
    .tab-btn:hover {{ color: var(--text-soft); }}
    .tab-btn.active {{ color: var(--text); border-bottom-color: var(--crimson); }}
    .tab-count {{ margin-left: 5px; color: var(--crimson-soft); }}

    .dock-body {{ flex: 1; overflow-y: auto; padding: 10px 16px; }}
    table.grid-tbl {{
      width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 11.5px;
    }}
    table.grid-tbl th {{
      text-align: left; padding: 6px 10px; color: var(--muted);
      border-bottom: 1px solid var(--border); font-size: 10px;
      text-transform: uppercase; letter-spacing: 0.08em; position: sticky; top: 0; background: #0B0B0E;
    }}
    table.grid-tbl td {{
      padding: 7px 10px; border-bottom: 1px solid #16161B; color: var(--text-soft);
    }}
    table.grid-tbl tbody tr {{ cursor: pointer; }}
    table.grid-tbl tbody tr:hover {{ background: #14141A; }}
    .sev {{
      display: inline-block; padding: 2px 7px; font-size: 9.5px; font-weight: 800; letter-spacing: 0.06em;
    }}
    .sev.CRITICAL {{ background: var(--crimson); color: #09090B; }}
    .sev.HIGH {{ border: 1px solid var(--crimson); color: var(--crimson-soft); }}
    .sev.MEDIUM {{ border: 1px solid var(--amber); color: #FCD34D; }}
    .sev.LOW {{ border: 1px solid #3F3F46; color: var(--muted-hi); }}
    .sev.PRUNED {{ border: 1px solid #52525B; color: #A1A1AA; background: #18181B; }}

    .cli-snippet {{
      background: #08080A; border: 1px solid var(--border); padding: 12px 14px;
      font-family: var(--mono); font-size: 12px; color: var(--text-soft); line-height: 1.7;
      white-space: pre-wrap;
    }}

    /* Upload Policy Modal */
    .modal-backdrop {{
      position: fixed; inset: 0; background: rgba(0,0,0,0.78); z-index: 50;
      display: none; align-items: center; justify-content: center;
    }}
    .modal-backdrop.open {{ display: flex; }}
    .modal {{
      width: 640px; max-width: 92vw; background: #0D0D10;
      border: 1px solid var(--border); padding: 20px 22px;
      font-family: var(--mono); display: flex; flex-direction: column; gap: 12px;
    }}
    .modal h2 {{ font-size: 14px; letter-spacing: 0.08em; text-transform: uppercase; }}
    .modal p {{ font-size: 11.5px; color: var(--muted-hi); line-height: 1.5; }}
    .modal label {{ font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; display: block; margin-bottom: 5px; }}
    .modal textarea {{
      width: 100%; height: 110px; background: #08080A; color: var(--text);
      border: 1px solid var(--border); padding: 8px 10px; font-family: var(--mono); font-size: 11px;
    }}
    .file-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
    .file-drop {{
      border: 1px dashed #3F3F46; background: #09090C; padding: 10px; font-size: 11px; color: var(--muted-hi);
    }}
    .modal-actions {{ display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }}
    .modal.wide {{ width: 760px; max-width: 94vw; max-height: 86vh; overflow-y: auto; }}
    .usage-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
    .usage-card {{
      background: #0A0A0D; border: 1px solid var(--border); padding: 12px 13px;
      display: flex; flex-direction: column; gap: 6px;
    }}
    .usage-card h3 {{
      font-size: 10.5px; letter-spacing: 0.1em; text-transform: uppercase;
      color: var(--crimson-soft); border-bottom: 1px solid #1C1C21; padding-bottom: 5px;
    }}
    .usage-card ul {{ list-style: none; display: flex; flex-direction: column; gap: 5px; }}
    .usage-card li {{ font-size: 11px; color: var(--text-soft); line-height: 1.48; }}
    .usage-card li strong {{ color: #FAFAFA; }}
    .usage-card code {{
      background: #141419; border: 1px solid #27272A; padding: 0 4px; color: #FF8597; font-size: 10.5px;
    }}
    .usage-cmd {{
      background: #070709; border: 1px solid var(--border); padding: 8px 10px;
      font-size: 9.8px; color: var(--text-soft); line-height: 1.65; white-space: pre; overflow-x: auto;
    }}
    .preset-row {{
      display: flex; flex-wrap: wrap; align-items: center; gap: 6px;
      padding-top: 4px; border-top: 1px solid #1C1C21;
    }}
  </style>
</head>
<body>
<div class="app">
  <!-- TOP CONTROL BAR -->
  <div class="topbar">
    <div class="brand-group">
      <div class="brand">SEGraph<span>.</span>ANDROID</div>
      <span class="mode-pill {'live' if mode == 'live' else ''}" id="mode-pill">{mode_badge}</span>
    </div>

    <div class="controls">
      <div class="ctrl-grp">
        <span class="ctrl-lbl">Snapshot</span>
        <select id="sel-snapshot"></select>
      </div>
      <div class="ctrl-grp">
        <span class="ctrl-lbl">From</span>
        <select id="sel-source"></select>
      </div>
      <div class="ctrl-grp">
        <span class="ctrl-lbl">To</span>
        <select id="sel-target"></select>
      </div>
      <div class="ctrl-grp">
        <span class="ctrl-lbl">Hops</span>
        <select id="sel-hops">
          <option value="1">1</option>
          <option value="2">2</option>
          <option value="3" selected>3</option>
          <option value="4">4</option>
          <option value="5">5</option>
        </select>
      </div>
      <button class="btn active" id="btn-prune" title="Toggle DAC / mount namespace / seccomp-bpf runtime pruning">PRUNE: ON</button>
      <button class="btn" id="btn-upload" title="Load custom .cil / .te / sepolicy + service_contexts">+ LOAD POLICY</button>
      <button class="btn" id="btn-usage" title="Interactive Usage Guide &amp; Keyboard Shortcuts">? USAGE</button>
    </div>

    <div class="status-badge crit" id="top-status">OEM OVER-PRIVILEGE</div>
  </div>

  <!-- WORKSPACE -->
  <div class="workspace">
    <!-- LEFT SIDEBAR -->
    <div class="sidebar">
      <div class="sb-sec">
        <div class="sb-hdr">
          <span>01 // Graph Telemetry</span>
          <span id="snap-release" style="color:#A1A1AA; font-weight:600;"></span>
        </div>
        <div class="stat-grid">
          <div class="stat-cell"><div class="stat-v" id="st-domains">0</div><div class="stat-k">SELinux Domains</div></div>
          <div class="stat-cell"><div class="stat-v" id="st-services">0</div><div class="stat-k">Binder Services</div></div>
          <div class="stat-cell"><div class="stat-v red" id="st-diffs">0</div><div class="stat-k">OEM Diff Findings</div></div>
          <div class="stat-cell"><div class="stat-v red" id="st-score">—</div><div class="stat-k">Top Pivot Score</div></div>
        </div>
      </div>

      <div class="sb-sec">
        <div class="sb-hdr">
          <span>02 // Attack Paths &amp; Views</span>
          <span id="path-count-lbl" style="color:var(--crimson-soft);"></span>
        </div>
        <div class="path-list" id="path-list"></div>
      </div>

      <div class="inspector" id="inspector">
        <div class="sb-hdr" style="margin-bottom:0;"><span>03 // Node &amp; Edge Inspector</span></div>
        <div style="color:var(--muted); font-size:11px;">Click any node or edge to inspect SELinux context, DAC UID/GID, capabilities, seccomp-bpf, and Binder surfaces.</div>
      </div>
    </div>

    <!-- MAIN CANVAS + BOTTOM DOCK -->
    <div class="main-col">
      <div class="stage-wrap">
        <div class="hud-tl">
          <input class="search-box" id="search-box" type="search" placeholder="Filter domain, service, /dev..." />
          <button class="btn" id="btn-scope" title="Toggle between Focused Kill-Chain view and Full Multi-Hop Blast Radius">VIEW: FOCUSED</button>
        </div>
        <div class="hud-tr">
          <span class="leg-item"><i class="leg-sq" style="background:#FAFAFA;"></i>ENTRY</span>
          <span class="leg-item"><i class="leg-sq" style="background:#FF2E4C;"></i>KILL CHAIN / OEM</span>
          <span class="leg-item"><i class="leg-sq" style="background:#3F3F46;"></i>AOSP BASE</span>
          <span class="leg-item"><i class="leg-sq" style="border:1px dashed #71717A;"></i>PRUNED</span>
        </div>
        <svg id="graph-svg" xmlns="http://www.w3.org/2000/svg"></svg>
        <div class="hud-br">
          <button class="btn" id="btn-zoom-in" title="Zoom In">+</button>
          <button class="btn" id="btn-zoom-out" title="Zoom Out">&minus;</button>
          <button class="btn" id="btn-fit" title="Fit Graph to Screen">FIT</button>
          <button class="btn" id="btn-reset" title="Reset Layout">RESET</button>
          <button class="btn" id="btn-export-svg" title="Download Current Graph as SVG">EXPORT SVG</button>
        </div>
      </div>

      <div class="dock" id="dock">
        <div class="dock-tabs">
          <div class="tab-group">
            <button class="tab-btn active" data-tab="diff">01 // OEM vs AOSP Diff<span class="tab-count" id="cnt-diff">0</span></button>
            <button class="tab-btn" data-tab="ioctl">02 // allowxperm ioctl<span class="tab-count" id="cnt-ioctl">0</span></button>
            <button class="tab-btn" data-tab="pruned">03 // Pruned Edges<span class="tab-count" id="cnt-pruned">0</span></button>
            <button class="tab-btn" data-tab="cli">04 // CLI Command</button>
          </div>
          <button class="btn" id="btn-toggle-dock" style="padding:2px 8px; font-size:9.5px;">HIDE</button>
        </div>
        <div class="dock-body" id="dock-body"></div>
      </div>
    </div>
  </div>
</div>

<!-- UPLOAD / CUSTOM POLICY MODAL -->
<div class="modal-backdrop" id="upload-modal">
  <div class="modal">
    <div style="display:flex; justify-content:space-between; align-items:center;">
      <h2>Load Custom Android SELinux Policy</h2>
      <button class="btn" id="btn-close-modal">ESC</button>
    </div>
    <p>Upload or paste a <code>.cil</code> / <code>.te</code> policy (or binary <code>sepolicy</code> in <code>segraph ui</code> live mode) plus optional <code>*_service_contexts</code>. Analysis runs locally in your Python server or 100% client-side in your browser.</p>
    <div class="file-row">
      <div class="file-drop">
        <label for="file-policy">SELinux Policy (.cil / .te / sepolicy)</label>
        <input type="file" id="file-policy" style="width:100%; font-size:11px; color:#E4E4E7;" />
      </div>
      <div class="file-drop">
        <label for="file-contexts">Service Contexts (optional)</label>
        <input type="file" id="file-contexts" style="width:100%; font-size:11px; color:#E4E4E7;" />
      </div>
    </div>
    <div>
      <label for="txt-policy">Or Paste Policy Rules (.te / .cil)</label>
      <textarea id="txt-policy" placeholder="type untrusted_app, domain;&#10;type custom_vendor_hal, domain;&#10;allow untrusted_app custom_vendor_hal:binder {{ call transfer }};&#10;allow untrusted_app custom_dev:chr_file {{ read write ioctl }};"></textarea>
    </div>
    <div>
      <label for="txt-contexts">Optional service_contexts</label>
      <textarea id="txt-contexts" style="height:64px;" placeholder="vendor.oem.custom.IService/default u:object_r:custom_vendor_hal_service:s0"></textarea>
    </div>
    <div id="upload-err" style="color:var(--crimson-soft); font-size:11px; display:none;"></div>
    <div class="modal-actions">
      <button class="btn" id="btn-cancel-modal">Cancel</button>
      <button class="btn primary" id="btn-analyze-upload">Analyze Policy</button>
    </div>
  </div>
</div>

<!-- USAGE & CONTROLS GUIDE MODAL -->
<div class="modal-backdrop" id="usage-modal">
  <div class="modal wide">
    <div style="display:flex; justify-content:space-between; align-items:center; gap:12px;">
      <div style="display:flex; align-items:center; gap:10px;">
        <h2>SEGraph-Android // Quick Usage Guide</h2>
        <span class="mode-pill {'live' if mode == 'live' else ''}">{mode_badge}</span>
      </div>
      <button class="btn" id="btn-close-usage">ESC</button>
    </div>
    <p>BloodHound-style multi-hop attack-path analyzer across Android SELinux domains, Binder/HwBinder/VndBinder services, <code>allowxperm</code> ioctl ranges, UNIX sockets, DAC UID/GID, mount namespaces, and seccomp-bpf filters.</p>

    <div class="usage-grid">
      <div class="usage-card">
        <h3>01 // Pivot Querying (Top Bar)</h3>
        <ul>
          <li><strong>Snapshot:</strong> Switch between bundled <code>OEM Flagship v2</code>, <code>AOSP Android 15</code>, <code>Pixel 9 Android 16</code>, or uploaded policies.</li>
          <li><strong>From &rarr; To &amp; Hops:</strong> Pick any SELinux domain pair (e.g. <code>untrusted_app &rarr; zygote</code>, <code>shell &rarr; vold</code>, <code>audioserver &rarr; system_server</code>) across 1&ndash;5 hops.</li>
          <li><strong>PRUNE: ON/OFF:</strong> Toggle live DAC UID/GID, <code>mountinfo</code>, and seccomp-bpf pruning to reveal blocked theoretical SELinux edges.</li>
        </ul>
      </div>

      <div class="usage-card">
        <h3>02 // Interactive Graph Canvas</h3>
        <ul>
          <li><strong>Inspect:</strong> Click any node or edge pill to view SELinux context, UID/GID, capabilities, seccomp profile, and Binder interfaces in the left inspector.</li>
          <li><strong>Pivot &amp; Arrange:</strong> <strong>Double-click</strong> any domain node to set it as <code>FROM</code>. Drag nodes to rearrange; scroll to zoom; drag background to pan.</li>
          <li><strong>Focus &amp; Export:</strong> Click <code>VIEW: FOCUSED / FULL</code> to expand all reachable domains, filter with the search box, or click <code>EXPORT SVG</code>.</li>
        </ul>
      </div>

      <div class="usage-card">
        <h3>03 // Bottom Dock &amp; Path Selector</h3>
        <ul>
          <li><strong>Attack Paths (Left):</strong> Click <code>PATH #1..#N</code> to isolate a single kill-chain, or <code>ALL KILL CHAINS + OEM DIFF</code> for full overview.</li>
          <li><strong>OEM vs AOSP Diff:</strong> Highlights vendor-added over-privileged services and sockets. Click any row to jump to that node.</li>
          <li><strong>allowxperm &amp; Pruned Tabs:</strong> Audit unrestricted <code>/dev/*</code> ioctls (<code>0x0000-0xffff</code>) and inspect edges blocked by DAC/mountns/seccomp.</li>
        </ul>
      </div>

      <div class="usage-card">
        <h3>04 // Load Your Own Device Policy</h3>
        <ul>
          <li><strong>In-Browser (<code>+ LOAD POLICY</code>):</strong> Paste or upload <code>.te</code> / <code>.cil</code> rules directly in this page (or raw binary <code>/sys/fs/selinux/policy</code> when running local <code>segraph ui</code>).</li>
          <li><strong>Live ADB Device Collection:</strong> Pull policy + <code>service_contexts</code> from any attached device or Cuttlefish instance and launch locally:</li>
        </ul>
        <div class="usage-cmd"><span style="color:var(--crimson);">$</span> ./collector/collect_live.sh --output ./my_dump
<span style="color:var(--crimson);">$</span> PYTHONPATH=src python3 -m segraph.cli ui --dump ./my_dump</div>
      </div>
    </div>

    <div class="preset-row">
      <span class="ctrl-lbl" style="margin-right:4px;">Try Quick Preset:</span>
      <button class="btn" data-preset="untrusted_app|zygote|4">untrusted_app &rarr; zygote</button>
      <button class="btn" data-preset="shell|zygote|3">shell &rarr; zygote</button>
      <button class="btn" data-preset="audioserver|system_server|3">audioserver &rarr; system_server</button>
      <button class="btn" data-preset="isolated_app|system_server|3">isolated_app (sandbox check)</button>
      <button class="btn" data-preset="priv_app|vold|3">priv_app &rarr; vold</button>
    </div>

    <div class="modal-actions" style="justify-content:space-between; align-items:center;">
      <a href="https://github.com/nighthawkk/SEGraph-Android" target="_blank" rel="noopener" style="color:var(--muted-hi); font-size:11px; text-decoration:none; border-bottom:1px solid #3F3F46;">github.com/nighthawkk/SEGraph-Android &nearr;</a>
      <button class="btn primary" id="btn-done-usage">Got It</button>
    </div>
  </div>
</div>

<script>
  // Cytoscape-compatible data export preserved for programmatic consumers & tests
  const CYTOSCAPE_ELEMENTS = {cy_json};
  window.SEGRAPH_CYTOSCAPE_DATA = CYTOSCAPE_ELEMENTS;
  const SEGRAPH_BUNDLE = {bundle_json};
  window.SEGRAPH_BUNDLE = SEGRAPH_BUNDLE;

  const state = {{
    mode: SEGRAPH_BUNDLE.mode || "static",
    snapshots: new Map((SEGRAPH_BUNDLE.snapshots || []).map(s => [s.id, s])),
    activeSnapId: SEGRAPH_BUNDLE.active_snapshot_id || (SEGRAPH_BUNDLE.snapshots[0] && SEGRAPH_BUNDLE.snapshots[0].id) || "",
    source: "",
    target: "",
    maxHops: 3,
    prune: true,
    activePathIdx: -1, // -1 = Overview (OEM + top path), 0..N = specific path rank
    selectedType: "node",
    selectedId: null,
    filterText: "",
    fullGraph: false,
    dockTab: "diff",
    dockOpen: true,
    positions: {{}},
    viewBox: {{ x: 0, y: 0, w: 1060, h: 560 }},
    draggingNode: null,
    panning: false,
    panStart: {{ x: 0, y: 0 }},
  }};

  const $ = id => document.getElementById(id);
  const svg = $("graph-svg");
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;","'":"&#39;"}})[c]);

  function getSnap() {{ return state.snapshots.get(state.activeSnapId); }}

  // Client-side shortest paths fallback for static / GitHub Pages mode when user picks any source->target
  function computeClientPaths(snap, src, tgt, maxHops, prune) {{
    const key = `${{src}}->${{tgt}}`;
    if (prune && snap.preset_paths && snap.preset_paths[key] && maxHops >= 3) {{
      return snap.preset_paths[key];
    }}
    const activeEdges = prune ? snap.edges : snap.edges.concat(snap.pruned_edges || []);
    const adj = new Map();
    for (const e of activeEdges) {{
      if (!adj.has(e.source)) adj.set(e.source, []);
      adj.get(e.source).push(e);
    }}
    const results = [];
    const queue = [[src, [], new Set([src])]];
    while (queue.length && results.length < 4) {{
      const [curr, pathEdges, visited] = queue.shift();
      if (pathEdges.length >= maxHops) continue;
      for (const e of (adj.get(curr) || [])) {{
        if (visited.has(e.target)) continue;
        const nextEdges = pathEdges.concat([e]);
        if (e.target === tgt) {{
          const avgV = Math.round(nextEdges.reduce((a, x) => a + (x.viability_score || 80), 0) / nextEdges.length);
          const score = Math.max(55, Math.min(96, avgV - (nextEdges.length - 1) * 4));
          results.push({{
            rank: results.length + 1,
            source: src, target: tgt, score,
            viability_label: score >= 88 ? "High Viability" : "Medium Viability",
            category: nextEdges.some(x => x.is_oem_new) ? "OEM Over-Privilege Pivot" : "Multi-Hop IPC Pivot",
            pre_hop: null,
            hops: nextEdges.map((x, idx) => ({{
              step_index: idx + 1, source: x.source, target: x.target,
              edge_type: x.edge_type, display_edge: x.label, via_resource: x.service_or_node,
            }})),
          }});
        }} else {{
          const nv = new Set(visited); nv.add(e.target);
          queue.push([e.target, nextEdges, nv]);
        }}
      }}
    }}
    return results;
  }}

  async function refreshAnalysis(resetLayout = true) {{
    let snap = getSnap();
    if (!snap) return;

    if (state.mode === "live" && !snap._clientOnly) {{
      try {{
        const qs = new URLSearchParams({{
          snapshot: state.activeSnapId,
          source: state.source,
          target: state.target,
          max_hops: String(state.maxHops),
          prune: state.prune ? "1" : "0",
        }});
        const resp = await fetch(`/api/analyze?${{qs.toString()}}`);
        if (resp.ok) {{
          const updated = await resp.json();
          state.snapshots.set(updated.id, updated);
          snap = updated;
        }}
      }} catch (_err) {{
        // Fall back seamlessly to local state if disconnected
      }}
    }} else {{
      snap.paths = computeClientPaths(snap, state.source, state.target, state.maxHops, state.prune);
    }}

    if (resetLayout) {{
      state.positions = {{}};
      state.activePathIdx = (snap.oem_diff_findings && snap.oem_diff_findings.length > 0 && state.source === "untrusted_app") ? -1 : (snap.paths.length > 0 ? 0 : -1);
      autoSelectDefaultNode(snap);
    }}
    renderAll();
  }}

  function autoSelectDefaultNode(snap) {{
    if (snap.oem_diff_findings && snap.oem_diff_findings.length > 0) {{
      state.selectedType = "node";
      state.selectedId = snap.oem_diff_findings[0].owner_domain;
    }} else if (snap.nodes.some(n => n.id === state.source)) {{
      state.selectedType = "node";
      state.selectedId = state.source;
    }} else if (snap.nodes.length > 0) {{
      state.selectedType = "node";
      state.selectedId = snap.nodes[0].id;
    }}
  }}

  function populateDropdowns() {{
    const snapSel = $("sel-snapshot");
    snapSel.innerHTML = "";
    for (const [id, s] of state.snapshots.entries()) {{
      const opt = document.createElement("option");
      opt.value = id;
      opt.textContent = s.label || id;
      if (id === state.activeSnapId) opt.selected = true;
      snapSel.appendChild(opt);
    }}

    const snap = getSnap();
    if (!snap) return;
    const domains = snap.domains || snap.nodes.filter(n => n.node_type === "DOMAIN").map(n => n.id);
    if (!state.source || !domains.includes(state.source)) state.source = snap.default_source || domains[0] || "";
    if (!state.target || !domains.includes(state.target)) state.target = snap.default_target || domains[domains.length - 1] || "";

    for (const [elId, cur] of [["sel-source", state.source], ["sel-target", state.target]]) {{
      const sel = $(elId);
      sel.innerHTML = "";
      for (const d of domains) {{
        const opt = document.createElement("option");
        opt.value = d; opt.textContent = d;
        if (d === cur) opt.selected = true;
        sel.appendChild(opt);
      }}
    }}
    $("sel-hops").value = String(state.maxHops);
  }}

  // Determine which nodes/edges belong to the focused subgraph and compute layered left-to-right DAG positions
  function buildVisibleGraph(snap) {{
    const allEdges = state.prune ? snap.edges : snap.edges.concat(snap.pruned_edges || []);
    const nodeById = new Map(snap.nodes.map(n => [n.id, n]));

    // BFS from state.source up to state.maxHops
    const dist = new Map([[state.source, 0]]);
    const visibleEdgeSet = new Set();
    let frontier = [state.source];
    for (let hop = 0; hop < state.maxHops; hop++) {{
      const next = [];
      for (const u of frontier) {{
        for (const e of allEdges) {{
          if (e.source === u) {{
            visibleEdgeSet.add(e);
            if (!dist.has(e.target)) {{
              dist.set(e.target, hop + 1);
              next.push(e.target);
            }}
          }}
        }}
      }}
      frontier = next;
    }}
    // Always include incoming 1-hop to source (e.g. untrusted_app -> audioserver when focusing audioserver)
    for (const e of allEdges) {{
      if (e.target === state.source && e.source !== state.target) {{
        visibleEdgeSet.add(e);
        if (!dist.has(e.source)) dist.set(e.source, -1);
      }}
    }}
    // Ensure nodes on any discovered path are always included
    for (const p of (snap.paths || [])) {{
      const hops = (p.pre_hop ? [p.pre_hop] : []).concat(p.hops || []);
      for (const h of hops) {{
        const found = allEdges.find(e => e.source === h.source && e.target === h.target);
        if (found) visibleEdgeSet.add(found);
        if (!dist.has(h.source)) dist.set(h.source, 1);
        if (!dist.has(h.target)) dist.set(h.target, 2);
      }}
    }}
    // Include secondary edges among visible nodes (e.g. vendor_diag_service -> oem_diag_device)
    for (const e of allEdges) {{
      if (dist.has(e.source) && dist.has(e.target)) visibleEdgeSet.add(e);
    }}

    const allReachableIds = new Set(dist.keys());

    // Highlight set (active path or OEM critical kill-chain)
    const activeEdgeKeys = new Set();
    const activeNodeIds = new Set([state.source]);
    const activePaths = snap.paths || [];
    if (state.activePathIdx >= 0 && activePaths[state.activePathIdx]) {{
      const p = activePaths[state.activePathIdx];
      const hops = (p.pre_hop ? [p.pre_hop] : []).concat(p.hops || []);
      for (const h of hops) {{
        activeNodeIds.add(h.source); activeNodeIds.add(h.target);
        activeEdgeKeys.add(`${{h.source}}->${{h.target}}`);
      }}
    }} else {{
      // Overview mode: highlight OEM over-privilege edges AND top path
      for (const e of visibleEdgeSet) {{
        if (e.is_oem_new || e.risk === "CRITICAL") {{
          activeEdgeKeys.add(`${{e.source}}->${{e.target}}`);
          activeNodeIds.add(e.source); activeNodeIds.add(e.target);
        }}
      }}
      if (activePaths[0]) {{
        const hops = (activePaths[0].pre_hop ? [activePaths[0].pre_hop] : []).concat(activePaths[0].hops || []);
        for (const h of hops) {{
          activeNodeIds.add(h.source); activeNodeIds.add(h.target);
          activeEdgeKeys.add(`${{h.source}}->${{h.target}}`);
        }}
      }}
    }}

    // Keep default canvas focused & readable when a snapshot has 35+ domains; FULL mode or active search shows all
    const qActive = state.filterText.trim().length > 0;
    let keepIds = allReachableIds;
    if (!state.fullGraph && !qActive && allReachableIds.size > 16) {{
      const priority = new Set([state.source, state.target]);
      for (const id of activeNodeIds) priority.add(id);
      for (const p of activePaths) {{
        const hops = (p.pre_hop ? [p.pre_hop] : []).concat(p.hops || []);
        for (const h of hops) {{ priority.add(h.source); priority.add(h.target); }}
      }}
      for (const id of allReachableIds) {{
        const n = nodeById.get(id);
        if (n && (n.is_oem_new || n.risk === "CRITICAL" || n.risk === "HIGH" || id === state.selectedId)) {{
          priority.add(id);
        }}
      }}
      // Fill up to 16 nodes with closest direct neighbors (preferring high-value core domains like zygote, system_server, surfaceflinger, keystore)
      const coreBoost = new Set(["zygote", "webview_zygote", "system_server", "init", "audioserver", "surfaceflinger", "keystore", "netd", "vold", "installd", "cameraserver", "mediacodec", "shell"]);
      const candidates = Array.from(allReachableIds)
        .filter(id => !priority.has(id))
        .sort((a, b) => {{
          const da = Math.abs(dist.get(a) ?? 9);
          const db = Math.abs(dist.get(b) ?? 9);
          if (da !== db) return da - db;
          const ba = coreBoost.has(a) ? 0 : 1;
          const bb = coreBoost.has(b) ? 0 : 1;
          if (ba !== bb) return ba - bb;
          return a.localeCompare(b);
        }});
      for (const id of candidates) {{
        if (priority.size >= 14) break;
        priority.add(id);
      }}
      keepIds = priority;
    }}

    const visibleNodes = [];
    for (const id of keepIds) {{
      const n = nodeById.get(id);
      if (n) visibleNodes.push(n);
    }}
    const visibleEdges = Array.from(visibleEdgeSet).filter(e => keepIds.has(e.source) && keepIds.has(e.target));

    const scopeBtn = $("btn-scope");
    if (scopeBtn) {{
      scopeBtn.className = "btn" + (state.fullGraph ? " active" : "");
      scopeBtn.textContent = state.fullGraph
        ? `VIEW: FULL (${{visibleNodes.length}})`
        : `VIEW: FOCUSED (${{visibleNodes.length}}/${{allReachableIds.size}})`;
    }}

    // Assign column ranks (shift min rank to 0; force target to rightmost column if present)
    const keptDists = Array.from(keepIds).map(id => dist.get(id) ?? 0);
    const minDist = Math.min(...keptDists, 0);
    const colOf = new Map();
    let maxCol = 0;
    for (const id of keepIds) {{
      const c = (dist.get(id) ?? 0) - minDist;
      colOf.set(id, c);
      if (c > maxCol) maxCol = c;
    }}
    // Push nodes right along active kill-chain & same-column edges so paths flow strictly left-to-right
    for (let pass = 0; pass < 3; pass++) {{
      for (const e of visibleEdges) {{
        if (e.source === state.source || e.source === state.target) continue;
        const cs = colOf.get(e.source);
        const ct = colOf.get(e.target);
        if (cs === undefined || ct === undefined) continue;
        const isKillEdge = activeEdgeKeys.has(`${{e.source}}->${{e.target}}`);
        if (ct <= cs && (e.target === state.target || isKillEdge || cs < 2)) {{
          const nextC = Math.min(cs + 1, 4);
          if (nextC > ct) {{
            colOf.set(e.target, nextC);
            if (nextC > maxCol) maxCol = nextC;
          }}
        }}
      }}
    }}
    if (colOf.has(state.target) && maxCol >= 1) {{
      let tgtCol = Math.max(colOf.get(state.target), maxCol, 2);
      for (const e of visibleEdges) {{
        if (e.target === state.target && e.source !== state.target) {{
          const cs = colOf.get(e.source) ?? 0;
          if (cs >= tgtCol) tgtCol = Math.min(cs + 1, 4);
        }}
      }}
      colOf.set(state.target, tgtCol);
      maxCol = Math.max(maxCol, tgtCol);
    }}

    // Group nodes per column, sorting OEM CRITICAL nodes near the top for clean visual hierarchy
    const byCol = new Map();
    for (const n of visibleNodes) {{
      const c = colOf.get(n.id) ?? 1;
      if (!byCol.has(c)) byCol.set(c, []);
      byCol.get(c).push(n);
    }}
    const riskRank = r => ({{ CRITICAL: 0, HIGH: 1, TARGET: 2, MEDIUM: 3, AOSP: 4, LOW: 5 }}[r] ?? 6);
    for (const [c, list] of byCol.entries()) {{
      list.sort((a, b) => {{
        const ra = riskRank(a.risk) - (activeNodeIds.has(a.id) ? 0.5 : 0);
        const rb = riskRank(b.risk) - (activeNodeIds.has(b.id) ? 0.5 : 0);
        if (ra !== rb) return ra - rb;
        return a.id.localeCompare(b.id);
      }});
    }}

    // Compute clean coordinates with wide inter-column corridors for edge pills
    const colGap = 400;
    const rowGap = 98;
    const startX = 64;
    const maxRows = Math.max(...Array.from(byCol.values()).map(l => l.length), 1);
    const canvasH = Math.max(580, maxRows * rowGap + 140);

    for (const [c, list] of byCol.entries()) {{
      const totalH = (list.length - 1) * rowGap;
      const startY = (canvasH - totalH) / 2;
      list.forEach((n, i) => {{
        if (!state.positions[n.id]) {{
          state.positions[n.id] = {{
            x: startX + c * colGap,
            y: startY + i * rowGap,
          }};
        }}
      }});
    }}

    return {{
      nodes: visibleNodes,
      edges: visibleEdges,
      activeEdgeKeys,
      activeNodeIds,
      bounds: {{ w: Math.max(1220, startX * 2 + (maxCol + 1) * colGap - 110), h: canvasH }},
    }};
  }}

  function renderTelemetry(snap) {{
    $("snap-release").textContent = snap.id;
    $("st-domains").textContent = (snap.stats.domains || 0).toLocaleString();
    $("st-services").textContent = (snap.stats.services || 0).toLocaleString();
    $("st-diffs").textContent = String(snap.stats.oem_diffs || 0).padStart(2, "0");
    const topScore = snap.stats.top_score || (snap.paths[0] ? snap.paths[0].score : 0);
    $("st-score").textContent = topScore ? `${{topScore}}/100` : "—";

    const stEl = $("top-status");
    const hasCrit = (snap.oem_diff_findings || []).some(f => f.risk === "CRITICAL") || (snap.ioctl_findings || []).some(i => i.risk === "CRITICAL");
    if (hasCrit) {{
      stEl.className = "status-badge crit";
      stEl.textContent = "OEM CRITICAL";
    }} else if (snap.paths && snap.paths.length > 0) {{
      stEl.className = "status-badge crit";
      stEl.textContent = `${{snap.paths.length}} PATHS · ${{topScore}}`;
    }} else {{
      stEl.className = "status-badge clean";
      stEl.textContent = "AOSP BASELINE · PRUNED";
    }}

    const pBtn = $("btn-prune");
    pBtn.textContent = state.prune ? "PRUNE: ON" : "PRUNE: OFF";
    pBtn.classList.toggle("active", state.prune);
  }}

  function renderPathsList(snap) {{
    const container = $("path-list");
    container.innerHTML = "";
    const paths = snap.paths || [];
    $("path-count-lbl").textContent = `${{paths.length}} VIABLE`;

    // Overview option
    const ov = document.createElement("div");
    ov.className = "path-item" + (state.activePathIdx === -1 ? " active" : "");
    ov.innerHTML = `
      <div class="path-top">
        <span>ALL KILL CHAINS + OEM DIFF</span>
        <span class="path-score">${{snap.oem_diff_findings.length ? snap.oem_diff_findings.length + " OEM" : "FULL"}}</span>
      </div>
      <div class="path-chain">Source: ${{esc(state.source)}} &rarr; ${{esc(state.target)}} (${{state.maxHops}} hops)</div>
    `;
    ov.onclick = () => {{ state.activePathIdx = -1; renderAll(); }};
    container.appendChild(ov);

    paths.forEach((p, idx) => {{
      const el = document.createElement("div");
      el.className = "path-item" + (state.activePathIdx === idx ? " active" : "");
      const hops = (p.pre_hop ? [p.pre_hop] : []).concat(p.hops || []);
      const chain = hops.length ? [hops[0].source].concat(hops.map(h => h.target)).join(" → ") : `${{p.source}} → ${{p.target}}`;
      el.innerHTML = `
        <div class="path-top">
          <span>PATH #${{p.rank}} · ${{esc(p.category)}}</span>
          <span class="path-score">${{p.score}}/100</span>
        </div>
        <div class="path-chain">${{esc(chain)}}</div>
      `;
      el.onclick = () => {{ state.activePathIdx = idx; renderAll(); }};
      container.appendChild(el);
    }});
  }}

  function renderInspector(snap) {{
    const box = $("inspector");
    if (state.selectedType === "edge") {{
      const allE = snap.edges.concat(snap.pruned_edges || []);
      const e = allE.find(x => x.id === state.selectedId);
      if (e) {{
        const sev = e.pruned ? "PRUNED" : (e.risk === "AOSP" ? "LOW" : e.risk);
        box.innerHTML = `
          <div class="sb-hdr" style="margin-bottom:0;"><span>03 // Selected Edge Inspector</span></div>
          <div class="insp-title ${{e.is_oem_new ? '' : 'neutral'}}">
            <span class="insp-name">${{esc(e.source)}} &rarr; ${{esc(e.target)}}</span>
            <span class="sev ${{sev}}">${{sev}}</span>
          </div>
          <div class="kv-list">
            <div class="kv"><span class="k">Edge Type</span><span class="v">${{esc(e.edge_type)}}</span></div>
            <div class="kv"><span class="k">Resource</span><span class="v red">${{esc(e.service_or_node)}}</span></div>
            <div class="kv"><span class="k">Viability</span><span class="v">${{e.viability_score}}/100</span></div>
            <div class="kv"><span class="k">Permissions</span><span class="v">${{esc((e.permissions || []).join(", ") || "—")}}</span></div>
            ${{e.pruned ? `<div class="kv"><span class="k">Pruned By</span><span class="v red">${{esc(e.pruned_by)}}</span></div>` : ""}}
          </div>
          <div class="callout ${{e.pruned || !e.is_oem_new ? 'neutral' : ''}}">
            <strong>${{e.pruned ? "PRUNE REASON:" : "IPC DETAIL:"}}</strong> ${{esc(e.prune_reason || e.label)}}
          </div>
        `;
        return;
      }}
    }}

    const n = snap.nodes.find(x => x.id === state.selectedId);
    if (!n) return;
    const riskBadge = n.risk === "CRITICAL" ? "CRITICAL" : (n.risk === "HIGH" ? "HIGH" : (n.risk === "TARGET" ? "CRITICAL" : "LOW"));
    const riskLabel = n.risk === "TARGET" ? "TARGET" : n.risk;
    const capsHtml = (n.cap_names && n.cap_names.length)
      ? n.cap_names.map(c => `<span class="cap-tag">${{esc(c)}}</span>`).join("")
      : `<span class="cap-tag svc">none</span>`;
    const svcsHtml = (n.services_owned && n.services_owned.length)
      ? n.services_owned.map(s => `<span class="cap-tag svc">${{esc(s)}}</span>`).join("")
      : "";

    box.innerHTML = `
      <div class="sb-hdr" style="margin-bottom:0;"><span>03 // Selected Node Inspector</span></div>
      <div class="insp-title ${{n.is_oem_new || n.risk === 'CRITICAL' || n.risk === 'TARGET' ? '' : 'neutral'}}">
        <span class="insp-name">${{esc(n.id)}}</span>
        <span class="sev ${{riskBadge}}">${{esc(riskLabel)}}</span>
      </div>
      <div class="kv-list">
        <div class="kv"><span class="k">SELinux</span><span class="v">${{esc(n.selinux_context)}}</span></div>
        <div class="kv"><span class="k">Node Type</span><span class="v">${{esc(n.node_type)}}${{n.permissive ? " (PERMISSIVE)" : ""}}</span></div>
        <div class="kv"><span class="k">DAC UID/GID</span><span class="v">${{n.uid ?? "—"}} (${{esc(n.user_name || "n/a")}}) / ${{n.gid ?? "—"}}</span></div>
        ${{n.device_path ? `<div class="kv"><span class="k">Device Path</span><span class="v red">${{esc(n.device_path)}} ${{esc(n.dac_mode)}}</span></div>` : ""}}
        <div class="kv"><span class="k">Seccomp-BPF</span><span class="v ${{n.seccomp_profile === 'SECCOMP_FILTER_NONE' ? 'red' : ''}}">${{esc(n.seccomp_profile)}}</span></div>
        <div class="kv"><span class="k">Baseline Diff</span><span class="v ${{n.is_oem_new ? 'red' : 'green'}}">${{n.is_oem_new ? "NEW IN OEM FIRMWARE" : "AOSP Baseline"}}</span></div>
      </div>
      <div>
        <div class="sb-hdr" style="margin-bottom:4px;"><span>Linux Capabilities</span></div>
        <div class="cap-wrap">${{capsHtml}}</div>
      </div>
      ${{svcsHtml ? `<div><div class="sb-hdr" style="margin-bottom:4px;"><span>Exposed Binder Services</span></div><div class="cap-wrap">${{svcsHtml}}</div></div>` : ""}}
      <div class="callout ${{n.is_oem_new || n.risk === 'CRITICAL' ? '' : 'neutral'}}">
        <strong style="color:${{n.is_oem_new || n.risk === 'CRITICAL' ? 'var(--crimson)' : '#FAFAFA'}};">SURFACE ANALYSIS:</strong> ${{esc(n.exploit_summary)}}
      </div>
    `;
  }}

  function renderDock(snap) {{
    const diffs = snap.oem_diff_findings || [];
    const ioctls = snap.ioctl_findings || [];
    const pruned = snap.pruned_edges || [];

    $("cnt-diff").textContent = `(${{diffs.length}})`;
    $("cnt-ioctl").textContent = `(${{ioctls.length}})`;
    $("cnt-pruned").textContent = `(${{pruned.length}})`;

    document.querySelectorAll(".tab-btn").forEach(btn => {{
      btn.classList.toggle("active", btn.dataset.tab === state.dockTab);
    }});

    const body = $("dock-body");
    if (state.dockTab === "diff") {{
      if (!diffs.length) {{
        body.innerHTML = `<div class="mono" style="color:var(--muted); font-size:12px; padding:12px 0;">No OEM over-privilege additions detected against AOSP Android 15 baseline for this snapshot. Switch Snapshot to <strong>OEM Flagship v2</strong> to inspect over-privileged vendor surfaces.</div>`;
        return;
      }}
      body.innerHTML = `
        <table class="grid-tbl">
          <thead><tr><th>New Reachable Target</th><th>Edge Type</th><th>Exposed Service / Device Node</th><th>Risk</th></tr></thead>
          <tbody>
            ${{diffs.map(f => `
              <tr data-focus-node="${{esc(f.owner_domain)}}">
                <td><strong style="color:#FAFAFA;">${{esc(f.target_name)}}</strong></td>
                <td>${{esc(f.edge_type)}}</td>
                <td>${{esc(f.exposed_resource)}}</td>
                <td><span class="sev ${{esc(f.risk)}}">${{esc(f.risk)}}</span></td>
              </tr>`).join("")}}
          </tbody>
        </table>`;
    }} else if (state.dockTab === "ioctl") {{
      body.innerHTML = `
        <table class="grid-tbl">
          <thead><tr><th>Domain</th><th>Device Node</th><th>Allowed ioctl Range</th><th>Decoded Subsystem</th><th>Risk</th></tr></thead>
          <tbody>
            ${{ioctls.map(f => `
              <tr data-focus-node="${{esc(f.device_type)}}">
                <td>${{esc(f.domain)}}</td>
                <td><strong style="color:${{f.risk === 'CRITICAL' ? 'var(--crimson-soft)' : '#FAFAFA'}};">${{esc(f.device_path)}}</strong></td>
                <td>${{esc(f.allowed_ranges)}}</td>
                <td>${{esc(f.subsystem)}}</td>
                <td><span class="sev ${{esc(f.risk)}}">${{esc(f.risk)}}</span></td>
              </tr>`).join("")}}
          </tbody>
        </table>`;
    }} else if (state.dockTab === "pruned") {{
      if (!pruned.length) {{
        body.innerHTML = `<div class="mono" style="color:var(--muted); font-size:12px; padding:12px 0;">No pruned theoretical edges recorded for this snapshot.</div>`;
        return;
      }}
      body.innerHTML = `
        <table class="grid-tbl">
          <thead><tr><th>Theoretical Edge</th><th>Resource</th><th>Blocked By</th><th>Runtime Constraint Reason</th></tr></thead>
          <tbody>
            ${{pruned.map(e => `
              <tr data-focus-edge="${{esc(e.id)}}">
                <td><strong>${{esc(e.source)}}</strong> &rarr; ${{esc(e.target)}}</td>
                <td>${{esc(e.service_or_node)}}</td>
                <td><span class="sev PRUNED">${{esc(e.pruned_by)}}</span></td>
                <td style="color:var(--muted-hi);">${{esc(e.prune_reason)}}</td>
              </tr>`).join("")}}
          </tbody>
        </table>`;
    }} else {{
      const srcPath = snap.source_path || "dumps/oem_flagship_v2";
      const pruneFlag = state.prune ? "" : " --no-prune";
      body.innerHTML = `<div class="cli-snippet"><span style="color:var(--crimson);">$</span> segraph path --snapshot ${{esc(srcPath)}} --source ${{esc(state.source)}} --target ${{esc(state.target)}} --max-hops ${{state.maxHops}}${{pruneFlag}}
<span style="color:var(--crimson);">$</span> segraph diff --baseline profiles/aosp_android15.json --target ${{esc(srcPath)}} --from ${{esc(state.source)}}
<span style="color:var(--crimson);">$</span> segraph ioctl-audit --snapshot ${{esc(srcPath)}} --domain ${{esc(state.source)}}
<span style="color:var(--crimson);">$</span> segraph ui --snapshot ${{esc(srcPath)}} --port 8765</div>`;
    }}

    body.querySelectorAll("[data-focus-node]").forEach(tr => {{
      tr.onclick = () => {{
        state.selectedType = "node";
        state.selectedId = tr.dataset.focusNode;
        renderAll();
      }};
    }});
    body.querySelectorAll("[data-focus-edge]").forEach(tr => {{
      tr.onclick = () => {{
        if (state.prune) {{
          state.prune = false;
        }}
        state.selectedType = "edge";
        state.selectedId = tr.dataset.focusEdge;
        renderAll();
      }};
    }});
  }}

  function renderGraphSVG(snap) {{
    const vg = buildVisibleGraph(snap);
    const q = state.filterText.trim().toLowerCase();
    const NODE_W = 216, NODE_H = 64;

    if (!svg.getAttribute("data-init-vb")) {{
      state.viewBox = {{ x: 0, y: 0, w: vg.bounds.w, h: vg.bounds.h }};
      svg.setAttribute("data-init-vb", "1");
    }}
    applyViewBox();

    const ns = "http://www.w3.org/2000/svg";
    const mk = (tag, attrs = {{}}) => {{
      const el = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
      return el;
    }};

    svg.innerHTML = "";
    const defs = mk("defs");
    defs.innerHTML = `
      <marker id="ar-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1L10 5L0 9Z" fill="#FF2E4C"/></marker>
      <marker id="ar-dim" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0 1L10 5L0 9Z" fill="#52525B"/></marker>
      <filter id="glow-red" x="-35%" y="-35%" width="170%" height="170%"><feDropShadow dx="0" dy="0" stdDeviation="9" flood-color="#FF2E4C" flood-opacity="0.45"/></filter>
      <filter id="glow-white" x="-30%" y="-30%" width="160%" height="160%"><feDropShadow dx="0" dy="0" stdDeviation="6" flood-color="#FFFFFF" flood-opacity="0.16"/></filter>
    `;
    svg.appendChild(defs);

    // Target concentric radar rings behind target node
    const tgtPos = state.positions[state.target];
    if (tgtPos) {{
      const cx = tgtPos.x + NODE_W / 2, cy = tgtPos.y + NODE_H / 2;
      svg.appendChild(mk("circle", {{ cx, cy, r: 105, fill: "none", stroke: "#FF2E4C", "stroke-opacity": 0.16, "stroke-dasharray": "3 6" }}));
      svg.appendChild(mk("circle", {{ cx, cy, r: 190, fill: "none", stroke: "#FF2E4C", "stroke-opacity": 0.08, "stroke-dasharray": "2 8" }}));
    }}

    const edgeLayer = mk("g");
    const nodeLayer = mk("g");
    const labelLayer = mk("g");
    svg.appendChild(edgeLayer);
    svg.appendChild(nodeLayer);
    svg.appendChild(labelLayer);

    // Pre-seed de-collision boxes with every node card so edge pills never overlap nodes
    const placedLabels = [];
    vg.nodes.forEach(n => {{
      const p = state.positions[n.id];
      if (p) placedLabels.push({{ x: p.x + NODE_W / 2, y: p.y + NODE_H / 2, w: NODE_W + 14, h: NODE_H + 10 }});
    }});

    const cubicPt = (p0, p1, p2, p3, t) => {{
      const mt = 1 - t;
      return mt*mt*mt*p0 + 3*mt*mt*t*p1 + 3*mt*t*t*p2 + t*t*t*p3;
    }};

    const formatEdgePill = raw => {{
      let s = String(raw || "");
      s = s.replace(/^android\\.hardware\\.audio\\.core\\./, "");
      s = s.replace(/^android\\.hardware\\.camera\\.provider\\./, "");
      s = s.replace(/^android\\.hardware\\.graphics\\.composer3\\./, "");
      s = s.replace(/^android\\.hardware\\.security\\.keymint\\./, "");
      s = s.replace(/^android\\.hardware\\.bluetooth\\./, "");
      s = s.replace(/^android\\.system\\.keystore2\\./, "");
      s = s.replace(/^android\\.hardware\\./, "");
      s = s.replace(/^vendor\\.oem\\.(diag|perf)\\./, "");
      s = s.replace(/^vendor\\.oem\\./, "oem.");
      s = s.replace(/^\\/dev\\/socket\\//, "sock:");
      s = s.replace(/^\\/dev\\/dma_heap\\//, "dma_heap/");
      s = s.replace(/\\/default$/, "");
      return s.length > 20 ? s.slice(0, 18) + ".." : s;
    }};

    // Render Edges (draw kill-chain edges last so they sit crisp above dim edges)
    const sortedEdges = vg.edges.slice().sort((a, b) => {{
      const ka = (!a.pruned && vg.activeEdgeKeys.has(`${{a.source}}->${{a.target}}`)) ? 1 : 0;
      const kb = (!b.pruned && vg.activeEdgeKeys.has(`${{b.source}}->${{b.target}}`)) ? 1 : 0;
      return ka - kb;
    }});

    sortedEdges.forEach(e => {{
      const sp = state.positions[e.source];
      const tp = state.positions[e.target];
      if (!sp || !tp) return;

      const isKill = !e.pruned && vg.activeEdgeKeys.has(`${{e.source}}->${{e.target}}`);
      const isSelected = state.selectedType === "edge" && state.selectedId === e.id;
      const matchesFilter = !q || e.source.toLowerCase().includes(q) || e.target.toLowerCase().includes(q) || (e.service_or_node || "").toLowerCase().includes(q) || e.edge_type.toLowerCase().includes(q);

      // Connect cleanly with curved Bezier; arc gracefully over intermediate columns when spanning > 1 hop
      let x1, y1, x2, y2, dStr, lx, ly;
      const dx = tp.x - sp.x;
      const dy = tp.y - sp.y;
      if (Math.abs(dx) < NODE_W * 0.65) {{
        x1 = sp.x + NODE_W / 2;
        x2 = tp.x + NODE_W / 2;
        if (dy > 0) {{ y1 = sp.y + NODE_H; y2 = tp.y - 3; }}
        else {{ y1 = sp.y; y2 = tp.y + NODE_H + 3; }}
        dStr = `M ${{x1}} ${{y1}} L ${{x2}} ${{y2}}`;
        lx = x1 + 12; ly = (y1 + y2) / 2;
      }} else if (dx >= 0) {{
        x1 = sp.x + NODE_W; y1 = sp.y + NODE_H / 2;
        x2 = tp.x - 4;      y2 = tp.y + NODE_H / 2;
        const c = Math.max(68, Math.abs(x2 - x1) * 0.42);
        const spansCols = dx > 520;
        const lift = spansCols ? (y2 <= y1 ? -115 : 115) : 0;
        const cy1 = y1 + lift;
        const cy2 = y2 + lift * 0.55;
        dStr = `M ${{x1}} ${{y1}} C ${{x1 + c}} ${{cy1}}, ${{x2 - c}} ${{cy2}}, ${{x2}} ${{y2}}`;
        const tPos = spansCols ? 0.72 : 0.50;
        lx = cubicPt(x1, x1 + c, x2 - c, x2, tPos);
        ly = cubicPt(y1, cy1, cy2, y2, tPos);
      }} else {{
        x1 = sp.x;              y1 = sp.y + NODE_H / 2;
        x2 = tp.x + NODE_W + 4; y2 = tp.y + NODE_H / 2;
        const c = Math.max(68, Math.abs(x2 - x1) * 0.42);
        dStr = `M ${{x1}} ${{y1}} C ${{x1 - c}} ${{y1}}, ${{x2 + c}} ${{y2}}, ${{x2}} ${{y2}}`;
        lx = cubicPt(x1, x1 - c, x2 + c, x2, 0.50);
        ly = cubicPt(y1, y1, y2, y2, 0.50);
      }}

      const g = mk("g", {{ style: `cursor:pointer; opacity:${{matchesFilter ? (e.pruned ? 0.55 : 1) : 0.14}};` }});
      g.appendChild(mk("path", {{ d: dStr, fill: "none", stroke: "transparent", "stroke-width": 14 }}));

      const strokeCol = isSelected ? "#FAFAFA" : (isKill ? "#FF2E4C" : "#3F3F46");
      const pathEl = mk("path", {{
        d: dStr, fill: "none",
        stroke: strokeCol,
        "stroke-width": isSelected ? 3.2 : (isKill ? 2.4 : 1.5),
        "marker-end": isKill || isSelected ? "url(#ar-red)" : "url(#ar-dim)",
      }});
      if (isKill && !e.pruned) {{
        pathEl.setAttribute("class", "kill-flow");
      }} else {{
        pathEl.setAttribute("stroke-dasharray", e.pruned ? "2 5" : "4 4");
      }}
      g.appendChild(pathEl);
      g.onclick = ev => {{
        ev.stopPropagation();
        state.selectedType = "edge"; state.selectedId = e.id;
        renderAll();
      }};
      edgeLayer.appendChild(g);

      // Edge Pill Label (collision-avoided against BOTH other pills AND node cards!)
      const textStr = formatEdgePill(e.service_or_node || e.edge_type);
      const displayStr = e.pruned ? `[PRUNED] ${{textStr}}` : textStr;
      const charW = isKill ? 6.2 : 5.6;
      const pillW = Math.max(76, displayStr.length * charW + 14);
      const pillH = isKill ? 19 : 17;

      for (let attempt = 0; attempt < 12; attempt++) {{
        const clash = placedLabels.some(b => Math.abs(b.x - lx) < (b.w + pillW) / 2 + 4 && Math.abs(b.y - ly) < (b.h + pillH) / 2 + 4);
        if (!clash) break;
        ly += (attempt % 2 === 0 ? 1 : -1) * (pillH + 5) * Math.ceil((attempt + 1) / 2);
      }}
      placedLabels.push({{ x: lx, y: ly, w: pillW, h: pillH }});

      const lg = mk("g", {{ style: `cursor:pointer; opacity:${{matchesFilter ? (isKill ? 1 : 0.72) : 0.08}};` }});
      lg.appendChild(mk("rect", {{
        x: lx - pillW / 2, y: ly - pillH / 2, width: pillW, height: pillH, rx: 2,
        fill: isKill ? "#1A090D" : "#0D0D11",
        stroke: isKill ? "#FF2E4C" : "#27272A",
        "stroke-opacity": isKill ? 0.8 : 0.85,
      }}));
      const lt = mk("text", {{
        x: lx, y: ly + 3.2, "text-anchor": "middle",
        fill: isKill ? "#FF8597" : "#71717A",
        "font-family": "ui-monospace, Menlo, Liberation Mono, monospace",
        "font-size": isKill ? 9.8 : 9, "font-weight": isKill ? 700 : 500,
      }});
      lt.textContent = displayStr;
      lg.appendChild(lt);
      lg.onclick = g.onclick;
      labelLayer.appendChild(lg);
    }});

    // Render Nodes (Crisp BloodHound Carbon/Crimson Rectangular Cards!)
    vg.nodes.forEach(n => {{
      const pos = state.positions[n.id];
      if (!pos) return;
      const isEntry = n.id === state.source;
      const isTarget = n.id === state.target;
      const isSelected = state.selectedType === "node" && state.selectedId === n.id;
      const isHot = vg.activeNodeIds.has(n.id) || n.is_oem_new || n.risk === "CRITICAL";
      const matchesFilter = !q || n.id.toLowerCase().includes(q) || (n.selinux_context || "").toLowerCase().includes(q) || (n.device_path || "").toLowerCase().includes(q);

      let fill = "#101014", stroke = "#3F3F46", leftBar = null, titleCol = "#A1A1AA", subCol = "#52525B", flt = "";
      if (isTarget) {{
        fill = "#FF2E4C"; stroke = isSelected ? "#FAFAFA" : "#FF2E4C";
        titleCol = "#09090B"; subCol = "#2A050C"; flt = "url(#glow-red)";
      }} else if (isEntry) {{
        fill = "#141418"; stroke = "#FAFAFA"; leftBar = "#FAFAFA";
        titleCol = "#FAFAFA"; subCol = "#A1A1AA"; flt = "url(#glow-white)";
      }} else if (n.is_oem_new || n.risk === "CRITICAL") {{
        fill = "#1E0A10"; stroke = isSelected ? "#FAFAFA" : "#FF2E4C"; leftBar = "#FF2E4C";
        titleCol = "#FAFAFA"; subCol = "#FF8597"; flt = "url(#glow-red)";
      }} else if (isHot) {{
        fill = "#141218"; stroke = isSelected ? "#FAFAFA" : "#71717A"; leftBar = "#FF2E4C";
        titleCol = "#FAFAFA"; subCol = "#A1A1AA";
      }} else if (isSelected) {{
        stroke = "#FAFAFA"; titleCol = "#FAFAFA"; subCol = "#A1A1AA";
      }}

      const g = mk("g", {{
        transform: `translate(${{pos.x}}, ${{pos.y}})`,
        style: `cursor:grab; opacity:${{matchesFilter ? 1 : 0.18}};`,
      }});

      const cardAttrs = {{
        width: NODE_W, height: NODE_H, rx: 3, fill, stroke,
        "stroke-width": isSelected ? 2.4 : (isEntry || isTarget || n.is_oem_new ? 1.9 : 1.3),
      }};
      if (flt) cardAttrs.filter = flt;
      g.appendChild(mk("rect", cardAttrs));

      if (leftBar && !isTarget) {{
        g.appendChild(mk("rect", {{ x: 0, y: 0, width: 4.5, height: NODE_H, fill: leftBar }}));
      }}

      const titleTxt = mk("text", {{
        x: 16, y: 27, fill: titleCol,
        "font-family": "ui-monospace, Menlo, Liberation Mono, monospace",
        "font-size": 13.5, "font-weight": 800,
      }});
      const dispName = n.label.length > 22 ? n.label.slice(0, 20) + ".." : n.label;
      titleTxt.textContent = dispName;
      g.appendChild(titleTxt);

      const subTxt = mk("text", {{
        x: 16, y: 47, fill: subCol,
        "font-family": "ui-monospace, Menlo, Liberation Mono, monospace",
        "font-size": 10.5, "font-weight": isTarget ? 700 : 500,
      }});
      const subStr = isTarget
        ? `UID ${{n.uid ?? 1000}} // TARGET`
        : isEntry
          ? `UID ${{n.uid ?? "10xxx"}} // ENTRY`
          : (n.is_oem_new ? `OEM ${{n.risk}} · ${{n.device_path || "BINDER"}}` : (n.device_path || `UID ${{n.uid ?? "—"}} · ${{n.node_type}}`));
      subTxt.textContent = subStr.length > 28 ? subStr.slice(0, 26) + ".." : subStr;
      g.appendChild(subTxt);

      // Node interactions: click to inspect, double-click domain to pivot, drag to reposition
      let moved = false;
      g.addEventListener("mousedown", ev => {{
        ev.stopPropagation();
        moved = false;
        const pt = clientToSvg(ev.clientX, ev.clientY);
        state.draggingNode = {{ id: n.id, dx: pt.x - pos.x, dy: pt.y - pos.y }};
      }});
      g.addEventListener("click", ev => {{
        ev.stopPropagation();
        if (moved) return;
        state.selectedType = "node"; state.selectedId = n.id;
        renderAll();
      }});
      g.addEventListener("dblclick", ev => {{
        ev.stopPropagation();
        if (n.node_type === "DOMAIN" && n.id !== state.source) {{
          state.source = n.id;
          $("sel-source").value = n.id;
          refreshAnalysis(true);
        }}
      }});
      nodeLayer.appendChild(g);
    }});
  }}

  function clientToSvg(cx, cy) {{
    const r = svg.getBoundingClientRect();
    return {{
      x: state.viewBox.x + ((cx - r.left) / Math.max(r.width, 1)) * state.viewBox.w,
      y: state.viewBox.y + ((cy - r.top) / Math.max(r.height, 1)) * state.viewBox.h,
    }};
  }}

  function applyViewBox() {{
    const vb = state.viewBox;
    svg.setAttribute("viewBox", `${{vb.x.toFixed(1)}} ${{vb.y.toFixed(1)}} ${{vb.w.toFixed(1)}} ${{vb.h.toFixed(1)}}`);
  }}

  function fitToView() {{
    const pts = Object.values(state.positions);
    if (!pts.length) return;
    const minX = Math.min(...pts.map(p => p.x)) - 56;
    const minY = Math.min(...pts.map(p => p.y)) - 56;
    const maxX = Math.max(...pts.map(p => p.x + 216)) + 56;
    const maxY = Math.max(...pts.map(p => p.y + 64)) + 56;
    state.viewBox = {{ x: minX, y: minY, w: Math.max(760, maxX - minX), h: Math.max(420, maxY - minY) }};
    applyViewBox();
  }}

  function renderAll() {{
    const snap = getSnap();
    if (!snap) return;
    populateDropdowns();
    renderTelemetry(snap);
    renderPathsList(snap);
    renderInspector(snap);
    renderGraphSVG(snap);
    renderDock(snap);
  }}

  // Pan, zoom, and drag listeners
  svg.addEventListener("mousedown", ev => {{
    state.panning = true;
    state.panStart = {{ x: ev.clientX, y: ev.clientY, vx: state.viewBox.x, vy: state.viewBox.y }};
  }});
  window.addEventListener("mousemove", ev => {{
    if (state.draggingNode) {{
      const pt = clientToSvg(ev.clientX, ev.clientY);
      state.positions[state.draggingNode.id] = {{
        x: pt.x - state.draggingNode.dx,
        y: pt.y - state.draggingNode.dy,
      }};
      renderGraphSVG(getSnap());
    }} else if (state.panning) {{
      const r = svg.getBoundingClientRect();
      const scaleX = state.viewBox.w / Math.max(r.width, 1);
      const scaleY = state.viewBox.h / Math.max(r.height, 1);
      state.viewBox.x = state.panStart.vx - (ev.clientX - state.panStart.x) * scaleX;
      state.viewBox.y = state.panStart.vy - (ev.clientY - state.panStart.y) * scaleY;
      applyViewBox();
    }}
  }});
  window.addEventListener("mouseup", () => {{
    state.draggingNode = null;
    state.panning = false;
  }});
  svg.addEventListener("wheel", ev => {{
    ev.preventDefault();
    const factor = ev.deltaY > 0 ? 1.12 : 0.89;
    const pt = clientToSvg(ev.clientX, ev.clientY);
    state.viewBox.x = pt.x - (pt.x - state.viewBox.x) * factor;
    state.viewBox.y = pt.y - (pt.y - state.viewBox.y) * factor;
    state.viewBox.w *= factor;
    state.viewBox.h *= factor;
    applyViewBox();
  }}, {{ passive: false }});

  // UI Control Event Wiring
  $("sel-snapshot").addEventListener("change", e => {{
    state.activeSnapId = e.target.value;
    const s = getSnap();
    state.source = s.default_source || "untrusted_app";
    state.target = s.default_target || "system_server";
    svg.removeAttribute("data-init-vb");
    refreshAnalysis(true);
  }});
  $("sel-source").addEventListener("change", e => {{ state.source = e.target.value; svg.removeAttribute("data-init-vb"); refreshAnalysis(true); }});
  $("sel-target").addEventListener("change", e => {{ state.target = e.target.value; refreshAnalysis(true); }});
  $("sel-hops").addEventListener("change", e => {{ state.maxHops = Number(e.target.value); svg.removeAttribute("data-init-vb"); refreshAnalysis(true); }});
  $("btn-prune").addEventListener("click", () => {{ state.prune = !state.prune; refreshAnalysis(false); }});
  $("btn-scope").addEventListener("click", () => {{
    state.fullGraph = !state.fullGraph;
    state.positions = {{}};
    svg.removeAttribute("data-init-vb");
    renderGraphSVG(getSnap());
    fitToView();
  }});
  $("search-box").addEventListener("input", e => {{ state.filterText = e.target.value; renderGraphSVG(getSnap()); }});

  $("btn-zoom-in").onclick = () => {{ state.viewBox.w *= 0.85; state.viewBox.h *= 0.85; applyViewBox(); }};
  $("btn-zoom-out").onclick = () => {{ state.viewBox.w *= 1.18; state.viewBox.h *= 1.18; applyViewBox(); }};
  $("btn-fit").onclick = fitToView;
  $("btn-reset").onclick = () => {{ state.positions = {{}}; svg.removeAttribute("data-init-vb"); renderGraphSVG(getSnap()); fitToView(); }};
  $("btn-export-svg").onclick = () => {{
    const blob = new Blob([svg.outerHTML], {{ type: "image/svg+xml;charset=utf-8" }});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `segraph_${{state.activeSnapId}}_${{state.source}}.svg`;
    a.click();
  }};

  document.querySelectorAll(".tab-btn").forEach(btn => {{
    btn.onclick = () => {{
      state.dockTab = btn.dataset.tab;
      if (!state.dockOpen) {{ state.dockOpen = true; $("dock").classList.remove("collapsed"); $("btn-toggle-dock").textContent = "HIDE"; }}
      renderDock(getSnap());
    }};
  }});
  $("btn-toggle-dock").onclick = () => {{
    state.dockOpen = !state.dockOpen;
    $("dock").classList.toggle("collapsed", !state.dockOpen);
    $("btn-toggle-dock").textContent = state.dockOpen ? "HIDE" : "SHOW";
  }};

  // Upload & Usage Modals (Live API + 100% Client-Side Browser Parser!)
  const openModal = () => {{ $("upload-err").style.display = "none"; $("upload-modal").classList.add("open"); }};
  const closeModal = () => $("upload-modal").classList.remove("open");
  const openUsage = () => $("usage-modal").classList.add("open");
  const closeUsage = () => $("usage-modal").classList.remove("open");
  $("btn-upload").onclick = openModal;
  $("btn-close-modal").onclick = closeModal;
  $("btn-cancel-modal").onclick = closeModal;
  $("btn-usage").onclick = openUsage;
  $("btn-close-usage").onclick = closeUsage;
  $("btn-done-usage").onclick = closeUsage;
  $("upload-modal").addEventListener("click", e => {{ if (e.target === $("upload-modal")) closeModal(); }});
  $("usage-modal").addEventListener("click", e => {{ if (e.target === $("usage-modal")) closeUsage(); }});
  window.addEventListener("keydown", e => {{ if (e.key === "Escape") {{ closeModal(); closeUsage(); }} }});

  document.querySelectorAll("[data-preset]").forEach(btn => {{
    btn.onclick = () => {{
      const [src, tgt, hops] = btn.dataset.preset.split("|");
      const snap = getSnap();
      if (snap && snap.domains) {{
        if (snap.domains.includes(src)) state.source = src;
        if (snap.domains.includes(tgt)) state.target = tgt;
      }} else {{
        state.source = src; state.target = tgt;
      }}
      state.maxHops = Number(hops) || 3;
      state.activePathIdx = -1;
      closeUsage();
      svg.removeAttribute("data-init-vb");
      refreshAnalysis(true);
    }};
  }});

  function parsePolicyClientSide(name, policyText, contextsText) {{
    const domains = new Set();
    const nodesMap = new Map();
    const edges = [];
    const ioctlFindings = [];
    const ensure = (id, nodeType = "DOMAIN") => {{
      if (!nodesMap.has(id)) {{
        nodesMap.set(id, {{
          id, label: id, node_type: nodeType, selinux_type: id,
          selinux_context: nodeType === "DOMAIN" ? `u:r:${{id}}:s0` : `u:object_r:${{id}}:s0`,
          uid: id === "system_server" ? 1000 : (id === "untrusted_app" ? 10240 : null),
          gid: id === "system_server" ? 1000 : null,
          user_name: id === "system_server" ? "system" : "custom",
          cap_names: [], seccomp_profile: "UNKNOWN", permissive: false,
          services_owned: [], device_path: nodeType === "FILE_DEVICE" ? `/dev/${{id}}` : "",
          dac_mode: "", is_oem_new: false, risk: id === "system_server" ? "TARGET" : "AOSP",
          exploit_summary: `Parsed client-side from ${{name}}.`,
        }});
      }}
      if (nodeType === "DOMAIN") domains.add(id);
    }};
    const lines = policyText.split(/\\r?\\n/).map(l => l.split("#")[0].split(";")[0].trim()).filter(Boolean);
    const xpermPairs = new Set();
    for (const l of lines) {{
      let m = l.match(/^type\\s+([A-Za-z0-9_]+)\\b.*\\bdomain\\b/) || l.match(/^\\(type\\s+([A-Za-z0-9_]+)\\)$/);
      if (m) ensure(m[1], "DOMAIN");
      m = l.match(/^allowxperm\\s+([A-Za-z0-9_]+)\\s+([A-Za-z0-9_]+)\\s*:\\s*chr_file\\s+ioctl/) || l.match(/^\\(allowx\\s+([A-Za-z0-9_]+)\\s+([A-Za-z0-9_]+)\\s+\\(ioctl\\s+chr_file\\b/);
      if (m) xpermPairs.add(`${{m[1]}}->${{m[2]}}`);
      m = l.match(/^allow\\s+([A-Za-z0-9_]+)\\s+([A-Za-z0-9_]+)\\s*:\\s*([A-Za-z0-9_]+)\\s+(.+?)$/) || l.match(/^\\(allow\\s+([A-Za-z0-9_]+)\\s+([A-Za-z0-9_]+)\\s+\\(([A-Za-z0-9_]+)\\s+\\(([^)]+)\\)\\)\\)$/);
      if (m) {{
        const [, src, tgt, tclass, permsRaw] = m;
        ensure(src, "DOMAIN");
        if (tclass === "binder" && /call/.test(permsRaw)) {{
          ensure(tgt, "DOMAIN");
          edges.push({{ id: `ce_${{edges.length}}`, source: src, target: tgt, edge_type: "CAN_BINDER_CALL", label: `BINDER_CALL (${{tgt}})`, service_or_node: tgt, viability_score: 88, permissions: ["call"], is_oem_new: src === "untrusted_app", risk: src === "untrusted_app" ? "HIGH" : "AOSP", pruned: false }});
        }} else if (tclass === "chr_file" && /ioctl/.test(permsRaw)) {{
          ensure(tgt, "FILE_DEVICE");
          const hasXp = xpermPairs.has(`${{src}}->${{tgt}}`);
          const risk = (!hasXp && src === "untrusted_app") ? "CRITICAL" : "HIGH";
          nodesMap.get(tgt).risk = risk;
          edges.push({{ id: `ce_${{edges.length}}`, source: src, target: tgt, edge_type: "CAN_IOCTL_CHR_DEV", label: `IOCTL /dev/${{tgt}}`, service_or_node: `/dev/${{tgt}}`, viability_score: 84, permissions: ["ioctl"], is_oem_new: !hasXp, risk, pruned: false }});
          ioctlFindings.push({{ domain: src, device_type: tgt, device_path: `/dev/${{tgt}}`, has_xperm_restriction: hasXp, allowed_ranges: hasXp ? "restricted" : "unrestricted (all 0x0000-0xffff)", command_count: hasXp ? 256 : 65536, subsystem: "Custom Policy Device", risk, rationale: `Parsed from ${{name}}.` }});
        }} else if (tclass === "unix_stream_socket" && /connectto/.test(permsRaw)) {{
          ensure(tgt, "SOCKET");
          edges.push({{ id: `ce_${{edges.length}}`, source: src, target: tgt, edge_type: "CAN_RW_UNIX_SOCKET", label: `UNIX_SOCKET ${{tgt}}`, service_or_node: `/dev/socket/${{tgt}}`, viability_score: 82, permissions: ["connectto"], is_oem_new: true, risk: "HIGH", pruned: false }});
        }}
      }}
    }}
    const domList = Array.from(domains).sort();
    const srcDef = domList.includes("untrusted_app") ? "untrusted_app" : (domList[0] || "");
    const tgtDef = domList.includes("system_server") ? "system_server" : (domList[domList.length - 1] || "");
    const snap = {{
      id: `custom_${{Date.now()}}`, label: `Custom: ${{name}}`, source_path: name, _clientOnly: true,
      apply_runtime_pruning: false, default_source: srcDef, default_target: tgtDef, max_hops: 3,
      domains: domList,
      stats: {{ domains: domList.length, services: 0, rules: lines.length, nodes: nodesMap.size, viable_edges: edges.length, pruned_edges: 0, oem_diffs: 0, ioctl_critical: ioctlFindings.filter(x => x.risk === "CRITICAL").length, top_score: 0 }},
      nodes: Array.from(nodesMap.values()), edges, pruned_edges: [], paths: [], preset_paths: {{}},
      oem_diff_findings: [], ioctl_findings: ioctlFindings,
    }};
    snap.paths = computeClientPaths(snap, srcDef, tgtDef, 3, false);
    if (snap.paths[0]) snap.stats.top_score = snap.paths[0].score;
    return snap;
  }}

  $("btn-analyze-upload").onclick = async () => {{
    const errEl = $("upload-err");
    errEl.style.display = "none";
    const fPol = $("file-policy").files[0];
    const fCtx = $("file-contexts").files[0];
    let policyText = $("txt-policy").value.trim();
    let contextsText = $("txt-contexts").value.trim();
    let name = fPol ? fPol.name : "pasted_policy.te";

    try {{
      let policyB64 = "";
      if (fPol) {{
        const buf = await fPol.arrayBuffer();
        const bytes = new Uint8Array(buf);
        const isBinary = (bytes.length >= 4 && bytes[0] === 0x8c && bytes[1] === 0xff && bytes[2] === 0x7c && bytes[3] === 0xf9) || bytes.slice(0, 512).includes(0);
        if (isBinary) {{
          if (state.mode !== "live") {{
            throw new Error("Binary /sys/fs/selinux/policy files require local 'segraph ui' server mode. Paste .te/.cil text in static demo mode.");
          }}
          let binStr = "";
          for (let i = 0; i < bytes.length; i += 0x8000) {{
            binStr += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
          }}
          policyB64 = btoa(binStr);
        }} else {{
          policyText = new TextDecoder("utf-8").decode(bytes);
        }}
      }}
      if (fCtx) contextsText = await fCtx.text();
      if (!policyText && !policyB64) throw new Error("Provide a .cil / .te / sepolicy file or paste SELinux allow rules.");

      let newSnap;
      if (state.mode === "live") {{
        const resp = await fetch("/api/upload", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ name, policy_text: policyText, policy_b64: policyB64, contexts_text: contextsText }}),
        }});
        if (!resp.ok) throw new Error(await resp.text());
        newSnap = await resp.json();
      }} else {{
        newSnap = parsePolicyClientSide(name, policyText, contextsText);
      }}
      state.snapshots.set(newSnap.id, newSnap);
      state.activeSnapId = newSnap.id;
      state.source = newSnap.default_source;
      state.target = newSnap.default_target;
      state.positions = {{}};
      svg.removeAttribute("data-init-vb");
      closeModal();
      autoSelectDefaultNode(newSnap);
      renderAll();
      fitToView();
    }} catch (err) {{
      errEl.textContent = String(err.message || err);
      errEl.style.display = "block";
    }}
  }};

  // Boot!
  (function init() {{
    const snap = getSnap();
    if (!snap) return;
    state.source = snap.default_source || "untrusted_app";
    state.target = snap.default_target || "system_server";
    state.maxHops = snap.max_hops || 3;
    autoSelectDefaultNode(snap);
    renderAll();
    fitToView();
  }})();
</script>
</body>
</html>
"""


def export_interactive_html(
    graph: SEAttackGraph,
    output_path: str | Path,
    focus_domain: str | None = None,
    max_hops: int = 2,
    title: str | None = None,
    baseline_path: str | Path | None = None,
) -> Path:
    """Exports a standalone zero-dependency BloodHound-style Pitch-Carbon + Signal-Crimson HTML workbench."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    focus_str = normalize_domain_name(focus_domain) if focus_domain else "untrusted_app"
    elements = build_cytoscape_elements(graph, focus_domain=focus_domain, max_hops=max_hops)
    page_title = title or f"SEGraph-Android Attack Graph — Focus: {focus_str}"

    snapshot_payload = build_workbench_snapshot_payload(
        graph=graph,
        snapshot_id=focus_str,
        label=str(graph.policy.metadata.get("android_release") or f"Focus: {focus_str}"),
        source_path=str(graph.policy.metadata.get("source_path", "")),
        default_source=focus_str,
        default_target="system_server",
        max_hops=max(max_hops, 3),
        baseline_path=baseline_path,
    )

    html_doc = render_workbench_html(
        snapshots=[snapshot_payload],
        mode="static",
        active_snapshot_id=snapshot_payload["id"],
        page_title=page_title,
        cytoscape_elements=elements,
    )
    out_file.write_text(html_doc, encoding="utf-8")
    return out_file


def export_github_pages_demo(
    repo_root: str | Path,
    output_path: str | Path | None = None,
) -> Path:
    """Builds a multi-snapshot static GitHub Pages Web UI (`docs/index.html`) with zero backend required."""
    root = Path(repo_root)
    out_file = Path(output_path) if output_path else (root / "docs" / "index.html")
    out_file.parent.mkdir(parents=True, exist_ok=True)

    baseline = root / "profiles" / "aosp_android15.json"
    candidates = [
        ("oem_flagship_v2", "OEM Flagship v2 (Vendor Custom)", root / "dumps" / "oem_flagship_v2", "untrusted_app", "system_server", baseline),
        ("aosp_android15", "AOSP Android 15 (Baseline)", root / "samples" / "aosp_android15", "audioserver", "system_server", None),
        ("pixel9_android16", "Pixel 9 Android 16", root / "samples" / "pixel9_android16", "audioserver", "system_server", None),
    ]

    snapshots: list[dict[str, Any]] = []
    for snap_id, label, path, def_src, def_tgt, bpath in candidates:
        if not path.exists():
            continue
        graph = SEAttackGraph.from_paths(snapshot_dir=path, apply_runtime_pruning=True)
        snapshots.append(
            build_workbench_snapshot_payload(
                graph=graph,
                snapshot_id=snap_id,
                label=label,
                source_path=str(path.relative_to(root)),
                default_source=def_src,
                default_target=def_tgt,
                max_hops=3,
                baseline_path=bpath if (bpath and bpath.exists()) else None,
            )
        )

    html_doc = render_workbench_html(
        snapshots=snapshots,
        mode="static",
        active_snapshot_id=snapshots[0]["id"] if snapshots else None,
        page_title="SEGraph-Android — BloodHound for Android SELinux & Binder Internals",
    )
    out_file.write_text(html_doc, encoding="utf-8")
    return out_file


def export_oem_diff_html(
    findings: Sequence[OEMDiffFinding],
    output_path: str | Path = "./reports/oem_diff_report.html",
    from_domain: str = "untrusted_app",
) -> Path:
    """Exports a Pitch-Carbon + Signal-Crimson HTML report for OEM vs. AOSP over-privilege diff findings."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    rows_html = []
    for f in findings:
        sev_cls = "crit" if f.risk == "CRITICAL" else ("high" if f.risk == "HIGH" else "med")
        rows_html.append(
            f"""
            <tr>
              <td><strong>{html.escape(f.target_name)}</strong></td>
              <td><code>{html.escape(f.edge_type)}</code></td>
              <td><code>{html.escape(f.exposed_resource)}</code></td>
              <td><span class="sev {sev_cls}">{html.escape(f.risk)}</span></td>
              <td class="muted">{html.escape(f.rationale)}</td>
            </tr>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SEGraph-Android OEM vs. AOSP Over-Privilege Diff Report</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; scrollbar-width: thin; scrollbar-color: #27272A #0C0C0F; }}
    ::-webkit-scrollbar {{ width: 6px; height: 6px; }}
    ::-webkit-scrollbar-track {{ background: #0C0C0F; }}
    ::-webkit-scrollbar-thumb {{ background: #27272A; }}
    ::-webkit-scrollbar-thumb:hover {{ background: #3F3F46; }}
    body {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, "Liberation Mono", Consolas, monospace;
      background: #09090B; color: #FAFAFA; padding: 36px 40px;
    }}
    .hdr {{
      display: flex; justify-content: space-between; align-items: baseline;
      border-bottom: 1px solid #27272A; padding-bottom: 16px; margin-bottom: 24px;
    }}
    h1 {{ font-size: 20px; letter-spacing: 0.04em; }}
    h1 span {{ color: #FF2E4C; }}
    .meta {{ color: #A1A1AA; font-size: 12px; }}
    table {{ width: 100%; border-collapse: collapse; background: #0D0D10; border: 1px solid #27272A; }}
    th, td {{ padding: 11px 14px; border-bottom: 1px solid #1C1C21; text-align: left; font-size: 12.5px; }}
    th {{ background: #111115; color: #71717A; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.1em; }}
    .muted {{ color: #A1A1AA; }}
    .sev {{ padding: 2px 8px; font-size: 10.5px; font-weight: 800; letter-spacing: 0.06em; }}
    .sev.crit {{ background: #FF2E4C; color: #09090B; }}
    .sev.high {{ border: 1px solid #FF2E4C; color: #FF6B81; }}
    .sev.med {{ border: 1px solid #F59E0B; color: #FCD34D; }}
  </style>
</head>
<body>
  <div class="hdr">
    <h1>SEGraph<span>.</span>ANDROID // OEM vs. AOSP Over-Privilege Diff Report</h1>
    <div class="meta">SOURCE: <strong>{html.escape(from_domain)}</strong> &middot; FINDINGS: <strong>{len(findings)}</strong></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>New Reachable Target</th>
        <th>Edge Type</th>
        <th>Exposed Service / Device Node</th>
        <th>Risk</th>
        <th>Analysis Rationale</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>
</body>
</html>
"""
    out_file.write_text(doc, encoding="utf-8")
    return out_file
