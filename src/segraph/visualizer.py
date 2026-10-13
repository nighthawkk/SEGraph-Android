"""Standalone zero-dependency interactive HTML/Cytoscape.js graph & diff report exporter."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Sequence

from .graph_engine import SEAttackGraph, normalize_domain_name
from .models import OEMDiffFinding


def build_cytoscape_elements(
    graph: SEAttackGraph,
    focus_domain: str | None = None,
    max_hops: int = 2,
) -> dict[str, list[dict[str, Any]]]:
    """Builds Cytoscape.js compatible elements ({nodes, edges}) for the graph or focused subgraph."""
    selected_edges = list(graph.edges)
    selected_nodes: set[str] = set()

    if focus_domain:
        focus = normalize_domain_name(focus_domain)
        selected_nodes.add(focus)
        # Include incoming 1-hop and outgoing up to max_hops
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
                }
            }
        )

    return {"nodes": cy_nodes, "edges": cy_edges}


def export_interactive_html(
    graph: SEAttackGraph,
    output_path: str | Path,
    focus_domain: str | None = None,
    max_hops: int = 2,
    title: str | None = None,
) -> Path:
    """Exports a standalone zero-dependency interactive HTML/Cytoscape.js attack-path visualizer."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    elements = build_cytoscape_elements(graph, focus_domain=focus_domain, max_hops=max_hops)
    focus_str = normalize_domain_name(focus_domain) if focus_domain else "all_domains"
    page_title = title or f"SEGraph-Android Attack Graph — Focus: {focus_str}"
    elements_json = json.dumps(elements, indent=2)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{html.escape(page_title)}</title>
  <style>
    :root {{
      --bg: #0d1117;
      --panel: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #3ddc84;
      --danger: #f85149;
      --warn: #d29922;
      --blue: #58a6ff;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
      background: var(--bg);
      color: var(--text);
      display: flex;
      height: 100vh;
      overflow: hidden;
    }}
    #sidebar {{
      width: 360px;
      background: var(--panel);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      padding: 16px;
      gap: 14px;
      overflow-y: auto;
    }}
    h1 {{ font-size: 16px; color: var(--accent); }}
    .subtitle {{ font-size: 12px; color: var(--muted); }}
    .stat-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }}
    .stat-card {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
    }}
    .stat-val {{ font-size: 18px; font-weight: 700; color: var(--blue); }}
    .stat-lbl {{ font-size: 11px; color: var(--muted); }}
    input[type="search"] {{
      width: 100%;
      padding: 8px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
    }}
    #inspector {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px;
      font-size: 12px;
      line-height: 1.5;
      flex: 1;
      overflow-y: auto;
    }}
    #cy {{
      flex: 1;
      position: relative;
      background: radial-gradient(circle at center, #131a24 0%, #0d1117 100%);
    }}
    svg {{ width: 100%; height: 100%; cursor: grab; }}
    .badge {{
      display: inline-block;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 11px;
      background: #21262d;
      border: 1px solid var(--border);
      margin-right: 4px;
      margin-bottom: 4px;
    }}
  </style>
</head>
<body>
  <div id="sidebar">
    <div>
      <h1>🕸️ SEGraph-Android</h1>
      <div class="subtitle">{html.escape(page_title)}</div>
    </div>
    <div class="stat-grid">
      <div class="stat-card">
        <div class="stat-val" id="node-count">{len(elements["nodes"])}</div>
        <div class="stat-lbl">Graph Nodes</div>
      </div>
      <div class="stat-card">
        <div class="stat-val" id="edge-count">{len(elements["edges"])}</div>
        <div class="stat-lbl">Viable Edges</div>
      </div>
    </div>
    <input type="search" id="search-box" placeholder="Filter domain, HAL, or Binder service..." />
    <div id="inspector">
      <strong>Node / Edge Inspector</strong>
      <p style="color: var(--muted); margin-top: 6px;">
        Click any SELinux domain node or IPC edge in the interactive graph to inspect UID/GID, capabilities, seccomp-bpf status, and Binder interfaces.
      </p>
    </div>
  </div>
  <div id="cy">
    <svg id="graph-svg" viewBox="0 0 1000 700"></svg>
  </div>
  <script>
    // Embedded Cytoscape.js-compatible graph specification (100% standalone offline renderer)
    const CYTOSCAPE_ELEMENTS = {elements_json};
    window.SEGRAPH_CYTOSCAPE_DATA = CYTOSCAPE_ELEMENTS;

    const svg = document.getElementById("graph-svg");
    const inspector = document.getElementById("inspector");
    const searchBox = document.getElementById("search-box");

    const nodes = CYTOSCAPE_ELEMENTS.nodes.map((n, idx) => {{
      const total = Math.max(CYTOSCAPE_ELEMENTS.nodes.length, 1);
      const angle = (2 * Math.PI * idx) / total;
      const isFocus = n.data.is_focus;
      const radius = isFocus ? 0 : 250;
      return {{
        ...n.data,
        x: 500 + radius * Math.cos(angle),
        y: 350 + radius * Math.sin(angle),
      }};
    }});

    const nodeById = Object.fromEntries(nodes.map(n => [n.id, n]));
    const edges = CYTOSCAPE_ELEMENTS.edges.map(e => e.data);

    function renderGraph(filterText = "") {{
      const q = filterText.trim().toLowerCase();
      svg.innerHTML = `
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#58a6ff" />
          </marker>
        </defs>
      `;

      edges.forEach(e => {{
        const s = nodeById[e.source];
        const t = nodeById[e.target];
        if (!s || !t) return;
        const match = !q || e.label.toLowerCase().includes(q) || s.id.toLowerCase().includes(q) || t.id.toLowerCase().includes(q);
        const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        g.style.opacity = match ? "1" : "0.18";
        const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
        line.setAttribute("x1", s.x);
        line.setAttribute("y1", s.y);
        line.setAttribute("x2", t.x);
        line.setAttribute("y2", t.y);
        line.setAttribute("stroke", e.edge_type === "CAN_PASS_FD" ? "#3ddc84" : "#58a6ff");
        line.setAttribute("stroke-width", "2");
        line.setAttribute("marker-end", "url(#arrow)");
        g.appendChild(line);

        const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
        txt.setAttribute("x", (s.x + t.x) / 2);
        txt.setAttribute("y", (s.y + t.y) / 2 - 6);
        txt.setAttribute("fill", "#8b949e");
        txt.setAttribute("font-size", "10");
        txt.setAttribute("text-anchor", "middle");
        txt.textContent = e.service_or_node;
        g.appendChild(txt);

        g.addEventListener("click", () => {{
          inspector.innerHTML = `
            <strong>Edge: ${{e.source}} ➔ ${{e.target}}</strong><br/>
            <span class="badge">${{e.edge_type}}</span>
            <span class="badge">Viability: ${{e.viability_score}}/100</span>
            <p style="margin-top:8px;"><strong>IPC / Node:</strong> ${{e.label}}</p>
            <p><strong>Permissions:</strong> ${{(e.permissions || []).join(", ")}}</p>
          `;
        }});
        svg.appendChild(g);
      }});

      nodes.forEach(n => {{
        const match = !q || n.id.toLowerCase().includes(q) || (n.selinux_context || "").toLowerCase().includes(q);
        const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        g.style.opacity = match ? "1" : "0.2";
        const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        circle.setAttribute("cx", n.x);
        circle.setAttribute("cy", n.y);
        circle.setAttribute("r", n.is_focus ? "22" : "16");
        circle.setAttribute("fill", n.is_focus ? "#3ddc84" : (n.id === "system_server" ? "#f85149" : "#1f6feb"));
        circle.setAttribute("stroke", "#e6edf3");
        circle.setAttribute("stroke-width", "1.5");
        g.appendChild(circle);

        const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
        label.setAttribute("x", n.x);
        label.setAttribute("y", n.y + 32);
        label.setAttribute("fill", "#e6edf3");
        label.setAttribute("font-size", "12");
        label.setAttribute("font-weight", "600");
        label.setAttribute("text-anchor", "middle");
        label.textContent = n.label;
        g.appendChild(label);

        g.addEventListener("click", () => {{
          inspector.innerHTML = `
            <strong>Domain: ${{n.id}}</strong><br/>
            <span class="badge">${{n.node_type}}</span>
            <span class="badge">${{n.selinux_context}}</span>
            <p style="margin-top:8px;"><strong>UID / GID:</strong> ${{n.uid ?? "N/A"}} / ${{n.gid ?? "N/A"}}</p>
            <p><strong>Seccomp:</strong> ${{n.seccomp_profile || "SECCOMP_FILTER_SYSTEM"}}</p>
            <p><strong>Capabilities:</strong> ${{(n.cap_names || []).join(", ") || "none"}}</p>
          `;
        }});
        svg.appendChild(g);
      }});
    }}

    searchBox.addEventListener("input", (ev) => renderGraph(ev.target.value));
    renderGraph();
  </script>
</body>
</html>
"""
    out_file.write_text(html_doc, encoding="utf-8")
    return out_file


def export_oem_diff_html(
    findings: Sequence[OEMDiffFinding],
    output_path: str | Path = "./reports/oem_diff_report.html",
    from_domain: str = "untrusted_app",
) -> Path:
    """Exports an interactive HTML report for OEM vs. AOSP over-privilege diff findings."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    rows_html = []
    for f in findings:
        badge_color = "#f85149" if f.risk == "CRITICAL" else ("#d29922" if f.risk == "HIGH" else "#58a6ff")
        rows_html.append(
            f"""
            <tr>
              <td><code>{html.escape(f.target_name)}</code></td>
              <td><code>{html.escape(f.edge_type)}</code></td>
              <td><code>{html.escape(f.exposed_resource)}</code></td>
              <td><span style="color:{badge_color};font-weight:700;">{html.escape(f.risk)}</span></td>
              <td>{html.escape(f.rationale)}</td>
            </tr>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SEGraph-Android OEM vs. AOSP Over-Privilege Diff Report</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
      background: #0d1117;
      color: #e6edf3;
      padding: 28px;
    }}
    h1 {{ color: #3ddc84; margin-bottom: 8px; }}
    p {{ color: #8b949e; margin-bottom: 20px; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: #161b22;
      border: 1px solid #30363d;
    }}
    th, td {{
      padding: 10px 12px;
      border: 1px solid #30363d;
      text-align: left;
      font-size: 13px;
    }}
    th {{ background: #21262d; color: #58a6ff; }}
  </style>
</head>
<body>
  <h1>🕸️ SEGraph-Android: OEM vs. AOSP Over-Privilege Diff Report</h1>
  <p>Source Domain: <code>{html.escape(from_domain)}</code> • Total Over-Privileged Additions: <strong>{len(findings)}</strong></p>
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
