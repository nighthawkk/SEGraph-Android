"""Universal FastMCP & JSON-RPC 2.0 server exposing Android SELinux attack-graph tools for AI agents."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
import sys
from typing import Any, Callable

from .diff_engine import diff_oem_against_baseline
from .graph_engine import SEAttackGraph, format_domain_context, format_path_cli_output, normalize_domain_name
from .ioctl_analyzer import analyze_ioctl_surface
from .visualizer import export_interactive_html

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SNAPSHOT_DIR = REPO_ROOT / "samples" / "pixel9_android16"
DEFAULT_BASELINE_PATH = REPO_ROOT / "profiles" / "aosp_android15.json"
DEFAULT_OEM_DUMP_DIR = REPO_ROOT / "dumps" / "oem_flagship_v2"


class _FallbackFastMCP:
    """Zero-dependency MCP JSON-RPC 2.0 stdio server compatible with FastMCP."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._tools: dict[str, Callable[..., Any]] = {}
        self._descriptions: dict[str, str] = {}

    def tool(
        self, name: str | None = None, description: str | None = None
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            tname = name or fn.__name__
            self._tools[tname] = fn
            self._descriptions[tname] = (description or inspect.getdoc(fn) or "").strip()
            return fn

        return decorator

    def list_tools_metadata(self) -> list[dict[str, Any]]:
        tools_meta: list[dict[str, Any]] = []
        for tname, fn in self._tools.items():
            sig = inspect.signature(fn)
            properties: dict[str, Any] = {}
            required: list[str] = []
            for param_name, param in sig.parameters.items():
                ann = str(param.annotation)
                if "int" in ann:
                    json_type = "integer"
                elif "bool" in ann:
                    json_type = "boolean"
                else:
                    json_type = "string"
                prop: dict[str, Any] = {"type": json_type, "description": f"Parameter '{param_name}'"}
                if param.default is not inspect.Parameter.empty:
                    prop["default"] = param.default
                else:
                    required.append(param_name)
                properties[param_name] = prop
            tools_meta.append(
                {
                    "name": tname,
                    "description": self._descriptions.get(tname, ""),
                    "inputSchema": {
                        "type": "object",
                        "properties": properties,
                        "required": required,
                    },
                }
            )
        return tools_meta

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        if name not in self._tools:
            raise KeyError(f"Unknown MCP tool: {name}")
        return self._tools[name](**(arguments or {}))

    def handle_jsonrpc_message(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method", "")
        req_id = req.get("id")
        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": self.name, "version": "0.1.0"},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools_metadata()},
            }
        if method == "tools/call":
            params = req.get("params") or {}
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            try:
                result = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def run(self) -> None:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                continue
            resp = self.handle_jsonrpc_message(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()


mcp = _FallbackFastMCP("SEGraph-Android")


def _resolve_snapshot_path(snapshot_path: str) -> Path:
    if snapshot_path:
        p = Path(snapshot_path)
        if p.exists():
            return p
        rel = REPO_ROOT / snapshot_path
        if rel.exists():
            return rel
    return DEFAULT_SNAPSHOT_DIR


@mcp.tool()
def find_escape_paths(
    source_domain: str = "audioserver",
    target_domain: str = "system_server",
    snapshot_path: str = "",
    max_hops: int = 3,
    k: int = 3,
    apply_runtime_pruning: bool = True,
) -> dict[str, Any]:
    """Computes ranked K-shortest privilege escalation paths between two SELinux domains with runtime DAC/mountinfo/seccomp pruning."""
    snap = _resolve_snapshot_path(snapshot_path)
    graph = SEAttackGraph.from_paths(snapshot_dir=snap, apply_runtime_pruning=apply_runtime_pruning)
    paths = graph.find_paths(source=source_domain, target=target_domain, max_hops=max_hops, k=k)
    cli_summary = format_path_cli_output(graph, paths, source=source_domain, target=target_domain)
    return {
        "source_domain": normalize_domain_name(source_domain),
        "target_domain": normalize_domain_name(target_domain),
        "snapshot": str(snap),
        "runtime_pruning_enabled": apply_runtime_pruning,
        "path_count": len(paths),
        "paths": [p.to_dict() for p in paths],
        "pruned_edge_count": len(graph.pruned_edges),
        "cli_summary": cli_summary,
    }


@mcp.tool()
def compute_blast_radius(
    source_domain: str = "audioserver",
    snapshot_path: str = "",
    max_hops: int = 2,
) -> dict[str, Any]:
    """Enumerates all Binder services, HALs, UNIX sockets, and character devices reachable within N hops of a compromised domain."""
    snap = _resolve_snapshot_path(snapshot_path)
    graph = SEAttackGraph.from_paths(snapshot_dir=snap, apply_runtime_pruning=True)
    return graph.compute_blast_radius(source_domain=source_domain, max_hops=max_hops)


@mcp.tool()
def diff_oem_against_aosp(
    target_dump_path: str = "",
    baseline_path: str = "",
    from_domain: str = "untrusted_app",
) -> dict[str, Any]:
    """Compares an OEM firmware snapshot against baseline AOSP to identify newly exposed services, HALs, sockets, and ioctl surfaces."""
    base = Path(baseline_path) if baseline_path else DEFAULT_BASELINE_PATH
    if not base.exists() and (REPO_ROOT / baseline_path).exists():
        base = REPO_ROOT / baseline_path

    tgt = Path(target_dump_path) if target_dump_path else DEFAULT_OEM_DUMP_DIR
    if not tgt.exists() and (REPO_ROOT / target_dump_path).exists():
        tgt = REPO_ROOT / target_dump_path

    findings, _ = diff_oem_against_baseline(base, tgt, from_domain=from_domain)
    return {
        "from_domain": normalize_domain_name(from_domain),
        "baseline": str(base),
        "target_dump": str(tgt),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


@mcp.tool()
def analyze_ioctl_attack_surface(
    domain: str = "untrusted_app",
    snapshot_path: str = "",
) -> dict[str, Any]:
    """Audits allowxperm ioctl allowlists on character devices reachable from domain to spot missing or overly broad driver command ranges."""
    snap = _resolve_snapshot_path(snapshot_path)
    graph = SEAttackGraph.from_paths(snapshot_dir=snap, apply_runtime_pruning=True)
    findings = analyze_ioctl_surface(graph, domain=domain if domain != "*" else None)
    return {
        "domain": normalize_domain_name(domain) if domain != "*" else "*",
        "snapshot": str(snap),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


@mcp.tool()
def inspect_domain_constraints(
    domain: str = "audioserver",
    snapshot_path: str = "",
) -> dict[str, Any]:
    """Returns UID/GID, effective capabilities, /proc/<pid>/mountinfo visibility, seccomp-bpf status, and pruned edges for domain."""
    snap = _resolve_snapshot_path(snapshot_path)
    graph = SEAttackGraph.from_paths(snapshot_dir=snap, apply_runtime_pruning=True)
    dom = normalize_domain_name(domain)
    proc = graph.pruner.get_process_constraint(dom)
    pruned = [e.to_dict() for e in graph.pruned_edges if e.source == dom]
    viable = [e.to_dict() for e in graph.get_outgoing_edges(dom)]
    return {
        "domain": dom,
        "selinux_context": format_domain_context(dom),
        "permissive": dom in graph.policy.permissive_domains,
        "runtime_constraints": proc.to_dict(),
        "viable_outgoing_edges": viable,
        "pruned_outgoing_edges": pruned,
    }


@mcp.tool()
def export_attack_graph_html(
    snapshot_path: str = "",
    focus_domain: str = "audioserver",
    output_path: str = "audioserver_graph.html",
    max_hops: int = 2,
) -> dict[str, Any]:
    """Generates a standalone interactive HTML/Cytoscape.js attack-path graph focused on a target domain."""
    snap = _resolve_snapshot_path(snapshot_path)
    graph = SEAttackGraph.from_paths(snapshot_dir=snap, apply_runtime_pruning=True)
    out_file = export_interactive_html(
        graph=graph,
        output_path=output_path,
        focus_domain=focus_domain,
        max_hops=max_hops,
    )
    return {
        "output_path": str(out_file.resolve()),
        "focus_domain": normalize_domain_name(focus_domain),
        "node_count": len(graph.nodes),
        "edge_count": len(graph.edges),
    }


def export_llm_tool_schemas(provider_format: str = "openai") -> list[dict[str, Any]]:
    """Exports SEGraph-Android tools in OpenAI/Ollama function-calling, Google Gemini, or MCP schema format."""
    raw_tools = mcp.list_tools_metadata()
    fmt = provider_format.lower().strip()
    if fmt == "mcp":
        return raw_tools
    if fmt == "gemini":
        return [
            {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            }
            for t in raw_tools
        ]
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            },
        }
        for t in raw_tools
    ]


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
