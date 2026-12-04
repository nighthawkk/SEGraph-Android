"""Command-line interface for SEGraph-Android."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .diff_engine import diff_oem_against_baseline, format_oem_diff_table
from .graph_engine import SEAttackGraph, format_path_cli_output
from .ioctl_analyzer import analyze_ioctl_surface, format_ioctl_audit_table
from .mcp_server import DEFAULT_SNAPSHOT_DIR, export_llm_tool_schemas, mcp
from .sample_generator import generate_all_samples
from .visualizer import export_github_pages_demo, export_interactive_html, export_oem_diff_html
from .web_server import run_workbench_server


def _resolve_default_snapshot(snap_or_dump: str | None, policy: str | None) -> str | Path | None:
    if snap_or_dump:
        return snap_or_dump
    if policy:
        return None
    if DEFAULT_SNAPSHOT_DIR.exists():
        return DEFAULT_SNAPSHOT_DIR
    return None


def cmd_path(args: argparse.Namespace) -> int:
    source = args.source
    target = args.target
    max_hops = args.max_hops
    apply_pruning = not args.no_prune

    if getattr(args, "query", None):
        qdata = json.loads(Path(args.query).read_text(encoding="utf-8"))
        source = source or qdata.get("source")
        target = target or qdata.get("target")
        max_hops = int(qdata.get("max_hops", max_hops))
        if "apply_runtime_pruning" in qdata and not args.no_prune:
            apply_pruning = bool(qdata["apply_runtime_pruning"])

    if not source or not target:
        raise ValueError("Both --source and --target (or --query) are required for 'segraph path'")

    snap_dir = _resolve_default_snapshot(args.dump or args.snapshot, args.policy)
    graph = SEAttackGraph.from_paths(
        policy_path=args.policy,
        contexts_path=args.contexts,
        snapshot_dir=snap_dir,
        apply_runtime_pruning=apply_pruning,
    )
    paths = graph.find_paths(
        source=source,
        target=target,
        max_hops=max_hops,
        k=args.k,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "source": source,
                    "target": target,
                    "paths": [p.to_dict() for p in paths],
                    "pruned_edges": [e.to_dict() for e in graph.pruned_edges],
                },
                indent=2,
            )
        )
    else:
        sys.stdout.write(format_path_cli_output(graph, paths, source=source, target=target))
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    baseline = args.baseline
    target = args.target
    from_domain = args.from_domain
    if getattr(args, "query", None):
        qdata = json.loads(Path(args.query).read_text(encoding="utf-8"))
        baseline = baseline or qdata.get("baseline")
        target = target or qdata.get("target")
        from_domain = qdata.get("from_domain", from_domain)

    if not baseline or not target:
        raise ValueError("Both --baseline and --target (or --query) are required for 'segraph diff'")

    findings, _ = diff_oem_against_baseline(
        baseline_path=baseline,
        target_dump_path=target,
        from_domain=from_domain,
        include_ioctl_devices=args.include_ioctl,
    )
    report_out = args.report_out
    if report_out:
        export_oem_diff_html(findings, output_path=report_out, from_domain=from_domain)

    if args.json:
        print(
            json.dumps(
                {
                    "baseline": baseline,
                    "target": target,
                    "from_domain": from_domain,
                    "findings": [f.to_dict() for f in findings],
                    "report_out": report_out,
                },
                indent=2,
            )
        )
    else:
        sys.stdout.write(format_oem_diff_table(findings, report_path=report_out))
    return 0


def cmd_query(args: argparse.Namespace) -> int:
    qpath = Path(args.file)
    qdata = json.loads(qpath.read_text(encoding="utf-8"))
    if "baseline" in qdata and "target" in qdata and "from_domain" in qdata:
        ns = argparse.Namespace(
            baseline=qdata["baseline"],
            target=qdata["target"],
            from_domain=qdata.get("from_domain", "untrusted_app"),
            report_out=args.report_out,
            include_ioctl=False,
            json=args.json,
            query=None,
        )
        return cmd_diff(ns)

    ns = argparse.Namespace(
        policy=None,
        contexts=None,
        dump=None,
        snapshot=args.snapshot,
        source=qdata["source"],
        target=qdata["target"],
        max_hops=int(qdata.get("max_hops", 3)),
        k=3,
        no_prune=not bool(qdata.get("apply_runtime_pruning", True)),
        json=args.json,
        query=None,
    )
    return cmd_path(ns)


def cmd_explore(args: argparse.Namespace) -> int:
    snap_dir = _resolve_default_snapshot(args.snapshot, args.policy)
    graph = SEAttackGraph.from_paths(
        policy_path=args.policy,
        contexts_path=args.contexts,
        snapshot_dir=snap_dir,
        apply_runtime_pruning=True,
    )
    out_file = export_interactive_html(
        graph=graph,
        output_path=args.output,
        focus_domain=args.focus,
        max_hops=args.max_hops,
    )
    print(f"[+] Exported standalone interactive Cytoscape.js graph to: {out_file}")
    return 0


def cmd_ioctl_audit(args: argparse.Namespace) -> int:
    snap_dir = _resolve_default_snapshot(args.snapshot, args.policy)
    graph = SEAttackGraph.from_paths(
        policy_path=args.policy,
        snapshot_dir=snap_dir,
        apply_runtime_pruning=True,
    )
    dom = None if args.domain in ("*", "all", "") else args.domain
    findings = analyze_ioctl_surface(graph, domain=dom)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(format_ioctl_audit_table(findings))
    return 0


def cmd_blast_radius(args: argparse.Namespace) -> int:
    snap_dir = _resolve_default_snapshot(args.snapshot, args.policy)
    graph = SEAttackGraph.from_paths(
        policy_path=args.policy,
        snapshot_dir=snap_dir,
        apply_runtime_pruning=True,
    )
    res = graph.compute_blast_radius(source_domain=args.domain, max_hops=args.max_hops)
    print(json.dumps(res, indent=2))
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    return run_workbench_server(
        host=args.host,
        port=args.port,
        snapshot_path=args.dump or args.snapshot,
        baseline_path=args.baseline,
        open_browser=not args.no_browser,
    )


def cmd_export_demo(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    out_file = export_github_pages_demo(repo_root=repo_root, output_path=args.output)
    print(f"[+] Exported interactive GitHub Pages Web UI to: {out_file}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="segraph",
        description="SEGraph-Android: BloodHound for Android Internals, SELinux Policies, and Sandbox Escapes.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. segraph path
    p_path = sub.add_parser("path", help="Find shortest viable privilege escalation paths between SELinux domains")
    p_path.add_argument("--policy", default=None, help="Path to binary sepolicy or policy.cil")
    p_path.add_argument("--contexts", default=None, help="Path to *_service_contexts file or directory")
    p_path.add_argument("--dump", default=None, help="Path to live device dump directory")
    p_path.add_argument("--snapshot", default=None, help="Path to pre-extracted snapshot directory")
    p_path.add_argument("--query", default=None, help="Path to preset query JSON file (e.g. queries/audioserver_pivot.json)")
    p_path.add_argument("--source", default=None, help="Source SELinux domain (e.g., audioserver, untrusted_app)")
    p_path.add_argument("--target", default=None, help="Target SELinux domain (e.g., system_server, init)")
    p_path.add_argument("--max-hops", type=int, default=3, help="Maximum IPC/transition hops (default: 3)")
    p_path.add_argument("--k", type=int, default=3, help="Maximum number of ranked paths to return (default: 3)")
    p_path.add_argument("--no-prune", action="store_true", help="Disable DAC/mountinfo/seccomp runtime pruning")
    p_path.add_argument("--json", action="store_true", help="Emit JSON output")

    # 2. segraph diff
    p_diff = sub.add_parser("diff", help="Compare OEM firmware against AOSP baseline to find over-privileged additions")
    p_diff.add_argument("--baseline", default=None, help="Path to AOSP baseline JSON profile or snapshot directory")
    p_diff.add_argument("--target", default=None, help="Path to target OEM firmware dump directory")
    p_diff.add_argument("--query", default=None, help="Path to preset diff query JSON file")
    p_diff.add_argument("--from", dest="from_domain", default="untrusted_app", help="Source domain (default: untrusted_app)")
    p_diff.add_argument(
        "--report-out",
        default="./reports/oem_diff_report.html",
        help="Path to write interactive HTML diff report (default: ./reports/oem_diff_report.html)",
    )
    p_diff.add_argument("--include-ioctl", action="store_true", help="Include raw chr_file ioctl device edges in table")
    p_diff.add_argument("--json", action="store_true", help="Emit JSON output")

    # 3. segraph query
    p_query = sub.add_parser("query", help="Execute a saved JSON query file from queries/*.json")
    p_query.add_argument("file", help="Path to preset JSON query file")
    p_query.add_argument("--snapshot", default=None, help="Optional snapshot directory override")
    p_query.add_argument("--report-out", default="./reports/oem_diff_report.html", help="HTML report output path for diff queries")
    p_query.add_argument("--json", action="store_true", help="Emit JSON output")

    # 4. segraph explore
    p_exp = sub.add_parser("explore", help="Export a standalone interactive HTML/Cytoscape.js attack-path graph")
    p_exp.add_argument("--snapshot", default=None, help="Path to snapshot or dump directory")
    p_exp.add_argument("--policy", default=None, help="Path to binary sepolicy or policy.cil")
    p_exp.add_argument("--contexts", default=None, help="Path to *_service_contexts")
    p_exp.add_argument("--focus", default="audioserver", help="Focus SELinux domain (default: audioserver)")
    p_exp.add_argument("--max-hops", type=int, default=2, help="Neighborhood radius in hops (default: 2)")
    p_exp.add_argument("--output", required=True, help="Output HTML file path")

    # 5. segraph ioctl-audit
    p_ioctl = sub.add_parser("ioctl-audit", help="Audit allowxperm ioctl allowlists on reachable /dev/* character devices")
    p_ioctl.add_argument("--snapshot", default=None, help="Path to snapshot or dump directory")
    p_ioctl.add_argument("--policy", default=None, help="Path to binary sepolicy or policy.cil")
    p_ioctl.add_argument("--domain", default="*", help="Filter by source domain (default: * for all)")
    p_ioctl.add_argument("--json", action="store_true", help="Emit JSON output")

    # 6. segraph blast-radius
    p_blast = sub.add_parser("blast-radius", help="Compute N-hop blast radius from a compromised SELinux domain")
    p_blast.add_argument("--snapshot", default=None, help="Path to snapshot or dump directory")
    p_blast.add_argument("--policy", default=None, help="Path to binary sepolicy or policy.cil")
    p_blast.add_argument("--domain", default="audioserver", help="Source SELinux domain")
    p_blast.add_argument("--max-hops", type=int, default=2, help="Maximum hops (default: 2)")

    # 7. segraph llm-tools
    p_llm = sub.add_parser(
        "llm-tools",
        help="Export tool schemas for any LLM SDK (OpenAI, Gemini, Ollama/vLLM, or MCP)",
    )
    p_llm.add_argument(
        "--format",
        choices=("openai", "gemini", "mcp"),
        default="openai",
        help="Target LLM tool schema format (default: openai)",
    )

    # 8. segraph ui & export-demo
    p_ui = sub.add_parser("ui", help="Launch the interactive Pitch-Carbon + Signal-Crimson Web UI workbench")
    p_ui.add_argument("--snapshot", default=None, help="Optional snapshot directory or policy file to load")
    p_ui.add_argument("--dump", default=None, help="Optional live device dump directory to load")
    p_ui.add_argument("--baseline", default=None, help="Optional AOSP baseline JSON profile for OEM diffing")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    p_ui.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")

    p_demo = sub.add_parser("export-demo", help="Build a standalone multi-snapshot HTML demo (e.g., docs/index.html for GitHub Pages)")
    p_demo.add_argument("--output", default="docs/index.html", help="Output HTML file path (default: docs/index.html)")

    # 9. segraph generate-samples & mcp
    sub.add_parser("generate-samples", help="Generate reference AOSP 15/16 snapshots, OEM dumps, and baseline profiles")
    sub.add_parser("mcp", help="Start the SEGraph-Android FastMCP stdio server")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "path":
        return cmd_path(args)
    if args.command == "diff":
        return cmd_diff(args)
    if args.command == "query":
        return cmd_query(args)
    if args.command == "explore":
        return cmd_explore(args)
    if args.command == "ioctl-audit":
        return cmd_ioctl_audit(args)
    if args.command == "blast-radius":
        return cmd_blast_radius(args)
    if args.command == "llm-tools":
        print(json.dumps(export_llm_tool_schemas(args.format), indent=2))
        return 0
    if args.command == "ui":
        return cmd_ui(args)
    if args.command == "export-demo":
        return cmd_export_demo(args)
    if args.command == "generate-samples":
        paths = generate_all_samples()
        print(json.dumps(paths, indent=2))
        return 0
    if args.command == "mcp":
        mcp.run()
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
