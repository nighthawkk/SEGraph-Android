"""Zero-dependency local HTTP workbench server (`segraph ui`) for SEGraph-Android."""

from __future__ import annotations

import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
from typing import Any
from urllib.parse import parse_qs, urlparse
import webbrowser

from .binder_mapper import parse_service_contexts_text
from .diff_engine import diff_oem_against_baseline
from .graph_engine import SEAttackGraph
from .policy_parser import load_sepolicy, parse_text_policy
from .runtime_pruner import RuntimePruner
from .visualizer import build_workbench_snapshot_payload, render_workbench_html

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap


class SEGraphWorkbenchState:
    """In-memory snapshot registry and live analyzer backing `segraph ui`."""

    def __init__(
        self,
        repo_root: str | Path | None = None,
        extra_snapshot: str | Path | None = None,
        baseline_path: str | Path | None = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[2]
        self.baseline_path = Path(baseline_path) if baseline_path else (self.repo_root / "profiles" / "aosp_android15.json")
        if not self.baseline_path.exists():
            self.baseline_path = None

        # Maps snapshot_id -> {"label", "path", "default_source", "default_target", "baseline"}
        self.registry: dict[str, dict[str, Any]] = {}
        # Maps uploaded custom snapshot_id -> prebuilt SEAttackGraph + metadata
        self.uploaded_graphs: dict[str, dict[str, Any]] = {}
        self._discover_snapshots(extra_snapshot)

    def _discover_snapshots(self, extra_snapshot: str | Path | None) -> None:
        if extra_snapshot is not None:
            p = Path(extra_snapshot).resolve()
            if p.exists():
                sid = p.stem if p.is_file() else p.name
                self.registry[sid] = {
                    "id": sid,
                    "label": f"{sid} (CLI Target)",
                    "path": p,
                    "default_source": "untrusted_app",
                    "default_target": "system_server",
                    "baseline": self.baseline_path,
                }

        defaults = [
            ("oem_flagship_v2", "OEM Flagship v2 (Vendor Custom)", self.repo_root / "dumps" / "oem_flagship_v2", "untrusted_app", "system_server", self.baseline_path),
            ("aosp_android15", "AOSP Android 15 (Baseline)", self.repo_root / "samples" / "aosp_android15", "audioserver", "system_server", None),
            ("pixel9_android16", "Pixel 9 Android 16", self.repo_root / "samples" / "pixel9_android16", "audioserver", "system_server", None),
        ]
        for sid, label, path, def_src, def_tgt, bpath in defaults:
            if sid not in self.registry and path.exists():
                self.registry[sid] = {
                    "id": sid,
                    "label": label,
                    "path": path,
                    "default_source": def_src,
                    "default_target": def_tgt,
                    "baseline": bpath,
                }

    def list_snapshots(self) -> list[dict[str, str]]:
        items = [{"id": k, "label": v["label"]} for k, v in self.registry.items()]
        for k, v in self.uploaded_graphs.items():
            items.append({"id": k, "label": v["label"]})
        return items

    def analyze(
        self,
        snapshot_id: str | None = None,
        source: str | None = None,
        target: str | None = None,
        max_hops: int = 3,
        apply_pruning: bool = True,
    ) -> dict[str, Any]:
        sid = snapshot_id or next(iter(self.registry.keys()), None) or next(iter(self.uploaded_graphs.keys()), None)
        if not sid:
            raise FileNotFoundError("No snapshots available. Pass --snapshot or load a policy in the UI.")

        if sid in self.uploaded_graphs:
            entry = self.uploaded_graphs[sid]
            graph = SEAttackGraph(
                policy=entry["policy"],
                services=entry["services"],
                pruner=entry["pruner"],
                apply_runtime_pruning=apply_pruning,
            )
            return build_workbench_snapshot_payload(
                graph=graph,
                snapshot_id=sid,
                label=entry["label"],
                source_path=entry["name"],
                default_source=source or entry["default_source"],
                default_target=target or entry["default_target"],
                max_hops=max_hops,
            )

        if sid not in self.registry:
            raise KeyError(f"Unknown snapshot id: {sid}")

        meta = self.registry[sid]
        path: Path = meta["path"]
        graph = SEAttackGraph.from_paths(
            snapshot_dir=path if path.is_dir() else None,
            policy_path=path if path.is_file() else None,
            apply_runtime_pruning=apply_pruning,
        )
        bpath = meta.get("baseline")
        oem_findings = None
        if bpath and Path(bpath).exists() and path.exists():
            try:
                oem_findings, _ = diff_oem_against_baseline(
                    baseline_path=bpath,
                    target_dump_path=path,
                    from_domain="untrusted_app",
                    include_ioctl_devices=False,
                )
            except Exception:
                oem_findings = []

        src_rel = str(path)
        try:
            src_rel = str(path.relative_to(self.repo_root))
        except ValueError:
            pass

        return build_workbench_snapshot_payload(
            graph=graph,
            snapshot_id=sid,
            label=meta["label"],
            source_path=src_rel,
            default_source=source or meta["default_source"],
            default_target=target or meta["default_target"],
            max_hops=max_hops,
            oem_findings=oem_findings,
        )

    def register_uploaded_policy(
        self,
        name: str,
        policy_text: str = "",
        contexts_text: str = "",
        policy_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        if policy_bytes is not None:
            safe_name = Path(name).name or "uploaded_sepolicy"
            with tempfile.TemporaryDirectory(prefix="segraph_upload_") as td:
                pfile = Path(td) / safe_name
                pfile.write_bytes(policy_bytes)
                policy = load_sepolicy(pfile)
                policy.metadata["android_release"] = f"Uploaded: {safe_name}"
                policy.metadata["source_path"] = safe_name
        else:
            policy = parse_text_policy(policy_text, metadata={"android_release": f"Uploaded: {name}", "source_path": name})
        services = parse_service_contexts_text(contexts_text, policy=policy) if contexts_text.strip() else []
        pruner = RuntimePruner()
        graph = SEAttackGraph(policy=policy, services=services, pruner=pruner, apply_runtime_pruning=True)

        domains = sorted(policy.domains)
        def_src = "untrusted_app" if "untrusted_app" in domains else (domains[0] if domains else "untrusted_app")
        def_tgt = "system_server" if "system_server" in domains else (domains[-1] if domains else "system_server")

        sid = f"uploaded_{len(self.uploaded_graphs) + 1}"
        self.uploaded_graphs[sid] = {
            "id": sid,
            "name": name,
            "label": f"Uploaded: {name}",
            "policy": policy,
            "services": services,
            "pruner": pruner,
            "default_source": def_src,
            "default_target": def_tgt,
        }
        return build_workbench_snapshot_payload(
            graph=graph,
            snapshot_id=sid,
            label=f"Uploaded: {name}",
            source_path=name,
            default_source=def_src,
            default_target=def_tgt,
            max_hops=3,
        )

    def build_initial_html(self) -> str:
        snapshots = [self.analyze(sid) for sid in self.registry.keys()]
        return render_workbench_html(
            snapshots=snapshots,
            mode="live",
            active_snapshot_id=snapshots[0]["id"] if snapshots else None,
            page_title="SEGraph-Android — Live Attack-Path Workbench",
        )


def create_workbench_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    snapshot_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    repo_root: str | Path | None = None,
) -> ThreadingHTTPServer:
    """Creates a configured local `ThreadingHTTPServer` for `segraph ui`."""
    wb_state = SEGraphWorkbenchState(
        repo_root=repo_root,
        extra_snapshot=snapshot_path,
        baseline_path=baseline_path,
    )

    class SEGraphRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, body: str, status: int = HTTPStatus.OK) -> None:
            raw = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self._send_html(wb_state.build_initial_html())
                return
            if parsed.path == "/api/health":
                self._send_json({"status": "ok", "snapshots": len(wb_state.registry)})
                return
            if parsed.path == "/api/snapshots":
                self._send_json({"snapshots": wb_state.list_snapshots()})
                return
            if parsed.path == "/api/analyze":
                qs = parse_qs(parsed.query)
                sid = qs.get("snapshot", [None])[0]
                src = qs.get("source", [None])[0]
                tgt = qs.get("target", [None])[0]
                try:
                    max_hops = max(1, min(6, int(qs.get("max_hops", ["3"])[0])))
                except ValueError:
                    max_hops = 3
                prune = qs.get("prune", ["1"])[0] not in ("0", "false", "False")
                try:
                    result = wb_state.analyze(
                        snapshot_id=sid,
                        source=src,
                        target=tgt,
                        max_hops=max_hops,
                        apply_pruning=prune,
                    )
                    self._send_json(result)
                except (KeyError, FileNotFoundError, ValueError) as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return

            self._send_json({"error": f"Not found: {parsed.path}"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api/upload":
                self._send_json({"error": f"Not found: {parsed.path}"}, status=HTTPStatus.NOT_FOUND)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json({"error": "Invalid Content-Length"}, status=HTTPStatus.BAD_REQUEST)
                return
            if length <= 0 or length > MAX_UPLOAD_BYTES:
                self._send_json({"error": "Upload size must be between 1 byte and 10 MiB"}, status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return

            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                name = str(body.get("name") or "uploaded.te")[:128]
                policy_text = str(body.get("policy_text") or "")
                policy_b64 = str(body.get("policy_b64") or "")
                contexts_text = str(body.get("contexts_text") or "")
                policy_bytes: bytes | None = None
                if policy_b64:
                    policy_bytes = base64.b64decode(policy_b64, validate=True)
                    if not policy_bytes:
                        raise ValueError("Decoded policy_b64 is empty")
                elif not policy_text.strip():
                    raise ValueError("policy_text or policy_b64 is required")
                payload = wb_state.register_uploaded_policy(
                    name=name,
                    policy_text=policy_text,
                    contexts_text=contexts_text,
                    policy_bytes=policy_bytes,
                )
                self._send_json(payload)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)

    return ThreadingHTTPServer((host, port), SEGraphRequestHandler)


def run_workbench_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    snapshot_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    open_browser: bool = True,
) -> int:
    """Starts the interactive SEGraph-Android Web UI server until interrupted."""
    server = create_workbench_server(
        host=host,
        port=port,
        snapshot_path=snapshot_path,
        baseline_path=baseline_path,
    )
    bound_host, bound_port = server.server_address[:2]
    url = f"http://{bound_host}:{bound_port}"
    print(f"[+] SEGraph-Android Web UI running at {url}")
    print("[*] Press Ctrl+C to stop.")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down SEGraph-Android Web UI.")
    finally:
        server.server_close()
    return 0
