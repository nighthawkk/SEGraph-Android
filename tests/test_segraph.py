"""Comprehensive unit and integration test suite for SEGraph-Android."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from segraph.binder_mapper import load_service_contexts, parse_service_contexts_text
from segraph.cli import main as cli_main
from segraph.diff_engine import diff_oem_against_baseline, format_oem_diff_table
from segraph.graph_engine import SEAttackGraph, format_path_cli_output
from segraph.ioctl_analyzer import analyze_ioctl_surface, format_ioctl_audit_table
from segraph.mcp_server import (
    analyze_ioctl_attack_surface,
    compute_blast_radius,
    diff_oem_against_aosp,
    export_attack_graph_html,
    export_llm_tool_schemas,
    find_escape_paths,
    inspect_domain_constraints,
    mcp,
)
from segraph.models import decode_ioctl_subsystem
from segraph.policy_parser import (
    SELINUX_MAGIC,
    build_binary_sepolicy,
    load_sepolicy,
    parse_text_policy,
    parse_xperm_tokens,
)
from segraph.runtime_pruner import (
    RuntimePruner,
    check_dac_write_access,
    check_mount_namespace_visibility,
    parse_proc_mountinfo_text,
)
from segraph.sample_generator import generate_all_samples
from segraph.visualizer import export_github_pages_demo, export_interactive_html
from segraph.web_server import create_workbench_server


class TestSEGraphAndroid(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sample_paths = generate_all_samples(REPO_ROOT)
        cls.aosp15_dir = Path(cls.sample_paths["aosp_android15_dir"])
        cls.pixel9_dir = Path(cls.sample_paths["pixel9_android16_dir"])
        cls.oem_dir = Path(cls.sample_paths["oem_flagship_v2_dir"])
        cls.baseline_profile = Path(cls.sample_paths["aosp_android15_profile"])

    def test_binary_and_text_policy_parser(self) -> None:
        raw_sepolicy = (self.pixel9_dir / "sepolicy").read_bytes()
        (magic,) = struct.unpack_from("<I", raw_sepolicy, 0)
        self.assertEqual(magic, SELINUX_MAGIC)

        policy = load_sepolicy(self.pixel9_dir / "sepolicy")
        self.assertIn("audioserver", policy.domains)
        self.assertIn("hal_audio_default", policy.domains)
        self.assertIn("system_server", policy.domains)
        self.assertTrue(len(policy.allow_rules) > 10)
        self.assertTrue(len(policy.allowxperm_rules) >= 2)
        self.assertTrue(len(policy.transitions) >= 1)

        # Also test CIL + M4 macro parsing + negative set subtraction + multi-line statements
        cil_snippet = """
        type custom_app, domain, appdomain;
        type isolated_custom, domain, appdomain;
        binder_call(custom_app, custom_hal)
        hal_server_domain(custom_hal, hal_custom)
        hal_client_domain(custom_app, hal_custom)
        add_service(custom_hal, custom_svc)
        unix_socket_connect(custom_app, custom_sock, custom_hal)
        (typeattributeset domain (custom_app custom_hal isolated_custom))
        allow { appdomain -isolated_custom } custom_dev:chr_file {
            read write ioctl
        };
        (allow custom_app custom_dev (chr_file (read write ioctl)))
        (allowxperm custom_app custom_dev (ioctl chr_file ((range 0x4100 0x41ff))))
        (typetransition init custom_exec process custom_hal)
        """
        parsed_cil = parse_text_policy(cil_snippet)
        self.assertIn("custom_app", parsed_cil.domains)
        self.assertIn("custom_hal", parsed_cil.domains)
        # Verify negative set subtraction excluded isolated_custom from chr_file rule
        chr_sources = {r.source for r in parsed_cil.allow_rules if r.tclass == "chr_file" and r.target == "custom_dev"}
        self.assertIn("custom_app", chr_sources)
        self.assertNotIn("isolated_custom", chr_sources)
        self.assertEqual(len(parsed_cil.allowxperm_rules), 1)
        self.assertEqual(parsed_cil.allowxperm_rules[0].total_commands, 256)
        self.assertIn("ALSA Audio", decode_ioctl_subsystem(0x4100))

        ranges = parse_xperm_tokens("{ 0x6200-0x620f 0x7701 }")
        self.assertEqual(ranges, ((0x6200, 0x620F), (0x7701, 0x7701)))

        rebuilt_bytes = build_binary_sepolicy(parsed_cil, policy_version=33)
        self.assertEqual(struct.unpack_from("<I", rebuilt_bytes, 0)[0], SELINUX_MAGIC)

    def test_binder_service_contexts_mapper(self) -> None:
        policy = load_sepolicy(self.pixel9_dir)
        services = load_service_contexts(self.pixel9_dir, policy=policy)
        by_name = {s.service_name: s for s in services}

        self.assertIn("media.audio_flinger", by_name)
        self.assertEqual(by_name["media.audio_flinger"].owner_domain, "audioserver")
        self.assertIn("android.hardware.audio.core.IConfig/default", by_name)
        self.assertEqual(
            by_name["android.hardware.audio.core.IConfig/default"].owner_domain,
            "hal_audio_default",
        )
        self.assertIn("permission_checker", by_name)
        self.assertEqual(by_name["permission_checker"].owner_domain, "system_server")

        # Verify HwBinder bus detection
        hw_svcs = parse_service_contexts_text(
            "android.hardware.audio@7.1::IDevicesFactory u:object_r:hal_audio_hwservice:s0\n",
            filename_hint="hwservice_contexts",
        )
        self.assertEqual(len(hw_svcs), 1)
        self.assertEqual(hw_svcs[0].bus_type, "hwbinder")
        self.assertEqual(hw_svcs[0].owner_domain, "hal_audio_default")

    def test_runtime_pruner_dac_mountinfo_seccomp(self) -> None:
        graph = SEAttackGraph.from_paths(snapshot_dir=self.pixel9_dir, apply_runtime_pruning=True)
        pruned_reasons = {e.pruned_by for e in graph.pruned_edges}

        # Verify all 3 runtime pruning layers triggered on the theoretical SELinux edges
        self.assertIn("DAC_UID_MISMATCH", pruned_reasons)
        self.assertIn("MOUNT_NAMESPACE_ISOLATION", pruned_reasons)
        self.assertIn("SECCOMP_SYSCALL_BLOCKED", pruned_reasons)

        # Verify mountinfo parser directly
        sample_mountinfo = (
            "36 25 0:31 / / rx,nosuid - ext4 /dev/block/dm-0 ro,seclabel\n"
            "42 36 0:38 / /dev/socket rw,nosuid - tmpfs tmpfs rw,seclabel\n"
        )
        mounts = parse_proc_mountinfo_text(sample_mountinfo)
        self.assertEqual(len(mounts), 2)
        self.assertFalse(mounts[0].is_writable)
        self.assertTrue(mounts[1].is_writable)

        pruner = RuntimePruner.from_snapshot_dir(self.pixel9_dir)
        app_proc = pruner.get_process_constraint("untrusted_app")
        ok_mnt, _ = check_mount_namespace_visibility(app_proc, "/mnt/vendor/persist/audio_cal.bin")
        self.assertFalse(ok_mnt)

        audio_proc = pruner.get_process_constraint("audioserver")
        root_blk = pruner.device_nodes["root_block_device"]
        ok_dac, _ = check_dac_write_access(audio_proc, root_blk)
        self.assertFalse(ok_dac)

    def test_native_probe_and_live_collector(self) -> None:
        probe_src = REPO_ROOT / "collector" / "native_probe.cpp"
        self.assertTrue(probe_src.exists())

        # native_probe inspects Linux/Android /proc/<pid> and is only compiled/run on Linux hosts
        # (macOS has no /proc and binary-authorization tools like Santa block unsigned temp binaries).
        if (
            sys.platform.startswith("linux")
            and shutil.which("gcc")
            and os.environ.get("SEGRAPH_SKIP_NATIVE_PROBE") != "1"
        ):
            with tempfile.TemporaryDirectory() as tmpdir:
                bin_path = Path(tmpdir) / "native_probe"
                proc = subprocess.run(
                    ["gcc", "-O2", "-Wall", "-Wextra", "-x", "c", str(probe_src), "-o", str(bin_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)

                self_test = subprocess.run(
                    [str(bin_path), "--self-test"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                data = json.loads(self_test.stdout)
                self.assertEqual(data["status"], "ok")
                self.assertTrue(data["seccomp_supported"])

                live_proc = subprocess.run(
                    [str(bin_path), "--proc-root", "/proc", "--max-pids", "2"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                proc_json = json.loads(live_proc.stdout)
                self.assertIn("processes", proc_json)
                self.assertGreaterEqual(len(proc_json["processes"]), 1)
                self.assertIn("mounts", proc_json["processes"][0])

        with tempfile.TemporaryDirectory() as tmpdir:
            dump_dir = Path(tmpdir) / "device_dump"
            script = REPO_ROOT / "collector" / "collect_live.sh"
            res = subprocess.run(
                ["bash", str(script), "--output", str(dump_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("sepolicy", res.stdout)
            self.assertTrue((dump_dir / "sepolicy").exists())
            self.assertTrue((dump_dir / "all_service_contexts").exists())

    def test_audioserver_to_system_server_paths_and_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "path",
                    "--policy",
                    str(self.pixel9_dir / "sepolicy"),
                    "--contexts",
                    str(self.pixel9_dir / "all_service_contexts"),
                    "--source",
                    "audioserver",
                    "--target",
                    "system_server",
                    "--max-hops",
                    "3",
                ]
            )
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("[*] Loaded ", out)
        self.assertIn("SELinux domains,", out)
        self.assertIn("Binder/AIDL services, and", out)
        self.assertIn("policy rules.", out)
        self.assertIn("[+] Found 3 viable pivot paths from [u:r:audioserver:s0] to [u:r:system_server:s0]:", out)
        self.assertIn("Path #1 (Score: 92/100 - High Viability | Shared Memory + HAL Pivot)", out)
        self.assertIn("1. [untrusted_app] ──(FIND + BINDER_CALL: media.audio_flinger)──► [audioserver]", out)
        self.assertIn(
            "2. [audioserver]   ──(BINDER_CALL + FD_USE: android.hardware.audio.core.IConfig/default)──► [hal_audio_default]",
            out,
        )
        self.assertIn(
            "3. [hal_audio_default] ──(RW_CHR_FILE: /dev/vndbinder + CALLBACK_TRANSFER)──► [system_server]",
            out,
        )
        self.assertIn("Path #2 (Score: 84/100 - Direct Callback Surface)", out)
        self.assertIn(
            "└── Exposed Native/Java Services: IAudioFlingerClient callbacks, SensorPrivacyService, MediaMetricsManager",
            out,
        )

        # Verify preset query CLI subcommand and to_networkx export
        graph = SEAttackGraph.from_paths(snapshot_dir=self.pixel9_dir)
        nx_obj = graph.to_networkx()
        self.assertIsNotNone(nx_obj)

        q_buf = io.StringIO()
        with redirect_stdout(q_buf):
            q_rc = cli_main(["query", str(REPO_ROOT / "queries" / "audioserver_pivot.json")])
        self.assertEqual(q_rc, 0)
        self.assertIn("Path #1 (Score: 92/100", q_buf.getvalue())

    def test_oem_diff_and_ioctl_analyzer(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            report_html = Path(tmpdir) / "oem_diff_report.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "diff",
                        "--baseline",
                        str(self.baseline_profile),
                        "--target",
                        str(self.oem_dir),
                        "--from",
                        "untrusted_app",
                        "--report-out",
                        str(report_html),
                    ]
                )
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("vendor_diag_service (C++ Native)", out)
            self.assertIn("vendor.oem.diag.IDiagManager/default", out)
            self.assertIn("CRITICAL", out)
            self.assertIn("hal_perf_oem_default", out)
            self.assertIn("CAN_BINDER_CALL + FD_USE", out)
            self.assertIn("vendor.oem.perf.IPerfBooster", out)
            self.assertIn("oem_logd_socket", out)
            self.assertIn("/dev/socket/oem_netlog", out)
            self.assertTrue(report_html.exists())
            self.assertIn("vendor.oem.diag.IDiagManager/default", report_html.read_text(encoding="utf-8"))

        # Test allowxperm ioctl analyzer on OEM dump for untrusted_app
        oem_graph = SEAttackGraph.from_paths(snapshot_dir=self.oem_dir)
        ioctl_findings = analyze_ioctl_surface(oem_graph, domain="untrusted_app")
        by_dev = {f.device_type: f for f in ioctl_findings}
        self.assertIn("oem_diag_device", by_dev)
        self.assertFalse(by_dev["oem_diag_device"].has_xperm_restriction)
        self.assertEqual(by_dev["oem_diag_device"].command_count, 65536)
        self.assertEqual(by_dev["oem_diag_device"].risk, "CRITICAL")

        self.assertIn("oem_perf_device", by_dev)
        self.assertTrue(by_dev["oem_perf_device"].has_xperm_restriction)
        self.assertEqual(by_dev["oem_perf_device"].command_count, 512)
        self.assertEqual(by_dev["oem_perf_device"].risk, "HIGH")

        self.assertIn("ashmem_device", by_dev)
        self.assertEqual(by_dev["ashmem_device"].risk, "LOW")

        all_ioctl = analyze_ioctl_surface(oem_graph)
        all_by_dev = {f.device_type: f for f in all_ioctl}
        self.assertIn("audio_device", all_by_dev)
        self.assertEqual(all_by_dev["audio_device"].risk, "LOW")

        table_str = format_ioctl_audit_table(ioctl_findings)
        self.assertIn("/dev/oem_diag", table_str)
        self.assertIn("unrestricted (all 0x0000-0xffff)", table_str)
        self.assertIn("/dev/oem_perf_ioctl", table_str)

    def test_interactive_html_exporter(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            html_out = Path(tmpdir) / "audioserver_graph.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "explore",
                        "--snapshot",
                        str(self.aosp15_dir),
                        "--focus",
                        "audioserver",
                        "--output",
                        str(html_out),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(html_out.exists())
            content = html_out.read_text(encoding="utf-8")
            self.assertIn("CYTOSCAPE_ELEMENTS", content)
            self.assertIn("audioserver", content)
            self.assertIn("hal_audio_default", content)
            self.assertIn("system_server", content)

    def test_mcp_server_jsonrpc_and_llm_schemas(self) -> None:
        # 1. Test tool schema exports (OpenAI, Gemini, MCP)
        openai_schemas = export_llm_tool_schemas("openai")
        gemini_schemas = export_llm_tool_schemas("gemini")
        mcp_schemas = export_llm_tool_schemas("mcp")
        self.assertGreaterEqual(len(openai_schemas), 6)
        self.assertEqual(openai_schemas[0]["type"], "function")
        self.assertIn("parameters", gemini_schemas[0])
        self.assertIn("inputSchema", mcp_schemas[0])

        # 2. Test JSON-RPC 2.0 protocol handling
        init_resp = mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertIsNotNone(init_resp)
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "SEGraph-Android")

        list_resp = mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertIsNotNone(list_resp)
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertIn("find_escape_paths", tool_names)
        self.assertIn("compute_blast_radius", tool_names)
        self.assertIn("diff_oem_against_aosp", tool_names)
        self.assertIn("analyze_ioctl_attack_surface", tool_names)
        self.assertIn("inspect_domain_constraints", tool_names)
        self.assertIn("export_attack_graph_html", tool_names)

        # 3. Call each MCP tool directly
        escape_res = find_escape_paths("audioserver", "system_server", str(self.pixel9_dir))
        self.assertEqual(escape_res["path_count"], 3)
        self.assertEqual(escape_res["paths"][0]["score"], 92)

        blast_res = compute_blast_radius("audioserver", str(self.pixel9_dir), max_hops=2)
        self.assertIn("hal_audio_default", blast_res["reachable_domains"])
        self.assertIn("system_server", blast_res["reachable_domains"])

        diff_res = diff_oem_against_aosp(str(self.oem_dir), str(self.baseline_profile), "untrusted_app")
        self.assertEqual(diff_res["finding_count"], 3)

        ioctl_res = analyze_ioctl_attack_surface("untrusted_app", str(self.oem_dir))
        self.assertGreaterEqual(ioctl_res["finding_count"], 1)

        dom_res = inspect_domain_constraints("audioserver", str(self.pixel9_dir))
        self.assertEqual(dom_res["runtime_constraints"]["uid"], 1041)
        self.assertGreaterEqual(len(dom_res["pruned_outgoing_edges"]), 1)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_html = Path(tmpdir) / "mcp_graph.html"
            exp_res = export_attack_graph_html(str(self.aosp15_dir), "audioserver", str(out_html))
            self.assertTrue(Path(exp_res["output_path"]).exists())

    def test_web_ui_server_and_github_pages_demo(self) -> None:
        import threading
        import urllib.request

        server = create_workbench_server(host="127.0.0.1", port=0, repo_root=REPO_ROOT)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            with urllib.request.urlopen(f"{base}/api/health", timeout=5) as r:
                health = json.loads(r.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertGreaterEqual(health["snapshots"], 3)

            with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                page = r.read().decode("utf-8")
                self.assertIn("SEGRAPH_BUNDLE", page)
                self.assertIn("CYTOSCAPE_ELEMENTS", page)
                self.assertIn('id="mode-pill">LIVE<', page)

            with urllib.request.urlopen(
                f"{base}/api/analyze?snapshot=oem_flagship_v2&source=untrusted_app&target=system_server&max_hops=3&prune=1",
                timeout=5,
            ) as r:
                pruned_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(pruned_data["id"], "oem_flagship_v2")
                self.assertEqual(len(pruned_data["oem_diff_findings"]), 3)
                self.assertGreaterEqual(len(pruned_data["ioctl_findings"]), 1)
                self.assertGreaterEqual(len(pruned_data["pruned_edges"]), 1)

            with urllib.request.urlopen(
                f"{base}/api/analyze?snapshot=oem_flagship_v2&source=untrusted_app&target=system_server&max_hops=3&prune=0",
                timeout=5,
            ) as r:
                unpruned_data = json.loads(r.read().decode("utf-8"))
                self.assertGreater(len(unpruned_data["edges"]), len(pruned_data["edges"]))

            # Test custom policy upload via POST /api/upload
            upload_payload = json.dumps(
                {
                    "name": "custom_test.te",
                    "policy_text": (
                        "type untrusted_app, domain;\n"
                        "type vendor_test_hal, domain;\n"
                        "type system_server, domain;\n"
                        "allow untrusted_app vendor_test_hal:binder { call transfer };\n"
                        "allow vendor_test_hal system_server:binder { call transfer };\n"
                    ),
                    "contexts_text": "",
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/api/upload",
                data=upload_payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                up = json.loads(r.read().decode("utf-8"))
                self.assertIn("vendor_test_hal", up["domains"])
                self.assertGreaterEqual(len(up["paths"]), 1)

            # Test binary sepolicy upload via policy_b64
            import base64
            bin_b64 = base64.b64encode((REPO_ROOT / "samples" / "aosp_android15" / "sepolicy").read_bytes()).decode("ascii")
            bin_req = urllib.request.Request(
                f"{base}/api/upload",
                data=json.dumps({"name": "aosp_bin.sepolicy", "policy_b64": bin_b64}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(bin_req, timeout=5) as r:
                bin_up = json.loads(r.read().decode("utf-8"))
                self.assertIn("audioserver", bin_up["domains"])
                self.assertIn("system_server", bin_up["domains"])
        finally:
            server.shutdown()
            server.server_close()

        with tempfile.TemporaryDirectory() as tmpdir:
            demo_html = export_github_pages_demo(REPO_ROOT, output_path=Path(tmpdir) / "index.html")
            self.assertTrue(demo_html.exists())
            content = demo_html.read_text(encoding="utf-8")
            self.assertIn("oem_flagship_v2", content)
            self.assertIn("aosp_android15", content)
            self.assertIn("pixel9_android16", content)
            self.assertIn('"zygote"', content)
            self.assertIn('"webview_zygote"', content)
            self.assertIn('"isolated_app"', content)
            self.assertIn('"shell"', content)
            self.assertIn('"netd"', content)
            self.assertIn('"vold"', content)
            self.assertIn('"installd"', content)
            self.assertIn('id="btn-usage"', content)
            self.assertIn('id="usage-modal"', content)
            self.assertIn('id="mode-pill">DEMO<', content)

        # Verify core AOSP domains (zygote, shell, priv_app, vold, netd, etc.) & untrusted_app -> zygote path
        aosp_graph = SEAttackGraph.from_paths(snapshot_dir=self.aosp15_dir)
        for dom in ("zygote", "webview_zygote", "app_zygote", "isolated_app", "priv_app", "shell", "init", "netd", "vold", "installd", "keystore"):
            self.assertIn(dom, aosp_graph.nodes)
        zygote_paths = aosp_graph.find_paths("untrusted_app", "zygote", max_hops=4)
        self.assertGreaterEqual(len(zygote_paths), 1)
        self.assertEqual(zygote_paths[0].hops[-1].target, "zygote")


if __name__ == "__main__":
    unittest.main()
