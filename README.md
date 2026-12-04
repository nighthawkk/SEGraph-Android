<div align="center">

# 🕸️ SEGraph-Android

**"BloodHound" for Android Internals, SELinux Policies, and Sandbox Escapes.**  
*Discover multi-hop privilege escalation paths across Android SELinux domains, Binder IPC services, shared memory handles, `allowxperm` ioctl allowlists, mount namespaces, seccomp-bpf filters, and DAC permissions.*

[![CI](https://github.com/nighthawkk/SEGraph-Android/actions/workflows/ci.yml/badge.svg)](https://github.com/nighthawkk/SEGraph-Android/actions/workflows/ci.yml)
[![Live Web UI](https://img.shields.io/badge/Web%20UI-Live%20Interactive%20Demo-FF2E4C?style=flat)](https://nighthawkk.github.io/SEGraph-Android/)
[![Android](https://img.shields.io/badge/Android-AOSP%2012--16%2B%20%7C%20OEM%20Firmware-3DDC84?logo=android&logoColor=white)](#)
[![Engine](https://img.shields.io/badge/Engine-libsepol%20%7C%20NetworkX%20%7C%20Zero--Dep%20Web%20UI-blue)](#)
[![MCP](https://img.shields.io/badge/MCP-FastMCP%20Compatible-blueviolet)](#)
[![Focus](https://img.shields.io/badge/Focus-Sandbox%20Escape%20%26%20Attack%20Surface-critical)](#)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)

[**Live Web UI Demo**](https://nighthawkk.github.io/SEGraph-Android/) • [**Interactive Workbench**](#-interactive-web-ui-segraph-ui) • [**Quickstart**](#-2-minute-quickstart) • [**Case Study: `audioserver`**](#-real-world-case-study-mapping-the-audioserver-blast-radius) • [**OEM Diffing**](#-oem-vs-aosp-over-privilege-diffing) • [**MCP & LLM Tools**](#-universal-llm--mcp-support-works-with-any-model)

</div>

<p align="center">
  <img src="./docs/assets/segraph_demo.gif" alt="SEGraph-Android Walkthrough: Pivot Paths, OEM Diff, allowxperm ioctl Audit, and Kill-Chain Topology" width="100%" />
</p>

---

## ⚡ Why SEGraph-Android?

In modern Android, a single vulnerability rarely grants full device compromise. Exploiting a bug inside a sandboxed app (`untrusted_app` / `isolated_app`) or a media/audio daemon (`audioserver` / `mediacodec`) requires chaining multiple hops across **SELinux domains, Binder/HwBinder services, UNIX sockets, shared memory (`ashmem`/`dmabuf`), `allowxperm` ioctl allowlists, and DAC capabilities**.

Today, platform security researchers and vulnerability hunters answer *"Where can I pivot from this process?"* by running dozens of manual `sesearch -A -s ...` commands and cross-referencing `service_contexts` by hand.

**`SEGraph-Android` brings BloodHound-style graph theory to Android internals:**
1. **Multi-Layer Correlation:** Combines binary `sepolicy` and CIL/TE rules with real `service_contexts`, `hwservice_contexts`, `vndservice_contexts`, `allowxperm` ioctl command ranges, seccomp-bpf filters, and live `/proc` DAC/namespace states—eliminating theoretical SELinux edges that are blocked by DAC, mount namespaces, or seccomp in practice.
2. **Shortest-Path Sandbox Escape Queries:** Instantly calculates the shortest viable pivot chains from any starting domain (e.g., `untrusted_app`, `webview_zygote`, `audioserver`) to high-value targets (`system_server`, `init`, `vendor_init`, or raw block/character devices).
3. **OEM Vendor Diffing & `allowxperm` Auditing:** Compares an OEM firmware's SELinux + Binder graph against baseline AOSP to automatically spotlight custom vendor HALs, services, and unrestricted `/dev/*` ioctl surfaces dangerously exposed to untrusted apps.

---

## 🖥️ Interactive Web UI (`segraph ui`)

`SEGraph-Android` now ships with a **zero-dependency interactive BloodHound-style Web Workbench** (`segraph ui`) and a **live browser demo** hosted on GitHub Pages at **[nighthawkk.github.io/SEGraph-Android](https://nighthawkk.github.io/SEGraph-Android/)**.

```bash
# Launch the local interactive Web UI (auto-loads built-in snapshots + OEM diff)
segraph ui

# Or inspect your own ADB firmware dump against an AOSP baseline
segraph ui --dump ./my_device_dump --baseline profiles/aosp_android15.json --port 8765

# Export a self-contained multi-snapshot static HTML workbench (for sharing or GitHub Pages)
segraph export-demo --output docs/index.html
```

**Workbench capabilities:**
- **Live Pivot Querying:** Switch snapshots (`oem_flagship_v2`, `aosp_android15`, `pixel9_android16`, or uploaded policies), choose any `FROM → TO` SELinux domain pair, adjust hop depth, or double-click any node on the canvas to pivot.
- **Runtime Pruning Toggle (`PRUNE: ON/OFF`):** Compare raw SELinux reachability vs. runtime-pruned edges after DAC UID/GID, `/proc/<pid>/mountinfo`, and seccomp-bpf filtering.
- **Interactive Kill-Chain Topology:** Layered left-to-right attack graph with animated crimson kill-chain edges, pan/zoom, draggable nodes, click-to-inspect nodes/edges, and one-click SVG export.
- **Policy Upload & Paste (`+ LOAD POLICY`):** Upload or paste `.cil`, `.te`, or binary `sepolicy` + `service_contexts` directly in the browser (parsed server-side via `segraph ui`, or client-side for `.te`/`.cil` on the static GitHub Pages demo).
- **4-Tab Analysis Dock:** Inspect **OEM vs AOSP Diff**, **`allowxperm` ioctl Audit**, **Pruned Edges**, and the exact reproducible **CLI Command**.

---

## 🏗️ Architecture & Graph Model

```mermaid
flowchart TD
    subgraph Sources["📱 Data Sources (Live ADB or Firmware Dump)"]
        SEPol["Binary sepolicy\n(/sys/fs/selinux/policy)"]
        Contexts["Binder Contexts\n(plat / vendor / hwservice_contexts)"]
        ProcSnap["Live Runtime State\n(/proc/pid/status, mountinfo, attr, lshal)"]
    end

    subgraph Engine["🧠 SEGraph Correlation Engine"]
        Parser["Binary sepolicy / SETools / CIL Parser"]
        Filter["DAC + Mount Namespace + Seccomp Pruner"]
        GraphDB["Weighted Directed Attack Graph\n(NetworkX / Pure-Python DiGraph)"]
    end

    subgraph Outputs["🎯 Actionable Outputs"]
        PathFinder["Shortest-Path Escape Finder\n(Dijkstra / Yen K-Shortest Paths)"]
        OEMDiff["AOSP vs. OEM Over-Privilege Diff\n+ allowxperm ioctl Analyzer"]
        WebUI["Interactive BloodHound Web UI\n(segraph ui + Static HTML Exporter)"]
        MCPServer["FastMCP Server & LLM Tool Schemas"]
    end

    SEPol --> Parser
    Contexts --> Parser
    ProcSnap --> Filter
    Parser --> Filter
    Filter --> GraphDB
    GraphDB --> PathFinder
    GraphDB --> OEMDiff
    GraphDB --> WebUI
    GraphDB --> MCPServer
```

### Supported Graph Edges
Every node represents an **SELinux Domain**, **Binder Service**, **File/Device Type**, or **Socket**, connected by weighted, actionable edges:
* `CAN_BINDER_CALL` (`binder { call transfer }` + `service_manager { find }`)
* `CAN_PASS_FD` (`fd { use }` + shared `ashmem_device` / `dmabuf_system_heap_device` rw access)
* `CAN_RW_UNIX_SOCKET` (`unix_stream_socket { connectto }` + socket file write access)
* `CAN_DOMAIN_TRANSITION` (`process { transition dyntransition }` + entrypoint `file { execute }`)
* `CAN_PTRACE_OR_SIG` (`process { ptrace sigchld }` within permitted UID boundary)
* `CAN_IOCTL_CHR_DEV` (`chr_file { read write ioctl }` + `allowxperm` command range intersection)

---

## 🔊 Real-World Case Study: Mapping the `audioserver` Blast Radius

Android's audio stack (`audioserver`, `libaudioflinger`, and vendor audio HALs) processes complex `Parcel` structures and shared-memory ring buffers accessible from regular apps. Suppose you discover a memory corruption bug in `libaudioflinger.so`. **Where can you pivot next?**

Run a 1-command blast-radius and pivot query:

```bash
$ segraph path --policy samples/pixel9_android16/sepolicy \
               --contexts samples/pixel9_android16/all_service_contexts \
               --source audioserver \
               --target system_server \
               --max-hops 3
```

### CLI Output
```text
[*] Loaded 36 SELinux domains, 23 Binder/AIDL services, and 158 policy rules.
[*] Pruning unreachable edges using DAC UID/GID & mount namespace constraints...
[+] Found 3 viable pivot paths from [u:r:audioserver:s0] to [u:r:system_server:s0]:

Path #1 (Score: 92/100 - High Viability | Shared Memory + HAL Pivot)
  1. [untrusted_app] ──(FIND + BINDER_CALL: media.audio_flinger)──► [audioserver]
  2. [audioserver]   ──(BINDER_CALL + FD_USE: android.hardware.audio.core.IConfig/default)──► [hal_audio_default]
  3. [hal_audio_default] ──(RW_CHR_FILE: /dev/vndbinder + CALLBACK_TRANSFER)──► [system_server]

Path #2 (Score: 84/100 - Direct Callback Surface)
  1. [audioserver] ──(FIND + BINDER_CALL: permission_checker / audio_policy)──► [system_server]
     └── Exposed Native/Java Services: IAudioFlingerClient callbacks, SensorPrivacyService, MediaMetricsManager
```
*(Counts reflect the included minimal synthetic Pixel 9 sample policy; real device `/sys/fs/selinux/policy` binaries parsed with `segraph-android[full]` / `setools` typically contain 1,000+ domains and 30,000+ rules.)*

### Visualized Pivot Graph
```mermaid
flowchart LR
    App["untrusted_app\n(UID: 10xxx)"]
    AudioSvc["Service: media.audio_flinger\n(libaudioflinger.so)"]
    AudioDom["audioserver\n(UID: 1041 / audio)"]
    Ashmem["ashmem / dmabuf\n(Shared Ring Buffer FD)"]
    AudioHAL["hal_audio_default\n(Vendor Audio HAL)"]
    VendorDev["/dev/snd/* & Vendor Sockets\n(Driver Attack Surface)"]
    SysSrv["system_server\n(UID: 1000 / system)"]

    App -- "1. service_manager:find\nbinder:call" --> AudioSvc
    AudioSvc --> AudioDom
    App -- "2. fd:use (mmap)" --> Ashmem
    Ashmem --> AudioDom
    AudioDom -- "3. binder:call + fd:use\n(Audio Effect / Stream HAL)" --> AudioHAL
    AudioHAL -- "4. ioctl / rw" --> VendorDev
    AudioDom -- "3b. binder:transfer\n(Client Callback Binder)" --> SysSrv
```

---

## 🔍 OEM vs. AOSP Over-Privilege Diffing

Vendor customizations frequently introduce permissive SELinux rules or expose custom C++ system/vendor services to `untrusted_app`. Use `segraph diff` to automatically surface high-risk OEM additions:

<p align="center">
  <img src="./docs/assets/segraph_readme_demo.png" alt="SEGraph-Android Interactive Attack Graph Explorer and OEM Firmware Diff" width="100%" />
</p>

```bash
$ segraph diff --baseline profiles/aosp_android15.json \
               --target dumps/oem_flagship_v2/ \
               --from untrusted_app
```

```text
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┓
┃ New Reachable Target               ┃ Edge Type                  ┃ Exposed Service / Device Node        ┃ Risk     ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━┩
│ vendor_diag_service (C++ Native)   │ CAN_BINDER_CALL            │ vendor.oem.diag.IDiagManager/default │ CRITICAL │
│ hal_perf_oem_default               │ CAN_BINDER_CALL + FD_USE   │ vendor.oem.perf.IPerfBooster         │ HIGH     │
│ oem_logd_socket                    │ CAN_RW_UNIX_SOCKET         │ /dev/socket/oem_netlog               │ HIGH     │
└────────────────────────────────────┴────────────────────────────┴──────────────────────────────────────┴──────────┘
[!] Exported interactive HTML report to: ./reports/oem_diff_report.html
```

---

## 🤖 Universal LLM & MCP Support (Works With Any Model)

`SEGraph-Android` includes a **FastMCP / JSON-RPC 2.0 `stdio` server** and direct function-calling schema exporters (`segraph llm-tools --format openai|gemini|mcp`) so AI agents can autonomously query SELinux attack paths during vulnerability triage:

| MCP Tool Name | Description |
| :--- | :--- |
| `find_escape_paths(source_domain, target_domain, snapshot_path)` | Computes ranked K-shortest privilege escalation paths between two SELinux domains with runtime DAC/mountinfo/seccomp pruning. |
| `compute_blast_radius(source_domain, snapshot_path, max_hops)` | Enumerates all Binder services, HALs, UNIX sockets, and character devices reachable within `N` hops of a compromised domain. |
| `diff_oem_against_aosp(target_dump_path, baseline_path, from_domain)` | Compares an OEM firmware snapshot against baseline AOSP to identify newly exposed services, HALs, sockets, and `ioctl` surfaces. |
| `analyze_ioctl_attack_surface(domain, snapshot_path)` | Audits `allowxperm` ioctl allowlists on character devices reachable from `domain` to spot missing or overly broad driver command ranges. |
| `inspect_domain_constraints(domain, snapshot_path)` | Returns UID/GID, effective capabilities, `/proc/<pid>/mountinfo` visibility, seccomp-bpf status, and pruned edges for `domain`. |
| `export_attack_graph_html(snapshot_path, focus_domain, output_path)` | Generates a standalone interactive HTML/Cytoscape.js attack-path graph focused on a target domain. |

---

## 🚀 2-Minute Quickstart

You don't even need a rooted device attached to try `SEGraph-Android`—the repository includes pre-extracted policy and service context snapshots for stock **AOSP Android 15, Pixel 9 Android 16**, and a synthetic **OEM Flagship v2** firmware dump.

```bash
git clone https://github.com/nighthawkk/SEGraph-Android.git
cd SEGraph-Android

# Zero required dependencies — run directly with Python 3.10+ (or install editable via pip / uv):
# python3 -m pip install -e .                  # installs `segraph` & `segraph-mcp` CLI entrypoints
# python3 -m pip install -e ".[full]"          # optional: setools + networkx + fastmcp + rich for raw binary /sys/fs/selinux/policy

# 1. Launch the interactive Web UI workbench in your browser (no uv or pip install required):
PYTHONPATH=src python3 -m segraph.cli ui

# 2. Or export a standalone offline HTML attack-path graph from the included AOSP snapshot:
PYTHONPATH=src python3 -m segraph.cli explore --snapshot samples/aosp_android15 \
                                              --focus audioserver \
                                              --output audioserver_graph.html

# 3. Audit allowxperm ioctl character-device attack surface:
PYTHONPATH=src python3 -m segraph.cli ioctl-audit --snapshot dumps/oem_flagship_v2 --domain untrusted_app

# 4. Pull live state directly from an attached ADB device / Cuttlefish instance:
./collector/collect_live.sh --output ./my_device_dump
PYTHONPATH=src python3 -m segraph.cli ui --dump ./my_device_dump --baseline profiles/aosp_android15.json

# 5. Export LLM tool schemas for OpenAI, Gemini, or MCP agents:
PYTHONPATH=src python3 -m segraph.cli llm-tools --format openai > openai_tools.json
PYTHONPATH=src python3 -m segraph.cli llm-tools --format gemini > gemini_tools.json
```

---

## 🗺️ Roadmap

- [x] Binary `sepolicy` + `plat/vendor/hwservice_contexts` graph construction via `setools` & pure-Python binary parser
- [x] K-shortest-paths solver (`untrusted_app` / `isolated_app` / `audioserver` ➔ privileged domains)
- [x] Standalone zero-dependency HTML attack graph exporter & live BloodHound-style Web UI (`segraph ui` + GitHub Pages demo)
- [x] AOSP baseline vs. OEM firmware over-privilege diff engine
- [x] Live `/proc/<pid>/mountinfo` and seccomp-bpf syscall intersection pruning
- [x] Automated `ioctl` allowlist (`allowxperm`) analyzer for reachable `/dev/*` character devices
- [x] MCP Server wrapper so AI agents can query SELinux attack paths during vulnerability triage
- [ ] `property_contexts` & `init` trigger write-pivot modeling
- [ ] Live `auditd` / `avc: denied` trace overlay for runtime reachability validation
- [ ] Prebuilt public baseline profiles for Pixel, Samsung OneUI, and Xiaomi HyperOS factory images

---

## ⚠️ Disclaimer

`SEGraph-Android` is a defensive attack-surface analysis and platform security auditing tool designed for Android OEM security teams, platform engineers, and vulnerability researchers.