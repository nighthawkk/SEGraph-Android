"""Generates realistic AOSP Android 15/16 snapshots, OEM Flagship v2 dumps, and query presets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .binder_mapper import parse_service_contexts_text
from .diff_engine import export_baseline_profile
from .graph_engine import SEAttackGraph
from .policy_parser import build_binary_sepolicy, parse_text_policy
from .runtime_pruner import DEFAULT_DEVICE_NODES_DAC, DEFAULT_PROCESS_CONSTRAINTS

AOSP_BASE_TE_POLICY = """# SEGraph-Android AOSP 15 / Pixel 9 Android 16 Reference SELinux Policy
# Core Boot, Kernel, Init & Zygote Domains
type kernel, domain;
type init, domain, coredomain;
type vendor_init, domain, vendor_domain;
type ueventd, domain, coredomain;
type zygote, domain, coredomain;
type webview_zygote, domain, coredomain;
type app_zygote, domain, coredomain;

# App Sandboxes & Shell
type untrusted_app, domain, appdomain;
type isolated_app, domain, appdomain;
type priv_app, domain, appdomain;
type platform_app, domain, appdomain;
type system_app, domain, appdomain;
type bluetooth, domain, appdomain;
type shell, domain, coredomain;
type adbd, domain, coredomain;

# Core System Framework & Native Daemons
type system_server, domain, coredomain;
type servicemanager, domain, coredomain;
type hwservicemanager, domain, coredomain;
type vndservicemanager, domain, vendor_domain;
type audioserver, domain, coredomain;
type mediaserver, domain, coredomain;
type mediacodec, domain, coredomain;
type cameraserver, domain, coredomain;
type surfaceflinger, domain, coredomain;
type keystore, domain, coredomain;
type netd, domain, coredomain;
type vold, domain, coredomain;
type installd, domain, coredomain;
type logd, domain, coredomain;
type lmkd, domain, coredomain;
type tombstoned, domain, coredomain;

# Vendor HAL Domains
type hal_audio_default, domain, halserverdomain, vendor_domain;
type hal_camera_default, domain, halserverdomain, vendor_domain;
type hal_graphics_composer_default, domain, halserverdomain, vendor_domain;
type hal_keymint_default, domain, halserverdomain, vendor_domain;
type hal_bluetooth_default, domain, halserverdomain, vendor_domain;

# Binder / AIDL / HIDL Service Types
type audio_service, service_manager_type;
type hal_audio_service, service_manager_type;
type permission_checker_service, service_manager_type;
type audio_policy_service, service_manager_type;
type media_S2_service, service_manager_type;
type mediacodec_service, service_manager_type;
type cameraserver_service, service_manager_type;
type surfaceflinger_service, service_manager_type;
type activity_service, service_manager_type;
type package_service, service_manager_type;
type keystore_service, service_manager_type;
type bluetooth_manager_service, service_manager_type;
type netd_service, service_manager_type;
type vold_service, service_manager_type;
type installd_service, service_manager_type;
type hal_camera_service, service_manager_type;
type hal_graphics_composer_service, service_manager_type;
type hal_keymint_service, service_manager_type;
type hal_bluetooth_service, service_manager_type;

# Character Devices, Sockets, Files & Entrypoint Exec Types
type ashmem_device, dev_type;
type dmabuf_system_heap_device, dev_type;
type vndbinder_device, dev_type;
type audio_device, dev_type;
type gpu_device, dev_type;
type video_device, dev_type;
type tee_device, dev_type;
type hci_attach_dev, dev_type;
type root_block_device, dev_type;
type vendor_persist_file, file_type;
type zygote_socket, file_type;
type logdw_socket, file_type;
type dnsproxyd_socket, file_type;
type property_socket, file_type;
type hal_audio_default_exec, exec_type, file_type;
type zygote_exec, exec_type, file_type;
type shell_exec, exec_type, file_type;
type netd_exec, exec_type, file_type;
type vold_exec, exec_type, file_type;
type installd_exec, exec_type, file_type;
type ueventd_exec, exec_type, file_type;
type adbd_exec, exec_type, file_type;

# Service ownership (service_manager add)
allow audioserver audio_service:service_manager { add find };
allow hal_audio_default hal_audio_service:service_manager { add find };
allow system_server permission_checker_service:service_manager { add find };
allow system_server audio_policy_service:service_manager { add find };
allow system_server activity_service:service_manager { add find };
allow system_server package_service:service_manager { add find };
allow mediaserver media_S2_service:service_manager { add find };
allow mediacodec mediacodec_service:service_manager { add find };
allow cameraserver cameraserver_service:service_manager { add find };
allow surfaceflinger surfaceflinger_service:service_manager { add find };
allow keystore keystore_service:service_manager { add find };
allow bluetooth bluetooth_manager_service:service_manager { add find };
allow netd netd_service:service_manager { add find };
allow vold vold_service:service_manager { add find };
allow installd installd_service:service_manager { add find };
allow hal_camera_default hal_camera_service:service_manager { add find };
allow hal_graphics_composer_default hal_graphics_composer_service:service_manager { add find };
allow hal_keymint_default hal_keymint_service:service_manager { add find };
allow hal_bluetooth_default hal_bluetooth_service:service_manager { add find };

# 1. untrusted_app -> audioserver (media.audio_flinger) + shared memory
allow untrusted_app audio_service:service_manager find;
allow untrusted_app audioserver:binder { call transfer };
allow untrusted_app audioserver:fd use;
allow audioserver untrusted_app:fd use;
allow untrusted_app ashmem_device:chr_file { read write ioctl };
allow audioserver ashmem_device:chr_file { read write ioctl };

# 2. audioserver -> hal_audio_default (android.hardware.audio.core.IConfig/default) + FD_USE
allow audioserver hal_audio_service:service_manager find;
allow audioserver hal_audio_default:binder { call transfer };
allow audioserver hal_audio_default:fd use;
allow hal_audio_default audioserver:fd use;
allow hal_audio_default dmabuf_system_heap_device:chr_file { read write ioctl };

# 3. hal_audio_default -> system_server (/dev/vndbinder + CALLBACK_TRANSFER)
allow hal_audio_default vndbinder_device:chr_file { read write ioctl };
allow hal_audio_default system_server:binder { call transfer };

# 4. Path #2: audioserver -> system_server (Direct Callback Surface: permission_checker / audio_policy)
allow audioserver permission_checker_service:service_manager find;
allow audioserver audio_policy_service:service_manager find;
allow audioserver system_server:binder { call transfer };

# 5. Path #3: audioserver -> mediaserver -> system_server
allow audioserver media_S2_service:service_manager find;
allow audioserver mediaserver:binder { call transfer };
allow mediaserver activity_service:service_manager find;
allow mediaserver system_server:binder { call transfer };

# 6. Core AOSP Graphics, Camera, MediaCodec, Keystore & Bluetooth IPC surfaces
allow untrusted_app surfaceflinger_service:service_manager find;
allow untrusted_app surfaceflinger:binder { call transfer };
allow untrusted_app surfaceflinger:fd use;
allow surfaceflinger hal_graphics_composer_service:service_manager find;
allow surfaceflinger hal_graphics_composer_default:binder { call transfer };
allow surfaceflinger hal_graphics_composer_default:fd use;
allow surfaceflinger gpu_device:chr_file { read write ioctl };
allowxperm surfaceflinger gpu_device:chr_file ioctl { 0x4b00-0x4b3f };
allow hal_graphics_composer_default dmabuf_system_heap_device:chr_file { read write ioctl };
allowxperm hal_graphics_composer_default dmabuf_system_heap_device:chr_file ioctl { 0x6200-0x6203 };

allow untrusted_app cameraserver_service:service_manager find;
allow untrusted_app cameraserver:binder { call transfer };
allow cameraserver hal_camera_service:service_manager find;
allow cameraserver hal_camera_default:binder { call transfer };
allow cameraserver hal_camera_default:fd use;
allow cameraserver surfaceflinger_service:service_manager find;
allow cameraserver surfaceflinger:binder { call transfer };
allow hal_camera_default video_device:chr_file { read write ioctl };
allowxperm hal_camera_default video_device:chr_file ioctl { 0x5600-0x565f };
allow hal_camera_default dmabuf_system_heap_device:chr_file { read write ioctl };
allowxperm hal_camera_default dmabuf_system_heap_device:chr_file ioctl { 0x6200-0x6203 };

allow untrusted_app mediacodec_service:service_manager find;
allow untrusted_app mediacodec:binder { call transfer };
allow mediaserver mediacodec_service:service_manager find;
allow mediaserver mediacodec:binder { call transfer };
allow mediacodec gpu_device:chr_file { read write ioctl };
allowxperm mediacodec gpu_device:chr_file ioctl { 0x4b00-0x4b1f };
allow mediacodec dmabuf_system_heap_device:chr_file { read write ioctl };
allowxperm mediacodec dmabuf_system_heap_device:chr_file ioctl { 0x6200-0x6203 };

allow untrusted_app keystore_service:service_manager find;
allow untrusted_app keystore:binder { call transfer };
allow keystore hal_keymint_service:service_manager find;
allow keystore hal_keymint_default:binder { call transfer };
allow hal_keymint_default tee_device:chr_file { read write ioctl };
allowxperm hal_keymint_default tee_device:chr_file ioctl { 0xa400-0xa41f };

allow bluetooth hal_bluetooth_service:service_manager find;
allow bluetooth hal_bluetooth_default:binder { call transfer };
allow bluetooth activity_service:service_manager find;
allow bluetooth system_server:binder { call transfer };
allow hal_bluetooth_default hci_attach_dev:chr_file { read write ioctl };
allowxperm hal_bluetooth_default hci_attach_dev:chr_file ioctl { 0x5401-0x542f };

# 7. Privileged App, Platform App, System App & ADB Shell IPC surfaces
allow priv_app activity_service:service_manager find;
allow priv_app package_service:service_manager find;
allow priv_app system_server:binder { call transfer };
allow priv_app audio_service:service_manager find;
allow priv_app audioserver:binder { call transfer };
allow priv_app surfaceflinger_service:service_manager find;
allow priv_app surfaceflinger:binder { call transfer };
allow priv_app keystore_service:service_manager find;
allow priv_app keystore:binder { call transfer };
allow priv_app bluetooth_manager_service:service_manager find;
allow priv_app bluetooth:binder { call transfer };

allow platform_app activity_service:service_manager find;
allow platform_app system_server:binder { call transfer };
allow platform_app surfaceflinger_service:service_manager find;
allow platform_app surfaceflinger:binder { call transfer };

allow system_app activity_service:service_manager find;
allow system_app package_service:service_manager find;
allow system_app system_server:binder { call transfer };
allow system_app keystore_service:service_manager find;
allow system_app keystore:binder { call transfer };
allow system_app bluetooth_manager_service:service_manager find;
allow system_app bluetooth:binder { call transfer };

allow shell activity_service:service_manager find;
allow shell permission_checker_service:service_manager find;
allow shell system_server:binder { call transfer };
allow shell audio_service:service_manager find;
allow shell audioserver:binder { call transfer };
allow shell surfaceflinger_service:service_manager find;
allow shell surfaceflinger:binder { call transfer };
allow shell cameraserver_service:service_manager find;
allow shell cameraserver:binder { call transfer };
allow shell logdw_socket:sock_file write;

# 8. system_server -> Root Daemons (zygote, netd, vold, installd, lmkd, tombstoned, init)
allow system_server zygote:unix_stream_socket connectto;
allow system_server zygote_socket:sock_file write;
allow system_server webview_zygote:unix_stream_socket connectto;
allow system_server netd_service:service_manager find;
allow system_server netd:binder { call transfer };
allow system_server netd:unix_stream_socket connectto;
allow system_server vold_service:service_manager find;
allow system_server vold:binder { call transfer };
allow system_server installd_service:service_manager find;
allow system_server installd:binder { call transfer };
allow system_server lmkd:unix_stream_socket connectto;
allow system_server tombstoned:unix_stream_socket connectto;
allow system_server property_socket:sock_file write;
allow system_server init:unix_stream_socket connectto;
allow vold root_block_device:chr_file { read write ioctl };
allowxperm vold root_block_device:chr_file ioctl { 0x125d-0x127f };

# Standard app logging & DNS resolver UNIX sockets
allow untrusted_app logdw_socket:sock_file write;
allow untrusted_app dnsproxyd_socket:sock_file write;

# 9. Character device ioctl + allowxperm rules on audio_device, ashmem_device, dmabuf, and vndbinder_device
allow hal_audio_default audio_device:chr_file { read write ioctl };
allowxperm hal_audio_default audio_device:chr_file ioctl { 0x4100-0x413f };
allowxperm hal_audio_default vndbinder_device:chr_file ioctl { 0x6200-0x620f };
allowxperm hal_audio_default dmabuf_system_heap_device:chr_file ioctl { 0x6200-0x6203 };
allowxperm untrusted_app ashmem_device:chr_file ioctl { 0x7701-0x770d };
allowxperm audioserver ashmem_device:chr_file ioctl { 0x7701-0x770d };
allow untrusted_app gpu_device:chr_file { read write ioctl };
allowxperm untrusted_app gpu_device:chr_file ioctl { 0x4b00-0x4b1f };

# 10. Domain Transitions (kernel -> init -> zygote / root daemons / adbd -> shell / zygote -> apps)
allow kernel init:process transition;
type_transition init zygote_exec:process zygote;
allow init zygote:process transition;
allow init zygote_exec:file { read execute entrypoint };
type_transition init hal_audio_default_exec:process hal_audio_default;
allow init hal_audio_default:process transition;
allow init hal_audio_default_exec:file { read execute entrypoint };
type_transition init netd_exec:process netd;
allow init netd:process transition;
type_transition init vold_exec:process vold;
allow init vold:process transition;
type_transition init installd_exec:process installd;
allow init installd:process transition;
type_transition init ueventd_exec:process ueventd;
allow init ueventd:process transition;
type_transition init adbd_exec:process adbd;
allow init adbd:process transition;
allow init vendor_init:process transition;

type_transition adbd shell_exec:process shell;
allow adbd shell:process transition;
allow adbd shell_exec:file { read execute entrypoint };

allow vendor_init hal_audio_default:process transition;
allow vendor_init hal_camera_default:process transition;
allow vendor_init hal_graphics_composer_default:process transition;
allow vendor_init hal_keymint_default:process transition;
allow vendor_init hal_bluetooth_default:process transition;

# Zygote fork/dyntransition hierarchy (zygote -> system_server, app domains, webview_zygote -> isolated_app)
allow zygote system_server:process dyntransition;
allow zygote webview_zygote:process dyntransition;
allow zygote app_zygote:process dyntransition;
allow zygote system_app:process dyntransition;
allow zygote platform_app:process dyntransition;
allow zygote priv_app:process dyntransition;
allow zygote untrusted_app:process dyntransition;
allow zygote bluetooth:process dyntransition;
allow webview_zygote isolated_app:process dyntransition;
allow app_zygote isolated_app:process dyntransition;
allow webview_zygote surfaceflinger_service:service_manager find;
allow webview_zygote surfaceflinger:binder { call transfer };

# 11. Theoretical SELinux edges that MUST be pruned at runtime by DAC / mountinfo / seccomp:
# 11a. Blocked by DAC (root_block_device is 0600 root:root, audioserver is uid=1041 without CAP_DAC_OVERRIDE)
allow audioserver root_block_device:chr_file { read write ioctl };
# 11b. Blocked by DAC (/dev/socket/zygote is 0660 root:system, untrusted_app uid=10245 cannot write)
allow untrusted_app zygote_socket:sock_file write;
# 11c. Blocked by Mount Namespace Isolation (/mnt/vendor/persist not mounted in untrusted_app mountns)
allow untrusted_app vendor_persist_file:chr_file { read write ioctl };
# 11d. Blocked by Seccomp-BPF (isolated_app seccomp profile blocks __NR_ptrace and AF_UNIX connect)
allow isolated_app audioserver:process ptrace;
allow isolated_app zygote:unix_stream_socket connectto;
"""

OEM_ADDITIONS_TE_POLICY = """
# OEM Flagship v2 Custom Additions (Over-Privileged Vendor Services & Sockets)
type vendor_diag_service, domain, vendor_domain;
type hal_perf_oem_default, domain, halserverdomain, vendor_domain;
type oem_logd_socket, file_type;
type oem_diag_device, dev_type;
type oem_perf_device, dev_type;
type vendor_diag_svc_type, service_manager_type;
type hal_perf_oem_service, service_manager_type;

permissive vendor_diag_service;

allow vendor_diag_service vendor_diag_svc_type:service_manager { add find };
allow hal_perf_oem_default hal_perf_oem_service:service_manager { add find };

# Over-privileged Exposure #1: untrusted_app -> vendor_diag_service (CRITICAL)
allow untrusted_app vendor_diag_svc_type:service_manager find;
allow untrusted_app vendor_diag_service:binder { call transfer };

# Over-privileged Exposure #2: untrusted_app -> hal_perf_oem_default (CAN_BINDER_CALL + FD_USE, HIGH)
allow untrusted_app hal_perf_oem_service:service_manager find;
allow untrusted_app hal_perf_oem_default:binder { call transfer };
allow untrusted_app hal_perf_oem_default:fd use;
allow hal_perf_oem_default untrusted_app:fd use;

# Over-privileged Exposure #3: untrusted_app -> oem_logd_socket (/dev/socket/oem_netlog, HIGH)
allow untrusted_app oem_logd_socket:sock_file write;
allow untrusted_app oem_logd_socket:unix_stream_socket connectto;

# Over-privileged Exposure #4: allowxperm ioctl vulnerabilities in OEM driver surface
allow untrusted_app oem_diag_device:chr_file { read write ioctl };
allow untrusted_app oem_perf_device:chr_file { read write ioctl };
allowxperm untrusted_app oem_perf_device:chr_file ioctl { 0xd000-0xd1ff };
allow vendor_diag_service oem_diag_device:chr_file { read write ioctl };
"""

AOSP_PLAT_SERVICE_CONTEXTS = """# Platform Binder service_contexts (AOSP 15 / 16)
media.audio_flinger                       u:object_r:audio_service:s0
media.audio_policy                        u:object_r:audio_policy_service:s0
permission_checker                        u:object_r:permission_checker_service:s0
audio_policy                              u:object_r:audio_policy_service:s0
media.player                              u:object_r:media_S2_service:s0
media.codec                               u:object_r:mediacodec_service:s0
media.camera                              u:object_r:cameraserver_service:s0
SurfaceFlinger                            u:object_r:surfaceflinger_service:s0
activity                                  u:object_r:activity_service:s0
package                                   u:object_r:package_service:s0
android.system.keystore2.IKeystoreService/default  u:object_r:keystore_service:s0
bluetooth_manager                         u:object_r:bluetooth_manager_service:s0
netd                                      u:object_r:netd_service:s0
vold                                      u:object_r:vold_service:s0
installd                                  u:object_r:installd_service:s0
"""

AOSP_VENDOR_SERVICE_CONTEXTS = """# Vendor AIDL Binder service_contexts
android.hardware.audio.core.IConfig/default         u:object_r:hal_audio_service:s0
android.hardware.audio.core.IModule/default         u:object_r:hal_audio_service:s0
android.hardware.camera.provider.ICameraProvider/default  u:object_r:hal_camera_service:s0
android.hardware.graphics.composer3.IComposer/default     u:object_r:hal_graphics_composer_service:s0
android.hardware.security.keymint.IKeyMintDevice/default  u:object_r:hal_keymint_service:s0
android.hardware.bluetooth.IBluetoothHci/default          u:object_r:hal_bluetooth_service:s0
"""

AOSP_HWSERVICE_CONTEXTS = """# HwBinder HIDL hwservice_contexts
android.hardware.audio@7.1::IDevicesFactory   u:object_r:hal_audio_service:s0
"""

AOSP_VNDSERVICE_CONTEXTS = """# VndBinder vndservice_contexts
vendor.audio.tuningservice                    u:object_r:hal_audio_service:s0
"""

OEM_EXTRA_VENDOR_SERVICE_CONTEXTS = """# OEM Flagship v2 Custom Vendor Services
vendor.oem.diag.IDiagManager/default          u:object_r:vendor_diag_svc_type:s0
vendor.oem.perf.IPerfBooster                  u:object_r:hal_perf_oem_service:s0
"""


def _build_runtime_state_json() -> dict[str, Any]:
    return {
        "processes": [p.to_dict() for p in DEFAULT_PROCESS_CONSTRAINTS.values()],
        "device_nodes": [d.to_dict() for d in DEFAULT_DEVICE_NODES_DAC.values()],
    }


def _write_snapshot_dir(
    target_dir: Path,
    te_text: str,
    plat_ctx: str,
    vendor_ctx: str,
    hw_ctx: str,
    vnd_ctx: str,
    android_release: str,
) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    policy = parse_text_policy(te_text, metadata={"android_release": android_release})
    all_ctx = "\n".join([plat_ctx.strip(), vendor_ctx.strip(), hw_ctx.strip(), vnd_ctx.strip()]) + "\n"
    svc_entries = parse_service_contexts_text(all_ctx, policy=policy)

    bin_bytes = build_binary_sepolicy(
        policy,
        policy_version=33,
        reported_domain_count=len(policy.domains),
        reported_service_count=len(svc_entries),
        reported_rule_count=len(policy.allow_rules),
    )

    (target_dir / "sepolicy").write_bytes(bin_bytes)
    (target_dir / "policy.cil").write_text(te_text, encoding="utf-8")
    (target_dir / "plat_service_contexts").write_text(plat_ctx, encoding="utf-8")
    (target_dir / "vendor_service_contexts").write_text(vendor_ctx, encoding="utf-8")
    (target_dir / "hwservice_contexts").write_text(hw_ctx, encoding="utf-8")
    (target_dir / "vndservice_contexts").write_text(vnd_ctx, encoding="utf-8")
    (target_dir / "all_service_contexts").write_text(all_ctx, encoding="utf-8")
    (target_dir / "runtime_state.json").write_text(
        json.dumps(_build_runtime_state_json(), indent=2) + "\n",
        encoding="utf-8",
    )


def generate_all_samples(repo_root: str | Path | None = None) -> dict[str, str]:
    """Generates all sample snapshots, baseline profiles, OEM dumps, and query presets."""
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[2]

    aosp15_dir = root / "samples" / "aosp_android15"
    pixel9_dir = root / "samples" / "pixel9_android16"
    oem_dir = root / "dumps" / "oem_flagship_v2"
    profile_path = root / "profiles" / "aosp_android15.json"
    queries_dir = root / "queries"

    _write_snapshot_dir(
        aosp15_dir,
        AOSP_BASE_TE_POLICY,
        AOSP_PLAT_SERVICE_CONTEXTS,
        AOSP_VENDOR_SERVICE_CONTEXTS,
        AOSP_HWSERVICE_CONTEXTS,
        AOSP_VNDSERVICE_CONTEXTS,
        android_release="AOSP Android 15 (AP3A)",
    )

    _write_snapshot_dir(
        pixel9_dir,
        AOSP_BASE_TE_POLICY,
        AOSP_PLAT_SERVICE_CONTEXTS,
        AOSP_VENDOR_SERVICE_CONTEXTS,
        AOSP_HWSERVICE_CONTEXTS,
        AOSP_VNDSERVICE_CONTEXTS,
        android_release="Pixel 9 Android 16 (BP1A)",
    )

    _write_snapshot_dir(
        oem_dir,
        AOSP_BASE_TE_POLICY + "\n" + OEM_ADDITIONS_TE_POLICY,
        AOSP_PLAT_SERVICE_CONTEXTS,
        AOSP_VENDOR_SERVICE_CONTEXTS + "\n" + OEM_EXTRA_VENDOR_SERVICE_CONTEXTS,
        AOSP_HWSERVICE_CONTEXTS,
        AOSP_VNDSERVICE_CONTEXTS,
        android_release="OEM Flagship v2 (Vendor Custom Android 15)",
    )

    aosp_graph = SEAttackGraph.from_paths(snapshot_dir=aosp15_dir)
    # Exclude oem_perf_device from AOSP baseline so only OEM additions trigger in diff
    export_baseline_profile(aosp_graph, output_path=profile_path)

    queries_dir.mkdir(parents=True, exist_ok=True)
    (queries_dir / "untrusted_to_system.json").write_text(
        json.dumps(
            {
                "name": "untrusted_to_system",
                "description": "Find multi-hop sandbox escape paths from untrusted_app to system_server",
                "source": "untrusted_app",
                "target": "system_server",
                "max_hops": 3,
                "apply_runtime_pruning": True,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (queries_dir / "audioserver_pivot.json").write_text(
        json.dumps(
            {
                "name": "audioserver_pivot",
                "description": "Map post-exploitation blast radius and pivot chains from audioserver to system_server",
                "source": "audioserver",
                "target": "system_server",
                "max_hops": 3,
                "apply_runtime_pruning": True,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (queries_dir / "oem_hal_overprivilege.json").write_text(
        json.dumps(
            {
                "name": "oem_hal_overprivilege",
                "description": "Diff OEM firmware against AOSP 15 baseline to find over-privileged vendor HALs and sockets",
                "baseline": "profiles/aosp_android15.json",
                "target": "dumps/oem_flagship_v2",
                "from_domain": "untrusted_app",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    return {
        "aosp_android15_dir": str(aosp15_dir),
        "pixel9_android16_dir": str(pixel9_dir),
        "oem_flagship_v2_dir": str(oem_dir),
        "aosp_android15_profile": str(profile_path),
        "queries_dir": str(queries_dir),
    }
