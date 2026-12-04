"""Binder, HwBinder, and VndBinder service_contexts mapper for SEGraph-Android."""

from __future__ import annotations

from pathlib import Path
import re

from .models import ParsedSEPolicy, ServiceContextEntry

# Built-in domain fallbacks for standard Android AOSP & OEM service types
DEFAULT_SERVICE_OWNER_MAP: dict[str, str] = {
    "audio_service": "audioserver",
    "audioserver_service": "audioserver",
    "media_S2_service": "mediaserver",
    "mediaserver_service": "mediaserver",
    "mediametrics_service": "mediametrics",
    "mediacodec_service": "mediacodec",
    "mediaextractor_service": "mediaextractor",
    "mediadrmserver_service": "mediadrmserver",
    "cameraserver_service": "cameraserver",
    "drmserver_service": "drmserver",
    "surfaceflinger_service": "surfaceflinger",
    "gpu_service": "gpuservice",
    "inputflinger_service": "inputflinger",
    "permission_checker_service": "system_server",
    "audio_policy_service": "system_server",
    "sensor_privacy_service": "system_server",
    "activity_service": "system_server",
    "package_service": "system_server",
    "window_service": "system_server",
    "power_service": "system_server",
    "clipboard_service": "system_server",
    "notification_service": "system_server",
    "sensorservice_service": "system_server",
    "system_server_service": "system_server",
    "keystore_service": "keystore",
    "credstore_service": "credstore",
    "vold_service": "vold",
    "installd_service": "installd",
    "netd_service": "netd",
    "statsd_service": "statsd",
    "incident_service": "incidentd",
    "hal_audio_service": "hal_audio_default",
    "hal_audio_hwservice": "hal_audio_default",
    "hal_camera_service": "hal_camera_default",
    "hal_graphics_allocator_service": "hal_graphics_allocator_default",
    "hal_graphics_composer_service": "hal_graphics_composer_default",
    "hal_drm_service": "hal_drm_default",
    "hal_neuralnetworks_service": "hal_neuralnetworks_default",
    "hal_power_service": "hal_power_default",
    "hal_sensors_service": "hal_sensors_default",
    "hal_keymint_service": "hal_keymint_default",
    "hal_bluetooth_service": "hal_bluetooth_default",
    "bluetooth_manager_service": "bluetooth",
    "vendor_diag_service": "vendor_diag_service",
    "vendor_diag_svc_type": "vendor_diag_service",
    "hal_perf_oem_service": "hal_perf_oem_default",
    "vnd_audio_service": "hal_audio_default",
}

DEFAULT_EXPOSED_INTERFACES: dict[str, tuple[str, ...]] = {
    "media.audio_flinger": (
        "android.media.IAudioFlingerService",
        "android.media.IAudioTrack",
        "android.media.IAudioRecord",
    ),
    "SurfaceFlinger": (
        "android.gui.ISurfaceComposer",
        "android.gui.IGraphicBufferProducer",
    ),
    "media.camera": (
        "android.hardware.ICameraService",
        "android.hardware.camera2.ICameraDeviceUser",
    ),
    "media.codec": (
        "android.media.IMediaCodecService",
        "android.hardware.media.c2.IComponentStore",
    ),
    "android.system.keystore2.IKeystoreService/default": (
        "android.system.keystore2.IKeystoreService",
        "android.system.keystore2.IKeystoreSecurityLevel",
    ),
    "bluetooth_manager": (
        "android.bluetooth.IBluetoothManager",
        "android.bluetooth.IBluetoothGatt",
    ),
    "activity": (
        "android.app.IActivityManager",
        "android.app.IActivityTaskManager",
    ),
    "vold": (
        "android.os.IVold",
        "android.os.IVoldMountCallback",
    ),
    "netd": (
        "android.net.INetd",
        "android.net.dns.IDnsResolver",
    ),
    "installd": (
        "android.os.IInstalld",
    ),
    "permission_checker": (
        "IAudioFlingerClient callbacks",
        "SensorPrivacyService",
        "MediaMetricsManager",
    ),
    "audio_policy": (
        "IAudioFlingerClient callbacks",
        "SensorPrivacyService",
        "MediaMetricsManager",
    ),
    "android.hardware.audio.core.IConfig/default": (
        "android.hardware.audio.core.IConfig",
        "android.hardware.audio.core.IModule",
        "android.hardware.audio.effect.IFactory",
    ),
    "vendor.oem.diag.IDiagManager/default": (
        "vendor.oem.diag.IDiagManager",
        "vendor.oem.diag.IDiagMemoryRaw",
    ),
    "vendor.oem.perf.IPerfBooster": (
        "vendor.oem.perf.IPerfBooster",
        "vendor.oem.perf.ISharedBoostBuffer",
    ),
}


def extract_selinux_type(selinux_context: str) -> str:
    """Extracts the type field from an SELinux context string 'u:object_r:audio_service:s0'."""
    parts = selinux_context.strip().split(":")
    if len(parts) >= 3:
        return parts[2]
    return selinux_context.strip()


def infer_bus_type(service_name: str, selinux_type: str, filename_hint: str = "") -> str:
    """Determines whether a service belongs to binder, hwbinder, or vndbinder."""
    fname = filename_hint.lower()
    if "hwservice" in fname or selinux_type.endswith("_hwservice") or "::" in service_name:
        return "hwbinder"
    if "vndservice" in fname or selinux_type.startswith("vnd_"):
        return "vndbinder"
    return "binder"


def parse_service_contexts_text(
    text: str,
    filename_hint: str = "",
    policy: ParsedSEPolicy | None = None,
) -> list[ServiceContextEntry]:
    """Parses Android *_service_contexts text lines into ServiceContextEntry objects."""
    # Map service_type -> adding domain from policy if available
    policy_owners: dict[str, str] = {}
    if policy is not None:
        for rule in policy.allow_rules:
            if (
                rule.rule_type == "allow"
                and rule.tclass in ("service_manager", "hwservice_manager", "vndservice_manager")
                and "add" in rule.perms
            ):
                policy_owners[rule.target] = rule.source

    entries: list[ServiceContextEntry] = []
    seen_keys: set[tuple[str, str]] = set()

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        # Support optional inline annotations: <service_name> [bus=...] <u:object_r:type:s0>
        tokens = line.split()
        if len(tokens) < 2:
            continue

        service_name = tokens[0].strip()
        if service_name == "*":
            continue

        selinux_context = tokens[-1].strip()
        if "object_r:" not in selinux_context and ":" not in selinux_context:
            continue

        selinux_type = extract_selinux_type(selinux_context)
        bus_type = infer_bus_type(service_name, selinux_type, filename_hint)
        for tok in tokens[1:-1]:
            if tok.startswith("bus="):
                bus_type = tok.split("=", 1)[1].strip()

        key = (service_name, selinux_type)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        owner_domain = (
            policy_owners.get(selinux_type)
            or DEFAULT_SERVICE_OWNER_MAP.get(selinux_type)
        )
        if owner_domain is None:
            if selinux_type.endswith("_service"):
                stem = selinux_type[: -len("_service")]
                if stem.startswith("hal_"):
                    owner_domain = f"{stem}_default"
                else:
                    owner_domain = stem
            elif selinux_type.endswith("_hwservice"):
                stem = selinux_type[: -len("_hwservice")]
                owner_domain = f"{stem}_default"

        is_cpp = (
            owner_domain != "system_server"
            or service_name in ("permission_checker", "sensorservice", "gpu")
        )
        interfaces = DEFAULT_EXPOSED_INTERFACES.get(service_name, ())

        entries.append(
            ServiceContextEntry(
                service_name=service_name,
                selinux_context=selinux_context,
                selinux_type=selinux_type,
                bus_type=bus_type,
                owner_domain=owner_domain,
                is_cpp_native=is_cpp,
                exposed_interfaces=interfaces,
            )
        )

    return entries


def load_service_contexts(
    path_or_dir: str | Path,
    policy: ParsedSEPolicy | None = None,
) -> list[ServiceContextEntry]:
    """Loads Binder/HwBinder/VndBinder contexts from a single file or a snapshot directory."""
    path = Path(path_or_dir)
    if path.is_file():
        return parse_service_contexts_text(
            path.read_text(encoding="utf-8", errors="replace"),
            filename_hint=path.name,
            policy=policy,
        )

    if not path.is_dir():
        raise FileNotFoundError(f"Service contexts path not found: {path}")

    all_ctx = path / "all_service_contexts"
    if all_ctx.exists():
        return parse_service_contexts_text(
            all_ctx.read_text(encoding="utf-8", errors="replace"),
            filename_hint="all_service_contexts",
            policy=policy,
        )

    merged: list[ServiceContextEntry] = []
    seen: set[tuple[str, str]] = set()
    for fname in (
        "plat_service_contexts",
        "service_contexts",
        "vendor_service_contexts",
        "hwservice_contexts",
        "plat_hwservice_contexts",
        "vendor_hwservice_contexts",
        "vndservice_contexts",
    ):
        fpath = path / fname
        if fpath.exists():
            sub_entries = parse_service_contexts_text(
                fpath.read_text(encoding="utf-8", errors="replace"),
                filename_hint=fname,
                policy=policy,
            )
            for entry in sub_entries:
                key = (entry.service_name, entry.selinux_type)
                if key not in seen:
                    seen.add(key)
                    merged.append(entry)

    return merged
