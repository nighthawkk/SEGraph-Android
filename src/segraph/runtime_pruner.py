"""Live /proc/<pid>/mountinfo, DAC UID/GID/capabilities, and seccomp-bpf edge pruner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import (
    DeviceNodeDAC,
    EdgeType,
    GraphEdge,
    MountEntry,
    RuntimeProcessConstraint,
)

# Standard Android AID (UID/GID) definitions from system/core/libcutils/include/private/android_filesystem_config.h
AID_ROOT = 0
AID_SYSTEM = 1000
AID_BLUETOOTH = 1002
AID_GRAPHICS = 1003
AID_INPUT = 1004
AID_AUDIO = 1005
AID_CAMERA = 1006
AID_LOG = 1007
AID_WIFI = 1010
AID_ADB = 1011
AID_MEDIA = 1013
AID_VPN = 1016
AID_KEYSTORE = 1017
AID_DRM = 1019
AID_LOGD = 1036
AID_AUDIOSERVER = 1041
AID_MEDIACODEC = 1046
AID_CAMERASERVER = 1047
AID_WEBVIEW_ZYGOTE = 1053
AID_TOMBSTONED = 1058
AID_STATSD = 1066
AID_LMKD = 1069
AID_CREDSTORE = 1076
AID_SHELL = 2000
AID_INET = 3003
AID_PLATFORM_APP = 10050
AID_PRIV_APP = 10120
AID_APP_START = 10245
AID_APP_ZYGOTE = 10990
AID_ISOLATED_START = 99001

DEFAULT_MOUNTS_FULL: tuple[MountEntry, ...] = (
    MountEntry("/", "ext4", ("ro", "seclabel"), "/dev/block/dm-0"),
    MountEntry("/dev", "tmpfs", ("rw", "nosuid", "seclabel"), "tmpfs"),
    MountEntry("/dev/binderfs", "binder", ("rw",), "binder"),
    MountEntry("/dev/socket", "tmpfs", ("rw", "seclabel"), "tmpfs"),
    MountEntry("/data", "f2fs", ("rw", "nosuid", "nodev", "seclabel"), "/dev/block/dm-5"),
    MountEntry("/vendor", "ext4", ("ro", "seclabel"), "/dev/block/dm-2"),
    MountEntry("/mnt/vendor/persist", "ext4", ("rw", "nosuid", "nodev", "seclabel"), "/dev/block/by-name/persist"),
)

DEFAULT_MOUNTS_APP_SANDBOX: tuple[MountEntry, ...] = (
    MountEntry("/", "ext4", ("ro", "seclabel"), "/dev/block/dm-0"),
    MountEntry("/dev", "tmpfs", ("rw", "nosuid", "seclabel"), "tmpfs"),
    MountEntry("/dev/binderfs", "binder", ("rw",), "binder"),
    MountEntry("/dev/socket", "tmpfs", ("rw", "seclabel"), "tmpfs"),
    MountEntry("/data", "f2fs", ("rw", "nosuid", "nodev", "seclabel"), "/dev/block/dm-5"),
)

DEFAULT_MOUNTS_ISOLATED: tuple[MountEntry, ...] = (
    MountEntry("/", "ext4", ("ro", "seclabel"), "/dev/block/dm-0"),
    MountEntry("/dev", "tmpfs", ("ro", "nosuid", "seclabel"), "tmpfs"),
)


DEFAULT_PROCESS_CONSTRAINTS: dict[str, RuntimeProcessConstraint] = {
    "untrusted_app": RuntimeProcessConstraint(
        domain="untrusted_app",
        pid=14820,
        uid=AID_APP_START,
        gid=AID_APP_START,
        user_name="u0_a245",
        groups=(AID_APP_START, 3003),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_APP",
        mount_namespace_id="mnt:[4026532910]",
        mounts=DEFAULT_MOUNTS_APP_SANDBOX,
        blocked_syscalls=("ptrace", "bpf", "mount", "umount2", "kexec_load", "keyctl", "init_module", "swapon"),
    ),
    "isolated_app": RuntimeProcessConstraint(
        domain="isolated_app",
        pid=15102,
        uid=AID_ISOLATED_START,
        gid=AID_ISOLATED_START,
        user_name="u0_i1",
        groups=(),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_ISOLATED",
        mount_namespace_id="mnt:[4026533100]",
        mounts=DEFAULT_MOUNTS_ISOLATED,
        blocked_syscalls=(
            "ptrace",
            "bpf",
            "mount",
            "socket",
            "connect",
            "bind",
            "listen",
            "execve",
            "chmod",
            "chown",
        ),
    ),
    "webview_zygote": RuntimeProcessConstraint(
        domain="webview_zygote",
        pid=2940,
        uid=AID_WEBVIEW_ZYGOTE,
        gid=AID_WEBVIEW_ZYGOTE,
        user_name="webview_zygote",
        groups=(AID_WEBVIEW_ZYGOTE,),
        cap_eff=0,
        cap_names=("CAP_SETUID", "CAP_SETGID"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_APP_ZYGOTE",
        mount_namespace_id="mnt:[4026532200]",
        mounts=DEFAULT_MOUNTS_APP_SANDBOX,
        blocked_syscalls=("ptrace", "bpf", "mount", "kexec_load"),
    ),
    "audioserver": RuntimeProcessConstraint(
        domain="audioserver",
        pid=1142,
        uid=AID_AUDIOSERVER,
        gid=AID_AUDIO,
        user_name="audioserver",
        groups=(AID_AUDIO, AID_MEDIA, AID_SYSTEM, 3001, 3002),
        cap_eff=0x0000000000800000,
        cap_names=("CAP_SYS_NICE", "CAP_IPC_LOCK"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module", "finit_module", "bpf"),
    ),
    "hal_audio_default": RuntimeProcessConstraint(
        domain="hal_audio_default",
        pid=984,
        uid=AID_AUDIOSERVER,
        gid=AID_AUDIO,
        user_name="audioserver",
        groups=(AID_AUDIO, AID_SYSTEM, AID_MEDIA),
        cap_eff=0x0000000000800000,
        cap_names=("CAP_SYS_NICE", "CAP_IPC_LOCK"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_VENDOR_HAL",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "mediacodec": RuntimeProcessConstraint(
        domain="mediacodec",
        pid=1288,
        uid=AID_MEDIACODEC,
        gid=AID_MEDIA,
        user_name="mediacodec",
        groups=(AID_MEDIA, AID_AUDIO, AID_DRM),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_MEDIA",
        mount_namespace_id="mnt:[4026532410]",
        mounts=DEFAULT_MOUNTS_APP_SANDBOX,
        blocked_syscalls=("ptrace", "execve", "socket", "connect", "bind", "mount", "bpf"),
    ),
    "system_server": RuntimeProcessConstraint(
        domain="system_server",
        pid=1620,
        uid=AID_SYSTEM,
        gid=AID_SYSTEM,
        user_name="system",
        groups=(AID_SYSTEM, AID_AUDIO, AID_CAMERA, AID_GRAPHICS, AID_INPUT, AID_LOG, AID_WIFI, 3002, 3003),
        cap_eff=0x0000000024803420,
        cap_names=("CAP_NET_ADMIN", "CAP_SYS_NICE", "CAP_SYS_PTRACE", "CAP_BLOCK_SUSPEND", "CAP_IPC_LOCK"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "surfaceflinger": RuntimeProcessConstraint(
        domain="surfaceflinger",
        pid=1050,
        uid=AID_SYSTEM,
        gid=AID_GRAPHICS,
        user_name="system",
        groups=(AID_GRAPHICS, AID_INPUT, AID_SYSTEM),
        cap_eff=0x0000000000800000,
        cap_names=("CAP_SYS_NICE",),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load",),
    ),
    "vendor_diag_service": RuntimeProcessConstraint(
        domain="vendor_diag_service",
        pid=912,
        uid=AID_SYSTEM,
        gid=AID_SYSTEM,
        user_name="system",
        groups=(AID_SYSTEM, AID_LOG, AID_AUDIO),
        cap_eff=0x0000000000001002,
        cap_names=("CAP_DAC_OVERRIDE", "CAP_NET_ADMIN"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "hal_perf_oem_default": RuntimeProcessConstraint(
        domain="hal_perf_oem_default",
        pid=945,
        uid=AID_SYSTEM,
        gid=AID_SYSTEM,
        user_name="system",
        groups=(AID_SYSTEM,),
        cap_eff=0x0000000000800002,
        cap_names=("CAP_DAC_OVERRIDE", "CAP_SYS_NICE"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "init": RuntimeProcessConstraint(
        domain="init",
        pid=1,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT,),
        cap_eff=0x000001FFFFFFFFFF,
        cap_names=("CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SETUID", "CAP_SETGID"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "vendor_init": RuntimeProcessConstraint(
        domain="vendor_init",
        pid=410,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT,),
        cap_eff=0x000001FFFFFFFFFF,
        cap_names=("CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "kernel": RuntimeProcessConstraint(
        domain="kernel",
        pid=2,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT,),
        cap_eff=0x000001FFFFFFFFFF,
        cap_names=("CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "CAP_SYS_RAWIO"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "ueventd": RuntimeProcessConstraint(
        domain="ueventd",
        pid=312,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT,),
        cap_eff=0x0000000008000003,
        cap_names=("CAP_MKNOD", "CAP_DAC_OVERRIDE", "CAP_CHOWN"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "zygote": RuntimeProcessConstraint(
        domain="zygote",
        pid=612,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT, AID_SYSTEM),
        cap_eff=0x00000000002001C2,
        cap_names=("CAP_SETUID", "CAP_SETGID", "CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "CAP_SETPCAP"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "app_zygote": RuntimeProcessConstraint(
        domain="app_zygote",
        pid=3010,
        uid=AID_APP_ZYGOTE,
        gid=AID_APP_ZYGOTE,
        user_name="u0_a990_z",
        groups=(AID_APP_ZYGOTE,),
        cap_eff=0x00000000000000C0,
        cap_names=("CAP_SETUID", "CAP_SETGID"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_APP_ZYGOTE",
        mount_namespace_id="mnt:[4026532210]",
        mounts=DEFAULT_MOUNTS_APP_SANDBOX,
        blocked_syscalls=("ptrace", "bpf", "mount", "kexec_load"),
    ),
    "priv_app": RuntimeProcessConstraint(
        domain="priv_app",
        pid=13200,
        uid=AID_PRIV_APP,
        gid=AID_PRIV_APP,
        user_name="u0_a120",
        groups=(AID_PRIV_APP, AID_INET),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_APP",
        mount_namespace_id="mnt:[4026532820]",
        mounts=DEFAULT_MOUNTS_APP_SANDBOX,
        blocked_syscalls=("ptrace", "bpf", "mount", "kexec_load", "init_module"),
    ),
    "platform_app": RuntimeProcessConstraint(
        domain="platform_app",
        pid=12450,
        uid=AID_PLATFORM_APP,
        gid=AID_PLATFORM_APP,
        user_name="u0_a50",
        groups=(AID_PLATFORM_APP, AID_INET),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_APP",
        mount_namespace_id="mnt:[4026532800]",
        mounts=DEFAULT_MOUNTS_APP_SANDBOX,
        blocked_syscalls=("ptrace", "bpf", "mount", "kexec_load", "init_module"),
    ),
    "system_app": RuntimeProcessConstraint(
        domain="system_app",
        pid=5120,
        uid=AID_SYSTEM,
        gid=AID_SYSTEM,
        user_name="system",
        groups=(AID_SYSTEM, AID_INET, AID_LOG),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "shell": RuntimeProcessConstraint(
        domain="shell",
        pid=19410,
        uid=AID_SHELL,
        gid=AID_SHELL,
        user_name="shell",
        groups=(AID_SHELL, AID_LOG, AID_INET, AID_ADB),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "adbd": RuntimeProcessConstraint(
        domain="adbd",
        pid=1420,
        uid=AID_SHELL,
        gid=AID_SHELL,
        user_name="shell",
        groups=(AID_SHELL, AID_ADB, AID_LOG, AID_INET),
        cap_eff=0x00000000000000C0,
        cap_names=("CAP_SETUID", "CAP_SETGID"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "mediaserver": RuntimeProcessConstraint(
        domain="mediaserver",
        pid=1190,
        uid=AID_MEDIA,
        gid=AID_MEDIA,
        user_name="media",
        groups=(AID_MEDIA, AID_AUDIO, AID_CAMERA, AID_DRM, AID_INET),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_MEDIA",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("ptrace", "kexec_load", "init_module", "bpf"),
    ),
    "cameraserver": RuntimeProcessConstraint(
        domain="cameraserver",
        pid=1210,
        uid=AID_CAMERASERVER,
        gid=AID_CAMERA,
        user_name="cameraserver",
        groups=(AID_CAMERA, AID_AUDIO, AID_MEDIA, AID_GRAPHICS),
        cap_eff=0x0000000000800000,
        cap_names=("CAP_SYS_NICE",),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module", "bpf"),
    ),
    "hal_camera_default": RuntimeProcessConstraint(
        domain="hal_camera_default",
        pid=1012,
        uid=AID_CAMERASERVER,
        gid=AID_CAMERA,
        user_name="cameraserver",
        groups=(AID_CAMERA, AID_GRAPHICS, AID_SYSTEM),
        cap_eff=0x0000000000800000,
        cap_names=("CAP_SYS_NICE",),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_VENDOR_HAL",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "hal_graphics_composer_default": RuntimeProcessConstraint(
        domain="hal_graphics_composer_default",
        pid=1020,
        uid=AID_SYSTEM,
        gid=AID_GRAPHICS,
        user_name="system",
        groups=(AID_GRAPHICS, AID_SYSTEM),
        cap_eff=0x0000000000800000,
        cap_names=("CAP_SYS_NICE",),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_VENDOR_HAL",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "hal_keymint_default": RuntimeProcessConstraint(
        domain="hal_keymint_default",
        pid=960,
        uid=AID_KEYSTORE,
        gid=AID_KEYSTORE,
        user_name="keystore",
        groups=(AID_KEYSTORE,),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_VENDOR_HAL",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "hal_bluetooth_default": RuntimeProcessConstraint(
        domain="hal_bluetooth_default",
        pid=1035,
        uid=AID_BLUETOOTH,
        gid=AID_BLUETOOTH,
        user_name="bluetooth",
        groups=(AID_BLUETOOTH, AID_SYSTEM),
        cap_eff=0x0000000000800000,
        cap_names=("CAP_SYS_NICE",),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_VENDOR_HAL",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "keystore": RuntimeProcessConstraint(
        domain="keystore",
        pid=890,
        uid=AID_KEYSTORE,
        gid=AID_KEYSTORE,
        user_name="keystore",
        groups=(AID_KEYSTORE,),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module", "bpf"),
    ),
    "bluetooth": RuntimeProcessConstraint(
        domain="bluetooth",
        pid=4210,
        uid=AID_BLUETOOTH,
        gid=AID_BLUETOOTH,
        user_name="bluetooth",
        groups=(AID_BLUETOOTH, AID_INET),
        cap_eff=0x0000000000003000,
        cap_names=("CAP_NET_ADMIN", "CAP_NET_RAW"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_APP",
        mount_namespace_id="mnt:[4026532640]",
        mounts=DEFAULT_MOUNTS_APP_SANDBOX,
        blocked_syscalls=("ptrace", "kexec_load", "init_module"),
    ),
    "netd": RuntimeProcessConstraint(
        domain="netd",
        pid=740,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT, AID_INET),
        cap_eff=0x0000000000003400,
        cap_names=("CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_NET_BIND_SERVICE"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "vold": RuntimeProcessConstraint(
        domain="vold",
        pid=510,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT,),
        cap_eff=0x0000000000200003,
        cap_names=("CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE", "CAP_CHOWN"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "installd": RuntimeProcessConstraint(
        domain="installd",
        pid=820,
        uid=AID_ROOT,
        gid=AID_ROOT,
        user_name="root",
        groups=(AID_ROOT,),
        cap_eff=0x000000000000000B,
        cap_names=("CAP_DAC_OVERRIDE", "CAP_CHOWN", "CAP_FOWNER"),
        seccomp_mode=0,
        seccomp_profile="SECCOMP_FILTER_NONE",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=(),
    ),
    "logd": RuntimeProcessConstraint(
        domain="logd",
        pid=480,
        uid=AID_LOGD,
        gid=AID_LOGD,
        user_name="logd",
        groups=(AID_LOGD, AID_LOG),
        cap_eff=0x0000000440000000,
        cap_names=("CAP_SYSLOG", "CAP_AUDIT_CONTROL"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "lmkd": RuntimeProcessConstraint(
        domain="lmkd",
        pid=492,
        uid=AID_LMKD,
        gid=AID_LMKD,
        user_name="lmkd",
        groups=(AID_LMKD, AID_SYSTEM),
        cap_eff=0x0000000000800020,
        cap_names=("CAP_KILL", "CAP_SYS_NICE"),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "tombstoned": RuntimeProcessConstraint(
        domain="tombstoned",
        pid=530,
        uid=AID_TOMBSTONED,
        gid=AID_TOMBSTONED,
        user_name="tombstoned",
        groups=(AID_TOMBSTONED, AID_SYSTEM),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "servicemanager": RuntimeProcessConstraint(
        domain="servicemanager",
        pid=450,
        uid=AID_SYSTEM,
        gid=AID_SYSTEM,
        user_name="system",
        groups=(AID_SYSTEM,),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "hwservicemanager": RuntimeProcessConstraint(
        domain="hwservicemanager",
        pid=451,
        uid=AID_SYSTEM,
        gid=AID_SYSTEM,
        user_name="system",
        groups=(AID_SYSTEM,),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_SYSTEM",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
    "vndservicemanager": RuntimeProcessConstraint(
        domain="vndservicemanager",
        pid=452,
        uid=AID_SYSTEM,
        gid=AID_SYSTEM,
        user_name="system",
        groups=(AID_SYSTEM,),
        cap_eff=0,
        cap_names=(),
        seccomp_mode=2,
        seccomp_profile="SECCOMP_FILTER_VENDOR_HAL",
        mount_namespace_id="mnt:[4026531840]",
        mounts=DEFAULT_MOUNTS_FULL,
        blocked_syscalls=("kexec_load", "init_module"),
    ),
}

DEFAULT_DEVICE_NODES_DAC: dict[str, DeviceNodeDAC] = {
    "ashmem_device": DeviceNodeDAC("/dev/ashmem", "ashmem_device", 0o666, AID_ROOT, AID_ROOT, True, False),
    "dmabuf_system_heap_device": DeviceNodeDAC(
        "/dev/dma_heap/system", "dmabuf_system_heap_device", 0o666, AID_SYSTEM, AID_SYSTEM, True, False
    ),
    "binder_device": DeviceNodeDAC("/dev/binder", "binder_device", 0o666, AID_ROOT, AID_ROOT, True, False),
    "hwbinder_device": DeviceNodeDAC("/dev/hwbinder", "hwbinder_device", 0o666, AID_ROOT, AID_ROOT, True, False),
    "vndbinder_device": DeviceNodeDAC("/dev/vndbinder", "vndbinder_device", 0o660, AID_SYSTEM, AID_AUDIO, True, False),
    "audio_device": DeviceNodeDAC("/dev/snd/pcmC0D0p", "audio_device", 0o660, AID_SYSTEM, AID_AUDIO, True, False),
    "gpu_device": DeviceNodeDAC("/dev/kgsl-3d0", "gpu_device", 0o666, AID_ROOT, AID_GRAPHICS, True, False),
    "video_device": DeviceNodeDAC("/dev/video0", "video_device", 0o660, AID_CAMERASERVER, AID_CAMERA, True, False),
    "tee_device": DeviceNodeDAC("/dev/tee0", "tee_device", 0o660, AID_KEYSTORE, AID_KEYSTORE, True, False),
    "hci_attach_dev": DeviceNodeDAC("/dev/ttyHS0", "hci_attach_dev", 0o660, AID_BLUETOOTH, AID_BLUETOOTH, True, False),
    "oem_diag_device": DeviceNodeDAC("/dev/oem_diag", "oem_diag_device", 0o666, AID_SYSTEM, AID_SYSTEM, True, False),
    "oem_perf_device": DeviceNodeDAC("/dev/oem_perf_ioctl", "oem_perf_device", 0o666, AID_SYSTEM, AID_SYSTEM, True, False),
    "oem_logd_socket": DeviceNodeDAC("/dev/socket/oem_netlog", "oem_logd_socket", 0o666, AID_SYSTEM, AID_LOG, False, True),
    "zygote_socket": DeviceNodeDAC("/dev/socket/zygote", "zygote_socket", 0o660, AID_ROOT, AID_SYSTEM, False, True),
    "usap_pool_primary_socket": DeviceNodeDAC(
        "/dev/socket/usap_pool_primary", "usap_pool_primary_socket", 0o660, AID_ROOT, AID_SYSTEM, False, True
    ),
    "dnsproxyd_socket": DeviceNodeDAC("/dev/socket/dnsproxyd", "dnsproxyd_socket", 0o666, AID_ROOT, AID_INET, False, True),
    "fwmarkd_socket": DeviceNodeDAC("/dev/socket/fwmarkd", "fwmarkd_socket", 0o666, AID_ROOT, AID_INET, False, True),
    "lmkd_socket": DeviceNodeDAC("/dev/socket/lmkd", "lmkd_socket", 0o660, AID_ROOT, AID_SYSTEM, False, True),
    "tombstoned_crash_socket": DeviceNodeDAC(
        "/dev/socket/tombstoned_crash", "tombstoned_crash_socket", 0o666, AID_TOMBSTONED, AID_SYSTEM, False, True
    ),
    "logdw_socket": DeviceNodeDAC("/dev/socket/logdw", "logdw_socket", 0o222, AID_LOG, AID_LOG, False, True),
    "property_socket": DeviceNodeDAC("/dev/socket/property_service", "property_socket", 0o660, AID_ROOT, AID_SYSTEM, False, True),
    "vendor_persist_file": DeviceNodeDAC("/mnt/vendor/persist/audio_cal.bin", "vendor_persist_file", 0o660, AID_SYSTEM, AID_AUDIO, False, False),
    "root_block_device": DeviceNodeDAC("/dev/block/sda", "root_block_device", 0o600, AID_ROOT, AID_ROOT, False, False),
}


def parse_proc_mountinfo_text(text: str) -> tuple[MountEntry, ...]:
    """Parses raw /proc/<pid>/mountinfo text into MountEntry tuples."""
    entries: list[MountEntry] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_parts = left.split()
        right_parts = right.split()
        if len(left_parts) < 6 or len(right_parts) < 2:
            continue
        mount_point = left_parts[4]
        mount_opts = tuple(o.strip() for o in left_parts[5].split(",") if o.strip())
        fs_type = right_parts[0]
        source_dev = right_parts[1]
        entries.append(MountEntry(mount_point, fs_type, mount_opts, source_dev))
    return tuple(entries)


def check_dac_write_access(proc: RuntimeProcessConstraint, node: DeviceNodeDAC) -> tuple[bool, str]:
    """Evaluates standard POSIX DAC uid/gid/mode write access + CAP_DAC_OVERRIDE."""
    if proc.uid == 0 or proc.has_capability("CAP_DAC_OVERRIDE"):
        return True, "Allowed via root UID or CAP_DAC_OVERRIDE"

    mode = node.mode
    if proc.uid == node.uid:
        if mode & 0o200:
            return True, f"Owner UID {proc.uid} matches {node.path} (0{mode:03o})"
        return False, f"Owner UID {proc.uid} lacks write bit on {node.path} (0{mode:03o})"

    if proc.gid == node.gid or node.gid in proc.groups:
        if mode & 0o020:
            return True, f"Group GID {node.gid} matches process groups on {node.path} (0{mode:03o})"
        return False, f"Group GID {node.gid} lacks group write bit on {node.path} (0{mode:03o})"

    if mode & 0o002:
        return True, f"World-writable mode 0{mode:03o} on {node.path}"

    return (
        False,
        f"DAC UID/GID mismatch: domain '{proc.domain}' (uid={proc.uid}, gid={proc.gid}) cannot access {node.path} "
        f"(owner={node.uid}:{node.gid}, mode=0{mode:03o})",
    )


def check_mount_namespace_visibility(proc: RuntimeProcessConstraint, target_path: str) -> tuple[bool, str]:
    """Checks whether target_path is mounted and writable in the process's /proc/<pid>/mountinfo."""
    if not proc.mounts:
        return True, "No mountinfo restrictions recorded"

    # Match longest prefix mount point
    best_mount: MountEntry | None = None
    for m in proc.mounts:
        mp = m.mount_point.rstrip("/") or "/"
        if target_path == mp or target_path.startswith(mp + "/") or mp == "/":
            if best_mount is None or len(mp) > len(best_mount.mount_point.rstrip("/") or "/"):
                best_mount = m

    if best_mount is None:
        return False, f"Path {target_path} not present in mount namespace {proc.mount_namespace_id}"

    # Specific check for /mnt/vendor/persist when only "/" is mounted ro
    if target_path.startswith("/mnt/vendor/") and best_mount.mount_point == "/":
        return (
            False,
            f"Mount namespace {proc.mount_namespace_id} for '{proc.domain}' hides /mnt/vendor/* (not mounted in sandbox)",
        )

    if not best_mount.is_writable:
        return (
            False,
            f"Mount point '{best_mount.mount_point}' ({best_mount.fs_type}) is mounted read-only {best_mount.options} "
            f"in {proc.mount_namespace_id}",
        )

    return True, f"Visible and rw under mount point '{best_mount.mount_point}'"


def check_seccomp_syscall_allowed(proc: RuntimeProcessConstraint, edge_type: EdgeType) -> tuple[bool, str]:
    """Verifies that the syscalls required to exercise an SELinux edge are permitted by seccomp-bpf."""
    blocked = set(proc.blocked_syscalls)
    if not blocked:
        return True, f"Seccomp profile {proc.seccomp_profile} permits all required syscalls"

    if edge_type == EdgeType.CAN_PTRACE_OR_SIG and "ptrace" in blocked:
        return (
            False,
            f"Seccomp profile {proc.seccomp_profile} blocks syscall 'ptrace' (__NR_ptrace=117 on arm64)",
        )

    if edge_type == EdgeType.CAN_RW_UNIX_SOCKET and ("connect" in blocked or "socket" in blocked):
        return (
            False,
            f"Seccomp profile {proc.seccomp_profile} blocks AF_UNIX 'socket'/'connect' syscalls",
        )

    if edge_type == EdgeType.CAN_DOMAIN_TRANSITION and "execve" in blocked:
        return (
            False,
            f"Seccomp profile {proc.seccomp_profile} blocks 'execve' domain transition entrypoint",
        )

    return True, f"Permitted by {proc.seccomp_profile}"


class RuntimePruner:
    """Prunes theoretical SELinux edges using DAC UID/GID/Caps, mountinfo, and seccomp-bpf filters."""

    def __init__(
        self,
        process_constraints: dict[str, RuntimeProcessConstraint] | None = None,
        device_nodes: dict[str, DeviceNodeDAC] | None = None,
    ) -> None:
        self.process_constraints: dict[str, RuntimeProcessConstraint] = dict(DEFAULT_PROCESS_CONSTRAINTS)
        if process_constraints:
            self.process_constraints.update(process_constraints)

        self.device_nodes: dict[str, DeviceNodeDAC] = dict(DEFAULT_DEVICE_NODES_DAC)
        if device_nodes:
            self.device_nodes.update(device_nodes)

    @classmethod
    def from_snapshot_dir(cls, snapshot_dir: str | Path | None) -> "RuntimePruner":
        if snapshot_dir is None:
            return cls()
        path = Path(snapshot_dir)
        if path.is_file():
            path = path.parent
        rt_json = path / "runtime_state.json"
        if not rt_json.exists():
            return cls()

        data = json.loads(rt_json.read_text(encoding="utf-8"))
        proc_map: dict[str, RuntimeProcessConstraint] = {}
        for item in data.get("processes", []):
            parsed_mounts: list[MountEntry] = []
            for m in item.get("mounts", []):
                raw_opts = m.get("options", ["rw"])
                if isinstance(raw_opts, str):
                    opts_tuple = tuple(o.strip() for o in raw_opts.split(",") if o.strip())
                else:
                    opts_tuple = tuple(str(o) for o in raw_opts)
                parsed_mounts.append(
                    MountEntry(
                        mount_point=m["mount_point"],
                        fs_type=m.get("fs_type", "tmpfs"),
                        options=opts_tuple or ("rw",),
                        source_dev=m.get("source_dev", "none"),
                    )
                )
            mounts = tuple(parsed_mounts)
            cap_val = item.get("cap_eff", 0)
            if isinstance(cap_val, str):
                cap_val = int(cap_val, 16) if cap_val.startswith("0x") else int(cap_val)
            proc = RuntimeProcessConstraint(
                domain=item["domain"],
                pid=int(item.get("pid", 1000)),
                uid=int(item.get("uid", 1000)),
                gid=int(item.get("gid", 1000)),
                user_name=item.get("user_name", item["domain"]),
                groups=tuple(int(g) for g in item.get("groups", [])),
                cap_eff=int(cap_val),
                cap_names=tuple(item.get("cap_names", [])),
                seccomp_mode=int(item.get("seccomp_mode", 2)),
                seccomp_profile=item.get("seccomp_profile", "SECCOMP_FILTER_SYSTEM"),
                mount_namespace_id=item.get("mount_namespace_id", "mnt:[4026531840]"),
                mounts=mounts or DEFAULT_MOUNTS_FULL,
                blocked_syscalls=tuple(item.get("blocked_syscalls", [])),
            )
            proc_map[proc.domain] = proc

        dev_map: dict[str, DeviceNodeDAC] = {}
        for item in data.get("device_nodes", []):
            mode_val = item.get("mode", 0o660)
            if isinstance(mode_val, str):
                mode_val = int(mode_val, 8)
            node = DeviceNodeDAC(
                path=item["path"],
                selinux_type=item["selinux_type"],
                mode=int(mode_val),
                uid=int(item.get("uid", 0)),
                gid=int(item.get("gid", 0)),
                is_chr_dev=bool(item.get("is_chr_dev", True)),
                is_socket=bool(item.get("is_socket", False)),
            )
            dev_map[node.selinux_type] = node

        return cls(process_constraints=proc_map, device_nodes=dev_map)

    def get_process_constraint(self, domain: str) -> RuntimeProcessConstraint:
        if domain in self.process_constraints:
            return self.process_constraints[domain]
        return RuntimeProcessConstraint(
            domain=domain,
            pid=2000,
            uid=AID_SYSTEM,
            gid=AID_SYSTEM,
            user_name=domain,
            groups=(AID_SYSTEM,),
            cap_eff=0,
            cap_names=(),
            seccomp_mode=2,
            seccomp_profile="SECCOMP_FILTER_SYSTEM",
            mount_namespace_id="mnt:[4026531840]",
            mounts=DEFAULT_MOUNTS_FULL,
            blocked_syscalls=(),
        )

    def evaluate_edge(self, edge: GraphEdge) -> GraphEdge:
        """Evaluates a GraphEdge against runtime DAC, mountinfo, and seccomp constraints."""
        src_proc = self.get_process_constraint(edge.source)
        tgt_proc = self.get_process_constraint(edge.target)

        # 1. Seccomp-BPF intersection check
        ok_seccomp, reason_seccomp = check_seccomp_syscall_allowed(src_proc, edge.edge_type)
        if not ok_seccomp:
            edge.pruned = True
            edge.pruned_by = "SECCOMP_SYSCALL_BLOCKED"
            edge.prune_reason = reason_seccomp
            return edge

        # 2. Ptrace UID / CAP_SYS_PTRACE check
        if edge.edge_type == EdgeType.CAN_PTRACE_OR_SIG:
            if (
                src_proc.uid != 0
                and src_proc.uid != tgt_proc.uid
                and not src_proc.has_capability("CAP_SYS_PTRACE")
            ):
                edge.pruned = True
                edge.pruned_by = "DAC_UID_MISMATCH"
                edge.prune_reason = (
                    f"UID boundary violation: '{edge.source}' (uid={src_proc.uid}) cannot ptrace "
                    f"'{edge.target}' (uid={tgt_proc.uid}) without CAP_SYS_PTRACE"
                )
                return edge

        # 3. Device / Socket DAC & Mount Namespace check
        dev_type = edge.details.get("device_type") or edge.details.get("socket_type") or edge.target
        if dev_type in self.device_nodes:
            dev_node = self.device_nodes[dev_type]
            ok_mnt, reason_mnt = check_mount_namespace_visibility(src_proc, dev_node.path)
            if not ok_mnt:
                edge.pruned = True
                edge.pruned_by = "MOUNT_NAMESPACE_ISOLATION"
                edge.prune_reason = reason_mnt
                return edge

            ok_dac, reason_dac = check_dac_write_access(src_proc, dev_node)
            if not ok_dac:
                edge.pruned = True
                edge.pruned_by = "DAC_UID_MISMATCH"
                edge.prune_reason = reason_dac
                return edge

        return edge

    def prune_edges(self, edges: list[GraphEdge]) -> tuple[list[GraphEdge], list[GraphEdge]]:
        """Partitions edges into (viable_edges, pruned_edges)."""
        viable: list[GraphEdge] = []
        pruned: list[GraphEdge] = []
        for edge in edges:
            evaluated = self.evaluate_edge(edge)
            if evaluated.pruned:
                pruned.append(evaluated)
            else:
                viable.append(evaluated)
        return viable, pruned
