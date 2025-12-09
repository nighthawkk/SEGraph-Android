"""Core data models for SEGraph-Android."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class NodeType(str, Enum):
    """Supported node types in the SEGraph attack graph."""

    DOMAIN = "DOMAIN"
    BINDER_SERVICE = "BINDER_SERVICE"
    FILE_DEVICE = "FILE_DEVICE"
    SOCKET = "SOCKET"


class EdgeType(str, Enum):
    """Supported weighted, actionable edge types in SEGraph-Android."""

    CAN_BINDER_CALL = "CAN_BINDER_CALL"
    CAN_PASS_FD = "CAN_PASS_FD"
    CAN_RW_UNIX_SOCKET = "CAN_RW_UNIX_SOCKET"
    CAN_DOMAIN_TRANSITION = "CAN_DOMAIN_TRANSITION"
    CAN_PTRACE_OR_SIG = "CAN_PTRACE_OR_SIG"
    CAN_IOCTL_CHR_DEV = "CAN_IOCTL_CHR_DEV"


class RiskLevel(str, Enum):
    """Severity rating for OEM over-privilege and ioctl attack surface findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


IOCTL_SUBSYSTEM_MAP: dict[int, str] = {
    0x41: "ALSA Audio ('A' / sound/asound.h)",
    0x62: "Binder / DMA-BUF ('b' / linux/android/binder.h)",
    0x64: "DRM / GPU ('d' / drm/drm.h)",
    0x76: "V4L2 Video4Linux ('V' / linux/videodev2.h)",
    0x77: "Android Ashmem ('w' / linux/ashmem.h)",
    0x49: "ION Memory Heap ('I' / linux/ion.h)",
    0x4B: "KGSL Adreno GPU ('K' / msm_kgsl.h)",
    0x89: "Network Socket ('0x89' / sockios.h)",
    0xC0: "Vendor OEM Diagnostic ('0xC0' / custom driver)",
    0xD0: "Vendor OEM Performance Booster ('0xD0' / custom driver)",
}


def decode_ioctl_subsystem(cmd_val: int) -> str:
    """Decodes the 8-bit Linux _IOC_TYPE field ((cmd >> 8) & 0xff) into a human-readable subsystem."""
    ioc_type = (cmd_val >> 8) & 0xFF
    if ioc_type in IOCTL_SUBSYSTEM_MAP:
        return IOCTL_SUBSYSTEM_MAP[ioc_type]
    if 0x20 <= ioc_type <= 0x7E:
        return f"Driver Type '{chr(ioc_type)}' (0x{ioc_type:02x})"
    return f"Custom Driver Type 0x{ioc_type:02x}"


@dataclass(frozen=True)
class SEPolicyRule:
    """Represents a standard SELinux access vector (AV) rule."""

    rule_type: str
    source: str
    target: str
    tclass: str
    perms: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_type": self.rule_type,
            "source": self.source,
            "target": self.target,
            "tclass": self.tclass,
            "perms": list(self.perms),
        }


@dataclass(frozen=True)
class AllowXpermRule:
    """Represents an SELinux extended permission rule (allowxperm ... ioctl { ... })."""

    source: str
    target: str
    tclass: str
    operation: str = "ioctl"
    ranges: tuple[tuple[int, int], ...] = ()

    @property
    def total_commands(self) -> int:
        total = 0
        for lo, hi in self.ranges:
            if hi >= lo:
                total += (hi - lo) + 1
        return total

    @property
    def is_broad(self) -> bool:
        return self.total_commands >= 256 or any((hi - lo) >= 0xFF for lo, hi in self.ranges)

    def format_ranges(self) -> str:
        if not self.ranges:
            return "unrestricted (all 0x0000-0xffff)"
        parts: list[str] = []
        for lo, hi in self.ranges:
            if lo == hi:
                parts.append(f"0x{lo:04x}")
            else:
                parts.append(f"0x{lo:04x}-0x{hi:04x}")
        return ", ".join(parts)

    def subsystems(self) -> list[str]:
        seen: list[str] = []
        for lo, hi in self.ranges:
            sub = decode_ioctl_subsystem(lo)
            if sub not in seen:
                seen.append(sub)
            sub_hi = decode_ioctl_subsystem(hi)
            if sub_hi not in seen:
                seen.append(sub_hi)
        return seen

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "tclass": self.tclass,
            "operation": self.operation,
            "ranges": [[lo, hi] for lo, hi in self.ranges],
            "formatted_ranges": self.format_ranges(),
            "total_commands": self.total_commands,
            "subsystems": self.subsystems(),
        }


@dataclass(frozen=True)
class TypeTransitionRule:
    """Represents an SELinux type_transition rule."""

    source: str
    target: str
    tclass: str
    default_type: str
    object_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ParsedSEPolicy:
    """Container for parsed SELinux binary or CIL/TE policy contents."""

    domains: set[str] = field(default_factory=set)
    types: set[str] = field(default_factory=set)
    attributes: dict[str, set[str]] = field(default_factory=dict)
    permissive_domains: set[str] = field(default_factory=set)
    allow_rules: list[SEPolicyRule] = field(default_factory=list)
    allowxperm_rules: list[AllowXpermRule] = field(default_factory=list)
    transitions: list[TypeTransitionRule] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def expand_type_or_attr(self, symbol: str) -> set[str]:
        if symbol in self.attributes and self.attributes[symbol]:
            return set(self.attributes[symbol])
        return {symbol}


@dataclass(frozen=True)
class ServiceContextEntry:
    """Represents a Binder/HwBinder/VndBinder service mapping."""

    service_name: str
    selinux_context: str
    selinux_type: str
    bus_type: str = "binder"
    owner_domain: str | None = None
    is_cpp_native: bool = True
    exposed_interfaces: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "service_name": self.service_name,
            "selinux_context": self.selinux_context,
            "selinux_type": self.selinux_type,
            "bus_type": self.bus_type,
            "owner_domain": self.owner_domain,
            "is_cpp_native": self.is_cpp_native,
            "exposed_interfaces": list(self.exposed_interfaces),
        }


@dataclass(frozen=True)
class MountEntry:
    """Represents an entry from /proc/<pid>/mountinfo."""

    mount_point: str
    fs_type: str
    options: tuple[str, ...] = ("rw",)
    source_dev: str = "none"

    @property
    def is_writable(self) -> bool:
        return "rw" in self.options and "ro" not in self.options

    def to_dict(self) -> dict[str, Any]:
        return {
            "mount_point": self.mount_point,
            "fs_type": self.fs_type,
            "options": list(self.options),
            "source_dev": self.source_dev,
            "is_writable": self.is_writable,
        }


@dataclass(frozen=True)
class RuntimeProcessConstraint:
    """Represents live runtime constraints (/proc/<pid>/status, mountinfo, attr/current, seccomp)."""

    domain: str
    pid: int
    uid: int
    gid: int
    user_name: str = "system"
    groups: tuple[int, ...] = ()
    cap_eff: int = 0
    cap_names: tuple[str, ...] = ()
    seccomp_mode: int = 2
    seccomp_profile: str = "SECCOMP_FILTER_NONE"
    mount_namespace_id: str = "mnt:[4026531840]"
    mounts: tuple[MountEntry, ...] = ()
    blocked_syscalls: tuple[str, ...] = ()

    def has_capability(self, cap_name: str) -> bool:
        return cap_name in self.cap_names

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "pid": self.pid,
            "uid": self.uid,
            "gid": self.gid,
            "user_name": self.user_name,
            "groups": list(self.groups),
            "cap_eff": f"0x{self.cap_eff:016x}",
            "cap_names": list(self.cap_names),
            "seccomp_mode": self.seccomp_mode,
            "seccomp_profile": self.seccomp_profile,
            "mount_namespace_id": self.mount_namespace_id,
            "mounts": [m.to_dict() for m in self.mounts],
            "blocked_syscalls": list(self.blocked_syscalls),
        }


@dataclass(frozen=True)
class DeviceNodeDAC:
    """Represents filesystem DAC owner/group/mode bits for a device node or socket."""

    path: str
    selinux_type: str
    mode: int
    uid: int
    gid: int
    is_chr_dev: bool = True
    is_socket: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "selinux_type": self.selinux_type,
            "mode": f"0{self.mode:03o}",
            "uid": self.uid,
            "gid": self.gid,
            "is_chr_dev": self.is_chr_dev,
            "is_socket": self.is_socket,
        }


@dataclass
class GraphNode:
    """Node in the SEGraph directed attack graph."""

    node_id: str
    label: str
    node_type: NodeType
    selinux_type: str
    selinux_context: str
    properties: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "label": self.label,
            "node_type": self.node_type.value,
            "selinux_type": self.selinux_type,
            "selinux_context": self.selinux_context,
            "properties": self.properties,
        }


@dataclass
class GraphEdge:
    """Weighted, actionable edge in the SEGraph directed attack graph."""

    source: str
    target: str
    edge_type: EdgeType
    weight: float
    viability_score: int
    label: str
    service_or_node: str
    permissions: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)
    pruned: bool = False
    pruned_by: str | None = None
    prune_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "edge_type": self.edge_type.value,
            "weight": round(self.weight, 3),
            "viability_score": self.viability_score,
            "label": self.label,
            "service_or_node": self.service_or_node,
            "permissions": list(self.permissions),
            "details": self.details,
            "pruned": self.pruned,
            "pruned_by": self.pruned_by,
            "prune_reason": self.prune_reason,
        }


@dataclass(frozen=True)
class PivotHop:
    """Single hop within a multi-hop privilege escalation path."""

    step_index: int
    source: str
    target: str
    edge_type: str
    display_edge: str
    via_resource: str
    weight: float
    exposed_interfaces: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "source": self.source,
            "target": self.target,
            "edge_type": self.edge_type,
            "display_edge": self.display_edge,
            "via_resource": self.via_resource,
            "weight": round(self.weight, 3),
            "exposed_interfaces": list(self.exposed_interfaces),
            "details": self.details,
        }


@dataclass(frozen=True)
class PivotPath:
    """Ranked multi-hop privilege escalation path between two SELinux domains."""

    rank: int
    source: str
    target: str
    score: int
    viability_label: str
    category: str
    hops: tuple[PivotHop, ...]
    pre_hop: PivotHop | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "source": self.source,
            "target": self.target,
            "score": self.score,
            "viability_label": self.viability_label,
            "category": self.category,
            "pre_hop": self.pre_hop.to_dict() if self.pre_hop else None,
            "hops": [h.to_dict() for h in self.hops],
        }


@dataclass(frozen=True)
class OEMDiffFinding:
    """Represents an over-privileged service, HAL, socket, or device node in OEM firmware vs AOSP."""

    target_name: str
    edge_type: str
    exposed_resource: str
    risk: str
    source_domain: str
    owner_domain: str
    rationale: str
    ioctl_ranges: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IoctlAuditFinding:
    """Represents an ioctl / allowxperm audit finding for a character device."""

    domain: str
    device_type: str
    device_path: str
    has_xperm_restriction: bool
    allowed_ranges: str
    command_count: int
    subsystem: str
    risk: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
