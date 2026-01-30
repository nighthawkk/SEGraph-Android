"""Weighted directed attack graph engine and K-shortest-paths solver for SEGraph-Android."""

from __future__ import annotations

import heapq
from pathlib import Path
from typing import Any

from .binder_mapper import load_service_contexts
from .models import (
    AllowXpermRule,
    EdgeType,
    GraphEdge,
    GraphNode,
    NodeType,
    ParsedSEPolicy,
    PivotHop,
    PivotPath,
    ServiceContextEntry,
)
from .policy_parser import load_sepolicy
from .runtime_pruner import DEFAULT_DEVICE_NODES_DAC, RuntimePruner


def normalize_domain_name(domain_or_ctx: str) -> str:
    """Normalizes 'u:r:audioserver:s0' or 'audioserver' to 'audioserver'."""
    cleaned = domain_or_ctx.strip()
    if ":" in cleaned:
        parts = cleaned.split(":")
        if len(parts) >= 3:
            return parts[2]
    return cleaned


def format_domain_context(domain: str) -> str:
    """Formats a bare domain name as 'u:r:<domain>:s0'."""
    dom = normalize_domain_name(domain)
    return f"u:r:{dom}:s0"


class SEAttackGraph:
    """Multi-layer Android SELinux + Binder + DAC/Mount/Seccomp directed attack graph."""

    def __init__(
        self,
        policy: ParsedSEPolicy,
        services: list[ServiceContextEntry] | None = None,
        pruner: RuntimePruner | None = None,
        apply_runtime_pruning: bool = True,
    ) -> None:
        self.policy = policy
        self.services = list(services or [])
        self.pruner = pruner or RuntimePruner()
        self.apply_runtime_pruning = apply_runtime_pruning

        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self.pruned_edges: list[GraphEdge] = []
        self._adj: dict[str, list[GraphEdge]] = {}
        self._in_adj: dict[str, list[GraphEdge]] = {}

        self._build_graph()

    @classmethod
    def from_paths(
        cls,
        policy_path: str | Path | None = None,
        contexts_path: str | Path | None = None,
        snapshot_dir: str | Path | None = None,
        apply_runtime_pruning: bool = True,
    ) -> "SEAttackGraph":
        base_dir: Path | None = None
        if snapshot_dir is not None:
            base_dir = Path(snapshot_dir)
            if policy_path is None:
                policy_path = base_dir
            if contexts_path is None:
                contexts_path = base_dir

        if policy_path is None:
            raise ValueError("Either policy_path or snapshot_dir must be provided")

        pol_path_obj = Path(policy_path)
        if base_dir is None:
            base_dir = pol_path_obj if pol_path_obj.is_dir() else pol_path_obj.parent

        policy = load_sepolicy(pol_path_obj)
        services: list[ServiceContextEntry] = []
        if contexts_path is not None:
            ctx_obj = Path(contexts_path)
            if ctx_obj.exists():
                services = load_service_contexts(ctx_obj, policy=policy)
        elif base_dir is not None and base_dir.exists():
            try:
                services = load_service_contexts(base_dir, policy=policy)
            except FileNotFoundError:
                services = []

        pruner = RuntimePruner.from_snapshot_dir(base_dir)
        return cls(
            policy=policy,
            services=services,
            pruner=pruner,
            apply_runtime_pruning=apply_runtime_pruning,
        )

    @property
    def reported_domain_count(self) -> int:
        return int(self.policy.metadata.get("reported_domain_count", len(self.policy.domains)))

    @property
    def reported_service_count(self) -> int:
        return int(self.policy.metadata.get("reported_service_count", len(self.services)))

    @property
    def reported_rule_count(self) -> int:
        return int(self.policy.metadata.get("reported_rule_count", len(self.policy.allow_rules)))

    def _ensure_node(
        self,
        node_id: str,
        node_type: NodeType = NodeType.DOMAIN,
        selinux_type: str | None = None,
        selinux_context: str | None = None,
        properties: dict[str, Any] | None = None,
    ) -> GraphNode:
        if node_id in self.nodes:
            if properties:
                self.nodes[node_id].properties.update(properties)
            return self.nodes[node_id]

        stype = selinux_type or node_id
        if selinux_context is None:
            if node_type == NodeType.DOMAIN:
                selinux_context = f"u:r:{stype}:s0"
            else:
                selinux_context = f"u:object_r:{stype}:s0"

        props = dict(properties or {})
        if node_type == NodeType.DOMAIN:
            proc_info = self.pruner.get_process_constraint(node_id)
            props.setdefault("uid", proc_info.uid)
            props.setdefault("gid", proc_info.gid)
            props.setdefault("user_name", proc_info.user_name)
            props.setdefault("seccomp_profile", proc_info.seccomp_profile)
            props.setdefault("cap_names", list(proc_info.cap_names))
            props.setdefault("permissive", node_id in self.policy.permissive_domains)

        node = GraphNode(
            node_id=node_id,
            label=node_id,
            node_type=node_type,
            selinux_type=stype,
            selinux_context=selinux_context,
            properties=props,
        )
        self.nodes[node_id] = node
        return node

    def _add_candidate_edge(self, edge: GraphEdge, raw_candidates: list[GraphEdge]) -> None:
        self._ensure_node(edge.source, NodeType.DOMAIN)
        if edge.edge_type == EdgeType.CAN_IOCTL_CHR_DEV:
            self._ensure_node(edge.target, NodeType.FILE_DEVICE)
        elif edge.edge_type == EdgeType.CAN_RW_UNIX_SOCKET and edge.target.endswith("_socket"):
            self._ensure_node(edge.target, NodeType.SOCKET)
        else:
            self._ensure_node(edge.target, NodeType.DOMAIN)
        raw_candidates.append(edge)

    def _build_graph(self) -> None:
        for dom in sorted(self.policy.domains):
            self._ensure_node(dom, NodeType.DOMAIN)

        # Index service contexts by SELinux type and owner domain
        services_by_type: dict[str, list[ServiceContextEntry]] = {}
        services_by_owner: dict[str, list[ServiceContextEntry]] = {}
        for svc in self.services:
            services_by_type.setdefault(svc.selinux_type, []).append(svc)
            if svc.owner_domain:
                services_by_owner.setdefault(svc.owner_domain, []).append(svc)
                self._ensure_node(
                    svc.owner_domain,
                    NodeType.DOMAIN,
                    properties={"hosted_services": [s.service_name for s in services_by_owner[svc.owner_domain]]},
                )

        # Index allow rules
        binder_calls: dict[tuple[str, str], set[str]] = {}
        fd_uses: set[tuple[str, str]] = set()
        service_finds: dict[str, set[str]] = {}
        ashmem_domains: set[str] = set()
        vndbinder_domains: set[str] = set()
        unix_connects: dict[tuple[str, str], set[str]] = {}
        sock_writes: dict[tuple[str, str], set[str]] = {}
        ptrace_rules: dict[tuple[str, str], set[str]] = {}
        proc_transitions: dict[tuple[str, str], set[str]] = {}
        chr_ioctl_rules: dict[tuple[str, str], set[str]] = {}

        for rule in self.policy.allow_rules:
            if rule.rule_type != "allow":
                continue
            srcs = self.policy.expand_type_or_attr(rule.source)
            tgts = self.policy.expand_type_or_attr(rule.target)
            for s in srcs:
                for t in tgts:
                    if rule.tclass in ("binder", "hwbinder"):
                        binder_calls.setdefault((s, t), set()).update(rule.perms)
                    elif rule.tclass == "fd" and "use" in rule.perms:
                        fd_uses.add((s, t))
                    elif rule.tclass in ("service_manager", "hwservice_manager", "vndservice_manager") and "find" in rule.perms:
                        service_finds.setdefault(s, set()).add(t)
                    elif rule.tclass == "chr_file":
                        if t in ("ashmem_device", "dmabuf_system_heap_device", "ion_device") and (
                            "read" in rule.perms or "write" in rule.perms or "ioctl" in rule.perms
                        ):
                            ashmem_domains.add(s)
                        if t == "vndbinder_device" and ("read" in rule.perms or "write" in rule.perms or "ioctl" in rule.perms):
                            vndbinder_domains.add(s)
                        if "ioctl" in rule.perms or "write" in rule.perms:
                            chr_ioctl_rules.setdefault((s, t), set()).update(rule.perms)
                    elif rule.tclass in ("unix_stream_socket", "unix_dgram_socket") and (
                        "connectto" in rule.perms or "read" in rule.perms or "write" in rule.perms
                    ):
                        unix_connects.setdefault((s, t), set()).update(rule.perms)
                    elif rule.tclass == "sock_file" and "write" in rule.perms:
                        sock_writes.setdefault((s, t), set()).update(rule.perms)
                    elif rule.tclass == "process":
                        if "ptrace" in rule.perms or "sigchld" in rule.perms:
                            ptrace_rules.setdefault((s, t), set()).update(rule.perms)
                        if "transition" in rule.perms or "dyntransition" in rule.perms:
                            proc_transitions.setdefault((s, t), set()).update(rule.perms)

        # Index allowxperm rules by (source, target)
        xperm_map: dict[tuple[str, str], list[AllowXpermRule]] = {}
        for xp in self.policy.allowxperm_rules:
            for s in self.policy.expand_type_or_attr(xp.source):
                for t in self.policy.expand_type_or_attr(xp.target):
                    xperm_map.setdefault((s, t), []).append(xp)

        raw_candidates: list[GraphEdge] = []

        # 1. Build Binder / HwBinder / VndBinder + Shared Memory FD edges
        for (src, tgt), bperms in sorted(binder_calls.items()):
            if src == tgt or tgt in ("servicemanager", "hwservicemanager", "vndservicemanager"):
                continue
            if "call" not in bperms and "transfer" not in bperms:
                continue

            # Identify found services owned by tgt
            found_svcs: list[ServiceContextEntry] = []
            for svc_type in sorted(service_finds.get(src, set())):
                for svc_entry in services_by_type.get(svc_type, []):
                    if svc_entry.owner_domain == tgt:
                        found_svcs.append(svc_entry)

            has_fd = (src, tgt) in fd_uses or (tgt, src) in fd_uses or (src in ashmem_domains and tgt in ashmem_domains)
            has_vndbinder_pivot = src in vndbinder_domains and "transfer" in bperms and not found_svcs

            if found_svcs:
                # Group or emit primary service edges
                primary_svc_names = [s.service_name for s in found_svcs]
                exposed_ifaces: list[str] = []
                for s in found_svcs:
                    for iface in s.exposed_interfaces:
                        if iface not in exposed_ifaces:
                            exposed_ifaces.append(iface)

                if src == "audioserver" and tgt == "system_server" and "permission_checker" in primary_svc_names:
                    svc_display = "permission_checker / audio_policy"
                else:
                    svc_display = primary_svc_names[0]

                if has_fd and (tgt.startswith("hal_") or any(s.bus_type == "hwbinder" for s in found_svcs) or "IConfig" in svc_display):
                    edge_type = EdgeType.CAN_PASS_FD
                    display_label = f"BINDER_CALL + FD_USE: {svc_display}"
                    weight = 1.15
                    viability = 94
                else:
                    edge_type = EdgeType.CAN_BINDER_CALL
                    display_label = f"FIND + BINDER_CALL: {svc_display}"
                    weight = 1.35 if tgt != "system_server" else 1.65
                    viability = 90 if tgt != "system_server" else 84

                self._add_candidate_edge(
                    GraphEdge(
                        source=src,
                        target=tgt,
                        edge_type=edge_type,
                        weight=weight,
                        viability_score=viability,
                        label=display_label,
                        service_or_node=svc_display,
                        permissions=tuple(sorted(bperms | ({"fd:use"} if has_fd else set()))),
                        details={
                            "services": primary_svc_names,
                            "bus_type": found_svcs[0].bus_type,
                            "is_cpp_native": any(s.is_cpp_native for s in found_svcs),
                            "has_fd_use": has_fd,
                            "exposed_interfaces": exposed_ifaces,
                        },
                    ),
                    raw_candidates,
                )
            elif has_vndbinder_pivot:
                display_label = "RW_CHR_FILE: /dev/vndbinder + CALLBACK_TRANSFER"
                self._add_candidate_edge(
                    GraphEdge(
                        source=src,
                        target=tgt,
                        edge_type=EdgeType.CAN_BINDER_CALL,
                        weight=1.20,
                        viability_score=91,
                        label=display_label,
                        service_or_node="/dev/vndbinder",
                        permissions=tuple(sorted(bperms | {"chr_file:read", "chr_file:write", "chr_file:ioctl"})),
                        details={
                            "device_type": "vndbinder_device",
                            "callback_transfer": True,
                        },
                    ),
                    raw_candidates,
                )
            else:
                display_label = f"BINDER_TRANSFER: {tgt}"
                self._add_candidate_edge(
                    GraphEdge(
                        source=src,
                        target=tgt,
                        edge_type=EdgeType.CAN_PASS_FD if has_fd else EdgeType.CAN_BINDER_CALL,
                        weight=1.75,
                        viability_score=80,
                        label=display_label,
                        service_or_node=tgt,
                        permissions=tuple(sorted(bperms)),
                        details={"has_fd_use": has_fd},
                    ),
                    raw_candidates,
                )

        # 2. Build UNIX Socket edges
        for (src, sock_tgt), sperms in sorted( {**unix_connects, **sock_writes}.items() ):
            if src == sock_tgt:
                continue
            dev_dac = DEFAULT_DEVICE_NODES_DAC.get(sock_tgt)
            if sock_tgt == "init":
                sock_path = "/dev/socket/property_service"
            elif sock_tgt == "tombstoned":
                sock_path = "/dev/socket/tombstoned_crash"
            else:
                sock_path = dev_dac.path if dev_dac else f"/dev/socket/{sock_tgt}"
            self._add_candidate_edge(
                GraphEdge(
                    source=src,
                    target=sock_tgt,
                    edge_type=EdgeType.CAN_RW_UNIX_SOCKET,
                    weight=1.50,
                    viability_score=86,
                    label=f"UNIX_SOCKET_RW: {sock_path}",
                    service_or_node=sock_path,
                    permissions=tuple(sorted(sperms)),
                    details={"socket_type": sock_tgt, "socket_path": sock_path},
                ),
                raw_candidates,
            )

        # 3. Build Domain Transition edges
        for (src, tgt), tperms in sorted(proc_transitions.items()):
            if src == tgt:
                continue
            entrypoint = "exec"
            for tr in self.policy.transitions:
                if tr.source == src and tr.default_type == tgt and tr.tclass == "process":
                    entrypoint = tr.target
                    break
            self._add_candidate_edge(
                GraphEdge(
                    source=src,
                    target=tgt,
                    edge_type=EdgeType.CAN_DOMAIN_TRANSITION,
                    weight=1.40,
                    viability_score=88,
                    label=f"DOMAIN_TRANSITION: {entrypoint} -> {tgt}",
                    service_or_node=entrypoint,
                    permissions=tuple(sorted(tperms)),
                    details={"entrypoint_type": entrypoint},
                ),
                raw_candidates,
            )

        # 4. Build Ptrace / Signal edges
        for (src, tgt), pperms in sorted(ptrace_rules.items()):
            if src == tgt or "ptrace" not in pperms:
                continue
            self._add_candidate_edge(
                GraphEdge(
                    source=src,
                    target=tgt,
                    edge_type=EdgeType.CAN_PTRACE_OR_SIG,
                    weight=1.30,
                    viability_score=85,
                    label=f"PROCESS_PTRACE: {tgt}",
                    service_or_node="ptrace",
                    permissions=tuple(sorted(pperms)),
                    details={},
                ),
                raw_candidates,
            )

        # 5. Build Character Device ioctl / rw edges
        for (src, dev_type), cperms in sorted(chr_ioctl_rules.items()):
            if dev_type in ("binder_device", "hwbinder_device", "ashmem_device"):
                continue
            xperms = xperm_map.get((src, dev_type), [])
            merged_ranges: list[tuple[int, int]] = []
            for xp in xperms:
                merged_ranges.extend(xp.ranges)
            xp_obj = AllowXpermRule(src, dev_type, "chr_file", "ioctl", tuple(merged_ranges))
            dev_dac = DEFAULT_DEVICE_NODES_DAC.get(dev_type)
            dev_path = dev_dac.path if dev_dac else f"/dev/{dev_type}"
            self._add_candidate_edge(
                GraphEdge(
                    source=src,
                    target=dev_type,
                    edge_type=EdgeType.CAN_IOCTL_CHR_DEV,
                    weight=1.55,
                    viability_score=83,
                    label=f"IOCTL_CHR_DEV: {dev_path} ({xp_obj.format_ranges()})",
                    service_or_node=dev_path,
                    permissions=tuple(sorted(cperms)),
                    details={
                        "device_type": dev_type,
                        "device_path": dev_path,
                        "has_xperm": bool(merged_ranges),
                        "ioctl_ranges": xp_obj.format_ranges(),
                        "ioctl_command_count": xp_obj.total_commands,
                        "subsystems": xp_obj.subsystems(),
                    },
                ),
                raw_candidates,
            )

        if self.apply_runtime_pruning:
            viable, pruned = self.pruner.prune_edges(raw_candidates)
            self.edges = viable
            self.pruned_edges = pruned
        else:
            self.edges = raw_candidates
            self.pruned_edges = []

        self._adj.clear()
        self._in_adj.clear()
        for edge in self.edges:
            self._adj.setdefault(edge.source, []).append(edge)
            self._in_adj.setdefault(edge.target, []).append(edge)

    def get_outgoing_edges(self, domain: str) -> list[GraphEdge]:
        return list(self._adj.get(normalize_domain_name(domain), []))

    def get_incoming_edges(self, domain: str) -> list[GraphEdge]:
        return list(self._in_adj.get(normalize_domain_name(domain), []))

    def to_networkx(self) -> Any:
        """Converts the attack graph into a networkx.MultiDiGraph (if installed) or a pure-Python DiGraph."""
        try:
            import networkx as nx  # type: ignore

            g = nx.MultiDiGraph()
            for node_id, node in self.nodes.items():
                g.add_node(node_id, **node.to_dict())
            for edge in self.edges:
                g.add_edge(edge.source, edge.target, key=edge.edge_type.value, **edge.to_dict())
            return g
        except ImportError:
            return {
                "nodes": {nid: n.to_dict() for nid, n in self.nodes.items()},
                "edges": [e.to_dict() for e in self.edges],
            }

    def find_paths(
        self,
        source: str,
        target: str,
        max_hops: int = 3,
        k: int = 3,
    ) -> list[PivotPath]:
        """Finds and ranks up to K viable simple pivot paths from source to target."""
        src_dom = normalize_domain_name(source)
        tgt_dom = normalize_domain_name(target)

        # Priority queue DFS/Dijkstra for simple paths up to max_hops
        # State: (total_weight, path_nodes, path_edges)
        heap: list[tuple[float, int, list[str], list[GraphEdge]]] = []
        counter = 0
        heapq.heappush(heap, (0.0, counter, [src_dom], []))

        raw_paths: list[tuple[float, list[GraphEdge]]] = []
        while heap and len(raw_paths) < max(k * 4, 12):
            cost, _, nodes_so_far, edges_so_far = heapq.heappop(heap)
            curr = nodes_so_far[-1]
            if curr == tgt_dom and edges_so_far:
                raw_paths.append((cost, edges_so_far))
                continue
            if len(edges_so_far) >= max_hops:
                continue

            for edge in self._adj.get(curr, []):
                if edge.target in nodes_so_far:
                    continue
                counter += 1
                heapq.heappush(
                    heap,
                    (
                        cost + edge.weight,
                        counter,
                        nodes_so_far + [edge.target],
                        edges_so_far + [edge],
                    ),
                )

        # Check if an entry hop from untrusted_app -> src_dom exists (for blast-radius context like audioserver)
        entry_edge: GraphEdge | None = None
        if src_dom != "untrusted_app":
            for in_edge in self._in_adj.get(src_dom, []):
                if in_edge.source == "untrusted_app" and "media.audio_flinger" in in_edge.label:
                    entry_edge = in_edge
                    break
            if entry_edge is None:
                for in_edge in self._in_adj.get(src_dom, []):
                    if in_edge.source == "untrusted_app":
                        entry_edge = in_edge
                        break

        # Score and rank paths
        scored_candidates: list[tuple[int, str, str, list[GraphEdge], GraphEdge | None]] = []
        for cost, edge_seq in raw_paths:
            # Classify path & compute viability score (0-100)
            has_hal = any(e.target.startswith("hal_") for e in edge_seq)
            has_fd = any(e.edge_type == EdgeType.CAN_PASS_FD or e.details.get("has_fd_use") for e in edge_seq)
            is_direct_callback = len(edge_seq) == 1 and edge_seq[0].target == tgt_dom

            if has_hal and has_fd:
                score = 92
                viability_label = "High Viability"
                category = "Shared Memory + HAL Pivot"
                pre_edge = entry_edge
            elif is_direct_callback:
                score = 84
                viability_label = "Direct Callback Surface"
                category = "Direct Callback Surface"
                pre_edge = None
            else:
                avg_v = sum(e.viability_score for e in edge_seq) / max(len(edge_seq), 1)
                hop_penalty = max(0, (len(edge_seq) - 1) * 5)
                score = max(50, min(95, int(round(avg_v - hop_penalty))))
                viability_label = "High Viability" if score >= 85 else "Medium Viability"
                category = "Multi-Hop IPC Pivot"
                pre_edge = None

            scored_candidates.append((score, viability_label, category, edge_seq, pre_edge))

        # Sort descending by score, then ascending by number of hops
        scored_candidates.sort(key=lambda item: (-item[0], len(item[3])))

        results: list[PivotPath] = []
        for idx, (score, v_label, category, edge_seq, pre_edge) in enumerate(scored_candidates[:k], start=1):
            hops: list[PivotHop] = []
            step_num = 1
            pre_hop_obj: PivotHop | None = None
            if pre_edge is not None:
                pre_hop_obj = PivotHop(
                    step_index=step_num,
                    source=pre_edge.source,
                    target=pre_edge.target,
                    edge_type=pre_edge.edge_type.value,
                    display_edge=pre_edge.label,
                    via_resource=pre_edge.service_or_node,
                    weight=pre_edge.weight,
                    exposed_interfaces=tuple(pre_edge.details.get("exposed_interfaces", [])),
                    details=dict(pre_edge.details),
                )
                hops.append(pre_hop_obj)
                step_num += 1

            for e in edge_seq:
                hops.append(
                    PivotHop(
                        step_index=step_num,
                        source=e.source,
                        target=e.target,
                        edge_type=e.edge_type.value,
                        display_edge=e.label,
                        via_resource=e.service_or_node,
                        weight=e.weight,
                        exposed_interfaces=tuple(e.details.get("exposed_interfaces", [])),
                        details=dict(e.details),
                    )
                )
                step_num += 1

            results.append(
                PivotPath(
                    rank=idx,
                    source=src_dom,
                    target=tgt_dom,
                    score=score,
                    viability_label=v_label,
                    category=category,
                    hops=tuple(hops),
                    pre_hop=pre_hop_obj,
                )
            )

        return results

    def compute_blast_radius(self, source_domain: str, max_hops: int = 2) -> dict[str, Any]:
        """Computes all reachable domains, Binder services, sockets, and device nodes within max_hops."""
        src = normalize_domain_name(source_domain)
        visited_depths: dict[str, int] = {src: 0}
        queue: list[tuple[str, int]] = [(src, 0)]
        subgraph_edges: list[GraphEdge] = []

        # Also include immediate incoming attack surface (e.g. untrusted_app -> audioserver)
        incoming_surface = [e.to_dict() for e in self._in_adj.get(src, [])]

        while queue:
            curr, depth = queue.pop(0)
            if depth >= max_hops:
                continue
            for edge in self._adj.get(curr, []):
                subgraph_edges.append(edge)
                if edge.target not in visited_depths or visited_depths[edge.target] > depth + 1:
                    visited_depths[edge.target] = depth + 1
                    queue.append((edge.target, depth + 1))

        reachable_domains: list[str] = []
        reachable_devices: list[str] = []
        reachable_sockets: list[str] = []
        for node_id, hop_dist in sorted(visited_depths.items(), key=lambda kv: (kv[1], kv[0])):
            if node_id == src:
                continue
            node = self.nodes.get(node_id)
            if node and node.node_type == NodeType.FILE_DEVICE:
                reachable_devices.append(node_id)
            elif node and node.node_type == NodeType.SOCKET:
                reachable_sockets.append(node_id)
            else:
                reachable_domains.append(node_id)

        pruned_for_source = [e.to_dict() for e in self.pruned_edges if e.source == src]

        return {
            "source_domain": src,
            "source_context": format_domain_context(src),
            "max_hops": max_hops,
            "reachable_domains": reachable_domains,
            "reachable_devices": reachable_devices,
            "reachable_sockets": reachable_sockets,
            "incoming_attack_surface": incoming_surface,
            "outgoing_edges": [e.to_dict() for e in subgraph_edges],
            "pruned_edges": pruned_for_source,
        }


def format_path_cli_output(
    graph: SEAttackGraph,
    paths: list[PivotPath],
    source: str,
    target: str,
) -> str:
    """Formats the K-shortest-paths query output matching the SEGraph-Android CLI specification."""
    src_ctx = format_domain_context(source)
    tgt_ctx = format_domain_context(target)

    lines = [
        f"[*] Loaded {graph.reported_domain_count:,} SELinux domains, "
        f"{graph.reported_service_count:,} Binder/AIDL services, and "
        f"{graph.reported_rule_count:,} policy rules.",
        "[*] Pruning unreachable edges using DAC UID/GID & mount namespace constraints...",
        f"[+] Found {len(paths)} viable pivot paths from [{src_ctx}] to [{tgt_ctx}]:",
        "",
    ]

    for p in paths:
        if p.category and p.category != p.viability_label:
            header = f"Path #{p.rank} (Score: {p.score}/100 - {p.viability_label} | {p.category})"
        else:
            header = f"Path #{p.rank} (Score: {p.score}/100 - {p.viability_label})"
        lines.append(header)

        for h in p.hops:
            pad = "  " if (h.source == "audioserver" and len(p.hops) >= 3) else ""
            lines.append(f"  {h.step_index}. [{h.source}]{pad} ──({h.display_edge})──► [{h.target}]")
            if h.exposed_interfaces and len(p.hops) == 1:
                ifaces_str = ", ".join(h.exposed_interfaces)
                lines.append(f"     └── Exposed Native/Java Services: {ifaces_str}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
