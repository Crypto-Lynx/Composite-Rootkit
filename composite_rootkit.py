"""
Composite Rootkit Detector — Version 2.

Volatility 3 plugin for evidence-based Linux kernel rootkit detection.
Subsystems implemented:
    A   — hidden module recovery (LIST_POISON1 + structural carving)
    B1  — sys_call_table integrity (vs. __x64_sys_<name> baseline)
    B2  — IDT integrity
    B3  — procfs / file_operations callback audit
    B4  — netfilter hooks audit
    B5  — ftrace_ops audit (experimental)
    C1  — task-list vs. PID-namespace IDR cross-view
    C2  — task-list vs. CPU runqueue cross-view (experimental)

Aggregation (G_V2) uses containment-based correlation.
"""

from __future__ import annotations

import dataclasses
import logging
import struct
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import lsmod

vollog = logging.getLogger(__name__)

LIST_POISON1 = 0xDEAD000000000100
PAGE_SIZE = 0x1000
CHUNK_SIZE = 0x1000000
NEAR_MODULE_WINDOW = 0x8000000

VALID_MODULE_STATES = {0, 1, 2, 3}
SYSCALL_SCAN_LIMIT = 512
IDT_ENTRIES = 256


@dataclasses.dataclass(frozen=True)
class ModuleRegion:
    name: str
    base: int
    size: int

    @property
    def end(self) -> int:
        return self.base + self.size


@dataclasses.dataclass(frozen=True)
class EvidenceRow:
    subsystem: str
    object_type: str
    object_name: str
    field_name: str
    address: int
    region_class: str
    confidence: str
    note: str
    raw_pointer: int
    resolved_region: str
    source_structure: str


class CompositeRootkit(interfaces.plugins.PluginInterface):
    """Version 2 evidence-based Linux rootkit detector."""

    _required_framework_version = (2, 0, 0)
    _version = (2, 0, 0)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.vmlinux = self.context.modules[self.config["kernel"]]
        self.layer = self.context.layers[self.vmlinux.layer_name]
        self._debug = bool(self.config.get("debug", False))
        if self._debug:
            vollog.setLevel(logging.DEBUG)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel32", "Intel64", "Amd64"],
            ),
            requirements.BooleanRequirement(
                name="debug",
                description="Enable verbose debug logging",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="b5",
                description="Enable experimental ftrace_ops audit (--b5)",
                default=False,
                optional=True,
            ),
        ]

    def run(self) -> renderers.TreeGrid:
        rows = list(self._generator())
        return renderers.TreeGrid(
            [
                ("subsystem", str),
                ("object_type", str),
                ("object_name", str),
                ("field_name", str),
                ("address", format_hints.Hex),
                ("region_class", str),
                ("confidence", str),
                ("note", str),
                ("raw_pointer", format_hints.Hex),
                ("resolved_region", str),
                ("source_structure", str),
            ],
            rows,
        )

    # ---------------------------------------------------------------- driver

    def _generator(self) -> Iterator[Tuple[int, Tuple[object, ...]]]:
        ctx = self._build_context()
        evidence: List[EvidenceRow] = []

        evidence.extend(self._subsystem_a(ctx))
        evidence.extend(self._subsystem_b1(ctx))
        evidence.extend(self._subsystem_b2(ctx))
        evidence.extend(self._subsystem_b3(ctx))
        evidence.extend(self._subsystem_b4(ctx))
        if self.config.get("b5", False):
            evidence.extend(self._subsystem_b5(ctx))
        evidence.extend(self._subsystem_c1(ctx))
        evidence.extend(self._subsystem_c2(ctx))

        verdict = self._aggregate(evidence)
        evidence.append(self._verdict_row(verdict))

        for row in evidence:
            yield 0, (
                row.subsystem,
                row.object_type,
                row.object_name,
                row.field_name,
                format_hints.Hex(row.address),
                row.region_class,
                row.confidence,
                row.note,
                format_hints.Hex(row.raw_pointer),
                row.resolved_region,
                row.source_structure,
            )

    # ---------------------------------------------------------------- context

    def _build_context(self) -> Dict[str, object]:
        known_modules = self._collect_known_modules()
        kernel_start, kernel_end = self._kernel_text_range()
        modules_vaddr, modules_end = self._module_space_bounds(known_modules)

        ctx = {
            "known_modules": known_modules,
            "module_regions": [(m.base, m.end) for m in known_modules],
            "kernel_start": kernel_start,
            "kernel_end": kernel_end,
            "modules_vaddr": modules_vaddr,
            "modules_end": modules_end,
        }
        vollog.debug(
            "context: kernel=[0x%x..0x%x], modspace=[0x%x..0x%x], known=%d",
            kernel_start, kernel_end, modules_vaddr, modules_end, len(known_modules),
        )
        return ctx

    # ============================================================ Subsystem A

    def _subsystem_a(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        out: List[EvidenceRow] = []
        known_keys = {(m.name, m.base) for m in ctx["known_modules"]}
        seen: Set[Tuple[str, int]] = set()

        list_offset = self._get_offset("module", "list")

        candidates = set()
        candidates.update(self._scan_list_poison(ctx, list_offset))
        candidates.update(self._scan_module_signature(ctx))

        for cand_addr in sorted(candidates):
            recon = self._reconstruct_module(cand_addr)
            if recon is None:
                continue
            name, base, size, completeness = recon
            key = (name, base)
            if key in known_keys or key in seen:
                continue
            seen.add(key)

            out.append(EvidenceRow(
                subsystem="A",
                object_type="hidden_module_candidate",
                object_name=name,
                field_name="core.base",
                address=base,
                region_class="known_module_text",
                confidence="high",
                note=f"reconstructed from page 0x{cand_addr:x} ({completeness})",
                raw_pointer=cand_addr,
                resolved_region=f"base=0x{base:x},size=0x{size:x}",
                source_structure="struct module",
            ))
        return out

    def _scan_list_poison(self, ctx, list_offset: int) -> Set[int]:
        sig = struct.pack("<Q", LIST_POISON1)
        hits: Set[int] = set()
        start = ctx["modules_vaddr"]
        end = ctx["modules_end"]
        cur = start
        while cur < end:
            size = min(CHUNK_SIZE, end - cur)
            try:
                data = self.layer.read(cur, size, pad=True)
            except Exception:
                cur += size
                continue
            pos = data.find(sig)
            while pos != -1:
                va = cur + pos
                module_base = va - list_offset
                if module_base & 0x7 == 0 and self._addr_valid(module_base, 0x80):
                    hits.add(module_base)
                pos = data.find(sig, pos + 1)
            cur += size
        vollog.debug("A: LIST_POISON1 candidates=%d", len(hits))
        return hits

    def _scan_module_signature(self, ctx) -> Set[int]:
        """Page-aligned signature scan — catches modules that did list_del_init()."""
        hits: Set[int] = set()
        start = ctx["modules_vaddr"]
        end = ctx["modules_end"]
        try:
            mod_type = self.vmlinux.get_type("module")
            mod_size = mod_type.size
        except Exception:
            return hits

        cur = start
        while cur < end:
            chunk_size = min(CHUNK_SIZE, end - cur)
            try:
                data = self.layer.read(cur, chunk_size, pad=True)
            except Exception:
                cur += chunk_size
                continue
            for off in range(0, chunk_size - mod_size, PAGE_SIZE):
                if data[off:off + 4] == b"\x00" * 4:
                    continue
                state = struct.unpack_from("<i", data, off)[0]
                if state not in VALID_MODULE_STATES:
                    continue
                hits.add(cur + off)
            cur += chunk_size
        vollog.debug("A: signature candidates=%d", len(hits))
        return hits

    def _reconstruct_module(self, addr: int) -> Optional[Tuple[str, int, int, str]]:
        if not self._addr_valid(addr, 0x100):
            return None
        try:
            mod = self.vmlinux.object(object_type="module", offset=addr, absolute=True)
        except Exception:
            return None

        try:
            state = int(mod.state)
        except Exception:
            return None
        if state not in VALID_MODULE_STATES:
            return None

        name = self._safe_module_name(mod)
        if not self._valid_ascii_name(name):
            return None
        if not self._strict_module_name(name):
            return None

        base = self._module_base(mod)
        size = self._module_size(mod)

        if base == 0 or (base & 0xFFF) != 0:
            return None
        if not self._addr_valid(base, 0x80):
            return None

        if not self._in_module_space(base):
            return None

        if size > 0 and base <= addr < base + size:
            return name, base, size, "strong"
        return None

    @staticmethod
    def _strict_module_name(name: str) -> bool:
        if not name or len(name) < 2 or len(name) > 56:
            return False
        first = name[0]
        if not (first.isalpha() or first == "_"):
            return False
        for c in name:
            if not (c.isalnum() or c in "_-."):
                return False
        return True

    def _in_module_space(self, addr: int) -> bool:
        ctx_lo = 0xFFFFFFFF80000000
        ctx_hi = 0xFFFFFFFFFFFFFFFF
        if not (ctx_lo <= addr < ctx_hi):
            return False
        return True

    # =========================================================== Subsystem B1

    def _subsystem_b1(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        out: List[EvidenceRow] = []
        table = self._locate_sys_call_table(ctx)
        if table is None:
            out.append(EvidenceRow(
                subsystem="B1", object_type="syscall_table",
                object_name="sys_call_table", field_name="base",
                address=0, region_class="invalid", confidence="low",
                note="sys_call_table unresolved",
                raw_pointer=0, resolved_region="unresolved",
                source_structure="symbol+heuristic",
            ))
            return out

        ptr_size = self._ptr_size()
        invalid_run = 0
        scanned = 0

        for idx in range(SYSCALL_SCAN_LIMIT):
            ptr_addr = table + idx * ptr_size
            raw = self._read_pointer(ptr_addr)

            if self._looks_like_garbage(raw):
                invalid_run += 1
                if invalid_run >= 3 and idx >= 380:
                    vollog.debug("B1: end-of-table at idx=%d after %d garbage", idx, invalid_run)
                    break
                continue
            invalid_run = 0
            scanned += 1

            canon = self._canonicalize(raw)
            region = self._classify_region(ctx, canon)
            if region in {"kernel_text", "known_module_text"}:
                continue
            if region == "suspicious_executable":
                confidence = "high"
            elif region == "invalid":
                continue
            else:
                confidence = "medium"

            out.append(EvidenceRow(
                subsystem="B1", object_type="syscall",
                object_name=f"sys_call_table[{idx}]", field_name="handler",
                address=canon, region_class=region, confidence=confidence,
                note="syscall handler outside kernel text and known modules",
                raw_pointer=raw,
                resolved_region=self._region_debug(ctx, canon),
                source_structure="sys_call_table",
            ))

        vollog.debug("B1: scanned %d valid entries, found %d anomalies", scanned, len(out))
        return out

    @staticmethod
    def _looks_like_garbage(raw: int) -> bool:
        if raw == 0:
            return True
        if raw < 0xFFFF800000000000:
            return True
        if 0xFFFFFFFFFFFFC000 <= raw <= 0xFFFFFFFFFFFFF000:
            return True
        return False

    def _locate_sys_call_table(self, ctx) -> Optional[int]:
        try:
            sym = self.vmlinux.object_from_symbol(symbol_name="sys_call_table")
            return self._canonicalize(int(sym.vol.offset))
        except Exception:
            pass

        sys_read = self._symbol_runtime("__x64_sys_read") or self._symbol_runtime("sys_read")
        sys_write = self._symbol_runtime("__x64_sys_write") or self._symbol_runtime("sys_write")
        if not sys_read or not sys_write:
            return None
        sig = struct.pack("<Q", sys_read) + struct.pack("<Q", sys_write)
        scan_end = min(ctx["kernel_start"] + 0x2000000, ctx["kernel_end"])
        for addr in range(ctx["kernel_start"], scan_end, PAGE_SIZE):
            try:
                page = self.layer.read(addr, PAGE_SIZE + 16, pad=False)
            except Exception:
                continue
            pos = page.find(sig)
            if pos != -1:
                return addr + pos
        return None

    # =========================================================== Subsystem B2

    def _subsystem_b2(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        out: List[EvidenceRow] = []
        idt_addr = self._symbol_runtime("idt_table")
        if not idt_addr:
            vollog.debug("B2: idt_table symbol not found")
            return out

        try:
            gate_type = self.vmlinux.get_type("gate_struct")
            gate_size = gate_type.size
        except Exception:
            gate_size = 16

        for i in range(IDT_ENTRIES):
            entry_addr = idt_addr + i * gate_size
            handler = self._read_idt_handler(entry_addr)
            if handler == 0:
                continue
            region = self._classify_region(ctx, handler)
            if region != "suspicious_executable":
                continue
            out.append(EvidenceRow(
                subsystem="B2", object_type="idt_entry",
                object_name=f"idt[{i}]", field_name="handler",
                address=handler, region_class=region, confidence="high",
                note="IDT handler inside module space (likely hook)",
                raw_pointer=handler,
                resolved_region=self._region_debug(ctx, handler),
                source_structure="idt_table",
            ))
        return out

    def _read_idt_handler(self, entry_addr: int) -> int:
        """Reconstruct 64-bit handler from gate_struct layout."""
        try:
            data = self.layer.read(entry_addr, 16, pad=False)
        except Exception:
            return 0
        if len(data) < 16:
            return 0
        offset_low = struct.unpack_from("<H", data, 0)[0]
        offset_mid = struct.unpack_from("<H", data, 6)[0]
        offset_high = struct.unpack_from("<I", data, 8)[0]
        handler = (offset_high << 32) | (offset_mid << 16) | offset_low
        return self._canonicalize(handler)

    # =========================================================== Subsystem B3

    def _subsystem_b3(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        out: List[EvidenceRow] = []
        try:
            proc_root = self.vmlinux.object_from_symbol(symbol_name="proc_root")
        except Exception:
            vollog.debug("B3: proc_root unavailable")
            return out

        fops_addr = 0
        for field in ("proc_fops", "proc_dir_ops"):
            try:
                ptr = getattr(proc_root, field, None)
                if ptr is not None:
                    fops_addr = self._canonicalize(int(ptr))
                    if fops_addr:
                        break
            except Exception:
                continue
        if not fops_addr:
            vollog.debug("B3: proc_fops/proc_dir_ops unresolved")
            return out

        try:
            fops = self.vmlinux.object(
                object_type="file_operations", offset=fops_addr, absolute=True,
            )
        except Exception:
            vollog.debug("B3: file_operations object failed")
            return out

        for field in ("read", "write", "open", "release", "iterate", "iterate_shared"):
            try:
                member = getattr(fops, field, None)
                raw = int(member) if member is not None else 0
            except Exception:
                continue
            if raw == 0:
                continue
            canon = self._canonicalize(raw)
            region = self._classify_region(ctx, canon)
            if region != "suspicious_executable":
                continue
            out.append(EvidenceRow(
                subsystem="B3", object_type="proc_fop",
                object_name="proc_root.proc_fops", field_name=field,
                address=canon, region_class=region, confidence="high",
                note="procfs file_operations callback inside module space",
                raw_pointer=raw,
                resolved_region=self._region_debug(ctx, canon),
                source_structure="file_operations",
            ))
        return out

    # =========================================================== Subsystem B4

    def _subsystem_b4(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        out: List[EvidenceRow] = []
        try:
            init_net = self.vmlinux.object_from_symbol(symbol_name="init_net")
        except Exception:
            vollog.debug("B4: init_net unavailable")
            return out

        nf_hooks = self._collect_nf_hook_pointers(init_net)
        if not nf_hooks:
            vollog.debug("B4: no netfilter hooks collected")
            return out

        for label, raw in nf_hooks:
            canon = self._canonicalize(raw)
            region = self._classify_region(ctx, canon)
            if region != "suspicious_executable":
                continue
            out.append(EvidenceRow(
                subsystem="B4", object_type="nf_hook",
                object_name=label, field_name="hook",
                address=canon, region_class=region, confidence="high",
                note="netfilter hook inside module space (likely hook)",
                raw_pointer=raw,
                resolved_region=self._region_debug(ctx, canon),
                source_structure="nf_hook_entries",
            ))
        return out

    def _collect_nf_hook_pointers(self, init_net) -> List[Tuple[str, int]]:
        """Walk init_net.nf.hooks_ipv4/ipv6 -> nf_hook_entries -> hooks[]."""
        out: List[Tuple[str, int]] = []
        try:
            nf = init_net.nf
        except Exception:
            return out

        for proto in ("hooks_ipv4", "hooks_ipv6", "hooks_bridge", "hooks_arp"):
            try:
                hook_arr = getattr(nf, proto, None)
            except Exception:
                continue
            if hook_arr is None:
                continue
            try:
                length = len(hook_arr)
            except Exception:
                length = 8
            for hook_idx in range(length):
                try:
                    entries_ptr = hook_arr[hook_idx]
                    entries_addr = self._canonicalize(int(entries_ptr))
                except Exception:
                    continue
                if not entries_addr:
                    continue
                out.extend(self._read_nf_hook_entries(entries_addr, f"{proto}[{hook_idx}]"))
        return out

    def _read_nf_hook_entries(self, addr: int, label: str) -> List[Tuple[str, int]]:
        out: List[Tuple[str, int]] = []
        try:
            entries = self.vmlinux.object(
                object_type="nf_hook_entries", offset=addr, absolute=True,
            )
            num = int(entries.num_hook_entries)
        except Exception:
            return out
        if num <= 0 or num > 64:
            return out

        try:
            hooks_offset = self._get_offset("nf_hook_entries", "hooks")
        except Exception:
            hooks_offset = 0x10
        entry_size = 16

        for i in range(num):
            entry_addr = addr + hooks_offset + i * entry_size
            try:
                raw = self._read_pointer(entry_addr)
            except Exception:
                continue
            if raw:
                out.append((f"{label}#{i}", raw))
        return out

    # =========================================================== Subsystem B5

    def _subsystem_b5(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        """Walk ftrace_ops_list, flag callbacks outside known modules + kernel."""
        out: List[EvidenceRow] = []
        try:
            head_sym = self.vmlinux.object_from_symbol(symbol_name="ftrace_ops_list")
            head = self._canonicalize(int(head_sym))
        except Exception:
            vollog.debug("B5: ftrace_ops_list unavailable")
            return out

        try:
            next_offset = self._get_offset("ftrace_ops", "next")
            func_offset = self._get_offset("ftrace_ops", "func")
        except Exception:
            return out
        if next_offset == 0 or func_offset == 0:
            return out

        seen: Set[int] = set()
        cur = head
        for _ in range(64):
            if not cur or cur in seen:
                break
            seen.add(cur)
            try:
                func_addr = self._read_pointer(cur + func_offset)
                next_addr = self._read_pointer(cur + next_offset)
            except Exception:
                break
            if func_addr:
                canon = self._canonicalize(func_addr)
                region = self._classify_region(ctx, canon)
                if region == "suspicious_executable":
                    out.append(EvidenceRow(
                        subsystem="B5", object_type="ftrace_ops",
                        object_name=f"ftrace_ops@0x{cur:x}", field_name="func",
                        address=canon, region_class=region, confidence="high",
                        note="ftrace callback inside module space",
                        raw_pointer=func_addr,
                        resolved_region=self._region_debug(ctx, canon),
                        source_structure="ftrace_ops",
                    ))
            cur = self._canonicalize(next_addr) if next_addr else 0
        return out

    # =========================================================== Subsystem C1

    def _subsystem_c1(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        out: List[EvidenceRow] = []
        t_list = self._collect_tasks_via_init_task()
        t_pid_leaders = self._collect_leaders_via_pid_idr()
        vollog.debug("C1: |T_list|=%d |T_pid_leaders|=%d",
                     len(t_list), len(t_pid_leaders))

        hidden = set(t_pid_leaders.keys()) - set(t_list.keys())
        for addr in sorted(hidden):
            pid, comm = t_pid_leaders[addr]
            if pid <= 0:
                continue
            out.append(EvidenceRow(
                subsystem="C1", object_type="hidden_task_candidate",
                object_name=comm or "unknown", field_name="pid_cross_view",
                address=addr, region_class="graph_inconsistency",
                confidence="medium",
                note="thread group leader present in PID namespace but absent from task list",
                raw_pointer=addr, resolved_region=f"pid={pid}",
                source_structure="init_pid_ns.idr (group_leaders) vs init_task.tasks",
            ))
        return out

    def _collect_tasks_via_init_task(self) -> Dict[int, Tuple[int, str]]:
        out: Dict[int, Tuple[int, str]] = {}
        try:
            init_task = self.vmlinux.object_from_symbol(symbol_name="init_task")
        except Exception:
            vollog.debug("C1: init_task unavailable")
            return out
        try:
            symtab = self.vmlinux.symbol_table_name
            for task in init_task.tasks.to_list(f"{symtab}{constants.BANG}task_struct", "tasks"):
                info = self._task_identity(task)
                if info is not None:
                    out[info[0]] = (info[1], info[2])
        except Exception as exc:
            vollog.debug("C1: init_task traversal failed: %s", exc)
        return out

    def _collect_leaders_via_pid_idr(self) -> Dict[int, Tuple[int, str]]:
        """Walk init_pid_ns.idr, but only collect each task's group_leader."""
        out: Dict[int, Tuple[int, str]] = {}
        try:
            init_pid_ns = self.vmlinux.object_from_symbol(symbol_name="init_pid_ns")
        except Exception:
            vollog.debug("C1: init_pid_ns unavailable")
            return out

        idr = None
        for field in ("idr", "pidmap"):
            try:
                idr = getattr(init_pid_ns, field, None)
                if idr is not None:
                    break
            except Exception:
                continue
        if idr is None:
            return out

        pid_links_offset = self._get_offset("task_struct", "pid_links")
        if pid_links_offset == 0:
            pid_links_offset = self._get_offset("task_struct", "pids")

        try:
            for pid_addr in self._iter_idr_entries(idr):
                try:
                    pid_obj = self.vmlinux.object(
                        object_type="pid", offset=pid_addr, absolute=True,
                    )
                    task_node = pid_obj.tasks[0].first
                    if not task_node:
                        continue
                    task_addr = int(task_node) - pid_links_offset
                    task_obj = self.vmlinux.object(
                        object_type="task_struct", offset=task_addr, absolute=True,
                    )
                    leader = self._resolve_group_leader(task_obj)
                    if leader is None:
                        continue
                    info = self._task_identity(leader)
                    if info is not None:
                        out[info[0]] = (info[1], info[2])
                except Exception:
                    continue
        except Exception as exc:
            vollog.debug("C1: idr traversal failed: %s", exc)
        return out

    def _resolve_group_leader(self, task):
        try:
            leader_ptr = task.group_leader
            if leader_ptr is None:
                return task
            leader_addr = self._canonicalize(int(leader_ptr))
            if not leader_addr:
                return task
            return self.vmlinux.object(
                object_type="task_struct", offset=leader_addr, absolute=True,
            )
        except Exception:
            return task

    def _iter_idr_entries(self, idr) -> Iterator[int]:
        try:
            for ptr in idr.get_entries():
                addr = self._canonicalize(int(ptr))
                if addr:
                    yield addr
            return
        except Exception:
            pass
        try:
            radix_root = idr.idr_rt
            for ptr in radix_root.get_entries():
                addr = self._canonicalize(int(ptr))
                if addr:
                    yield addr
        except Exception:
            return

    def _task_identity(self, task) -> Optional[Tuple[int, int, str]]:
        try:
            addr = self._canonicalize(int(task.vol.offset))
            pid = int(task.pid)
            comm = utility.array_to_string(task.comm) or "unknown"
        except Exception:
            return None
        if addr == 0 or pid <= 0:
            return None
        if not self._valid_ascii_name(comm):
            comm = "unknown"
        return addr, pid, comm

    # =========================================================== Subsystem C2

    def _subsystem_c2(self, ctx: Dict[str, object]) -> List[EvidenceRow]:
        out: List[EvidenceRow] = []
        t_list = self._collect_tasks_via_init_task()
        t_runq = self._collect_tasks_via_runqueues()
        vollog.debug("C2: |T_list|=%d |T_runq|=%d", len(t_list), len(t_runq))

        hidden = set(t_runq.keys()) - set(t_list.keys())
        for addr in sorted(hidden):
            pid, comm = t_runq[addr]
            if pid <= 0:
                continue
            out.append(EvidenceRow(
                subsystem="C2", object_type="hidden_task_candidate",
                object_name=comm or "unknown", field_name="runq_cross_view",
                address=addr, region_class="graph_inconsistency",
                confidence="medium",
                note="task running on CPU but absent from task list",
                raw_pointer=addr, resolved_region=f"pid={pid}",
                source_structure="runqueues vs init_task.tasks",
            ))
        return out

    def _collect_tasks_via_runqueues(self) -> Dict[int, Tuple[int, str]]:
        """Collect ONLY rq->curr (running task), not idle. Idle threads are
        legitimately absent from init_task.tasks and would cause false positives."""
        out: Dict[int, Tuple[int, str]] = {}
        rq_addr = self._symbol_runtime("runqueues")
        if not rq_addr:
            return out

        try:
            cpus = int(self.vmlinux.object_from_symbol(symbol_name="nr_cpu_ids"))
        except Exception:
            cpus = 0
        if cpus <= 0 or cpus > 4096:
            cpus = 8

        offsets = self._per_cpu_offsets(cpus)

        for off in offsets:
            try:
                rq = self.vmlinux.object(
                    object_type="rq", offset=rq_addr + off, absolute=True,
                )
            except Exception:
                continue
            try:
                task_ptr = getattr(rq, "curr", None)
                if task_ptr is None:
                    continue
                task = task_ptr.dereference()
                leader = self._resolve_group_leader(task)
                info = self._task_identity(leader if leader is not None else task)
                if info is None:
                    continue
                _, pid, comm = info
                if pid <= 0 or comm in ("swapper", "swapper/0", "idle"):
                    continue
                if comm.startswith("swapper/"):
                    continue
                out[info[0]] = (pid, comm)
            except Exception:
                continue
        return out

    def _per_cpu_offsets(self, cpus: int) -> List[int]:
        try:
            sym = self.vmlinux.object_from_symbol(symbol_name="__per_cpu_offset")
            return [int(sym[i]) for i in range(cpus)]
        except Exception:
            return [0]

    # =========================================================== Aggregation

    def _aggregate(self, evidence: Sequence[EvidenceRow]) -> str:
        a_strong = [e for e in evidence
                    if e.subsystem == "A" and e.confidence == "high"]
        b_strong = [e for e in evidence
                    if e.subsystem.startswith("B") and e.confidence == "high"]
        c_evidence = [e for e in evidence if e.subsystem.startswith("C")]

        for a in a_strong:
            module_size = self._extract_size_from_resolved(a.resolved_region)
            for b in b_strong:
                if a.address <= b.address < a.address + max(module_size, PAGE_SIZE):
                    return "Confirmed Hidden-Module Rootkit"

        if a_strong and b_strong:
            for a in a_strong:
                for b in b_strong:
                    if abs(a.address - b.address) < NEAR_MODULE_WINDOW:
                        return "Likely Hidden-Module Rootkit (proximity)"

        if b_strong:
            return "Likely Hook-Based Rootkit"

        if c_evidence:
            return "Likely DKOM-Based Rootkit"

        if any(e.confidence in {"low", "medium"} for e in evidence):
            return "Suspicious / Unconfirmed"

        return "Inconclusive"

    @staticmethod
    def _extract_size_from_resolved(resolved: str) -> int:
        if "size=" not in resolved:
            return 0
        try:
            chunk = resolved.split("size=")[1]
            chunk = chunk.split(",")[0].strip()
            return int(chunk, 16)
        except Exception:
            return 0

    def _verdict_row(self, verdict: str) -> EvidenceRow:
        if verdict.startswith("Confirmed"):
            confidence = "high"
        elif verdict.startswith("Likely"):
            confidence = "high"
        elif verdict.startswith("Suspicious"):
            confidence = "medium"
        else:
            confidence = "low"
        return EvidenceRow(
            subsystem="G", object_type="verdict", object_name="summary",
            field_name="rule", address=0, region_class="n/a",
            confidence=confidence, note=verdict,
            raw_pointer=0, resolved_region="n/a", source_structure="aggregator",
        )

    # =========================================================== Helpers

    def _collect_known_modules(self) -> List[ModuleRegion]:
        out: List[ModuleRegion] = []
        try:
            modules = lsmod.Lsmod.list_modules(self.context, self.config["kernel"])
        except Exception:
            return out
        for module in modules:
            name = self._safe_module_name(module)
            base = self._module_base(module)
            size = self._module_size(module)
            if base == 0 or size <= 0 or not self._valid_ascii_name(name):
                continue
            out.append(ModuleRegion(name=name, base=base, size=size))
        return out

    def _module_space_bounds(self, known: Sequence[ModuleRegion]) -> Tuple[int, int]:
        for start_sym, end_sym in (("MODULES_VADDR", "MODULES_END"),):
            start = self._symbol_runtime(start_sym)
            end = self._symbol_runtime(end_sym)
            if start and end and end > start:
                return start, end
        if known:
            start = max(0, min(m.base for m in known) - NEAR_MODULE_WINDOW)
            end = max(m.end for m in known) + NEAR_MODULE_WINDOW
            return start, end
        return 0xFFFFFFFFA0000000, 0xFFFFFFFFFF000000

    def _kernel_text_range(self) -> Tuple[int, int]:
        shift = self._kaslr_shift()
        stext = self._symbol_addr("_stext") or self._symbol_addr("_text")
        kend = self._symbol_addr("_end")

        runtime_init_task = self._symbol_runtime("init_task")

        if stext and kend:
            start = self._canonicalize(stext + shift)
            end = self._canonicalize(kend + shift)
            if end > start:
                return start, end

        if runtime_init_task:
            base = runtime_init_task & ~0xFFFFFF
            return base - 0x2000000, base + 0x4000000

        return 0xFFFFFFFF80000000, 0xFFFFFFFFA0000000

    def _kaslr_shift(self) -> int:
        try:
            runtime = self.vmlinux.object_from_symbol(symbol_name="init_task")
            runtime_addr = self._canonicalize(int(runtime.vol.offset))
            static_addr = self._canonicalize(self._symbol_addr("init_task"))
            return runtime_addr - static_addr
        except Exception:
            return 0

    def _symbol_addr(self, name: str) -> int:
        try:
            sym = self.context.symbol_space.get_symbol(
                f"{self.vmlinux.symbol_table_name}{constants.BANG}{name}"
            )
            return int(sym.address)
        except Exception:
            return 0

    def _symbol_runtime(self, name: str) -> int:
        try:
            obj = self.vmlinux.object_from_symbol(symbol_name=name)
            return self._canonicalize(int(obj.vol.offset))
        except Exception:
            return 0

    def _get_offset(self, struct_name: str, field_name: str) -> int:
        try:
            return int(self.vmlinux.get_type(struct_name).relative_child_offset(field_name))
        except Exception:
            return 0

    def _classify_region(self, ctx, ptr: int) -> str:
        if ptr == 0:
            return "invalid"
        if ptr < 0xFFFF800000000000:
            return "invalid"
        if ctx["kernel_start"] and ctx["kernel_start"] <= ptr < ctx["kernel_end"]:
            return "kernel_text"
        for start, end in ctx["module_regions"]:
            if start <= ptr < end:
                return "known_module_text"
        if ctx["modules_vaddr"] <= ptr < ctx["modules_end"]:
            return "suspicious_executable"
        for start, end in ctx["module_regions"]:
            if (start - NEAR_MODULE_WINDOW) <= ptr < (end + NEAR_MODULE_WINDOW):
                return "suspicious_executable"
        return "unknown_mapped"

    def _region_debug(self, ctx, ptr: int) -> str:
        if ctx["kernel_start"] <= ptr < ctx["kernel_end"]:
            return "kernel_text"
        for m in ctx["known_modules"]:
            if m.base <= ptr < m.end:
                return f"module:{m.name}"
        return "non-whitelisted"

    def _read_pointer(self, addr: int) -> int:
        size = self._ptr_size()
        try:
            data = self.layer.read(addr, size, pad=False)
            fmt = "<Q" if size == 8 else "<I"
            return struct.unpack(fmt, data)[0]
        except Exception:
            return 0

    def _ptr_size(self) -> int:
        return int(self.layer.bits_per_register // 8)

    def _addr_valid(self, addr: int, length: int) -> bool:
        try:
            return bool(self.layer.is_valid(addr, length))
        except Exception:
            return False

    def _canonicalize(self, ptr: int) -> int:
        ptr = int(ptr) & 0xFFFFFFFFFFFFFFFF
        if ptr & (1 << 47):
            ptr |= 0xFFFF000000000000
        return ptr

    def _safe_module_name(self, module) -> str:
        try:
            return utility.array_to_string(module.name) or ""
        except Exception:
            return ""

    def _module_base(self, module) -> int:
        for path in (
            ("mem", "MOD_TEXT", "base"),
            ("core_layout", "base"),
            ("module_core",),
            ("core",),
        ):
            try:
                value = module
                for p in path:
                    if isinstance(p, str) and p.startswith("MOD_"):
                        value = value[0]
                    else:
                        value = getattr(value, p)
                base = self._canonicalize(int(value))
                if base:
                    return base
            except Exception:
                continue
        return 0

    def _module_size(self, module) -> int:
        for path in (
            ("mem", "MOD_TEXT", "size"),
            ("core_layout", "size"),
            ("core_text_size",),
            ("core_size",),
        ):
            try:
                value = module
                for p in path:
                    if isinstance(p, str) and p.startswith("MOD_"):
                        value = value[0]
                    else:
                        value = getattr(value, p)
                size = int(value)
                if size > 0:
                    return size
            except Exception:
                continue
        return 0

    def _valid_ascii_name(self, value: str) -> bool:
        if not value or len(value) > 64:
            return False
        for c in value:
            o = ord(c)
            if o < 32 or o > 126:
                return False
        return True
