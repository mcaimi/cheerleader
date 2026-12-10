"""Recursive-disassembly CFG and call-graph recovery backed by SMDA.

SMDA (https://github.com/danielplohmann/smda) analyses the whole binary
once: it discovers functions (symbols not required), splits them into
basic blocks, resolves jump tables and records inter-function references.
This module wraps one such analysis (:class:`SmdaAnalysis`) and converts
it into cheerleader's own :class:`~cheerleader.libs.cfg.ControlFlowGraph`
and :class:`~cheerleader.libs.cfg.CallGraph`, so both front-ends render it
through their existing code paths.

Analyses are cached per (file, slice, mtime, size) and shared across
threads; concurrent requests for the same binary wait for one analysis
instead of running it twice. ``smda`` is an optional dependency
(``cheerleader[smda]``): every entry point degrades to a reason string
when it is missing or the architecture has no SMDA backend.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from cheerleader.libs.cfg import (
    CALL_MNEMONICS,
    CallGraph,
    CFGBlock,
    ControlFlowGraph,
    branch_kind,
    branch_target,
    symbol_names,
)
from cheerleader.libs.types import BinaryInfo, DisasmInstruction

if TYPE_CHECKING:
    from smda.common.SmdaFunction import SmdaFunction
    from smda.common.SmdaReport import SmdaReport

# CFG engine choices shared by the CLI flag and the GUI menu:
# "auto" uses SMDA when installed and the architecture is supported, else
# the linear-sweep builder; "smda" requires SMDA; "builtin" never uses it.
CFG_ENGINES = ("auto", "smda", "builtin")

ANALYSIS_TIMEOUT = 120  # seconds; SMDA returns a partial report past this
_CACHE_SIZE = 4

_PC_IN_REGLIST = re.compile(r"\bpc\b")


def smda_available() -> bool:
    """Whether the ``smda`` package imports in this process."""
    global _AVAILABLE
    if _AVAILABLE is None:
        try:
            import smda.Disassembler  # noqa: F401

            _AVAILABLE = True
        except Exception:  # noqa: BLE001 - any import failure means unusable
            _AVAILABLE = False
    return _AVAILABLE


_AVAILABLE: bool | None = None


def smda_arch(arch: str) -> str | None:
    """SMDA backend name for a cheerleader architecture string, or None
    when SMDA cannot analyse it (RISC-V, MIPS, arm64_32, …)."""
    a = arch.lower()
    if a.startswith("x86") or a in ("i386", "i686"):
        return "intel"
    if a == "arm64_32":
        return None
    if a.startswith("arm64") or a == "aarch64":
        return "aarch64"
    if a == "arm" or a.startswith("armv"):
        return "arm"
    return None


def unusable_reason(info: BinaryInfo) -> str | None:
    """Why SMDA cannot analyse *info*, or None when it can."""
    if not smda_available():
        return "SMDA is not installed (uv pip install 'cheerleader[smda]')"
    if smda_arch(info.arch) is None:
        return f"SMDA has no backend for {info.arch}"
    return None


def use_smda(engine: str, info: BinaryInfo) -> bool:
    """Whether the CFG *engine* choice runs SMDA for *info*."""
    if engine == "builtin":
        return False
    if engine == "smda":
        return True
    return unusable_reason(info) is None


# ── analysis ──────────────────────────────────────────────────────────────────


class SmdaAnalysis:
    """One SMDA report plus the lookups cheerleader needs from it."""

    def __init__(self, report: SmdaReport) -> None:
        self.report = report
        self.status: str = report.status or "ok"
        self.note = (
            "SMDA hit its time budget — function set may be incomplete"
            if self.status == "timeout"
            else ""
        )
        self._instr_addrs: dict[int, frozenset[int]] = {}
        self._graph_lock = threading.Lock()
        self._graphs: dict[tuple[str, frozenset], CallGraph] = {}
        # Build SMDA's block locator now (worker thread) so UI-thread
        # lookups don't pay for it on first use.
        report.findBlockByContainedAddress(0)

    @property
    def num_functions(self) -> int:
        return self.report.num_functions

    def _function_at(self, addr: int) -> SmdaFunction | None:
        return self.report.findFunctionByContainedAddress(addr)

    def function_start_at(self, addr: int) -> int | None:
        """Start address of the analysed function covering *addr*."""
        fn = self._function_at(addr)
        return None if fn is None else fn.offset

    def function_instr_addrs(self, func_addr: int) -> frozenset[int]:
        """Instruction addresses of the function starting at *func_addr*
        (empty when SMDA has no function there)."""
        cached = self._instr_addrs.get(func_addr)
        if cached is not None:
            return cached
        fn = self.report.getFunction(func_addr)
        addrs = (
            frozenset(ins.offset for ins in fn.getInstructions())
            if fn is not None
            else frozenset()
        )
        self._instr_addrs[func_addr] = addrs
        return addrs

    def _name(self, addr: int, names: dict[int, str]) -> str:
        if addr in names:
            return names[addr]
        fn = self.report.getFunction(addr)
        if fn is not None and fn.function_name:
            return fn.function_name
        return f"sub_{addr:x}"

    # ── control-flow graph ────────────────────────────────────────────────

    def cfg_at(
        self,
        addr: int,
        *,
        listing: list[DisasmInstruction] | None = None,
        names: dict[int, str] | None = None,
    ) -> ControlFlowGraph | None:
        """CFG of the analysed function covering *addr*, or None.

        Instructions present in *listing* at the same address and length
        are reused, so the graph shows the listing engine's syntax; others
        are converted from SMDA's capstone decoding. *names* (address →
        name) takes precedence over SMDA's own function names.
        """
        fn = self._function_at(addr)
        if fn is None:
            return None
        return function_cfg(fn, listing=listing, names=names or {}, namer=self._name, note=self.note)

    # ── call graph ────────────────────────────────────────────────────────

    def call_graph(
        self, info: BinaryInfo, extra_func_labels: dict[int, str] | None = None
    ) -> CallGraph:
        """Whole-binary call graph: every analysed function, with callees
        from SMDA's code references (direct calls and tail jumps) plus one
        ``<indirect:…>`` entry per unresolved call site.

        Memoized per (binary path, labels); callers must treat the returned
        graph as read-only.
        """
        key = (info.path, frozenset((extra_func_labels or {}).items()))
        with self._graph_lock:
            graph = self._graphs.get(key)
            if graph is None:
                graph = self._build_call_graph(info, extra_func_labels)
                self._graphs[key] = graph
            return graph

    def _build_call_graph(
        self, info: BinaryInfo, extra_func_labels: dict[int, str] | None
    ) -> CallGraph:
        names = symbol_names(info, extra_func_labels)
        functions = list(self.report.getFunctions())
        for fn in functions:
            names.setdefault(fn.offset, fn.function_name or f"sub_{fn.offset:x}")

        graph = CallGraph(
            addr_to_name=names,
            name_to_addr={v: k for k, v in names.items()},
            callees={n: [] for n in names.values()},
            callers={n: [] for n in names.values()},
            _sorted_addrs=sorted(names),
            analysis=self,
        )
        for fn in functions:
            caller_name, caller_addr = names[fn.offset], fn.offset
            seen: set[str] = set()

            def _edge(callee_name: str, callee_addr: int) -> None:
                if callee_name in seen:
                    return
                seen.add(callee_name)
                graph.callees.setdefault(caller_name, []).append((callee_name, callee_addr))
                graph.callers.setdefault(callee_name, []).append((caller_name, caller_addr))

            outrefs: dict[int, list[int]] = fn.outrefs or {}
            for ins_addr in sorted(outrefs):
                for tgt in outrefs[ins_addr]:
                    # Import stubs reference their pointer slot ("jmp [rip+x]"):
                    # data, not code — keep only analysed or named functions.
                    if tgt in names or self.report.getFunction(tgt) is not None:
                        _edge(names.get(tgt, f"sub_{tgt:x}"), tgt)
            for ins in fn.getInstructions():
                if ins.mnemonic in CALL_MNEMONICS and ins.offset not in outrefs:
                    if branch_target(ins.operands) is None:
                        _edge(f"<indirect:{ins.operands.strip()}>", 0)
        return graph


def _to_disasm(ins: Any) -> DisasmInstruction:
    raw = bytes.fromhex(ins.bytes) if ins.bytes else b""
    return DisasmInstruction(
        addr=ins.offset,
        size=len(raw),
        mnemonic=ins.mnemonic,
        op_str=ins.operands or "",
        raw=raw,
    )


def _is_return(mnemonic: str, op_str: str) -> bool:
    m = mnemonic.lower()
    if branch_kind(m) == "ret":
        return True
    if m == "bx" and op_str.strip() == "lr":  # ARM32 interworking return
        return True
    # ARM32 "pop {r4, pc}" / "ldm sp!, {…, pc}"
    return (m.startswith("pop") or m.startswith("ldm")) and bool(
        _PC_IN_REGLIST.search(op_str)
    )


def classify_edges(
    last: DisasmInstruction,
    succs: list[int],
    tail_targets: list[int],
) -> list[tuple[int, str]]:
    """Typed successor edges of a block from its last instruction, its
    intra-function successors *succs* and its inter-function jump targets
    *tail_targets* (see :data:`~cheerleader.libs.cfg.EDGE_KINDS`)."""
    kind = branch_kind(last.mnemonic)
    fall = last.addr + last.size
    indirect_jump = kind == "jump" and branch_target(last.op_str) is None
    edges: list[tuple[int, str]] = []

    if len(succs) > 2 or (len(succs) == 2 and fall not in succs) or (indirect_jump and succs):
        edges = [(t, "switch") for t in succs]
    elif len(succs) == 2:
        other = succs[0] if succs[1] == fall else succs[1]
        edges = [(other, "cond"), (fall, "fall")]
    elif len(succs) == 1:
        t = succs[0]
        if kind == "jump":
            edges = [(t, "jump")]
        elif kind == "cond":
            edges = [(t, "fall" if t == fall else "cond")]
        else:
            edges = [(t, "fall" if t == fall else "jump")]

    edges.extend((t, "tail") for t in tail_targets)

    if not edges:
        if _is_return(last.mnemonic, last.op_str):
            edges = [(0, "ret")]
        elif kind == "jump":
            edges = [(0, "indirect")]
        # else: no successor (noreturn call, trap)
    return edges


def function_cfg(
    fn: Any,
    *,
    listing: list[DisasmInstruction] | None,
    names: dict[int, str],
    namer,
    note: str = "",
) -> ControlFlowGraph:
    """Convert one SMDA function into a :class:`ControlFlowGraph`."""
    by_addr = {i.addr: i for i in listing} if listing else {}
    smda_blocks = sorted(fn.getBlocks(), key=lambda b: b.offset)
    block_addrs = {b.offset for b in smda_blocks}
    outrefs: dict[int, list[int]] = fn.outrefs or {}

    blocks: dict[int, CFGBlock] = {}
    ext_names: dict[int, str] = {}
    for sb in smda_blocks:
        instrs: list[DisasmInstruction] = []
        for ins in sb.getInstructions():
            conv = _to_disasm(ins)
            known = by_addr.get(conv.addr)
            instrs.append(known if known is not None and known.size == conv.size else conv)
        if not instrs:
            continue
        last = instrs[-1]
        succs = sorted(set(sb.getSuccessors()))
        tails: list[int] = []
        if branch_kind(last.mnemonic) in ("jump", "cond"):
            candidates = list(outrefs.get(last.addr, []))
            direct = branch_target(last.op_str)
            if direct is not None and direct not in candidates:
                candidates.append(direct)
            tails = [t for t in candidates if t not in block_addrs]
        for t in tails:
            ext_names[t] = namer(t, names)
        blocks[sb.offset] = CFGBlock(
            addr=sb.offset, instrs=instrs, succs=classify_edges(last, succs, tails)
        )

    for baddr, block in blocks.items():
        for tgt, kind in block.succs:
            if kind != "tail" and tgt in blocks:
                blocks[tgt].preds.append(baddr)

    return ControlFlowGraph(
        func_name=namer(fn.offset, names),
        func_addr=fn.offset,
        blocks=blocks,
        entry=fn.offset,
        source="smda",
        ext_names=ext_names,
        note=note,
    )


# ── cached analysis runner ────────────────────────────────────────────────────

_cache: OrderedDict[tuple, SmdaAnalysis | str] = OrderedDict()
_cache_lock = threading.Lock()
_key_locks: dict[tuple, threading.Lock] = {}


def _cache_key(info: BinaryInfo) -> tuple | None:
    try:
        st = os.stat(info.path)
    except OSError:
        return None
    return (
        os.path.realpath(info.path),
        info.slice_offset,
        info.slice_size,
        st.st_mtime_ns,
        st.st_size,
    )


def _quiet_smda_logging() -> None:
    # SMDA logs warnings (timeouts, malformed input) through the root
    # logger's last-resort stderr handler, which would scribble over the
    # TUI. Keep them inside the "smda" logger tree.
    log = logging.getLogger("smda")
    if not log.handlers:
        log.addHandler(logging.NullHandler())
    log.propagate = False


def _run(info: BinaryInfo) -> SmdaAnalysis | str:
    reason = unusable_reason(info)
    if reason is not None:
        return reason
    from smda.Disassembler import Disassembler
    from smda.SmdaConfig import SmdaConfig

    _quiet_smda_logging()
    config = SmdaConfig()
    config.TIMEOUT = ANALYSIS_TIMEOUT
    config.WITH_STRINGS = False
    config.STORE_BUFFER = False
    config.CALCULATE_HASHING = False
    config.CALCULATE_NESTING = False
    config.CALCULATE_SCC = False

    buffer: bytes | None = None
    if info.slice_size:
        # SMDA picks the first matching slice of a fat binary on its own;
        # hand it the selected slice's bytes instead.
        with open(info.path, "rb") as fh:
            fh.seek(info.slice_offset)
            buffer = fh.read(info.slice_size)
    try:
        report = Disassembler(config).disassembleFile(info.path, buffer=buffer)
    except Exception as exc:  # noqa: BLE001 - surface as a reason string
        return f"SMDA analysis failed: {exc}"
    if report.status == "error":
        return f"SMDA analysis failed: {getattr(report, 'message', '') or 'unknown error'}"
    expected = smda_arch(info.arch)
    if report.architecture != expected:
        return f"SMDA analysed {report.architecture or '?'} code, expected {expected}"
    return SmdaAnalysis(report)


def analyze(info: BinaryInfo) -> SmdaAnalysis | str:
    """SMDA analysis of *info* (cached), or a reason string on failure.

    Blocking — call it from a worker thread. Failures are cached too, so a
    binary SMDA rejects is not re-analysed on every request.
    """
    key = _cache_key(info)
    if key is None:
        return f"cannot read {info.path}"
    with _cache_lock:
        hit = _cache.get(key)
        if hit is not None:
            _cache.move_to_end(key)
            return hit
        key_lock = _key_locks.setdefault(key, threading.Lock())
    with key_lock:
        with _cache_lock:
            hit = _cache.get(key)
        if hit is not None:
            return hit
        result = _run(info)
        with _cache_lock:
            _cache[key] = result
            _cache.move_to_end(key)
            while len(_cache) > _CACHE_SIZE:
                old, _ = _cache.popitem(last=False)
                _key_locks.pop(old, None)
        return result


def cached(info: BinaryInfo) -> SmdaAnalysis | str | None:
    """The cached analysis result for *info* without running one (None
    when no analysis has finished yet)."""
    key = _cache_key(info)
    if key is None:
        return None
    with _cache_lock:
        return _cache.get(key)


def clear_cache() -> None:
    """Drop every cached analysis."""
    with _cache_lock:
        _cache.clear()
        _key_locks.clear()
