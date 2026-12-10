"""Control-flow graph and call graph construction."""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from cheerleader.libs.types import BinaryInfo, DisasmInstruction, N_TYPE, N_SECT

if TYPE_CHECKING:
    from cheerleader.libs.smda_cfg import SmdaAnalysis

CALL_MNEMONICS = frozenset({"call", "callq", "bl", "blx", "blr"})
_CALL_TARGET_RE = re.compile(r"#?(0x[0-9a-fA-F]+)")

_CFG_TARGET_RE = re.compile(r"#?(0x[0-9a-fA-F]+)")
_CFG_RET   = frozenset({"ret", "retq", "retn", "eret", "iret", "iretq", "retaa", "retab"})
_CFG_UNCOND = frozenset({"jmp", "jmpq", "b", "br", "braa", "brab", "braaz", "brabz"})
_CFG_COND  = frozenset({
    "je", "jne", "jz", "jnz", "jl", "jg", "jle", "jge",
    "ja", "jb", "jae", "jbe", "jc", "jnc", "js", "jns",
    "jo", "jno", "jp", "jnp", "jcxz", "jecxz", "jrcxz",
    "cbz", "cbnz", "tbz", "tbnz",
    "loop", "loope", "loopne",
})

BranchKind = Literal["ret", "jump", "cond"]


def branch_kind(mnemonic: str) -> BranchKind | None:
    """Control-transfer class of *mnemonic*: ``"ret"``, ``"jump"``
    (unconditional), ``"cond"`` (conditional), or ``None`` for anything
    that falls through (calls included)."""
    m = mnemonic.lower()
    if m in _CFG_RET:
        return "ret"
    if m in _CFG_UNCOND:
        return "jump"
    if m in _CFG_COND or m.startswith("b."):
        return "cond"
    return None


def branch_target(op_str: str) -> int | None:
    """Branch target of a direct branch: the last immediate address in
    *op_str* (``0x…`` / ``#0x…``; ``tbz w0, #0x3, #0x1000`` → 0x1000), or
    None for register / memory operands."""
    if "[" in op_str:
        return None
    found = _CFG_TARGET_RE.findall(op_str)
    return int(found[-1], 16) if found else None


@dataclass
class CallGraph:
    addr_to_name: dict[int, str]                     # func start addr → symbol name
    name_to_addr: dict[str, int]                     # symbol name → func start addr
    callees: dict[str, list[tuple[str, int]]]        # name → [(callee_name, callee_addr)]
    callers: dict[str, list[tuple[str, int]]]        # name → [(caller_name, caller_addr)]
    _sorted_addrs: list[int] = field(default_factory=list)
    # Recursive-disassembly result backing exact function extents; None
    # when the graph was built from the linear listing alone.
    analysis: SmdaAnalysis | None = None

    def func_at(self, addr: int) -> tuple[str, int] | None:
        """Return (name, start_addr) of the function whose body contains *addr*.

        With an attached analysis the function is the one whose basic
        blocks cover *addr*; otherwise (or when no analysed function covers
        it) the nearest known function start at or below *addr*.
        """
        if self.analysis is not None:
            start = self.analysis.function_start_at(addr)
            if start is not None:
                name = self.addr_to_name.get(start, f"sub_{start:x}")
                return name, start
        sa = self._sorted_addrs
        if not sa:
            return None
        lo, hi = 0, len(sa) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if sa[mid] <= addr:
                lo = mid + 1
            else:
                hi = mid - 1
        idx = lo - 1
        if idx < 0:
            return None
        a = sa[idx]
        name = self.addr_to_name.get(a)
        return (name, a) if name is not None else None

    def func_range(self, addr: int) -> tuple[int, int | None]:
        """(start, next_start) bounds of the function starting at *addr*.

        *next_start* is None when no known function follows. Raises
        ValueError when *addr* is not a known function start.
        """
        return func_bounds(self._sorted_addrs, addr)

    def function_instrs(
        self, instrs: list[DisasmInstruction], func_addr: int
    ) -> list[DisasmInstruction]:
        """Instructions of the function starting at *func_addr*, taken from
        the address-sorted listing *instrs*.

        Uses the analysed function's exact instruction set when available
        (non-contiguous bodies, no trailing padding); falls back to the
        ``[func_addr, next_func_addr)`` range. Returns [] when *func_addr*
        is not a known function start.
        """
        if self.analysis is not None:
            members = self.analysis.function_instr_addrs(func_addr)
            if members:
                picked = [i for i in instrs if i.addr in members]
                if picked:
                    return picked
        try:
            _, nxt = self.func_range(func_addr)
        except ValueError:
            return []
        return slice_function_instrs(instrs, func_addr, nxt)


def func_bounds(sorted_addrs: list[int], func_addr: int) -> tuple[int, int | None]:
    """(start, next_start) bounds of the function starting at *func_addr*.

    *sorted_addrs* must be a sorted list of known function start addresses;
    *next_start* is None when no known function follows. Raises ValueError
    when *func_addr* is not a known function start.
    """
    pos = bisect_left(sorted_addrs, func_addr)
    if pos >= len(sorted_addrs) or sorted_addrs[pos] != func_addr:
        raise ValueError(f"0x{func_addr:x} is not a known function start")
    nxt = sorted_addrs[pos + 1] if pos + 1 < len(sorted_addrs) else None
    return func_addr, nxt


def slice_function_instrs(
    instrs: list[DisasmInstruction],
    func_addr: int,
    next_func_addr: int | None,
) -> list[DisasmInstruction]:
    """Instructions of the function at *func_addr* from an address-sorted list.

    Takes every instruction in ``[func_addr, next_func_addr)``; an
    open-ended range when *next_func_addr* is None.
    """
    return [
        i
        for i in instrs
        if i.addr >= func_addr and (next_func_addr is None or i.addr < next_func_addr)
    ]


EDGE_KINDS = ("fall", "cond", "jump", "switch", "tail", "ret", "indirect")


@dataclass
class CFGBlock:
    addr: int
    instrs: list[DisasmInstruction]
    # (target_addr, kind) with kind one of EDGE_KINDS. "ret" / "indirect"
    # carry target 0; "tail" targets lie outside the function.
    succs: list[tuple[int, str]]
    preds: list[int] = field(default_factory=list)


@dataclass
class ControlFlowGraph:
    func_name: str
    func_addr: int
    blocks: dict[int, "CFGBlock"]           # start_addr → block
    entry: int
    source: str = "builtin"                 # "builtin" (linear sweep) | "smda"
    ext_names: dict[int, str] = field(default_factory=dict)  # tail target → name
    note: str = ""                          # analysis caveat shown with the graph

    def target_label(self, addr: int) -> str:
        """Display name for an edge target outside the graph."""
        return self.ext_names.get(addr, f"0x{addr:x}")


def build_cfg(
    instrs: list[DisasmInstruction],
    func_name: str,
    func_addr: int,
) -> ControlFlowGraph:
    """Build a control-flow graph from instructions belonging to one function."""
    if not instrs:
        return ControlFlowGraph(func_name=func_name, func_addr=func_addr,
                                blocks={}, entry=func_addr)

    addr_set = {insn.addr for insn in instrs}

    # Pass 1 — identify basic-block leaders
    leaders: set[int] = {instrs[0].addr}
    for insn in instrs:
        if branch_kind(insn.mnemonic) is not None:
            fall = insn.addr + insn.size
            if fall in addr_set:
                leaders.add(fall)
            tgt = branch_target(insn.op_str)
            if tgt is not None and tgt in addr_set:
                leaders.add(tgt)

    sorted_leaders = sorted(leaders)
    leader_set = set(sorted_leaders)
    addr_to_idx = {insn.addr: i for i, insn in enumerate(instrs)}

    # Pass 2 — group instructions into blocks
    blocks: dict[int, CFGBlock] = {}
    for li, laddr in enumerate(sorted_leaders):
        start = addr_to_idx.get(laddr)
        if start is None:
            continue
        block_instrs: list[DisasmInstruction] = []
        idx = start
        while idx < len(instrs):
            cur = instrs[idx]
            if idx > start and cur.addr in leader_set:
                break
            block_instrs.append(cur)
            idx += 1
        blocks[laddr] = CFGBlock(addr=laddr, instrs=block_instrs, succs=[])

    # Pass 3 — compute successor edges
    for block in blocks.values():
        if not block.instrs:
            continue
        last = block.instrs[-1]
        kind = branch_kind(last.mnemonic)
        fall = last.addr + last.size
        tgt = branch_target(last.op_str)
        if kind == "ret":
            block.succs.append((0, "ret"))
        elif kind == "jump":
            if tgt is not None:
                block.succs.append((tgt, "jump"))
            else:
                block.succs.append((0, "indirect"))
        elif kind == "cond":
            if tgt is not None:
                block.succs.append((tgt, "cond"))
            if fall in addr_set:
                block.succs.append((fall, "fall"))
        else:
            if fall in addr_set:
                block.succs.append((fall, "fall"))

    # Pass 4 — back-fill predecessor lists
    for baddr, block in blocks.items():
        for tgt, _ in block.succs:
            if tgt in blocks:
                blocks[tgt].preds.append(baddr)

    return ControlFlowGraph(func_name=func_name, func_addr=func_addr,
                            blocks=blocks, entry=instrs[0].addr)


def symbol_names(
    info: BinaryInfo, extra_func_labels: dict[int, str] | None = None
) -> dict[int, str]:
    """Function start address → name from section symbols, then exports,
    then *extra_func_labels*; earlier sources win on conflicts."""
    addr_to_name: dict[int, str] = {}
    for sym in info.symbols:
        if not sym.stab and sym.addr and sym.name and (sym.sym_type & N_TYPE) == N_SECT:
            addr_to_name.setdefault(sym.addr, sym.name)
    for exp in info.exports:
        a, n = exp.get("addr", 0), exp.get("name", "")
        if a and n:
            addr_to_name.setdefault(a, n)
    if extra_func_labels:
        for a, n in extra_func_labels.items():
            addr_to_name.setdefault(a, n)
    return addr_to_name


def resolve_cfg(
    graph: CallGraph,
    instrs: list[DisasmInstruction],
    addr: int,
    *,
    allow_builtin: bool = True,
) -> ControlFlowGraph | str:
    """Control-flow graph of the function containing *addr*.

    Prefers the recursive analysis attached to *graph*; falls back to the
    linear-sweep builder over the listing *instrs* when there is none, or
    when it covers no function at *addr* and *allow_builtin* is set.
    Returns a user-facing message instead of a graph when neither works.
    """
    analysis = graph.analysis
    if analysis is not None:
        cfg = analysis.cfg_at(addr, listing=instrs, names=graph.addr_to_name)
        if cfg is not None:
            return cfg
        if not allow_builtin:
            return f"SMDA found no function containing 0x{addr:x}"
    elif not allow_builtin:
        return "SMDA analysis unavailable"

    result = graph.func_at(addr)
    if result is None:
        return f"No function symbol found at 0x{addr:x} — binary may be stripped"
    func_name, func_addr = result
    func_instrs = graph.function_instrs(instrs, func_addr)
    if not func_instrs:
        return "No instructions found for this function"
    return build_cfg(func_instrs, func_name, func_addr)


def build_call_graph(
    info: BinaryInfo,
    instrs: list[DisasmInstruction],
    extra_func_labels: dict[int, str] | None = None,
) -> CallGraph:
    """Build a call graph from a disassembled instruction list.

    *extra_func_labels*, when provided, supplies additional
    address → function-name mappings (e.g. from objdump label lines).
    They are merged after symbols and exports so they don't override
    names already known from the symbol table.
    """
    addr_to_name = symbol_names(info, extra_func_labels)

    graph = CallGraph(
        addr_to_name=addr_to_name,
        name_to_addr={v: k for k, v in addr_to_name.items()},
        callees={n: [] for n in addr_to_name.values()},
        callers={n: [] for n in addr_to_name.values()},
        _sorted_addrs=sorted(addr_to_name),
    )

    seen: set[tuple[str, str]] = set()
    for insn in instrs:
        if insn.mnemonic not in CALL_MNEMONICS:
            continue
        result = graph.func_at(insn.addr)
        if result is None:
            continue
        caller_name, caller_addr = result

        m = _CALL_TARGET_RE.search(insn.op_str)
        if m and "[" not in insn.op_str:
            tgt = int(m.group(1), 16)
            callee_name = addr_to_name.get(tgt, f"sub_{tgt:x}")
            callee_addr = tgt
        else:
            callee_name = f"<indirect:{insn.op_str.strip()}>"
            callee_addr = 0

        edge = (caller_name, callee_name)
        if edge in seen:
            continue
        seen.add(edge)

        graph.callees.setdefault(caller_name, []).append((callee_name, callee_addr))
        graph.callers.setdefault(callee_name, []).append((caller_name, caller_addr))

    return graph
