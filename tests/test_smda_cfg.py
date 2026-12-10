"""Tests for the SMDA-backed CFG / call-graph recovery and the shared
CFG entry point.

The conversion layer (edge classification, listing reuse, tail targets,
predecessors, analysis-aware ``CallGraph`` lookups, ``resolve_cfg``
fallback rules) is exercised against small fake SMDA objects, so it runs
without ``smda`` installed. End-to-end tests analyse a hand-built,
symbol-less x86-64 ELF and skip when ``smda`` is missing.
"""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from cheerleader.libs import smda_cfg
from cheerleader.libs.cfg import (
    CallGraph,
    ControlFlowGraph,
    branch_kind,
    branch_target,
    resolve_cfg,
)
from cheerleader.libs.smda_cfg import (
    SmdaAnalysis,
    classify_edges,
    function_cfg,
    smda_arch,
    use_smda,
)
from cheerleader.libs.types import BinaryInfo, DisasmInstruction


def insn(addr: int, mnemonic: str, op_str: str = "", size: int = 2) -> DisasmInstruction:
    return DisasmInstruction(addr=addr, size=size, mnemonic=mnemonic, op_str=op_str, raw=b"\x90" * size)


# ── shared classification helpers ─────────────────────────────────────────────


class TestBranchHelpers:
    @pytest.mark.parametrize(
        ("mnemonic", "kind"),
        [
            ("ret", "ret"),
            ("retq", "ret"),
            ("retaa", "ret"),
            ("jmp", "jump"),
            ("jmpq", "jump"),
            ("b", "jump"),
            ("br", "jump"),
            ("je", "cond"),
            ("b.ne", "cond"),
            ("tbz", "cond"),
            ("call", None),
            ("bl", None),
            ("mov", None),
        ],
    )
    def test_branch_kind(self, mnemonic, kind) -> None:
        assert branch_kind(mnemonic) == kind

    def test_branch_target_takes_last_immediate(self) -> None:
        assert branch_target("w0, #0x3, #0x100000400") == 0x100000400  # tbz
        assert branch_target("0x1000") == 0x1000
        assert branch_target("#0x2000") == 0x2000

    def test_branch_target_rejects_register_and_memory(self) -> None:
        assert branch_target("rax") is None
        assert branch_target("x16") is None
        assert branch_target("qword ptr [rip + 0x2000]") is None


# ── architecture gating ───────────────────────────────────────────────────────


class TestArchGating:
    @pytest.mark.parametrize(
        ("arch", "backend"),
        [
            ("x86_64", "intel"),
            ("x86_64h", "intel"),
            ("x86", "intel"),
            ("arm64", "aarch64"),
            ("arm64e", "aarch64"),
            ("aarch64", "aarch64"),
            ("arm", "arm"),
            ("arm64_32", None),
            ("riscv", None),
            ("mips", None),
            ("?", None),
        ],
    )
    def test_smda_arch(self, arch, backend) -> None:
        assert smda_arch(arch) == backend

    def test_use_smda_engines(self, monkeypatch) -> None:
        info = BinaryInfo(path="x", arch="x86_64")
        monkeypatch.setattr(smda_cfg, "smda_available", lambda: True)
        assert use_smda("auto", info) is True
        assert use_smda("smda", info) is True
        assert use_smda("builtin", info) is False

    def test_auto_skips_unsupported_or_missing(self, monkeypatch) -> None:
        monkeypatch.setattr(smda_cfg, "smda_available", lambda: True)
        assert use_smda("auto", BinaryInfo(path="x", arch="riscv")) is False
        monkeypatch.setattr(smda_cfg, "smda_available", lambda: False)
        assert use_smda("auto", BinaryInfo(path="x", arch="x86_64")) is False
        # an explicit choice still asks for SMDA (and reports why it fails)
        assert use_smda("smda", BinaryInfo(path="x", arch="x86_64")) is True

    def test_unusable_reason(self, monkeypatch) -> None:
        monkeypatch.setattr(smda_cfg, "smda_available", lambda: False)
        assert "not installed" in smda_cfg.unusable_reason(BinaryInfo(path="x", arch="x86_64"))
        monkeypatch.setattr(smda_cfg, "smda_available", lambda: True)
        assert "riscv" in smda_cfg.unusable_reason(BinaryInfo(path="x", arch="riscv"))
        assert smda_cfg.unusable_reason(BinaryInfo(path="x", arch="arm64")) is None


# ── edge classification ───────────────────────────────────────────────────────


class TestClassifyEdges:
    def test_conditional_branch(self) -> None:
        last = insn(0x10, "je", "0x40")
        assert classify_edges(last, [0x12, 0x40], []) == [(0x40, "cond"), (0x12, "fall")]

    def test_arm32_conditional_detected_structurally(self) -> None:
        # "bne" is not in the mnemonic tables; two successors incl. the
        # fall-through still make it a conditional branch.
        last = insn(0x10, "bne", "#0x40", size=4)
        assert classify_edges(last, [0x14, 0x40], []) == [(0x40, "cond"), (0x14, "fall")]

    def test_unconditional_jump(self) -> None:
        assert classify_edges(insn(0x10, "jmp", "0x40"), [0x40], []) == [(0x40, "jump")]

    def test_plain_fall_through(self) -> None:
        assert classify_edges(insn(0x10, "mov", "eax, 1"), [0x12], []) == [(0x12, "fall")]

    def test_resolved_jump_table(self) -> None:
        targets = [0x20, 0x30, 0x40]
        assert classify_edges(insn(0x10, "jmp", "rax"), targets, []) == [
            (t, "switch") for t in targets
        ]

    def test_two_target_indirect_is_switch(self) -> None:
        assert classify_edges(insn(0x10, "br", "x8"), [0x20, 0x30], []) == [
            (0x20, "switch"),
            (0x30, "switch"),
        ]

    def test_tail_jump(self) -> None:
        assert classify_edges(insn(0x10, "b", "#0x9000"), [], [0x9000]) == [(0x9000, "tail")]

    def test_conditional_tail_keeps_fall_through(self) -> None:
        assert classify_edges(insn(0x10, "jne", "0x9000"), [0x12], [0x9000]) == [
            (0x12, "fall"),
            (0x9000, "tail"),
        ]

    @pytest.mark.parametrize(
        ("mnemonic", "op_str"),
        [("ret", ""), ("retq", ""), ("bx", "lr"), ("pop", "{r4, r5, pc}"), ("ldm", "sp!, {r4, pc}")],
    )
    def test_returns(self, mnemonic, op_str) -> None:
        assert classify_edges(insn(0x10, mnemonic, op_str), [], []) == [(0, "ret")]

    def test_unresolved_indirect_jump(self) -> None:
        assert classify_edges(insn(0x10, "jmp", "rax"), [], []) == [(0, "indirect")]

    def test_noreturn_call_has_no_successor(self) -> None:
        assert classify_edges(insn(0x10, "call", "0x9000"), [], []) == []


# ── fake SMDA objects ─────────────────────────────────────────────────────────


class FakeIns:
    def __init__(self, offset: int, raw: bytes, mnemonic: str, operands: str = "") -> None:
        self.offset = offset
        self.bytes = raw.hex()
        self.mnemonic = mnemonic
        self.operands = operands


class FakeBlock:
    def __init__(self, offset: int, instrs: list[FakeIns], succs: list[int]) -> None:
        self.offset = offset
        self._instrs = instrs
        self._succs = succs

    def getInstructions(self):
        return iter(self._instrs)

    def getSuccessors(self):
        return list(self._succs)


class FakeFunction:
    def __init__(self, offset: int, blocks: list[FakeBlock], outrefs=None, name: str = "") -> None:
        self.offset = offset
        self._blocks = blocks
        self.outrefs = outrefs or {}
        self.function_name = name

    def getBlocks(self):
        return list(self._blocks)

    def getInstructions(self):
        for b in self._blocks:
            yield from b.getInstructions()


class FakeReport:
    status = "ok"
    architecture = "intel"

    def __init__(self, functions: list[FakeFunction]) -> None:
        self._fns = {f.offset: f for f in functions}

    @property
    def num_functions(self) -> int:
        return len(self._fns)

    def getFunctions(self):
        return iter(sorted(self._fns.values(), key=lambda f: f.offset))

    def getFunction(self, addr):
        return self._fns.get(addr)

    def findBlockByContainedAddress(self, addr):
        for fn in self._fns.values():
            for b in fn.getBlocks():
                for ins in b.getInstructions():
                    if ins.offset <= addr < ins.offset + len(ins.bytes) // 2:
                        return SimpleNamespace(smda_function=fn)
        return None

    def findFunctionByContainedAddress(self, addr):
        hit = self.findBlockByContainedAddress(addr)
        return None if hit is None else hit.smda_function


def _sample_report() -> FakeReport:
    """``main`` @0x100: cond branch → (ret block | tail jump to helper);
    ``helper`` @0x200 is separate; main calls helper and an indirect target."""
    main = FakeFunction(
        0x100,
        [
            FakeBlock(
                0x100,
                [
                    FakeIns(0x100, b"\x83\xff\x01", "cmp", "edi, 1"),
                    FakeIns(0x103, b"\xe8\x00\x00\x00\x00", "call", "0x200"),
                    FakeIns(0x108, b"\xff\xd0", "call", "rax"),
                    FakeIns(0x10A, b"\x74\x01", "je", "0x10d"),
                ],
                [0x10C, 0x10D],
            ),
            FakeBlock(0x10C, [FakeIns(0x10C, b"\xc3", "ret")], []),
            FakeBlock(0x10D, [FakeIns(0x10D, b"\xe9\x00\x00\x00\x00", "jmp", "0x200")], []),
        ],
        outrefs={0x103: [0x200], 0x10D: [0x200]},
        name="",
    )
    helper = FakeFunction(
        0x200,
        [FakeBlock(0x200, [FakeIns(0x200, b"\xc3", "ret")], [])],
        name="helper_from_smda",
    )
    return FakeReport([main, helper])


class TestFunctionCfg:
    def test_blocks_edges_and_preds(self) -> None:
        analysis = SmdaAnalysis(_sample_report())
        cfg = analysis.cfg_at(0x104, names={0x100: "_main"})
        assert isinstance(cfg, ControlFlowGraph)
        assert cfg.source == "smda"
        assert cfg.func_name == "_main" and cfg.entry == 0x100
        assert sorted(cfg.blocks) == [0x100, 0x10C, 0x10D]
        assert cfg.blocks[0x100].succs == [(0x10D, "cond"), (0x10C, "fall")]
        assert cfg.blocks[0x10C].succs == [(0, "ret")]
        assert cfg.blocks[0x10D].succs == [(0x200, "tail")]
        assert cfg.blocks[0x10C].preds == [0x100]
        assert cfg.blocks[0x10D].preds == [0x100]
        # tail targets are named from SMDA when no symbol is known
        assert cfg.ext_names == {0x200: "helper_from_smda"}
        assert cfg.target_label(0x200) == "helper_from_smda"
        assert cfg.target_label(0x999) == "0x999"

    def test_listing_text_reused_when_lengths_match(self) -> None:
        listing = [
            DisasmInstruction(0x100, 3, "cmpl", "$0x1, %edi", b"\x83\xff\x01"),
            DisasmInstruction(0x10C, 4, "retq", "", b"\x00" * 4),  # length mismatch
        ]
        cfg = SmdaAnalysis(_sample_report()).cfg_at(0x100, listing=listing)
        first = cfg.blocks[0x100].instrs[0]
        assert (first.mnemonic, first.op_str) == ("cmpl", "$0x1, %edi")
        ret = cfg.blocks[0x10C].instrs[0]
        assert (ret.mnemonic, ret.size, ret.raw) == ("ret", 1, b"\xc3")

    def test_unnamed_function_gets_sub_name(self) -> None:
        cfg = SmdaAnalysis(_sample_report()).cfg_at(0x100)
        assert cfg.func_name == "sub_100"

    def test_no_function_at_address(self) -> None:
        assert SmdaAnalysis(_sample_report()).cfg_at(0x5000) is None

    def test_timeout_note_propagates(self) -> None:
        report = _sample_report()
        report.status = "timeout"
        cfg = SmdaAnalysis(report).cfg_at(0x100)
        assert "time budget" in cfg.note

    def test_function_cfg_direct_target_outside_blocks_is_tail(self) -> None:
        fn = FakeFunction(
            0x100,
            [FakeBlock(0x100, [FakeIns(0x100, b"\xeb\x00", "jmp", "0x300")], [])],
        )
        cfg = function_cfg(fn, listing=None, names={0x300: "far"}, namer=lambda a, n: n.get(a, f"sub_{a:x}"))
        assert cfg.blocks[0x100].succs == [(0x300, "tail")]
        assert cfg.ext_names == {0x300: "far"}


class TestAnalysisCallGraph:
    def test_call_graph_from_outrefs(self) -> None:
        info = BinaryInfo(path="x", arch="x86_64")
        graph = SmdaAnalysis(_sample_report()).call_graph(info)
        assert graph.addr_to_name == {0x100: "sub_100", 0x200: "helper_from_smda"}
        callees = graph.callees["sub_100"]
        assert ("helper_from_smda", 0x200) in callees
        assert ("<indirect:rax>", 0) in callees
        assert len(callees) == 2  # call + tail jump to helper dedupe to one edge
        assert graph.callers["helper_from_smda"] == [("sub_100", 0x100)]

    def test_call_graph_is_memoized(self) -> None:
        info = BinaryInfo(path="x", arch="x86_64")
        analysis = SmdaAnalysis(_sample_report())
        assert analysis.call_graph(info) is analysis.call_graph(info)

    def test_data_slot_outrefs_dropped(self) -> None:
        report = _sample_report()
        report.getFunction(0x100).outrefs[0x108] = [0x8000]  # pointer slot, not code
        graph = SmdaAnalysis(report).call_graph(BinaryInfo(path="x", arch="x86_64"))
        assert all(addr != 0x8000 for _, addr in graph.callees["sub_100"])

    def test_func_at_uses_block_coverage(self) -> None:
        graph = SmdaAnalysis(_sample_report()).call_graph(BinaryInfo(path="x", arch="x86_64"))
        assert graph.func_at(0x10D) == ("sub_100", 0x100)
        assert graph.func_at(0x200) == ("helper_from_smda", 0x200)
        # outside every analysed block → nearest-start fallback
        assert graph.func_at(0x1F0) == ("sub_100", 0x100)

    def test_function_instrs_exact_extent(self) -> None:
        graph = SmdaAnalysis(_sample_report()).call_graph(BinaryInfo(path="x", arch="x86_64"))
        listing = [insn(a, "nop", size=1) for a in (0x100, 0x103, 0x108, 0x10A, 0x10C, 0x10D, 0x1F0, 0x200)]
        picked = graph.function_instrs(listing, 0x100)
        assert [i.addr for i in picked] == [0x100, 0x103, 0x108, 0x10A, 0x10C, 0x10D]


# ── resolve_cfg fallback rules ────────────────────────────────────────────────


def _builtin_graph(start: int = 0x100) -> CallGraph:
    return CallGraph(
        addr_to_name={start: "_f"},
        name_to_addr={"_f": start},
        callees={"_f": []},
        callers={"_f": []},
        _sorted_addrs=[start],
    )


class TestResolveCfg:
    LISTING = [insn(0x100, "cmp", "edi, 1"), insn(0x102, "je", "0x106"), insn(0x104, "ret"), insn(0x106, "ret")]

    def test_builtin_without_analysis(self) -> None:
        cfg = resolve_cfg(_builtin_graph(), self.LISTING, 0x102)
        assert isinstance(cfg, ControlFlowGraph) and cfg.source == "builtin"
        assert cfg.func_name == "_f" and len(cfg.blocks) == 3

    def test_builtin_no_symbol_message(self) -> None:
        msg = resolve_cfg(_builtin_graph(0x500), self.LISTING, 0x102)
        assert isinstance(msg, str) and "No function symbol found at 0x102" in msg

    def test_forced_without_analysis(self) -> None:
        assert resolve_cfg(_builtin_graph(), self.LISTING, 0x102, allow_builtin=False) == (
            "SMDA analysis unavailable"
        )

    def test_analysis_preferred(self) -> None:
        graph = SmdaAnalysis(_sample_report()).call_graph(BinaryInfo(path="x", arch="x86_64"))
        cfg = resolve_cfg(graph, [], 0x10C)
        assert isinstance(cfg, ControlFlowGraph) and cfg.source == "smda"

    def test_analysis_miss_falls_back_or_reports(self) -> None:
        graph = SmdaAnalysis(_sample_report()).call_graph(BinaryInfo(path="x", arch="x86_64"))
        listing = [insn(0x1F0, "nop"), insn(0x1F2, "ret")]
        cfg = resolve_cfg(graph, listing, 0x1F0)
        assert isinstance(cfg, ControlFlowGraph) and cfg.source == "builtin"
        msg = resolve_cfg(graph, listing, 0x1F0, allow_builtin=False)
        assert msg == "SMDA found no function containing 0x1f0"


# ── end to end on a symbol-less ELF ───────────────────────────────────────────

ELF_BASE = 0x400000
ENTRY = ELF_BASE + 64 + 56  # code follows the ELF + program headers
HELPER = ENTRY + 0x18

# entry:  cmp edi,1 ; je +6 ; call helper ; ret ; jmp helper (tail) ; int3 × 8
# helper: mov eax,1 ; ret
_CODE = bytes.fromhex(
    "83ff01" "7406" "e80e000000" "c3" "e908000000" + "cc" * 8 + "b801000000" "c3"
)


def _write_elf(path: Path, code: bytes = _CODE) -> Path:
    ehsz, phsz = 64, 56
    total = ehsz + phsz + len(code)
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    header += struct.pack(
        "<HHIQQQIHHHHHH", 2, 0x3E, 1, ENTRY, ehsz, 0, 0, ehsz, phsz, 1, 64, 0, 0
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, ELF_BASE, ELF_BASE, total, total, 0x1000)
    path.write_bytes(header + phdr + code)
    return path


@pytest.fixture
def stripped_elf(tmp_path):
    pytest.importorskip("smda")
    smda_cfg.clear_cache()
    from cheerleader.formats import parse

    path = _write_elf(tmp_path / "mini.elf")
    info = parse(str(path))
    assert info.arch == "x86_64" and not info.symbols
    yield info
    smda_cfg.clear_cache()


class TestSmdaEndToEnd:
    def test_analyze_and_cfg(self, stripped_elf) -> None:
        analysis = smda_cfg.analyze(stripped_elf)
        assert isinstance(analysis, SmdaAnalysis), analysis
        assert analysis.num_functions == 2
        cfg = analysis.cfg_at(ENTRY + 5)
        assert cfg is not None and cfg.func_addr == ENTRY
        assert cfg.blocks[ENTRY].succs == [(ENTRY + 0xB, "cond"), (ENTRY + 5, "fall")]
        assert cfg.blocks[ENTRY + 5].succs == [(0, "ret")]
        assert cfg.blocks[ENTRY + 0xB].succs == [(HELPER, "tail")]

    def test_stripped_call_graph(self, stripped_elf) -> None:
        analysis = smda_cfg.analyze(stripped_elf)
        graph = analysis.call_graph(stripped_elf)
        entry_name, _ = graph.func_at(ENTRY + 3)
        assert graph.callees[entry_name] == [(f"sub_{HELPER:x}", HELPER)]
        assert graph.func_at(HELPER + 2) == (f"sub_{HELPER:x}", HELPER)

    def test_cached(self, stripped_elf) -> None:
        assert smda_cfg.cached(stripped_elf) is None
        first = smda_cfg.analyze(stripped_elf)
        assert smda_cfg.cached(stripped_elf) is first
        assert smda_cfg.analyze(stripped_elf) is first

    def test_unsupported_arch_reason_cached(self, stripped_elf) -> None:
        stripped_elf.arch = "riscv"
        result = smda_cfg.analyze(stripped_elf)
        assert isinstance(result, str) and "riscv" in result

    def test_fat_slice_bytes_select_the_slice(self, tmp_path) -> None:
        """A non-zero slice_size makes SMDA analyse exactly that byte range:
        the ELF embedded at an offset inside a larger file is found."""
        pytest.importorskip("smda")
        from cheerleader.formats import parse

        elf = _write_elf(tmp_path / "inner.elf").read_bytes()
        info = parse(str(tmp_path / "inner.elf"))
        blob = tmp_path / "wrapped.bin"
        blob.write_bytes(b"\0" * 0x1000 + elf + b"\xff" * 64)
        info.path = str(blob)
        info.slice_offset = 0x1000
        info.slice_size = len(elf)
        smda_cfg.clear_cache()
        try:
            analysis = smda_cfg.analyze(info)
            assert isinstance(analysis, SmdaAnalysis), analysis
            assert analysis.function_start_at(ENTRY) == ENTRY
        finally:
            smda_cfg.clear_cache()
