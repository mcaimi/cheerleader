"""TUI Disasm tab with the SMDA CFG engine: the whole-binary analysis
lands after the listing and backs ``c`` / ``f``; the builtin engine never
starts it."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from cheerleader.libs import smda_cfg
from cheerleader.tui.app import DisasmApp
from cheerleader.tui.screens import CFGScreen
from cheerleader.tui.tabs import DisasmTab, FuncReversingTab

BIN = Path("/bin/ls")

pytestmark = [
    pytest.mark.skipif(not BIN.exists(), reason="requires /bin/ls"),
]


def _drive(scenario) -> None:
    asyncio.run(scenario())


async def _wait(predicate, pilot, tries: int = 400) -> bool:
    for _ in range(tries):
        if predicate():
            return True
        await asyncio.sleep(0.05)
        await pilot.pause()
    return predicate()


def _text_section(tab: DisasmTab) -> tuple[str, str]:
    for seg, sect in tab._sections:
        if sect in ("__text", ".text"):
            return seg, sect
    pytest.skip("no text section in /bin/ls")


def test_smda_graph_backs_cfg() -> None:
    pytest.importorskip("smda")
    pytest.importorskip("capstone")
    smda_cfg.clear_cache()

    async def scenario():
        app = DisasmApp(str(BIN), disasm_engine="capstone", cfg_engine="smda")
        async with app.run_test() as pilot:
            assert await _wait(lambda: app._info is not None, pilot), "parse never landed"
            if smda_cfg.unusable_reason(app._info):
                pytest.skip(smda_cfg.unusable_reason(app._info))
            tab = app.query_one(DisasmTab)
            if not tab._instrs:
                tab._disassemble(*_text_section(tab))
            assert await _wait(lambda: tab._smda_graph is not None, pilot), tab._analysis_msg
            assert tab._call_graph is tab._smda_graph
            assert "SMDA:" in tab._analysis_msg

            tab._table.move_cursor(row=len(tab._instrs) // 2)
            tab._open_cfg()
            await pilot.pause()
            screen = app.screen
            assert isinstance(screen, CFGScreen)
            assert screen._cfg.source == "smda" and screen._cfg.blocks

            funcs = app.query_one(FuncReversingTab)
            assert await _wait(lambda: funcs._call_graph is not None, pilot)
            assert funcs._call_graph.analysis is not None

    try:
        _drive(scenario)
    finally:
        smda_cfg.clear_cache()


def test_builtin_engine_never_analyses(monkeypatch) -> None:
    pytest.importorskip("capstone")
    calls: list[object] = []
    monkeypatch.setattr(smda_cfg, "analyze", lambda info: calls.append(info))

    async def scenario():
        app = DisasmApp(str(BIN), disasm_engine="capstone", cfg_engine="builtin")
        async with app.run_test() as pilot:
            assert await _wait(lambda: app._info is not None, pilot)
            tab = app.query_one(DisasmTab)
            if not tab._instrs:
                tab._disassemble(*_text_section(tab))
            assert await _wait(lambda: bool(tab._instrs), pilot)
            funcs = app.query_one(FuncReversingTab)
            assert await _wait(lambda: funcs._call_graph is not None, pilot)
            await pilot.pause()
            assert tab._smda_graph is None
            assert tab._call_graph is not None and tab._call_graph.analysis is None
            assert funcs._call_graph.analysis is None

    _drive(scenario)
    assert calls == []
