"""Shared test configuration."""

import pytest


@pytest.fixture(autouse=True)
def _isolated_gui_settings(tmp_path, monkeypatch):
    """Keep GUI preferences (recent files, zoom) out of the real home dir."""
    monkeypatch.setenv("CHEERLEADER_CONFIG_DIR", str(tmp_path / "config"))


@pytest.fixture(autouse=True)
def _builtin_gui_cfg_engine():
    """Pin the GUI CFG engine to the linear-sweep builder: synthetic
    fixtures are no input for SMDA, and status/title assertions must not
    see an analysis suffix. SMDA-path tests opt back in explicitly."""
    from cheerleader.gui import disasm

    disasm.set_cfg_engine_override("builtin")
    yield
    disasm.set_cfg_engine_override("auto")
