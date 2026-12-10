# cheerleader — build targets
#
# Standalone single-file builds (shiv zipapps bundling the application and
# every dependency) land in dist/. Each artifact unpacks itself into ~/.shiv
# on first run and needs no uv/pip/venv on the host — only the Python minor
# version it was built for: compiled wheels (pydantic-core, lief, dearpygui,
# …) are CPython-version specific, so the artifact's shebang is pinned to
# python$(PYTHON). Build for the host's interpreter with e.g.
# `make standalone-full PYTHON=3.12`. Artifacts only run on the platform
# they were built on.
#
#   variant               entry point       extras
#   standalone            cheerleader       capstone
#   standalone-full       cheerleader       capstone, smda
#   standalone-gui        cheerleader-gui   capstone, gui
#   standalone-gui-full   cheerleader-gui   capstone, gui, smda
#
# Each variant builds in its own staging venv (.build/<artifact>/) and only
# replaces its own outputs, so variants can be built side by side.

SHELL      := /bin/bash
VERSION    := $(shell sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
PLATFORM   := $(shell uname -s | tr '[:upper:]' '[:lower:]')-$(shell uname -m)
PYTHON     ?= 3.11
DIST       := dist
BUILD_DIR  := .build

# Artifact exercised by standalone-test / standalone-tui-test
# (e.g. `make standalone-test STANDALONE_BIN=cheerleader-full`).
STANDALONE_BIN ?= cheerleader

# A literal comma for $(call ...) arguments (extras lists).
, := ,

.PHONY: standalone standalone-full standalone-gui standalone-gui-full \
        standalone-all standalone-test standalone-tui-test gui-smoke test clean

## Run the unit tests
test:
	uv run pytest

# $(call build_standalone,<artifact name>,<extras>,<console script>)
#
# Stages a venv with the project + extras, zips its site-packages with shiv
# (entry point = console script), and packs the artifact with the skills
# and env.template into $(DIST)/<artifact>-$(VERSION)-$(PLATFORM).tar.gz.
# The shebang names python$(PYTHON) so the bundled compiled wheels match.
define build_standalone
	rm -rf $(BUILD_DIR)/$(1) $(DIST)/$(1) $(DIST)/$(1)-$(VERSION)-$(PLATFORM).tar.gz
	mkdir -p $(DIST)
	uv venv --python $(PYTHON) $(BUILD_DIR)/$(1)/venv
	uv pip install --python $(BUILD_DIR)/$(1)/venv/bin/python ".[$(2)]" shiv
	$(BUILD_DIR)/$(1)/venv/bin/shiv -c $(3) -p "/usr/bin/env python$(PYTHON)" \
		--site-packages $(BUILD_DIR)/$(1)/venv/lib/python$(PYTHON)/site-packages \
		-o $(DIST)/$(1)
	rm -rf $(DIST)/skills
	install -d $(DIST)/skills
	cp -r skills/. $(DIST)/skills/
	cp env.template $(DIST)/
	tar -czf $(DIST)/$(1)-$(VERSION)-$(PLATFORM).tar.gz -C $(DIST) $(1) skills env.template
	@echo
	@echo "Standalone ($(2)) : $(DIST)/$(1)"
	@echo "Distro archive    : $(DIST)/$(1)-$(VERSION)-$(PLATFORM).tar.gz"
	@echo "Host requirement  : python$(PYTHON) on PATH (no uv/pip/venv needed)"
endef

## Standalone TUI/CLI (capstone backend, builtin CFG engine)
standalone:
	$(call build_standalone,cheerleader,capstone,cheerleader)

## Standalone TUI/CLI with SMDA recursive CFG / call-graph recovery
standalone-full:
	$(call build_standalone,cheerleader-full,capstone$(,)smda,cheerleader)

## Standalone GUI (Dear PyGui front-end, builtin CFG engine)
standalone-gui:
	$(call build_standalone,cheerleader-gui,capstone$(,)gui,cheerleader-gui)

## Standalone GUI with SMDA recursive CFG / call-graph recovery
standalone-gui-full:
	$(call build_standalone,cheerleader-gui-full,capstone$(,)gui$(,)smda,cheerleader-gui)

## Every standalone variant
standalone-all: standalone standalone-full standalone-gui standalone-gui-full

## Smoke-test a standalone CLI artifact (CLI entry + import chain + error paths)
standalone-test:
	test -x $(DIST)/$(STANDALONE_BIN)
	$(DIST)/$(STANDALONE_BIN) --help >/dev/null
	! $(DIST)/$(STANDALONE_BIN) /nonexistent
	@echo "Standalone smoke tests passed ($(STANDALONE_BIN))"

## Launch a standalone TUI in a pty and verify the app comes up (needs a real TTY)
standalone-tui-test:
	@if [ "$$(uname)" = "Darwin" ]; then \
		launch='timeout 15 script -q /dev/null sh -c "$(DIST)/$(STANDALONE_BIN) /bin/ls --disasm-engine=capstone"'; \
	else \
		launch='timeout 15 script -qec "$(DIST)/$(STANDALONE_BIN) /bin/ls --disasm-engine=capstone" /dev/null'; \
	fi; \
	if ! $$launch >/dev/null 2>&1; then \
		rc=$$?; [ $$rc -eq 124 ] || exit $$rc; \
	fi
	@echo "TUI launch test passed ($(STANDALONE_BIN))"

## Smoke-test the GUI: headless shell checks + watchdog launches per mode
gui-smoke:
	uv run python scripts/gui_smoke.py

clean:
	rm -rf $(BUILD_DIR) $(DIST) build wheels
