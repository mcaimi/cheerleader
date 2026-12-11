# cheerleader

A terminal-based binary inspector for macOS and Linux. Opens Mach-O executables, dylibs, and object files as well as ELF executables and shared libraries, and presents their internal structure — segments, sections, dynamic libraries, symbol tables, exports, dynamic relocations / dyld chained fixups, **disassembled code**, **interactive call-flow graphs**, and **control flow graphs (CFG)** — in an interactive text UI.

![cheerleader.png](assets/cheerleader.png)

An experimental GUI is being developed:

![cheerleader-gui.png](assets/cheerleader-gui.png)

---

## Requirements

- macOS (arm64 or x86_64) or Linux (x86_64, aarch64, …)
- [uv](https://github.com/astral-sh/uv) ≥ 0.12

Python and all dependencies are managed by `uv`; no manual `pip install` is needed.

---

## Installation

```sh
git clone <repo>
cd cheerleader
uv sync
uv sync --extra smda    # optional: SMDA recursive CFG / call-graph recovery
```

---

## Usage

```sh
uv run cheerleader <binary>
```

Examples:

```sh
# Mach-O
uv run cheerleader /bin/ls
uv run cheerleader /opt/homebrew/lib/libuv.1.0.0.dylib
uv run cheerleader ./MyApp.app/Contents/MacOS/MyApp

# ELF
uv run cheerleader /usr/bin/ls
uv run cheerleader /lib/x86_64-linux-gnu/libc.so.6
uv run cheerleader ./myprogram

# CFG / call-graph engine
uv run cheerleader ./myprogram --cfg-engine=smda                # require SMDA
uv run cheerleader ./myprogram --cfg-engine=builtin             # linear sweep only

# Hex modes
uv run cheerleader ./myprogram --hex                            # hex editor
uv run cheerleader ./myprogram --hex-compare ./myprogram.patched
```

`--hex` opens an overwrite-only hex editor. The file is read on demand, so
multi-GB files open instantly; edits stay in memory until saved.

| Key | Action |
| --- | --- |
| ←→↑↓ · PgUp/PgDn · Home/End · Ctrl+Home/End | Move the cursor (selected byte is blue); clicking a byte selects it |
| `Enter` | Edit at the cursor: `de ad be ef`, `deadbeef`, `0x7f`, `#127` (decimal) or `"text` — sequences overwrite forward from the cursor |
| `u` | Undo the last edit |
| `s` | Save to a file (asks for a name, confirms before overwriting) |
| `/` | Go to an offset (`1a2b`, `0x1a2b`, `#6699`) or search hex bytes / text |
| `n` / `N` | Next / previous search match (wraps around); `Esc` cancels a running search |

Unsaved bytes are shown in yellow; `q` and `r` ask before discarding them.

`--hex-compare <target>` opens a side-by-side hex diff: the binary on the left,
`<target>` on the right, both scrolling together. Matching bytes are green,
differing bytes red (bytes past the end of the shorter file count as
differing). Files are compared offset by offset. Press `n` / `p` to jump to
the next / previous difference.

---

## GUI (optional)

A native [Dear PyGui](https://github.com/hoffstadt/DearPyGui) front-end for
the hex modes, shipped as an optional extra so the default toolchain never
pulls it in:

```sh
uv sync --extra gui            # or: uv pip install 'cheerleader[gui]'
```

```sh
uv run cheerleader-gui
```

The GUI takes **no CLI switches**: launching shows a start panel (Open
File…, Compare two files…, your recent files) under a **File / View /
Disassembler / Tools / Window / Help** menu bar. `File → Open File…`
(`Ctrl+O`, or `File → Open Recent`) loads a file: the main window then
shows a summary card (path, size, format · arch, segment/symbol counts)
with buttons for the hex editor, disassembly, strings and compare, and the
bottom bar shows the file's path on the left and, on the right, the
architecture being inspected (with the slice number for a fat binary) and
the selected disassembly engine. A file that isn't a Mach-O / ELF binary
opens straight in the hex editor.
`Tools → Hex Compare…` opens a picker with a **Source file** and a
**Target file** row (each an editable path with its own `Browse…` button)
and opens a side-by-side diff on `Compare`. Several tool windows can be
open at once (they open cascaded), each with its own menu bar listing its
actions and shortcuts, and its own status strip; the **Window** menu lists
them, re-cascades them, or closes every window without unsaved edits.
`View` zooms all text (`Ctrl+=` / `Ctrl+-` / `Ctrl+0`); recent files and
the zoom level are remembered in `~/.config/cheerleader/gui.json`.
`Help → Keyboard Shortcuts` (`F1`) lists every binding.

When the loaded file is a supported binary (Mach-O / ELF), the
**Disassembler** menu (grayed out otherwise) offers read-only inspection
views in floating windows: **Segments, Sections, Imports, Symbols,
Exports** and **Fixups** — columns and filters ported from the terminal
UI's tabs (Symbols filters stabs/external/undefined; Fixups filters
binds/rebases). Every table sorts by clicking a column header; Imports,
Symbols, Exports and Fixups have a live search box; clicking a row shows
its bytes in the hex editor (opening one if needed). The **Disassembly** window opens automatically on a
successful open: an executable-section dropdown at the top (TUI selection
rule) and a virtualized one-instruction-per-row grid (address, bytes,
mnemonic, operands — multi-GB sections scroll as smoothly as small ones).
Disassembly runs in the background (`Esc` cancels; capstone is used when
importable, else `objdump`). `Ctrl+G` jumps to an address; right-click a
row for call flow, CFG, *Show in hex editor* and *Copy address*. Press
`c` on a selected row to open the
**call flow** tree for the enclosing function (click a callee/caller to
drill in, `b` to go back) or `f` to open its **CFG** — a read-only node
graph (dpg Node Editor): one block per node with its instructions, one
colored link per jump/fall-through edge (fall/cond/jump/switch/tail/ret/indirect),
back-edge and external-target annotations, a minimap for large graphs;
nodes are fixed and the topology can't be broken. Both are independent
floating windows that keep their snapshot even if the Disassembly window
closes. **Strings** scans the binary for printable runs (≥ 4 chars) on a
background worker and lists them with offset / address / section — the
search box filters live as you type, and clicking a row shows that
offset in the hex editor (opening one if needed). The **Disassembler ▸ Engine**
submenu switches the disassembly engine (Auto picks capstone when
importable, else `objdump`; a forced engine that isn't installed fails
soft) — it affects newly opened views. Binary parsing happens in the
background; re-opening a different file replaces the views' target while
already-open windows keep their snapshot.

For a **universal (fat) Mach-O**, the slice matching this Mac's
architecture is loaded first (`arm64`, or a variant such as `arm64e`, on
Apple Silicon; `x86_64` on Intel). `Disassembler ▸ Slice` — or the slice
dropdown on the summary card — switches to another slice: it is parsed in
the background and opens its own Disassembly window, while windows of the
previous slice stay open. Every window of a fat file is titled with its
slice's architecture (e.g. `Symbols — lipo [x86_64]`). The hex editor
always shows the whole file; jumps from the views land on the selected
slice's bytes. On macOS the objdump engine is llvm-objdump (it selects the
slice with `--arch`); GNU objdump is only used on Linux.

Like the terminal UI, files are read on demand — multi-GB files open
instantly — and searches, saves and diff comparisons stream in the
background (`Esc` cancels). `make gui-smoke` boots the shell and drives the
open flows headlessly, plus a watchdog launch of the window as a quick
sanity check (live part needs a display).

### GUI keybindings

| Key | Action |
| --- | --- |
Keys act on the focused window only (`F1` shows this list in the app).

| Key | Action |
| --- | --- |
| `Ctrl+O` | Open a file |
| `Ctrl+Q` | Quit (one aggregate confirmation when any window has unsaved edits) |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom in / out / reset |
| `F1` | Keyboard shortcuts |
| ←→↑↓ · PgUp/PgDn · Home/End | Move the cursor (editor) or scroll both panes (compare); clicking a byte selects it |
| `Ctrl+Home` / `Ctrl+End` | Editor: jump to the first / last byte |
| hex digits | Type over the cursor — two digits commit and advance |
| `Enter` | Edit at the cursor: `de ad be ef`, `0x7f`, `#127` (decimal) or `"text` |
| `Ctrl+Z` or `u` | Undo the last edit |
| `Ctrl+S` or `s` | Save via a file dialog (background write with progress) |
| `Ctrl+F` / `Ctrl+G` or `/` | Go to an offset or search hex bytes / text |
| `F3` / `Shift+F3` or `n` / `N` | Next / previous match (wraps) |
| `n` / `p` | Compare: jump to the next / previous difference |
| `r` | Reload the file(s) from disk (compare mode restarts the diff scan) |
| `c` | Disassembly: open the call-flow tree for the cursor's function |
| `f` | Disassembly: open the CFG block view for the cursor's function |
| `Ctrl+G` | Disassembly: go to an address |
| `b` | Call-flow window: go back one drill-in level (at the root: close) |
| `Esc` | Cancel a running search / comparison / dialog / string extraction, or close a call-flow / CFG window |
| window `X` | Close the tool window (asks before discarding unsaved edits) |

The editor's cursor byte is white on blue; unsaved bytes are shown in yellow; in compare mode matching bytes are green
and differing bytes red, exactly like the terminal UI.

---

## Standalone build

Build single-file executables that bundle the application **and** every
dependency (including the optional [capstone](https://pypi.org/project/capstone)
backend). Four variants are available:

| Target | Artifact | Entry point | Bundled extras |
| --- | --- | --- | --- |
| `make standalone` | `dist/cheerleader` | TUI / CLI | capstone |
| `make standalone-full` | `dist/cheerleader-full` | TUI / CLI | capstone, [SMDA](https://github.com/danielplohmann/smda) |
| `make standalone-gui` | `dist/cheerleader-gui` | GUI | capstone, Dear PyGui |
| `make standalone-gui-full` | `dist/cheerleader-gui-full` | GUI | capstone, Dear PyGui, SMDA |

`make standalone-all` builds all four. Each variant uses its own staging
directory (`.build/<artifact>/`) and only replaces its own outputs, so they
can be built side by side. Every build also produces:

| Artifact | Description |
| --- | --- |
| `dist/skills/` | AI agent skills, auto-discovered next to the binary |
| `dist/env.template` | Template for the optional AI configuration (`.env`) |
| `dist/<artifact>-<version>-<platform>.tar.gz` | The executable plus the above, tarred for distribution |

The executables are [shiv](https://pypi.org/project/shiv) zipapps.

**Host requirement:** the Python *minor version the artifact was built for*
on `PATH` (`python3.11` by default) — no `uv`, `pip`, or virtualenv needed.
Bundled compiled wheels (pydantic-core, lief, dearpygui, …) only load on
that CPython version, so the artifact's shebang names it explicitly. Build
for the host's interpreter with `PYTHON`, e.g. `make standalone-full
PYTHON=3.12`. Artifacts only run on the platform (OS / CPU) they were built
on. On first run the zipapp unpacks itself into `~/.shiv` (a writable
`$HOME` is required).

```sh
./dist/cheerleader /usr/bin/ls
./dist/cheerleader /usr/bin/ls --disasm-engine=capstone   # fully self-contained
```

Notes:

- The default disassembly backend uses the system `objdump` (binutils / OS X
  tools; GNU objdump preferred on Linux, llvm-objdump on macOS). capstone is
  bundled, so `--disasm-engine=capstone` needs no system disassembler.
  `DEBUGINFOD_URLS` is always stripped from the objdump environment (see
  [Disassembly backends](#7--disasm)).
- AI features are optional: copy `env.template` to `.env` (or pass
  `--env FILE`) and fill in the LLM settings. Without it the TUI works
  normally and the AI tab reports the missing configuration.
- The skills directory is resolved from `SKILLS_PATH` (default `./skills`);
  with the standalone binary it automatically falls back to the `skills/`
  directory next to the executable.

Smoke-test a CLI artifact with `make standalone-test`, or launch the full TUI
in a pty with `make standalone-tui-test`; both default to `dist/cheerleader`
and take `STANDALONE_BIN=cheerleader-full` for the SMDA variant.

---

## TUI layout

```
┌─ cheerleader — binary inspector ─────────────────────────── 12:34:56 ─┐
│ libfoo.dylib  arm64  64-bit  MH_DYLIB                                  │  ← InfoBar
│ UUID: AABBCC…  Min OS: 14.0.0  SDK: 15.0.0                             │
├────────────────────────────────────────────────────────────────────────┤
│ Segments │ Sections │ Libraries │ Symbols │ Exports │ Fixups │ Disasm  │  ← tabs
├────────────────────────────────────────────────────────────────────────┤
│                                                                        │
│   (scrollable DataTable for the active tab)                            │  ← content
│                                                                        │
├────────────────────────────────────────────────────────────────────────┤
│ q Quit  r Reload  s Switch slice  1-7 Tabs                             │  ← Footer
└────────────────────────────────────────────────────────────────────────┘
```

The **Disasm tab** uses a split layout:

```
├─────────────────────────────────────────────────────────────────────────┤
│ __TEXT,__text       │  Address           │ Bytes    │ Mnemonic │ Ops   │
│ __TEXT,__stubs      │  0x100003f44       │ ff 25 …  │ jmp      │ …     │
│ LOAD_0,.text        │  0x100003f4a       │ 68 00 …  │ push     │ 0     │
│ …                   │  …                 │ …        │ …        │ …     │
│                     ├────────────────────────────────────────────────── │
│                     │ __TEXT,__text — 3,817 instructions                │
└────────────────────────────────────────────────────────────────────────┘
  ← section list (28)  ← disassembly table (remaining width) → status bar
```

For Mach-O binaries sections are listed as `SegmentName,SectionName` (e.g. `__TEXT,__text`). For ELF binaries they appear as `LoadSegment,SectionName` (e.g. `LOAD_0,.text`).

### Global keybindings

| Key         | Action                                          |
|-------------|-------------------------------------------------|
| `q`         | Quit                                            |
| `r`         | Reload file from disk                           |
| `s`         | Open slice picker (fat/universal binaries only) |
| `1`         | Segments tab                                    |
| `2`         | Sections tab                                    |
| `3`         | Libraries tab                                   |
| `4`         | Symbols tab                                     |
| `5`         | Exports tab                                     |
| `6`         | Fixups tab                                      |
| `7`         | Disasm tab                                      |
| `↑↓`        | Scroll table rows                               |
| `PgUp/PgDn` | Page through table                              |

### Tab-local keybindings

**Symbols tab** — filter visible rows:

| Key | Filter              |
|-----|---------------------|
| `a` | All symbols         |
| `e` | External (global)   |
| `u` | Undefined (imports) |
| `n` | No stabs (default)  |

**Fixups tab** — filter visible rows:

| Key | Filter    |
|-----|-----------|
| `a` | All       |
| `b` | Binds     |
| `r` | Rebases   |

**Disasm tab** — click or navigate the section list on the left to switch sections; disassembly loads in the background. Press `c` to open the call-flow panel or `f` to open the control flow graph for the enclosing function.

**Call flow panel** (`c` from Disasm tab):

| Key    | Action                                           |
|--------|--------------------------------------------------|
| `↑↓`   | Move through the tree                            |
| `Enter`| Drill into the selected function's call flow     |
| `b`    | Go back to the previous function                 |
| `Esc`  | Close the panel                                  |

**Control flow graph** (`f` from Disasm tab):

| Key               | Action                         |
|-------------------|--------------------------------|
| `↑↓` / `PgUp/PgDn` | Scroll through the graph     |
| `Esc`             | Close the panel                |

---

## Tab reference

### 1 · Segments

One row per memory segment.

- **Mach-O**: one row per `LC_SEGMENT_64` / `LC_SEGMENT` load command.
- **ELF**: one row per `PT_LOAD` program header. Named `LOAD_0`, `LOAD_1`, … in order of appearance. Sections not mapped to any `PT_LOAD` segment (e.g. debug sections) are grouped under `OTHER`.

| Column        | Description                                          |
|---------------|------------------------------------------------------|
| Segment       | Segment name (`__TEXT`, `LOAD_0`, …)                 |
| VM Addr       | Virtual memory base address                          |
| VM Size       | Size in virtual memory (may be larger than on disk)  |
| File Off      | Byte offset of segment data within the file          |
| File Size     | Byte size of segment data on disk                    |
| Prot init/max | `rwx` permission bits: initial / maximum             |
| Sections      | Number of sections inside this segment               |

### 2 · Sections

One row per section, flattened across all segments.

- **Mach-O**: section name and parent segment come directly from the section header.
- **ELF**: section names are the raw ELF section names (`.text`, `.data`, `.rodata`, …). The parent segment is the `PT_LOAD` segment whose virtual address range contains the section, or `OTHER` for unmapped sections.

| Column   | Description                                             |
|----------|---------------------------------------------------------|
| Segment  | Parent segment name                                     |
| Section  | Section name                                            |
| Addr     | Virtual address                                         |
| Size     | Byte size                                               |
| File Off | File offset of section content                          |
| Align    | Alignment expressed as power of two (`2^n`)             |
| Type     | Section type decoded from flags                         |
| Relocs   | Number of relocation entries (Mach-O only)              |

### 3 · Libraries

One row per dynamic library dependency.

- **Mach-O**: one row per `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB` / `LC_LAZY_LOAD_DYLIB` load command.
- **ELF**: one row per `DT_NEEDED` entry in the `.dynamic` section.

| Column      | Description                                              |
|-------------|----------------------------------------------------------|
| #           | Library ordinal                                          |
| Name        | Library path or SONAME                                   |
| Current Ver | Version string (Mach-O only; empty for ELF)              |
| Compat Ver  | Minimum compatibility version (Mach-O only)              |
| Load Type   | `LOAD_DYLIB`, `DT_NEEDED`, `REEXPORT_DYLIB`, etc.       |
| LC Offset   | File offset of the load command or dynamic entry         |

### 4 · Symbols

- **Mach-O**: parsed from `LC_SYMTAB` (`nlist_64` / `nlist` entries).
- **ELF**: parsed from `.symtab` when present; falls back to `.dynsym` for stripped binaries.

| Column  | Description                                    |
|---------|------------------------------------------------|
| Address | Virtual address (0 for undefined symbols)      |
| Type    | `UNDEF`, `ABS`, `SECT` (ELF: derived from `st_shndx`) |
| Sect    | Section index (0 = no section / undefined)     |
| Binding | `global`, `private`, or `local`                |
| Name    | Symbol name from the string table              |

Default filter hides debug stab entries (Mach-O `N_STAB`). ELF symbols never set the stab flag so the filter has no effect on them.

### 5 · Exports

- **Mach-O**: walked from the compressed exports trie pointed to by `LC_DYLD_EXPORTS_TRIE`.
- **ELF**: global, defined symbols from `.dynsym` (symbols with non-zero address and global/weak binding).

| Column  | Description                                        |
|---------|----------------------------------------------------|
| Address | VM address of the exported symbol                  |
| Flags   | Export flags (Mach-O) or sym_type (ELF)            |
| Name    | Fully-qualified mangled export name                |

### 6 · Fixups

Dynamic pointer fixups resolved at load time.

- **Mach-O**: parsed from `LC_DYLD_CHAINED_FIXUPS`. Encodes both **bind** (import from library) and **rebase** (image-internal pointer) slots in a compact linked-list chain per page.
- **ELF**: parsed from all `SHT_RELA` and `SHT_REL` sections (`.rela.dyn`, `.rela.plt`, `.rel.dyn`, `.rel.plt`, etc.). Each relocation entry maps to a bind (undefined symbol reference) or rebase (defined symbol reference / image-internal pointer).

| Column          | Description                                                      |
|-----------------|------------------------------------------------------------------|
| Segment         | Segment containing the fixup slot                                |
| Address         | VM address of the slot                                           |
| Kind            | Pointer format (Mach-O: `64_OFFSET`, `ARM64E`, …; ELF: `R_N`)  |
| Type            | `bind` (import) or `rebase` (internal)                          |
| Library         | Source library for binds (Mach-O: resolved from ordinal; ELF: n/a) |
| Symbol / Target | Symbol name (binds) or target VM address (rebases)              |
| Addend          | Constant added to the resolved value                             |

### 7 · Disasm

Interactive disassembler backed by the system `objdump` (default) or [capstone](https://www.capstone-engine.org/) (`--disasm-engine=capstone`). The tab shows two panels:

- **Left (28 cols)**: list of all sections in executable segments (`initprot & 0x4`). For Mach-O, `__TEXT,__text` is selected automatically on load.
- **Right**: disassembly table for the selected section. Populated in a background thread so the UI stays responsive for large sections.

| Column   | Description                                               |
|----------|-----------------------------------------------------------|
| Address  | Virtual address of the instruction                        |
| Bytes    | Raw instruction bytes as hex pairs (e.g. `55 48 89 e5`)  |
| Mnemonic | Instruction mnemonic (e.g. `push`, `mov`, `bl`)           |
| Operands | Decoded operands in AT&T / Intel / ARM syntax             |

The status bar at the bottom shows the section name, instruction count, and the `c → call flow   f → cfg` hints once disassembly completes.

#### Disassembly backends

Two disassembly engines are available:

| Backend    | Flag                       | Notes                                                       |
|------------|----------------------------|-------------------------------------------------------------|
| `objdump`  | default                    | Shells out to the system `objdump` / `llvm-objdump` binary  |
| `capstone` | `--disasm-engine=capstone` | Fully self-contained (bundled dependency, no system tools)  |

Engine selection for the `objdump` backend:

- **macOS**: `llvm-objdump` is preferred (it handles Mach-O slices well), falling back to `objdump`.
- **Linux / other**: GNU `objdump` is preferred, falling back to `llvm-objdump`.

> **Note (debuginfod):** when `DEBUGINFOD_URLS` is set in the environment, LLVM ≥ 23's `llvm-objdump` treats a stripped binary as incomplete, silently downloads a full copy from the debuginfod server using the build ID, and disassembles *that* instead of the given file. The downloaded debug file carries no section contents (`SHT_NOBITS`), so llvm-objdump emits a bare `...` with **no instruction lines** — cheerleader would report *"No output — objdump unavailable or section unreadable"*. To keep disassembly deterministic and free of silent network fetches, cheerleader strips `DEBUGINFOD_URLS` from the environment of every objdump invocation. If you *want* debuginfod-based symbol resolution, run `llvm-objdump` manually outside cheerleader.

Capstone architecture mapping:

| Binary arch                              | Capstone arch / mode          |
|------------------------------------------|-------------------------------|
| `x86_64`                                 | `CS_ARCH_X86 / CS_MODE_64`    |
| `x86`                                    | `CS_ARCH_X86 / CS_MODE_32`    |
| `arm64`, `arm64e`, `arm64_32`, `aarch64` | `CS_ARCH_ARM64 / CS_MODE_ARM` |
| `arm`                                    | `CS_ARCH_ARM / CS_MODE_ARM`   |
| `riscv` / `riscv64`                      | `CS_ARCH_RISCV / CS_MODE_RISCV32/64` |

#### Call flow panel

Press `c` while an instruction row is selected to open the **call flow panel** — a centred modal overlay showing the call graph for the function that contains the selected instruction.

```
┌──────────────────────────────────────────────────────────────────────────┐
│                    _uv_fs_poll_init  0xf40                               │
├──────────────────────────────────────────────────────────────────────────┤
│  Call Graph                                                              │
│  ▼ ▶ Calls (4)                                                           │
│  │   _uv__handle_init   0x56e4                                           │
│  │   _uv__fs_poll_cb    0x1234                                           │
│  │   _uv_fs_poll_stop   0x5a10                                           │
│  │   <indirect:x8>                                                       │
│  ▼ ▶ Called by (2)                                                       │
│      _uv_fs_poll_start  0x1000                                           │
│      sub_3a90           0x3a90                                           │
├──────────────────────────────────────────────────────────────────────────┤
│          ↑↓ navigate  Enter drill in  b back  Esc close                  │
└──────────────────────────────────────────────────────────────────────────┘
```

- **▶ Calls** (green) — functions directly called by the current function. Indirect calls (e.g. `blr x8`, `call rax`) appear as `<indirect:operand>`.
- **▶ Called by** (yellow) — functions that call the current function within the disassembled section.
- Selecting a leaf and pressing **Enter** navigates to that function's call flow.
- **b** steps back through the navigation history.
- Functions not in the symbol table are named `sub_ADDR` using their hex address. Stripped binaries will show fewer named functions.

> **Note:** the call graph is built from the currently disassembled section only. For the most complete graph, disassemble the main code section (`.text` / `__TEXT,__text`).

#### Control flow graph

Press `f` while an instruction row is selected to open the **control flow graph (CFG)** — a scrollable modal showing the function's basic blocks and the branches between them.

```
┌──────────────────────────────────────────────────────────────────────────┐
│                  CFG:  _process_args  ·  0x100003f44  ·  4 blocks        │
├──────────────────────────────────────────────────────────────────────────┤
│ Block #1  0x100003f44  ⬤ entry                                           │
│ ┌──────────────────────────────────────────────────────────────────────┐ │
│ │  0x100003f44  55             push    rbp                             │ │
│ │  0x100003f45  48 89 e5       mov     rbp, rsp                        │ │
│ │  0x100003f48  48 85 ff       test    rdi, rdi                        │ │
│ │  0x100003f4b  74 10          je      0x100003f5d                     │ │
│ └──────────────────────────────────────────────────────────────────────┘ │
│    ├── cond  →  Block #3  0x100003f5d                                    │
│    └── fall  →  Block #2  0x100003f4d                                    │
│                                                                          │
│ Block #2  0x100003f4d  ← from #1                                         │
│ ┌──────────────────────────────────────────────────────────────────────┐ │
│ │  0x100003f4d  48 8b 07       mov     rax, qword ptr [rdi]            │ │
│ │  0x100003f50  ff d0          call    rax                             │ │
│ │  0x100003f52  eb 06          jmp     0x100003f5a                     │ │
│ └──────────────────────────────────────────────────────────────────────┘ │
│    └── jump  →  Block #4  0x100003f5a                                    │
│                                                                          │
│ Block #3  0x100003f5d  ← from #1                                         │
│ ┌──────────────────────────────────────────────────────────────────────┐ │
│ │  0x100003f5d  5d             pop     rbp                             │ │
│ │  0x100003f5e  c3             ret                                     │ │
│ └──────────────────────────────────────────────────────────────────────┘ │
│    └── ret                                                               │
│                                                                          │
│ Block #4  0x100003f5a  ← from #2                                         │
│ ┌──────────────────────────────────────────────────────────────────────┐ │
│ │  0x100003f5a  5d             pop     rbp                             │ │
│ │  0x100003f5b  c3             ret                                     │ │
│ └──────────────────────────────────────────────────────────────────────┘ │
│    └── ret                                                               │
├──────────────────────────────────────────────────────────────────────────┤
│              ↑↓ / PgUp / PgDn  scroll    Esc  close                      │
└──────────────────────────────────────────────────────────────────────────┘
```

Edge types and their colours:

| Edge       | Colour | Meaning                                               |
|------------|--------|-------------------------------------------------------|
| `fall`     | green  | Sequential execution after a conditional branch       |
| `cond`     | yellow | Taken branch of a conditional (`je`, `cbz`, …)        |
| `jump`     | blue   | Unconditional jump (`jmp`, `b`)                       |
| `switch`   | magenta | Resolved jump-table target of an indirect jump (SMDA) |
| `tail`     | cyan   | Jump to another function (tail call), shown by name   |
| `ret`      | red    | Return instruction — no successor                     |
| `indirect` | dim    | Unresolved branch through a register (`br x8`, `jmp rax`) |

Back-edges (jumps to a block with a lower address — typical of loops) are annotated with `(back-edge)`.

Each block header lists its predecessor block numbers (`← from #N, #M, …`) so you can trace how control arrives without scrolling.

The title shows which engine built the graph (`smda` or `builtin`).

#### CFG engines

| Engine    | Flag                    | How functions and blocks are found |
|-----------|-------------------------|------------------------------------|
| `auto`    | default                 | `smda` when installed and the architecture is supported, else `builtin` |
| `smda`    | `--cfg-engine=smda`     | [SMDA](https://github.com/danielplohmann/smda) recursive disassembly of the whole binary: function discovery without symbols, exact (possibly non-contiguous) function extents, resolved jump tables, tail-call detection |
| `builtin` | `--cfg-engine=builtin`  | Linear sweep over the listed section; function boundaries come from the symbol table (`[start, next symbol)`) |

SMDA is an optional extra (`uv sync --extra smda`, or `uv pip install 'cheerleader[smda]'`). It supports x86 / x86-64, AArch64 and 32-bit ARM in Mach-O (including the selected fat slice) and ELF; other architectures (RISC-V, MIPS, …) fall back to `builtin` under `auto`.

The analysis runs once per binary/slice in a background thread after the first section listing appears, and is cached. When it lands, both the call-flow panel (`c`) and the CFG (`f`) use it, and the **Function Reversing** tab lists the functions SMDA discovered and shows their exact instructions. Until then, `auto` serves the builtin graph (the CFG title notes the analysis is still running); `smda` asks you to retry. The Disasm status bar shows the analysis state (`SMDA analysing…`, `SMDA: N functions`, or the reason it is unavailable).

In the GUI, the engine is chosen under **Disassembler ▸ CFG engine** and applies to newly opened Disassembly windows; `Esc` in a Disassembly window cancels a running analysis.

> **Note:** with the `builtin` engine, stripped binaries have no function boundaries, so `c` / `f` report that no function symbol was found. The `smda` engine discovers functions without symbols.

---

## Architecture

### Source layout

```
src/cheerleader/
├── __init__.py              # CLI entry point (main())
├── formats/
│   ├── __init__.py          # Format detection + parser dispatcher
│   ├── base.py              # FormatParser protocol
│   ├── macho.py             # Mach-O parser (fat, thin, 32/64, LE/BE)
│   └── elf.py               # ELF/ELF64 parser (LE/BE, all common arches)
├── libs/
│   ├── __init__.py
│   ├── types.py             # Shared dataclasses (BinaryInfo, Section, Symbol, …)
│   ├── disasm.py            # Format-agnostic disassembly + string extraction
│   ├── cfg.py               # Call graph + control flow graph builders
│   ├── smda_cfg.py          # SMDA-backed CFG / call graph (optional extra)
│   ├── objdump.py           # External objdump / llvm-objdump backend
│   └── hexdoc.py            # Paged hex document, edit overlay, diff kernel
├── tui/
│   ├── __init__.py
│   ├── app.py               # Textual App + top-level widgets
│   ├── tabs.py              # One TabPane per data view
│   ├── screens.py           # Modal screens (SlicePicker, CallFlow, CFG)
│   ├── widgets.py           # Shared widget helpers
│   ├── hexparse.py          # Hex edit/search expression parsing
│   ├── hexrender.py         # Shared hex-row layout + rendering
│   └── highlight.py         # Syntax highlighting for disassembly
├── gui/                     # Optional Dear PyGui front-end ([gui] extra)
│   ├── __init__.py          # cheerleader-gui entry point (no CLI switches)
│   ├── app.py               # Shell: menus, start panel, tool windows, dispatch
│   ├── tooling.py           # Tool-window plumbing, key focus scoping, menus
│   ├── virtualgrid.py       # Virtualized row-grid base (pool, scroll, repaint)
│   ├── hexgrid.py           # Hex + ASCII grid widget
│   ├── disasmgrid.py        # Instruction grid widget
│   ├── editor.py            # Hex editor tool controller
│   ├── compare.py           # Side-by-side hex compare tool controller
│   ├── views.py             # Sortable/searchable table views (segments, …)
│   ├── strings.py           # Strings view (background extraction)
│   ├── disasm.py            # Disassembly window controller
│   ├── callflow.py          # Call-flow tree + CFG node-graph windows
│   ├── dialogs.py           # Dialogs (edit, search, save, confirm, shortcuts, …)
│   ├── workers.py           # Background workers + UiBridge event queue
│   ├── settings.py          # Persisted preferences (recent files, zoom)
│   ├── theme.py             # Palette + global theme
│   └── const.py             # GUI constants + shortcut table
├── agent/                   # Optional AI features (LLM integration)
│   ├── __init__.py
│   ├── agent.py             # LLM agent (langchain / deepagents)
│   └── agent_settings.py    # .env configuration resolution
└── util/
    ├── __init__.py
    ├── json_parse.py        # JSON parsing helpers for env vars
    ├── utils.py             # Misc helpers
    └── uuids.py             # UUID utilities
```

### Format detection

`cheerleader.formats.detect_format(path)` reads the first 4 bytes:

| Magic bytes        | Format   |
|--------------------|----------|
| `\x7fELF`          | `"elf"`  |
| Mach-O magic (any) | `"macho"` |
| anything else      | `"unknown"` |

`cheerleader.formats.parse(path, **kwargs)` dispatches to the appropriate parser and always returns a `BinaryInfo` (or subclass). Callers are format-agnostic.

### Class diagram

```
cheerleader.libs.types
─────────────────────────────────────────────────────────────────────────

  ┌─────────────────────────────────────────────────────────────────────┐
  │ BinaryInfo  (base)                                                  │
  │─────────────────────────────────────────────────────────────────────│
  │ path: str                                                           │
  │ arch: str              e.g. "arm64", "x86_64", "aarch64"           │
  │ bits: int              32 or 64                                     │
  │ file_type: str         "MH_EXECUTE", "ET_DYN", …                   │
  │ slice_offset: int      absolute file offset of this slice (0 = thin)│
  │ exports: list[dict]    {"name", "addr", "flags"}                    │
  │ error: str | None      set if parse fails non-fatally               │
  │─────────────────────────────────────────────────────────────────────│
  │ segments: list[Segment]                                             │
  │ libraries: list[Library]                                            │
  │ symbols: list[Symbol]                                               │
  │ chained_fixups: list[ChainedFixup]                                  │
  └─────────────────────────────────────────────────────────────────────┘
           ▲                          ▲
           │                          │
  ┌────────┴───────────┐   ┌──────────┴──────────────┐
  │ MachOInfo          │   │ ELFInfo                  │
  │────────────────────│   │──────────────────────────│
  │ flags: int         │   │ flags: int   e_flags      │
  │ ncmds: int         │   │ entry: int   e_entry      │
  │ uuid: str | None   │   │ os_abi: str               │
  │ min_os: str | None │   │ soname: str | None        │
  │ sdk: str | None    │   │ interp: str | None        │
  │ source_version     │   │ rpath: str | None         │
  │ dylinker           │   │ runpath: str | None       │
  │ rpaths: list[str]  │   └──────────────────────────┘
  └────────────────────┘

  ┌─────┬──────────┐          ┌────┬─────────────────────────────────┐
  │ Segment        │          │ Library                              │
  │────────────────│          │──────────────────────────────────────│
  │ name           │          │ name: str     install path / SONAME  │
  │ vmaddr         │          │ current_version: str                 │
  │ vmsize         │          │ compat_version: str                  │
  │ fileoff        │          │ load_type: str  "LOAD_DYLIB"/        │
  │ filesize       │          │                 "DT_NEEDED", …       │
  │ maxprot        │          │ offset: int     file offset          │
  │ initprot       │          └──────────────────────────────────────┘
  │ prot_str ──────┤ property → "r-x/r-x"
  │────────────────│
  │ sections: list[Section]                                          │
  └──────┬─────────┘
         │ 0..*
  ┌──────▼──────────────────────────────────────────────────────────┐
  │ Section                                                         │
  │─────────────────────────────────────────────────────────────────│
  │ name: str      "__text" / ".text"                               │
  │ segment: str   parent segment name                              │
  │ addr: int      virtual address                                  │
  │ size: int                                                       │
  │ offset: int    file offset (0 for BSS / SHT_NOBITS)            │
  │ align: int     alignment (power-of-two exponent for Mach-O;     │
  │                actual byte alignment for ELF)                   │
  │ flags: int     type + attribute bitmask                         │
  │ reloff: int    relocation entries offset (Mach-O only)          │
  │ nreloc: int    relocation count (Mach-O only)                   │
  │ type_str ──────property → decoded section type string           │
  └─────────────────────────────────────────────────────────────────┘

  ┌─────────────────────────────────────────────────────────────────┐
  │ Symbol                                                          │
  │─────────────────────────────────────────────────────────────────│
  │ name: str       from string table                               │
  │ addr: int       virtual address (0 = undefined)                 │
  │ sym_type: int   Mach-O n_type byte, or mapped ELF equivalent:   │
  │                   0x00 (N_UNDF) = SHN_UNDEF                     │
  │                   0x02 (N_ABS)  = SHN_ABS                       │
  │                   0x0E (N_SECT) = defined in a section          │
  │ sect: int       section index (st_shndx for ELF)                │
  │ desc: int       n_desc / st_other                               │
  │ external: bool  global or weak binding                          │
  │ stab: bool      debug stab entry (always False for ELF)         │
  │ type_str ───────property → "UNDEF" / "ABS" / "SECT" / "STAB"   │
  │ binding ────────property → "global" / "private" / "local"       │
  └─────────────────────────────────────────────────────────────────┘

  ┌─────────────────────────────────────────────────────────────────┐
  │ ChainedFixup                                                    │
  │─────────────────────────────────────────────────────────────────│
  │ segment: str        segment containing the fixup slot           │
  │ offset: int         VM address of the slot                      │
  │ kind: str           Mach-O: pointer format; ELF: "R_N"          │
  │ lib_ordinal: int | None  1-based library index (Mach-O binds)   │
  │ name: str | None    symbol name (binds) or lib name             │
  │ addend: int         value added to the resolved address         │
  │ is_rebase: bool     True = internal pointer, False = import     │
  │ target: int | None  rebased target VM address (Mach-O rebases)  │
  └─────────────────────────────────────────────────────────────────┘

  ┌─────────────────────────────────────────────────────────────────┐
  │ DisasmInstruction                                               │
  │─────────────────────────────────────────────────────────────────│
  │ addr: int       virtual address of the instruction              │
  │ size: int       byte length                                     │
  │ mnemonic: str   e.g. "mov", "bl", "push"                        │
  │ op_str: str     operand string in capstone syntax               │
  │ raw: bytes      raw instruction bytes                           │
  └─────────────────────────────────────────────────────────────────┘
```

---

## Parser internals

### Mach-O

#### Magic and endianness detection

The fat binary magic (`0xCAFEBABE`) is always stored big-endian. Each embedded thin Mach-O slice has its own magic in its own native byte order. The parser reads the slice magic as **little-endian** and maps it to a `struct` endian prefix:

| Value (read LE) | Constant       | File byte order |
|-----------------|----------------|-----------------|
| `0xFEEDFACE`    | `MH_MAGIC`     | little-endian   |
| `0xCEFAEDFE`    | `MH_CIGAM`     | big-endian      |
| `0xFEEDFACF`    | `MH_MAGIC_64`  | little-endian   |
| `0xCFFAEDFE`    | `MH_CIGAM_64`  | big-endian      |

#### Load command walk

After the Mach-O header, load commands are laid out contiguously. Each begins with `(cmd: u32, cmdsize: u32)`. The parser dispatches on `cmd`:

| `cmd`                      | What is extracted                                  |
|----------------------------|----------------------------------------------------|
| `LC_SEGMENT_64`            | Segment fields + nested section structs            |
| `LC_LOAD_DYLIB` (variants) | Library name, version fields                       |
| `LC_SYMTAB`                | `symoff`, `nsyms`, `stroff`, `strsize`             |
| `LC_UUID`                  | 16-byte UUID                                       |
| `LC_BUILD_VERSION`         | Platform, `minos`, `sdk`                           |
| `LC_SOURCE_VERSION`        | Packed 40-bit A.B.C.D.E version                    |
| `LC_RPATH`                 | Runtime search path string                         |
| `LC_LOAD_DYLINKER`         | Dynamic linker path                                |
| `LC_DYLD_EXPORTS_TRIE`     | Blob offset + size for export trie                 |
| `LC_DYLD_CHAINED_FIXUPS`   | Blob offset for chained fixup header               |

#### Exports trie

The exports trie is a compressed prefix tree. Each node has a ULEB128 `terminal_size`, optional export record (flags + address), a child count, and per-child NUL-terminated label strings with ULEB128 node offsets. The parser walks it recursively accumulating the prefix string and emitting a record at every terminal node.

#### Dyld chained fixups

`LC_DYLD_CHAINED_FIXUPS` points to a blob with a `dyld_chained_fixups_header`, a `dyld_chained_starts_in_image` (one offset per segment), and per-segment `dyld_chained_starts_in_segment` (page size, pointer format, per-page chain start offsets). For each page the parser follows a singly-linked chain of 8-byte pointer slots; each slot is either a **bind** (high bit set, carries import-table ordinal + symbol) or a **rebase** (image-internal pointer). The next-slot offset is packed into unused bits of the pointer value.

---

### ELF

#### Header and identity

The 16-byte ELF ident sets `EI_CLASS` (1 = 32-bit, 2 = 64-bit) and `EI_DATA` (1 = LE, 2 = BE). All subsequent parsing uses the derived `is64` flag and `endian` prefix (`<` / `>`). The remaining header fields supply `e_type` (file type), `e_machine` (architecture), `e_entry` (entry point), `e_phoff` / `e_phnum` / `e_phentsize` (program headers), and `e_shoff` / `e_shnum` / `e_shentsize` / `e_shstrndx` (section headers).

#### Program headers → Segments

Each `PT_LOAD` program header becomes a `Segment`. For 64-bit: `p_type(I) p_flags(I) p_offset(Q) p_vaddr(Q) p_paddr(Q) p_filesz(Q) p_memsz(Q) p_align(Q)`. For 32-bit: `p_type(I) p_offset(I) p_vaddr(I) p_paddr(I) p_filesz(I) p_memsz(I) p_flags(I) p_align(I)` (note `p_flags` position differs between 32 and 64-bit ELF).

ELF permission bits (`PF_R=4`, `PF_W=2`, `PF_X=1`) are remapped to Mach-O-style VM protection bits (`VM_PROT_READ=1`, `VM_PROT_WRITE=2`, `VM_PROT_EXECUTE=4`) so the shared UI code (which tests `initprot & 0x4` for executable sections) works correctly for both formats.

`PT_INTERP` and `PT_DYNAMIC` program headers are noted for later parsing.

#### Section headers → Sections

For 64-bit: `sh_name(I) sh_type(I) sh_flags(Q) sh_addr(Q) sh_offset(Q) sh_size(Q) sh_link(I) sh_info(I) sh_addralign(Q) sh_entsize(Q)` (40 bytes). For 32-bit: all fields are 32-bit (40 bytes total). `sh_name` is an offset into the section-header string table (`.shstrtab`), identified by `e_shstrndx`.

Each section is assigned to the `PT_LOAD` segment whose virtual address range contains `sh_addr`. Sections outside any PT_LOAD range (typically debug sections with `sh_addr == 0`) are collected into a virtual `OTHER` segment. `SHT_NOBITS` sections (`.bss`) have their `offset` set to 0 since they occupy no file space.

#### Dynamic section

The `.dynamic` section (or `PT_DYNAMIC` program header for stripped binaries) contains an array of `(d_tag, d_val)` pairs. The parser makes two passes: first to locate `DT_STRTAB` (virtual address of the dynamic string table) and `DT_STRSZ`, then to extract `DT_NEEDED` entries (each a string-table offset → `Library`), `DT_SONAME`, `DT_RPATH`, and `DT_RUNPATH`. The `DT_STRTAB` virtual address is converted to a file offset via the segment map.

#### Symbol table

Both `.symtab` (full symbol table) and `.dynsym` (dynamic symbol table) share the same `Elf_Sym` layout.

64-bit (`Elf64_Sym`, 24 bytes): `st_name(I) st_info(B) st_other(B) st_shndx(H) st_value(Q) st_size(Q)`

32-bit (`Elf32_Sym`, 16 bytes): `st_name(I) st_value(I) st_size(I) st_info(B) st_other(B) st_shndx(H)` (field order differs from 64-bit)

`st_info` encodes `st_bind = st_info >> 4` (0=LOCAL, 1=GLOBAL, 2=WEAK) and `st_type = st_info & 0xF`. The `st_shndx` is mapped to the generic `sym_type` field using Mach-O constants for UI filter compatibility: `SHN_UNDEF → N_UNDF (0x00)`, `SHN_ABS → N_ABS (0x02)`, anything else → `N_SECT (0x0E)`. The `external` flag is set for GLOBAL and WEAK bindings. `.symtab` is preferred; `.dynsym` is used as a fallback for stripped binaries.

#### Dynamic relocations → ChainedFixup

All sections of type `SHT_RELA` and `SHT_REL` are parsed. `sh_link` points to the associated symbol table section (used to resolve symbol names).

`Elf64_Rela` (24 bytes): `r_offset(Q) r_info(Q) r_addend(q)`. `Elf64_Rel` (16 bytes): `r_offset(Q) r_info(Q)`. For 64-bit: `sym_idx = r_info >> 32`, `rel_type = r_info & 0xFFFFFFFF`. For 32-bit: `sym_idx = r_info >> 8`, `rel_type = r_info & 0xFF`.

Each entry becomes a `ChainedFixup` with `kind = "R_<type>"`, `name` resolved from the symbol table, `is_rebase = False` when the symbol is undefined (library import), `is_rebase = True` for defined symbols and image-internal relocations. The `r_offset` virtual address is converted to a file offset to identify the containing segment.

---

## Shared utilities (`cheerleader.libs`)

### `disasm.disassemble_section(info, seg_name, sect_name)`

Locates the named section in `info.segments`, reads raw bytes from disk (`info.slice_offset + section.offset`), and passes them to `capstone.Cs.disasm()` with the section's virtual address so that decoded instruction addresses are correct VM addresses. Returns `[]` if capstone is unavailable or the section has no on-disk content.

### `disasm.extract_strings(info, min_len=4)`

Scans all data-bearing segments for printable ASCII strings of at least `min_len` characters. For each string, binary-searches the sorted section address range list to annotate the owning `segment,section`. Returns a sorted `list[BinaryString]`.

### `cfg.build_call_graph(info, instrs)`

Seeds a function address map from `N_SECT`-typed symbols and export entries, then walks every call/bl/blx/blr instruction to build forward (callees) and reverse (callers) adjacency lists. `CallGraph.func_at(addr)` binary-searches the sorted address list to map any instruction address to its enclosing function.

### `cfg.build_cfg(instrs, func_name, func_addr)`

Four-pass basic-block builder: (1) identify leaders from branch targets and post-branch instructions, (2) group instructions into `CFGBlock`s, (3) compute successor edges (`fall`, `cond`, `jump`, `ret`, `indirect`), (4) back-fill predecessor lists. The CFG screen renders blocks in BFS order from the entry block.

### `cfg.resolve_cfg(graph, instrs, addr, *, allow_builtin=True)`

Shared entry point used by the TUI and GUI. Uses the SMDA analysis attached to `graph` (`CallGraph.analysis`) when present; otherwise, or when SMDA covers no function at `addr` and `allow_builtin` is set, slices the function out of the listing and calls `build_cfg`. Returns a `ControlFlowGraph` or a user-facing message string.

### `smda_cfg.analyze(info)`

Runs SMDA over the binary (for a fat Mach-O, over the selected slice's bytes) and returns an `SmdaAnalysis`, or a reason string when SMDA is missing, the architecture is unsupported, or the analysis fails. Results are cached per (file, slice, mtime, size); concurrent callers share one run. `SmdaAnalysis.cfg_at(addr)` converts the covering function into a `ControlFlowGraph` (edge kinds derived from SMDA's block successors and the block's last instruction; listing instructions are reused so the graph keeps the listing engine's syntax), and `SmdaAnalysis.call_graph(info)` builds a whole-binary `CallGraph` from SMDA's code references.

### `hexdoc.HexDocument`

Paged, lazily-read view of a file's bytes shared by the TUI and GUI hex views: 64 KiB pages read on demand (LRU-capped), a sparse overlay of pending edits (`{offset: byte}`), undo, save, and chunked background search with cancel/progress callbacks. The same module hosts the compare kernel: `compute_diff_blocks` (block-aligned differing offsets, 8-byte blocks) and `iter_diff` (streaming two-document diff) used by the side-by-side hex compare in both front-ends.

---

## Dependencies

| Package     | Role                                                        |
|-------------|-------------------------------------------------------------|
| `textual`   | TUI framework (widgets, layout, events)                     |
| `capstone`  | Cross-platform disassembly engine (x86, ARM, ARM64, RISC-V) |
| `rich`      | Rich text rendering (pulled in by textual)                  |
| `dearpygui` | Optional native GUI front-end (`cheerleader[gui]` extra)    |
| `smda`      | Optional recursive CFG / call-graph recovery (`cheerleader[smda]` extra; pulls in `lief`) |

The parser cores (`macho.py`, `elf.py`) use only Python stdlib (`struct`, `os`, `dataclasses`, `enum`). `capstone` is imported lazily inside `disassemble_section()` so all other features work even without it. `dearpygui` is an optional extra (`uv sync --extra gui`) — everything TUI-side runs without it.

---

## License

This software is released under the GPL v3 license (see LICENSE file)

---

## Wtf about the name??

I am not at all good at choosing names for code repos. For this one I asked my 5-yo daughter... it is good enough for me :)
