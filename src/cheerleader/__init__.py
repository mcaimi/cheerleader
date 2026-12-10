"""disasm — binary inspector (Mach-O, ELF)."""

import argparse
import sys

from cheerleader.tui.app import APP_TITLE


def main() -> None:
    parser = argparse.ArgumentParser(
        prog=APP_TITLE,
        description="Binary inspector TUI",
    )
    parser.add_argument("binary", help="path to the binary to inspect")
    hex_group = parser.add_mutually_exclusive_group()
    hex_group.add_argument(
        "--hex",
        action="store_true",
        default=False,
        help="open in hex editor mode (edit, search, save raw bytes)",
    )
    hex_group.add_argument(
        "--hex-compare",
        default=None,
        metavar="TARGET_FILE",
        dest="hex_compare",
        help="open in hex compare mode: side-by-side diff of binary vs TARGET_FILE",
    )
    parser.add_argument(
        "--env",
        default=".env",
        metavar="FILE",
        help="path to .env file for AI agent config (default: .env)",
    )
    parser.add_argument(
        "--disasm-engine",
        choices=("capstone", "objdump"),
        default="objdump",
        dest="disasm_engine",
        help="disassembly backend (default: objdump)",
    )
    parser.add_argument(
        "--cfg-engine",
        choices=("auto", "smda", "builtin"),
        default="auto",
        dest="cfg_engine",
        help=(
            "control-flow / call-graph analysis: smda (recursive disassembly), "
            "builtin (linear sweep), or auto = smda when installed (default: auto)"
        ),
    )
    args = parser.parse_args()

    if args.disasm_engine == "capstone":
        try:
            import capstone  # noqa: F401
        except ImportError:
            print(
                "Error: capstone is not installed.\n"
                "Install it with:  uv pip install 'cheerleader[capstone]'\n"
                "Or use the default objdump backend:  --disasm-engine=objdump"
            )
            sys.exit(1)

    if args.cfg_engine == "smda":
        from cheerleader.libs.smda_cfg import smda_available

        if not smda_available():
            print(
                "Error: smda is not installed.\n"
                "Install it with:  uv pip install 'cheerleader[smda]'\n"
                "Or use:  --cfg-engine=auto  (falls back to the builtin analysis)"
            )
            sys.exit(1)

    for path in (args.binary, args.hex_compare):
        if path is None:
            continue
        try:
            open(path, "rb").close()
        except OSError as e:
            print(f"Error: {e}")
            sys.exit(1)

    from cheerleader.formats import detect_format

    fmt = detect_format(args.binary)
    if fmt == "unknown" and not args.hex_compare:
        print("Warning: unrecognised binary format — continuing anyway")

    from cheerleader.tui import build_app

    app = build_app(
        args.binary,
        env_file=args.env,
        hex_mode=args.hex,
        hex_compare=args.hex_compare,
        disasm_engine=args.disasm_engine,
        cfg_engine=args.cfg_engine,
    )
    app.run()
