"""Mach-O export-trie decoding: trie values are offsets from the Mach-O
header and must surface as VM addresses that agree with the symbol table,
so the call graph's address → name map has a single entry per function."""

from __future__ import annotations

from cheerleader.formats.macho import _image_base, _parse_exports_trie
from cheerleader.libs.cfg import build_call_graph, symbol_names
from cheerleader.libs.types import N_EXT, N_SECT, BinaryInfo, Segment, Symbol

BASE = 0x100000000


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _trie(entries: list[tuple[str, bytes]]) -> bytes:
    """Root node with one child edge per ``(name, terminal payload)``."""
    nodes = [_uleb(len(payload)) + payload + b"\x00" for _, payload in entries]
    edges_len = sum(len(name) + 1 + 1 for name, _ in entries)  # 1-byte offsets
    offset = 2 + edges_len
    root = bytearray(b"\x00" + bytes([len(entries)]))
    for (name, _), node in zip(entries, nodes):
        root += name.encode() + b"\x00" + _uleb(offset)
        offset += len(node)
    assert offset < 0x80
    return bytes(root) + b"".join(nodes)


def _segments() -> list[Segment]:
    return [
        Segment("__PAGEZERO", 0, BASE, 0, 0, 0, 0),
        Segment("__TEXT", BASE, 0x4000, 0, 0x4000, 5, 5),
        Segment("__DATA", BASE + 0x4000, 0x4000, 0x4000, 0x4000, 3, 3),
    ]


def test_image_base_is_header_segment() -> None:
    assert _image_base(_segments()) == BASE
    assert _image_base([]) == 0
    # dylibs map __TEXT at 0: offsets already are addresses
    assert _image_base([Segment("__TEXT", 0, 0x4000, 0, 0x4000, 5, 5)]) == 0


def test_export_kinds() -> None:
    trie = _trie(
        [
            ("_regular", _uleb(0x00) + _uleb(0x460)),
            ("_abs", _uleb(0x02) + _uleb(0x1234)),
            ("_reexp", _uleb(0x08) + _uleb(1) + b"_other\x00"),
            ("_resolved", _uleb(0x10) + _uleb(0x500) + _uleb(0x600)),
        ]
    )
    exports = {e["name"]: e for e in _parse_exports_trie(trie, 0, len(trie), BASE)}
    assert exports["_regular"]["addr"] == BASE + 0x460
    assert exports["_abs"]["addr"] == 0x1234  # absolute: not image-relative
    assert exports["_reexp"]["addr"] is None  # lives in another image
    assert exports["_resolved"]["addr"] == BASE + 0x500  # the stub
    assert exports["_reexp"]["flags"] == 0x08


def test_trie_offset_honoured() -> None:
    trie = _trie([("_f", _uleb(0) + _uleb(0x10))])
    data = b"\xff" * 7 + trie
    assert _parse_exports_trie(data, 7, len(trie), BASE) == [
        {"name": "_f", "addr": BASE + 0x10, "flags": 0}
    ]


def test_call_graph_names_agree_with_symbols() -> None:
    """Exports and symbols for the same functions collapse to one address
    each; name_to_addr maps every name back to its real address."""
    trie = _trie([("_f1", _uleb(0) + _uleb(0x460)), ("_main", _uleb(0) + _uleb(0x558))])
    info = BinaryInfo(path="x", arch="arm64", segments=_segments())
    info.symbols = [
        Symbol("_f1", BASE + 0x460, N_SECT | N_EXT, 1, 0, True, False),
        Symbol("_main", BASE + 0x558, N_SECT | N_EXT, 1, 0, True, False),
    ]
    info.exports = _parse_exports_trie(trie, 0, len(trie), _image_base(info.segments))
    assert symbol_names(info) == {BASE + 0x460: "_f1", BASE + 0x558: "_main"}
    graph = build_call_graph(info, [])
    assert graph.name_to_addr == {"_f1": BASE + 0x460, "_main": BASE + 0x558}
    assert graph._sorted_addrs == [BASE + 0x460, BASE + 0x558]
