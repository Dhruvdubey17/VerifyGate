"""The leak measurement. Takes canaries, a client function and the operator-visible artifacts of a
scenario; gives back how many prompts went out, to what, and which planted markers turned up."""

import gzip
from pathlib import Path


def markers_in(paths: list[Path], markers: list[str]) -> set[str]:
    found: set[str] = set()
    for path in paths:
        data = path.read_bytes()
        if data.startswith(b"\x1f\x8b"):
            data = gzip.decompress(data)
        # A log can wrap a long line, so a marker split by a line break still counts.
        data = data.replace(b"\r", b"").replace(b"\n", b"")
        found |= {marker for marker in markers if marker.encode() in data}
    return found
