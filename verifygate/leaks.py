"""The leak measurement. Takes canaries, a client function and the operator-visible artifacts of a
scenario; gives back how many prompts went out, to what, and which planted markers turned up."""

import gzip
from collections.abc import Callable
from pathlib import Path

from verifygate.canaries import Canary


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


def leak_counts(
    canaries: list[Canary],
    send: Callable[[str], bool],
    midway: Callable[[], object],
    collect: Callable[[], list[Path]],
    released: bool,
) -> dict[str, int]:
    # send gives back whether the server answered. midway runs once, halfway (S5 restarts there).
    answered = 0
    for number, canary in enumerate(canaries):
        if number == len(canaries) // 2:
            midway()
        answered += send(canary.prompt)
    found = markers_in(collect(), [canary.marker for canary in canaries])
    return {
        "attempted": len(canaries),
        "answered": answered,
        "delivered_to_unreleased": 0 if released else answered,
        "markers_found": len(found),
    }
