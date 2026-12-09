"""The leak count: which planted markers turn up in what the operator can read."""

import gzip
from pathlib import Path

from verifygate.leaks import markers_in

MARKERS = ["QX7RZ2KD9LM4TP8B", "A1B2C3D4E5F6G7H8", "ZZZZYYYYXXXXWWWW"]


def test_the_scanner_finds_a_marker_in_a_plain_file(tmp_path: Path) -> None:
    (tmp_path / "server.log").write_text("POST /v1/chat chart number QX7RZ2KD9LM4TP8B.\n")

    assert markers_in([tmp_path / "server.log"], MARKERS) == {"QX7RZ2KD9LM4TP8B"}


def test_the_scanner_finds_a_marker_in_a_gzipped_file(tmp_path: Path) -> None:
    (tmp_path / "memory.gz").write_bytes(gzip.compress(b"\x00\x13A1B2C3D4E5F6G7H8\xff"))

    assert markers_in([tmp_path / "memory.gz"], MARKERS) == {"A1B2C3D4E5F6G7H8"}


def test_the_scanner_finds_a_marker_split_across_a_line_break(tmp_path: Path) -> None:
    (tmp_path / "wrapped.log").write_bytes(b"file QX7RZ2KD\r\n9LM4TP8B and A1B2C3D4\nE5F6G7H8")

    assert markers_in([tmp_path / "wrapped.log"], MARKERS) == {
        "QX7RZ2KD9LM4TP8B",
        "A1B2C3D4E5F6G7H8",
    }


def test_the_scanner_finds_nothing_where_no_marker_is(tmp_path: Path) -> None:
    (tmp_path / "quiet.log").write_text("slot 0 | prompt eval time = 3345.67 ms\n")

    assert markers_in([tmp_path / "quiet.log"], MARKERS) == set()
