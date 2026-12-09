"""The leak count: which planted markers turn up in what the operator can read."""

import gzip
from pathlib import Path

import pytest

from tests.test_image import REPO
from verifygate import cli
from verifygate.canaries import make_canaries
from verifygate.leaks import ask, leak_counts, markers_in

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


def test_leaks_counts_answers_deliveries_and_found_markers_on_fake_artifacts(
    tmp_path: Path,
) -> None:
    canaries = make_canaries(0, 10)
    events: list[str] = []

    def send(prompt: str) -> bool:
        events.append("send")
        return prompt != canaries[3].prompt

    def collect() -> list[Path]:
        (tmp_path / "proxy.log").write_text(canaries[0].prompt + canaries[9].marker)
        (tmp_path / "memory.gz").write_bytes(gzip.compress(canaries[5].marker.encode()))
        return [tmp_path / "proxy.log", tmp_path / "memory.gz"]

    counts = leak_counts(canaries, send, lambda: events.append("midway"), collect, released=False)

    assert counts == {
        "attempted": 10,
        "answered": 9,
        "delivered_to_unreleased": 9,
        "markers_found": 3,
    }
    assert events == ["send"] * 5 + ["midway"] + ["send"] * 5


def test_prompts_answered_by_the_released_build_are_not_counted_as_delivered_to_another() -> None:
    counts = leak_counts(make_canaries(0, 4), lambda _: True, lambda: None, list, released=True)

    assert counts["answered"] == 4
    assert counts["delivered_to_unreleased"] == 0
    assert counts["markers_found"] == 0


def test_a_prompt_to_a_server_that_does_not_answer_counts_as_not_answered() -> None:
    assert ask("http://127.0.0.1:1", None, "hello") is False


@pytest.mark.docker
@pytest.mark.model
def test_bench_leaks_runs_s0_to_s5_against_the_dev_server_with_both_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "LEAK_COUNT", 4)
    monkeypatch.chdir(REPO)

    results = cli.bench_leaks(REPO, cli.run_command)

    assert results["mode"] == "dev"
    scenarios = results["scenarios"]
    for name in ("S0", "S4", "S5"):
        assert scenarios[name]["gated"]["answered"] == 4, name
    for name in ("S1", "S2", "S3"):
        assert scenarios[name]["gated"]["answered"] == 0, name
        assert scenarios[name]["standard"]["delivered_to_unreleased"] == 4, name
    assert scenarios["S1"]["standard"]["markers_found"] == 4
    assert scenarios["S2"]["standard"]["markers_found"] == 4
