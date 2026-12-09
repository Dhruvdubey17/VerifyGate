"""The leak scenarios drive docker compose, curl and openssl through a run function; these tests
hand in a fake one."""

import gzip
import json
from pathlib import Path

from verifygate.release import MODEL
from verifygate.scenarios import SCENARIOS, midway, start, stop

SUMS = b"aa  /usr/local/bin/llama-server\nbb  /models/model.gguf\n"


def fake_run(calls: list[list[str]]):
    def run(command: list[str]) -> bytes:
        calls.append(command)
        if command[:2] == ["docker", "inspect"]:
            config = {"Entrypoint": ["/usr/local/bin/llama-server"], "Cmd": [], "Env": []}
            return json.dumps([{"Config": config}]).encode()
        if "sha256sum" in command:
            return SUMS
        if command[:2] == ["docker", "exec"]:
            return gzip.compress(b"memory")
        if "logs" in command:
            return b"server log\n"
        return b""

    return run


def test_every_scenario_names_a_compose_file_that_exists() -> None:
    repo = Path(__file__).parent.parent
    assert sorted(SCENARIOS) == ["S0", "S1", "S2", "S3", "S4", "S5"]
    for scenario in SCENARIOS.values():
        assert (repo / scenario.compose).is_file()


def test_a_scenario_starts_from_an_empty_artifact_directory_and_waits_for_the_server(
    tmp_path: Path,
) -> None:
    stale = tmp_path / "data/bench/S1/prompts/old.txt"
    stale.parent.mkdir(parents=True)
    stale.write_text("from an earlier run")
    calls: list[list[str]] = []

    trusted = start("S1", tmp_path, fake_run(calls))

    assert trusted == tmp_path / "data/dev/tls/crt.pem"
    assert not stale.exists()
    assert (tmp_path / "data/bench/S1").is_dir()
    assert calls[0] == [
        "docker", "compose", "--file", str(tmp_path / "bench/scenarios/s1.yml"), "up", "--detach",
    ]  # fmt: skip
    assert calls[-1][0] == "curl"
    assert calls[-1][-1] == "https://127.0.0.1:8443/health"


def test_s2_gives_the_standard_client_the_proxys_own_cert_to_trust(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    trusted = start("S2", tmp_path, fake_run(calls))

    assert trusted == tmp_path / "data/bench/S2/proxy-crt.pem"
    assert calls[0][:3] == ["openssl", "req", "-x509"]
    assert calls[0][calls[0].index("-out") + 1] == str(trusted)
    assert calls[0][calls[0].index("-keyout") + 1] == str(tmp_path / "data/bench/S2/proxy-key.pem")


def test_s3_serves_a_copy_of_the_model_with_its_last_byte_changed(tmp_path: Path) -> None:
    model = tmp_path / "data/models" / MODEL["file"]
    model.parent.mkdir(parents=True)
    model.write_bytes(b"GGUF weights \x10")

    start("S3", tmp_path, fake_run([]))

    assert (tmp_path / "data/bench/swapped-model.gguf").read_bytes() == b"GGUF weights \x11"


def test_s4_dumps_the_servers_memory_before_the_setup_comes_down(tmp_path: Path) -> None:
    (tmp_path / "data/bench/S4").mkdir(parents=True)
    calls: list[list[str]] = []

    artifacts = stop("S4", tmp_path, fake_run(calls))

    assert artifacts == [
        tmp_path / "data/bench/S4/compose.log",
        tmp_path / "data/bench/S4/memory.gz",
    ]
    assert gzip.decompress(artifacts[1].read_bytes()) == b"memory"
    assert calls[1][:3] == ["docker", "exec", "verifygate-dev"]
    assert calls[-1][-1] == "down"


def test_only_s5_restarts_the_server_halfway(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    for name in ("S0", "S1", "S2", "S3", "S4"):
        midway(name, tmp_path, fake_run(calls))
    assert calls == []

    midway("S5", tmp_path, fake_run(calls))
    assert calls[0][-2:] == ["up", "--detach"]
    assert calls[-2][-1] == "restart"
    assert calls[-1][0] == "curl"
