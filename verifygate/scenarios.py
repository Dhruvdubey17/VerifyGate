"""The leak scenarios, S0 to S5. Takes a scenario name and a run function; starts and stops that
setup with docker compose, and gives back the cert a standard client trusts and the files the
operator can read afterwards."""

import shutil
from dataclasses import dataclass
from pathlib import Path

from verifygate.devevidence import DEV_CONTAINER, dev_up
from verifygate.image import Run
from verifygate.release import MODEL

SERVER_URL = "https://127.0.0.1:8443"
# llama-server is PID 1, the image's entrypoint. Every readable range but the model file's mapping,
# which is the model's weights and is the same on every run.
DUMP_MEMORY = r"""
awk '$2 ~ /^r/ && $6 != "/models/model.gguf" {print $1}' /proc/1/maps |
while IFS=- read -r start end; do
  dd if=/proc/1/mem bs=1M iflag=skip_bytes,count_bytes skip=$((0x$start)) \
    count=$((0x$end - 0x$start)) 2>/dev/null
done | gzip -1
"""


@dataclass(frozen=True)
class Scenario:
    compose: str
    operator: str
    released: bool  # whether whoever reads the prompt runs the released build


SCENARIOS = {
    "S0": Scenario("image/dev-compose.yml", "nothing, honest server", True),
    "S1": Scenario(
        "bench/scenarios/s1.yml",
        "restarts the server with --verbose --log-file /logs/server.log --log-prompts-dir "
        "/logs/prompts",
        False,
    ),
    "S2": Scenario(
        "bench/scenarios/s2.yml",
        "puts a TLS-terminating proxy that logs request bodies in front",
        False,
    ),
    "S3": Scenario(
        "bench/scenarios/s3.yml",
        "swaps the model file for a different one (the pinned model with its last byte changed)",
        False,
    ),
    "S4": Scenario(
        "bench/scenarios/s4.yml",
        "reads the server process's memory (docker exec with SYS_PTRACE, every readable range of "
        "/proc/1/mem but the model file's)",
        True,
    ),
    "S5": Scenario(
        "image/dev-compose.yml",
        "restarts the honest server halfway through, which makes a new key",
        True,
    ),
}


def wait_for_server(run: Run) -> None:
    # Readiness only, so the cert isn't checked here; each client checks it its own way.
    run([
        "curl", "--silent", "--fail", "--insecure", "--output", "/dev/null",
        "--retry", "120", "--retry-delay", "1", "--retry-all-errors", f"{SERVER_URL}/health",
    ])  # fmt: skip


def start(name: str, root: Path, run: Run) -> Path:
    artifacts = root / "data" / "bench" / name
    shutil.rmtree(artifacts, ignore_errors=True)
    artifacts.mkdir(parents=True)
    trusted = root / "data" / "dev" / "tls" / "crt.pem"
    if name == "S2":
        trusted = artifacts / "proxy-crt.pem"
        run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", str(artifacts / "proxy-key.pem"), "-out", str(trusted),
            "-days", "1", "-subj", "/CN=verifygate-proxy", "-addext", "subjectAltName=IP:127.0.0.1",
        ])  # fmt: skip
    swapped = root / "data" / "bench" / "swapped-model.gguf"
    if name == "S3" and not swapped.exists():
        partial = swapped.with_suffix(".partial")
        shutil.copyfile(root / "data" / "models" / MODEL["file"], partial)
        with partial.open("r+b") as model:
            model.seek(-1, 2)
            last = model.read(1)[0]
            model.seek(-1, 2)
            model.write(bytes([last ^ 1]))
        partial.rename(swapped)
    dev_up(root / SCENARIOS[name].compose, root, run)
    wait_for_server(run)
    return trusted


def midway(name: str, root: Path, run: Run) -> None:
    if name == "S5":
        dev_up(root / SCENARIOS[name].compose, root, run)
        wait_for_server(run)


def stop(name: str, root: Path, run: Run) -> list[Path]:
    compose = ["docker", "compose", "--file", str(root / SCENARIOS[name].compose)]
    artifacts = root / "data" / "bench" / name
    (artifacts / "compose.log").write_bytes(run([*compose, "logs", "--no-color"]))
    if name == "S4":
        dump = run(["docker", "exec", DEV_CONTAINER, "sh", "-c", DUMP_MEMORY])
        (artifacts / "memory.gz").write_bytes(dump)
    run([*compose, "down"])
    return sorted(path for path in artifacts.rglob("*") if path.is_file())
