"""The verifygate command. Takes argv, runs the step it names from the repo root, and prints what
it made."""

import argparse
import hashlib
import json
import platform
import ssl
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

import httpx

from verifygate.canaries import make_canaries
from verifygate.devevidence import dev_up
from verifygate.image import BASES, Run, build_image, fetch_model, measure_image
from verifygate.latency import PROMPT, paired, summary, time_request
from verifygate.leaks import ask, leak_counts
from verifygate.quality import LETTER_REQUEST, ask_letter, fetch_questions, quality
from verifygate.release import MODEL, canonical_bytes
from verifygate.scenarios import SCENARIOS, SERVER_URL, midway, start, stop, wait_for_server

LEAK_SEED = 0
LEAK_COUNT = 100
QUALITY_SEED = 0
QUALITY_COUNT = 200
WARM_UP = 10
LATENCY_COUNT = 200
STREAM_COUNT = 50
GATEWAY_LISTEN = "127.0.0.1:18787"


def get_json(url: str) -> dict:
    # The Hugging Face rows API answers 429, with no Retry-After, when asked too often.
    for _ in range(15):
        reply = httpx.get(url, timeout=60)
        if reply.status_code != 429:
            return reply.raise_for_status().json()
        print(f"429 from {url}, trying again in 60 s", flush=True)
        time.sleep(60)
    raise ValueError(f"{url} still answered 429 after 15 tries")


def run_command(command: list[str]) -> bytes:
    # stderr stays on the terminal, so docker's build log shows as it happens.
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout  # noqa: S603


def bench_header(root: Path, run: Run) -> dict:
    # Every bench run measures the local arm64 image afresh and checks the server against that.
    release = measure_image("verifygate-server:arm64", root, run)
    work = root / "build" / "bench"
    work.mkdir(parents=True, exist_ok=True)
    (work / "release-arm64.json").write_bytes(canonical_bytes(release))
    return {
        "mode": "dev",
        "note": "DEV MODE: no hardware attestation. The operator holds the dev root key.",
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "commit": run(["git", "-C", str(root), "rev-parse", "HEAD"]).decode().strip(),
        "machine": platform.platform(),
        "release": {
            "image_digest": release["image_digest"],
            "dev_measurement": release["dev_measurement"],
        },
    }


def start_gateway(root: Path, log: Path) -> subprocess.Popen:
    # node from PATH, the way a user starts the gateway.
    command = [
        "node", str(root / "gateway/src/main.ts"), "--server", SERVER_URL,
        "--release", str(root / "build/bench/release-arm64.json"),
        "--dev-root", str(root / "data/dev/root.pub"), "--listen", GATEWAY_LISTEN,
    ]  # fmt: skip
    gateway = subprocess.Popen(command, stdout=log.open("w"), stderr=subprocess.STDOUT)  # noqa: S603
    # Polled every 10 ms, so a request sent next meets the attest the gateway starts at launch.
    for _ in range(3000):
        try:
            httpx.get(f"http://{GATEWAY_LISTEN}/")
            return gateway
        except httpx.TransportError:
            time.sleep(0.01)
    gateway.terminate()
    raise RuntimeError(f"the gateway didn't start listening on {GATEWAY_LISTEN}, see {log}")


@contextmanager
def dev_server(root: Path, run: Run) -> Iterator[httpx.Client]:
    # The honest dev server, and the standard client: plain TLS, trusting the cert it serves.
    compose = root / "image" / "dev-compose.yml"
    dev_up(compose, root, run)
    wait_for_server(run)
    trusted = ssl.create_default_context(cafile=root / "data" / "dev" / "tls" / "crt.pem")
    try:
        with httpx.Client(base_url=SERVER_URL, verify=trusted, timeout=300) as client:
            yield client
    finally:
        run(["docker", "compose", "--file", str(compose), "down"])


@contextmanager
def gated_client(root: Path, log: Path) -> Iterator[httpx.Client]:
    gateway = start_gateway(root, log)
    try:
        with httpx.Client(base_url=f"http://{GATEWAY_LISTEN}", timeout=300) as client:
            yield client
    finally:
        gateway.terminate()
        gateway.wait()


def bench_leaks(root: Path, run: Run) -> dict:
    header = bench_header(root, run)
    work = root / "build" / "bench"
    canaries = make_canaries(LEAK_SEED, LEAK_COUNT)
    scenarios = {}
    for name, scenario in SCENARIOS.items():
        counts = {}
        for client in ("gated", "standard"):
            trusted = start(name, root, run)
            gateway = None
            send = partial(ask, SERVER_URL, trusted)
            if client == "gated":
                gateway = start_gateway(root, work / f"{name}-gateway.log")
                send = partial(ask, f"http://{GATEWAY_LISTEN}", None)
            try:
                counts[client] = leak_counts(
                    canaries,
                    send,
                    partial(midway, name, root, run),
                    partial(stop, name, root, run),
                    scenario.released,
                )
            finally:
                if gateway is not None:
                    gateway.terminate()
                    gateway.wait()
            print(f"{name} {client}: {counts[client]}", flush=True)
        scenarios[name] = {"operator": scenario.operator, "released_build": scenario.released}
        scenarios[name] |= counts
    canaries_used = {"canaries": {"seed": LEAK_SEED, "count": LEAK_COUNT}}
    return header | canaries_used | {"scenarios": scenarios}


def bench_quality(root: Path, run: Run, questions: dict) -> dict:
    header = bench_header(root, run)
    log = root / "build" / "bench" / "quality-gateway.log"
    with dev_server(root, run) as standard, gated_client(root, log) as gated:
        ask = {"gated": partial(ask_letter, gated), "standard": partial(ask_letter, standard)}
        result = quality(questions["rows"], ask)
    about = {key: value for key, value in questions.items() if key != "rows"}
    return header | {"questions": about, "request": LETTER_REQUEST} | result


def bench_latency(root: Path, run: Run) -> dict:
    header = bench_header(root, run)
    log = root / "build" / "bench" / "latency-gateway.log"
    with dev_server(root, run) as standard:
        # Fills the server's prompt cache, so the gateway's first request isn't charged for it.
        time_request(standard, stream=False)
        with gated_client(root, log) as gated:
            first = time_request(gated, stream=False)
            for _ in range(WARM_UP):
                time_request(gated, stream=False)
                time_request(standard, stream=False)
            plain = paired(LATENCY_COUNT, {
                "gated": partial(time_request, gated, False),
                "standard": partial(time_request, standard, False),
            })  # fmt: skip
            streamed = paired(STREAM_COUNT, {
                "gated": partial(time_request, gated, True),
                "standard": partial(time_request, standard, True),
            })  # fmt: skip
    non_streaming = summary(plain)
    return header | {
        "prompt": PROMPT,
        "request": {"max_tokens": 32, "temperature": 0},
        "warm_up_per_client": WARM_UP,
        "first_gated_request": {
            "note": "sent as soon as the gateway listens, so it waits for the attest the gateway "
            "starts at launch and opens the first pinned connection",
            "ms": first,
            "minus_gated_p50_ms": first - non_streaming["gated_ms"]["p50"],
        },
        "non_streaming": non_streaming | {"pairs": plain},
        "time_to_first_token": summary(streamed) | {"pairs": streamed},
    }


def read_questions(path: Path) -> dict:
    if not path.exists():
        raise ValueError(f"{path} is missing; run verifygate bench quality --fetch once")
    questions = json.loads(path.read_bytes())
    digest = hashlib.sha256(json.dumps(questions["rows"], sort_keys=True).encode()).hexdigest()
    if digest != questions["sha256"]:
        raise ValueError(f"{path} holds questions with sha256 {digest}, not {questions['sha256']}")
    return questions


def main(argv: list[str] | None = None, run: Run = run_command) -> None:
    parser = argparse.ArgumentParser(prog="verifygate")
    commands = parser.add_subparsers(dest="command", required=True)
    image = commands.add_parser("image").add_subparsers(dest="action", required=True)
    build = image.add_parser("build", help="build the server image from image/Dockerfile")
    build.add_argument("--platform", required=True, choices=sorted(BASES))
    build.add_argument("--no-cache", action="store_true", help="rebuild every layer")
    measure = image.add_parser("measure", help="MRENCLAVE (amd64) or the dev measurement (arm64)")
    measure.add_argument("image")
    measure.add_argument("--out", type=Path, required=True, help="where to write release.json")
    dev = commands.add_parser("dev").add_subparsers(dest="action", required=True)
    dev.add_parser("up", help="dev root key, dev evidence cert, start the dev server")
    bench = commands.add_parser("bench").add_subparsers(dest="action", required=True)
    bench.add_parser("leaks", help="run S0 to S5 with both clients, write results/leaks.json")
    quality_ = bench.add_parser("quality", help="200 MMLU questions, write results/quality.json")
    quality_.add_argument("--fetch", action="store_true", help="download data/mmlu_200.json first")
    bench.add_parser("latency", help="paired timings, write results/latency.json")
    args = parser.parse_args(argv)

    root = Path.cwd()
    try:
        if args.command == "dev":
            measurement = dev_up(root / "image" / "dev-compose.yml", root, run)
            print(
                "DEV MODE: no hardware attestation. verifygate-dev serves https://127.0.0.1:8443 "
                f"with dev measurement {measurement}, cert data/dev/tls/crt.pem, "
                "dev root data/dev/root.pub"
            )
            return
        if args.command == "bench":
            questions = root / "data" / "mmlu_200.json"
            if args.action == "quality" and args.fetch:
                fetched = fetch_questions(QUALITY_SEED, QUALITY_COUNT, get_json)
                questions.write_text(json.dumps(fetched, indent=2) + "\n")
                print(f"{QUALITY_COUNT} questions, sha256 {fetched['sha256']}, in {questions}")
            if args.action == "leaks":
                result = bench_leaks(root, run)
            elif args.action == "latency":
                result = bench_latency(root, run)
            else:
                result = bench_quality(root, run, read_questions(questions))
            results = root / "results" / f"{args.action}.json"
            results.parent.mkdir(exist_ok=True)
            results.write_text(json.dumps(result, indent=2) + "\n")
            print(f"written to {results}")
            return
        if args.action == "build":
            fetch_model(MODEL, root / "data" / "models" / MODEL["file"], run)
            print(build_image(args.platform, root, args.no_cache, run))
            return
        release = measure_image(args.image, root, run)
        args.out.write_bytes(canonical_bytes(release))
        measured = release.get("mr_enclave") or release["dev_measurement"]
        print(f"{args.image}: {release['mode']} measurement {measured}, written to {args.out}")
    except ValueError as refused:
        sys.exit(f"verifygate: {refused}")
