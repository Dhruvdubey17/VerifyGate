"""The verifygate command. Takes argv, runs the step it names from the repo root, and prints what
it made."""

import argparse
import json
import platform
import subprocess
import sys
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from verifygate.canaries import make_canaries
from verifygate.devevidence import dev_up
from verifygate.image import BASES, Run, build_image, fetch_model, measure_image
from verifygate.leaks import ask, leak_counts
from verifygate.release import MODEL, canonical_bytes
from verifygate.scenarios import SCENARIOS, SERVER_URL, midway, start, stop

LEAK_SEED = 0
LEAK_COUNT = 100
GATEWAY_LISTEN = "127.0.0.1:18787"


def run_command(command: list[str]) -> bytes:
    # stderr stays on the terminal, so docker's build log shows as it happens.
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout  # noqa: S603


def bench_leaks(root: Path, run: Run) -> dict:
    release = measure_image("verifygate-server:arm64", root, run)
    work = root / "build" / "bench"
    work.mkdir(parents=True, exist_ok=True)
    (work / "release-arm64.json").write_bytes(canonical_bytes(release))
    canaries = make_canaries(LEAK_SEED, LEAK_COUNT)
    scenarios = {}
    for name, scenario in SCENARIOS.items():
        counts = {}
        for client in ("gated", "standard"):
            trusted = start(name, root, run)
            gateway = None
            send = partial(ask, SERVER_URL, trusted)
            if client == "gated":
                # node from PATH, the way a user starts the gateway.
                command = [
                    "node", str(root / "gateway/src/main.ts"), "--server", SERVER_URL,
                    "--release", str(work / "release-arm64.json"),
                    "--dev-root", str(root / "data/dev/root.pub"), "--listen", GATEWAY_LISTEN,
                ]  # fmt: skip
                log = (work / f"{name}-gateway.log").open("w")
                gateway = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)  # noqa: S603
                run([
                    "curl", "--silent", "--output", "/dev/null", "--retry", "30",
                    "--retry-delay", "1", "--retry-connrefused", f"http://{GATEWAY_LISTEN}/",
                ])  # fmt: skip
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
    return {
        "mode": "dev",
        "note": "DEV MODE: no hardware attestation. The operator holds the dev root key.",
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "commit": run(["git", "-C", str(root), "rev-parse", "HEAD"]).decode().strip(),
        "machine": platform.platform(),
        "canaries": {"seed": LEAK_SEED, "count": LEAK_COUNT},
        "release": {
            "image_digest": release["image_digest"],
            "dev_measurement": release["dev_measurement"],
        },
        "scenarios": scenarios,
    }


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
            results = root / "results" / "leaks.json"
            results.parent.mkdir(exist_ok=True)
            results.write_text(json.dumps(bench_leaks(root, run), indent=2) + "\n")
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
