"""The verifygate command. Takes argv, runs the step it names from the repo root, and prints what
it made."""

import argparse
import subprocess
import sys
from pathlib import Path

from verifygate.devevidence import dev_up
from verifygate.image import BASES, Run, build_image, fetch_model, measure_image
from verifygate.release import MODEL, canonical_bytes


def run_command(command: list[str]) -> bytes:
    # stderr stays on the terminal, so docker's build log shows as it happens.
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout  # noqa: S603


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
