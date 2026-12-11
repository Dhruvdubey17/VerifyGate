#!/usr/bin/env node
// Takes the command line. Checks the release (a signed bundle, or a dev release file with
// --dev-root), then starts the gate on 127.0.0.1 and logs what it verified. Exits 2 on bad
// arguments or a release that fails its check.
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { parseArgs } from "node:util";
import { getCollateralFromPcs } from "@phala/dcap-qvl";
import { getTrustedRoot } from "@sigstore/tuf";
import { attest } from "./attest.ts";
import type { Trust } from "./evidence.ts";
import { gate } from "./gate.ts";
import { type Release, readDevRelease, readRelease, verifyBundle } from "./release.ts";
import { DEV_MODE } from "./status.ts";

const USAGE = `usage: verifygate-gateway --server https://HOST:PORT
         --bundle release.sigstore.json --identity URI [--allow-tcb STATUS]...
       | --release release.json --dev-root root.pub
       [--listen 127.0.0.1:8787]`;

function log(line: string): void {
  console.log(`verifygate: ${line}`);
}

async function start(argv: string[]): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: {
      server: { type: "string" },
      bundle: { type: "string" },
      identity: { type: "string" },
      "allow-tcb": { type: "string", multiple: true, default: [] },
      release: { type: "string" },
      "dev-root": { type: "string" },
      listen: { type: "string", default: "127.0.0.1:8787" },
    },
  });
  if (values.server === undefined) throw new Error("--server is required");
  const server = new URL(values.server);
  if (server.protocol !== "https:") {
    throw new Error(`--server must be an https URL, not ${values.server}`);
  }
  const listen = /^127\.0\.0\.1:(\d+)$/.exec(values.listen);
  if (listen === null) {
    throw new Error(`--listen ${values.listen}: the gateway listens on 127.0.0.1 only`);
  }

  let release: Release;
  let releaseCheck: string;
  let trust: Trust = {};
  const devMode = values.release !== undefined || values["dev-root"] !== undefined;
  const sgxMode =
    values.bundle !== undefined || values.identity !== undefined || values["allow-tcb"].length > 0;
  if (devMode && sgxMode) {
    throw new Error("give either --bundle and --identity, or --release and --dev-root");
  }
  if (devMode) {
    if (values.release === undefined || values["dev-root"] === undefined) {
      throw new Error("dev mode needs both --release and --dev-root");
    }
    release = readDevRelease(readFileSync(values.release));
    const devRoot = createPublicKey(readFileSync(values["dev-root"]));
    if (devRoot.asymmetricKeyType !== "ed25519") {
      throw new Error("--dev-root is not an Ed25519 public key");
    }
    trust = { devRoot };
    log(DEV_MODE);
    releaseCheck = `dev release ${values.release}, dev measurement ${release.dev_measurement}`;
    log(releaseCheck);
  } else {
    if (values.bundle === undefined || values.identity === undefined) {
      throw new Error("give --bundle and --identity, or --release and --dev-root");
    }
    const bundle = JSON.parse(readFileSync(values.bundle, "utf8"));
    const { statement, logIndex } = verifyBundle(bundle, values.identity, await getTrustedRoot());
    release = readRelease(statement);
    releaseCheck = `release signed by ${values.identity}, public log index ${logIndex}`;
    log(releaseCheck);
    const allowed = ["UpToDate", ...values["allow-tcb"]].join(", ");
    log(`expecting enclave ${release.mr_enclave}, TCB status ${allowed}`);
  }

  const policy = { allowTcb: values["allow-tcb"] };
  const local = gate(
    server,
    release,
    releaseCheck,
    () => attest(server, release, trust, policy, getCollateralFromPcs),
    log,
  );
  local.on("error", (error) => fail(error));
  local.listen(Number(listen[1]), "127.0.0.1", () => {
    log(`listening on http://127.0.0.1:${(local.address() as AddressInfo).port}`);
  });
}

function fail(error: Error): void {
  console.error(`verifygate: ${error.message}\n${USAGE}`);
  process.exit(2);
}

for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => process.exit(0));
start(process.argv.slice(2)).catch(fail);
