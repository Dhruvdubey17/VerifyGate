// The gateway command run as a process: bad arguments and a bad release exit 2, and in dev mode it
// starts, forwards a request to a test server with dev evidence and stops with 0.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { devServer } from "./certs.ts";

const MAIN = fileURLToPath(new URL("../src/main.ts", import.meta.url));
const ROOT = generateKeyPairSync("ed25519");
const MEASUREMENT = "fb".repeat(32);
const SERVER = "https://127.0.0.1:8443";

function writeTemp(name: string, text: string): string {
  const path = join(mkdtempSync(join(tmpdir(), "verifygate-")), name);
  writeFileSync(path, text);
  return path;
}

function devRelease(mode = "dev"): string {
  const release = { schema: "verifygate.release/v1", mode, dev_measurement: MEASUREMENT };
  return writeTemp("release.json", JSON.stringify(release));
}

const DEV_ROOT = writeTemp(
  "root.pub",
  ROOT.publicKey.export({ type: "spki", format: "pem" }).toString(),
);
const DEV = ["--release", devRelease(), "--dev-root", DEV_ROOT];

const BAD_ARGUMENTS: [string, string[], RegExp][] = [
  ["an unknown option", ["--server", SERVER, ...DEV, "--verbose"], /Unknown option '--verbose'/],
  ["no --server", DEV, /--server is required/],
  ["a server that is not https", ["--server", "http://127.0.0.1:8443", ...DEV], /https URL/],
  [
    "--release without --dev-root",
    ["--server", SERVER, "--release", devRelease()],
    /dev mode needs both --release and --dev-root/,
  ],
  ["no release at all", ["--server", SERVER], /give --bundle and --identity/],
  [
    "a bundle and a dev release together",
    ["--server", SERVER, ...DEV, "--bundle", "b.json", "--identity", "https://example.com"],
    /either --bundle and --identity, or --release and --dev-root/,
  ],
  [
    "a listen address other than 127.0.0.1",
    ["--server", SERVER, ...DEV, "--listen", "0.0.0.0:8787"],
    /listens on 127.0.0.1 only/,
  ],
  [
    "a dev root that is not an Ed25519 key",
    [
      "--server",
      SERVER,
      "--release",
      devRelease(),
      "--dev-root",
      writeTemp(
        "ec.pub",
        generateKeyPairSync("ec", { namedCurve: "P-256" })
          .publicKey.export({ type: "spki", format: "pem" })
          .toString(),
      ),
    ],
    /--dev-root is not an Ed25519 public key/,
  ],
  [
    "a dev release file that fails its check",
    ["--server", SERVER, "--release", devRelease("sgx"), "--dev-root", DEV_ROOT],
    /release refused: an unsigned release file must be mode dev/,
  ],
];
for (const [what, args, reason] of BAD_ARGUMENTS) {
  test(`${what} exits 2 with the reason`, () => {
    const { status, stderr } = spawnSync(process.execPath, [MAIN, ...args], { encoding: "utf8" });

    assert.equal(status, 2);
    assert.match(stderr, reason);
  });
}

test("in dev mode it forwards a request to a verified server and stops with 0", async (t) => {
  const tls = devServer(ROOT.privateKey, MEASUREMENT);
  const upstream = createServer(tls, (_request, response) => response.end('{"answer":"ok"}'));
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());
  const server = `https://127.0.0.1:${(upstream.address() as AddressInfo).port}`;
  const gateway = spawn(process.execPath, [
    MAIN,
    "--server",
    server,
    ...DEV,
    "--listen",
    "127.0.0.1:0",
  ]);
  t.after(() => gateway.kill());
  let output = "";
  gateway.stdout.setEncoding("utf8");
  const listening = new Promise<string>((resolve) => {
    gateway.stdout.on("data", (chunk) => {
      output += chunk;
      const found = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(output);
      if (found) resolve(found[1]);
    });
  });

  const base = await listening;
  const response = await fetch(`${base}/v1/chat/completions`, { method: "POST", body: "{}" });
  const answer = await response.text();
  gateway.kill("SIGTERM");
  const [code] = await once(gateway, "close");

  assert.equal(answer, '{"answer":"ok"}');
  assert.match(output, /^verifygate: DEV MODE: no hardware attestation$/m);
  assert.match(output, new RegExp(`runs dev measurement ${MEASUREMENT} \\(the release's\\)`));
  assert.match(output, new RegExp(`pinned server key sha256:${tls.spkiSha256}`));
  assert.equal(code, 0);
});

test("a signed bundle that is not a VerifyGate release exits 2 with the reason", {
  skip: process.env.VERIFYGATE_LIVE !== "1" && "needs the Sigstore TUF root; set VERIFYGATE_LIVE=1",
}, () => {
  const bundle = fileURLToPath(new URL("fixtures/npm-provenance.sigstore.json", import.meta.url));
  const identity =
    "https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main";
  const args = [MAIN, "--server", SERVER, "--bundle", bundle, "--identity", identity];

  const { status, stderr } = spawnSync(process.execPath, args, { encoding: "utf8" });

  // The signature, identity and log proof passed; only the predicate is not ours.
  assert.equal(status, 2);
  assert.match(
    stderr,
    /release refused: predicate type https:\/\/slsa.dev\/provenance\/v1 is not VerifyGate's/,
  );
});
