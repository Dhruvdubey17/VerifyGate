// Attest against TLS servers made in the test: dev evidence over a real handshake, a server that
// isn't there, and the sample SGX quote, whose collateral must be fetched for that quote.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { createServer, type TlsOptions } from "node:tls";
import type { Collateral } from "@phala/dcap-qvl";
import { attest } from "../src/attest.ts";
import type { Release } from "../src/release.ts";
import { devServer, spkiSha256, testCert } from "./certs.ts";

const ROOT = generateKeyPairSync("ed25519");
const MEASUREMENT = "fb".repeat(32);
const DEV_RELEASE: Release = {
  schema: "verifygate.release/v1",
  mode: "dev",
  dev_measurement: MEASUREMENT,
};
const NO_TCB = { allowTcb: [] };

function noCollateral(): Promise<Collateral> {
  throw new Error("dev mode fetches no collateral");
}

async function tlsServer(options: TlsOptions): Promise<URL> {
  const server = createServer(options, (socket) => socket.end());
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  server.unref();
  return new URL(`https://127.0.0.1:${(server.address() as AddressInfo).port}`);
}

test("a dev server's evidence is checked over a real handshake and gives back its key's pin", async () => {
  const tls = devServer(ROOT.privateKey, MEASUREMENT);
  const server = await tlsServer(tls);

  const result = await attest(
    server,
    DEV_RELEASE,
    { devRoot: ROOT.publicKey },
    NO_TCB,
    noCollateral,
  );

  assert.deepEqual(result, {
    ok: true,
    facts: { kind: "dev", measurement: MEASUREMENT },
    spkiSha256: tls.spkiSha256,
  });
});

test("a dev server for a different measurement is refused with the reason", async () => {
  const server = await tlsServer(devServer(ROOT.privateKey, "88".repeat(32)));

  const result = await attest(
    server,
    DEV_RELEASE,
    { devRoot: ROOT.publicKey },
    NO_TCB,
    noCollateral,
  );

  assert.deepEqual(result, {
    ok: false,
    reason: `dev server ${"88".repeat(32)} is not the release's ${MEASUREMENT}`,
  });
});

test("a server that isn't listening is refused with the reason", async () => {
  const server = await tlsServer(devServer(ROOT.privateKey, MEASUREMENT));
  server.port = "1";

  const result = await attest(
    server,
    DEV_RELEASE,
    { devRoot: ROOT.publicKey },
    NO_TCB,
    noCollateral,
  );

  assert.deepEqual(result, {
    ok: false,
    reason: "can't reach 127.0.0.1:1: connect ECONNREFUSED 127.0.0.1:1",
  });
});

test("an SGX quote in the cert is checked with Intel's collateral fetched for that quote", async () => {
  const fixtures = new URL("fixtures/", import.meta.url);
  const quote = readFileSync(new URL("sgx_quote", fixtures));
  const collateral = JSON.parse(
    readFileSync(new URL("sgx_quote_collateral.json", fixtures), "utf8"),
  );
  const key = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const der = testCert(key, [{ oid: "1.2.840.113741.1337.6", value: quote }]);
  // Written by hand: X509Certificate would read the PCK chain's PEM text inside the quote instead.
  const cert = `-----BEGIN CERTIFICATE-----\n${der.toString("base64")}\n-----END CERTIFICATE-----\n`;
  const server = await tlsServer({
    key: key.privateKey.export({ type: "pkcs8", format: "pem" }),
    cert,
  });
  const fetched: Buffer[] = [];
  const release: Release = {
    schema: "verifygate.release/v1",
    mode: "sgx",
    mr_enclave: "33d8736db756ed4997e04ba358d27833188f1932ff7b1d156904d3f560452fbb",
  };

  const result = await attest(
    server,
    release,
    {},
    { allowTcb: ["ConfigurationAndSWHardeningNeeded"] },
    async (bytes) => {
      fetched.push(bytes);
      return collateral;
    },
    new Date("2025-07-01T00:00:00Z"),
  );

  assert.deepEqual(fetched, [quote]);
  // Every check before the key binding passed, so the quote met the collateral.
  assert.deepEqual(result, {
    ok: false,
    reason: `the quote's report data is not sha256 of the cert key ${spkiSha256(key)}`,
  });
});
