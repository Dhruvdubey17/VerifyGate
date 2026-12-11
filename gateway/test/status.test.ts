// The status page made from the gate's state: what each mode and state shows, and that nothing a
// server, a cert or a refusal reason sent can become markup.
import assert from "node:assert/strict";
import { test } from "node:test";
import { type Status, statusPage } from "../src/status.ts";

const CHECKED = new Date("2026-12-10T12:00:00Z");
const PIN = "7d".repeat(32);

const dev: Status = {
  mode: "dev",
  server: "127.0.0.1:8443",
  releaseCheck: "dev release build/release-arm64.json, dev measurement fbb9",
  checked: {
    evidence: { ok: true, facts: { kind: "dev", measurement: "fb".repeat(32) }, spkiSha256: PIN },
    at: CHECKED,
  },
  refusals: [],
};

const sgx: Status = {
  mode: "sgx",
  server: "10.0.0.5:8443",
  releaseCheck: "release signed by https://example.test/release.yml, public log index 4333176691",
  checked: {
    evidence: {
      ok: true,
      facts: {
        kind: "sgx",
        mrEnclave: "e8".repeat(32),
        tcbStatus: "SWHardeningNeeded",
        advisoryIds: ["INTEL-SA-00615"],
      },
      spkiSha256: PIN,
    },
    at: CHECKED,
  },
  refusals: [],
};

test("a dev mode page carries the DEV MODE banner, the server, the dev release and the verified measurement and pin", () => {
  const page = statusPage(dev);

  assert.match(page, /DEV MODE: no hardware attestation/);
  assert.match(page, /127\.0\.0\.1:8443/);
  assert.match(page, /dev release build\/release-arm64\.json/);
  assert.match(page, new RegExp(`verified at ${CHECKED.toISOString()}`));
  assert.match(page, new RegExp("fb".repeat(32)));
  assert.match(page, new RegExp(`sha256:${PIN}`));
});

test("an sgx page has no DEV MODE banner and shows the signer, log index, enclave, TCB status and advisories", () => {
  const page = statusPage(sgx);

  assert.doesNotMatch(page, /DEV MODE/);
  assert.match(
    page,
    /release signed by https:\/\/example\.test\/release\.yml, public log index 4333176691/,
  );
  assert.match(page, new RegExp("e8".repeat(32)));
  assert.match(page, /SWHardeningNeeded/);
  assert.match(page, /INTEL-SA-00615/);
  assert.match(page, new RegExp(`sha256:${PIN}`));
});

test("a refused server shows the reason and when it was refused", () => {
  const page = statusPage({
    ...dev,
    checked: {
      evidence: { ok: false, reason: "dev server 88 is not the release's fb" },
      at: CHECKED,
    },
  });

  assert.match(page, new RegExp(`refused at ${CHECKED.toISOString()}`));
  assert.match(page, /dev server 88 is not the release&#39;s fb/);
});

test("a server whose first check hasn't finished shows as being checked", () => {
  assert.match(statusPage({ ...dev, checked: undefined }), /checking the server/);
});

test("the refusals are listed in the order the gate keeps them, with their times", () => {
  const page = statusPage({
    ...dev,
    refusals: [
      { reason: "second", at: new Date("2026-12-10T12:00:02Z") },
      { reason: "first", at: new Date("2026-12-10T12:00:01Z") },
    ],
  });

  assert.match(
    page,
    /2026-12-10T12:00:02\.000Z[\s\S]*second[\s\S]*2026-12-10T12:00:01\.000Z[\s\S]*first/,
  );
});

test("a <script> in a refusal reason or a server name is escaped, and the page has no script of its own", () => {
  const reason = '<script>alert("x")</script>';
  const page = statusPage({
    ...dev,
    server: "<b>host</b>",
    checked: { evidence: { ok: false, reason }, at: CHECKED },
    refusals: [{ reason, at: CHECKED }],
  });

  assert.doesNotMatch(page, /<script|<b>/);
  assert.match(page, /&lt;script&gt;alert\(&quot;x&quot;\)&lt;\/script&gt;/);
  assert.match(page, /&lt;b&gt;host&lt;\/b&gt;/);
});

test("the page refreshes itself every 5 seconds", () => {
  assert.match(statusPage(dev), /<meta http-equiv="refresh" content="5">/);
});
