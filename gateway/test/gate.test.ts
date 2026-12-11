// The gate in front of upstream servers made in the test with dev evidence: honest, wrong, restarted
// with a new key, streaming. Every upstream records the requests that reach it.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import {
  request as httpRequest,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { type TestContext, test } from "node:test";
import { attest } from "../src/attest.ts";
import { gate } from "../src/gate.ts";
import type { Release } from "../src/release.ts";
import { devServer } from "./certs.ts";

const ROOT = generateKeyPairSync("ed25519");
const MEASUREMENT = "fb".repeat(32);
const WRONG = "88".repeat(32);
const DEV_RELEASE: Release = {
  schema: "verifygate.release/v1",
  mode: "dev",
  dev_measurement: MEASUREMENT,
};

type Handler = (request: IncomingMessage, response: ServerResponse) => void;
type Upstream = { url: URL; seen: string[]; server: Server };

const answerOk: Handler = (_request, response) => response.end('{"answer":"ok"}');

async function upstream(
  t: TestContext,
  measurement: string,
  handler = answerOk,
  port = 0,
): Promise<Upstream> {
  const seen: string[] = [];
  const server = createServer(devServer(ROOT.privateKey, measurement), (request, response) => {
    seen.push(`${request.method} ${request.url}`);
    handler(request, response);
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  t.after(() => stop(server));
  const url = new URL(`https://127.0.0.1:${(server.address() as AddressInfo).port}`);
  return { url, seen, server };
}

async function stop(server: Server): Promise<void> {
  if (!server.listening) return;
  server.closeAllConnections();
  server.close();
  await once(server, "close");
}

// The gate on a free local port, attesting `server` for real, with a count of its attests. Returns
// once the gate's first attest has finished, so a test that swaps the server swaps it after that.
async function startGate(t: TestContext, server: URL, now = Date.now) {
  const counts = { attests: 0 };
  const lines: string[] = [];
  let first: Promise<unknown> | undefined;
  const local = gate(
    server,
    DEV_RELEASE,
    "dev release in the test",
    () => {
      counts.attests += 1;
      const evidence = attest(
        server,
        DEV_RELEASE,
        { devRoot: ROOT.publicKey },
        { allowTcb: [] },
        () => {
          throw new Error("dev mode fetches no collateral");
        },
      );
      first ??= evidence;
      return evidence;
    },
    (line) => lines.push(line),
    now,
  );
  local.listen(0, "127.0.0.1");
  await once(local, "listening");
  t.after(() => stop(local));
  await first;
  const base = `http://127.0.0.1:${(local.address() as AddressInfo).port}`;
  return { base, counts, lines };
}

function chat(base: string, body = '{"messages":[]}'): Promise<Response> {
  return fetch(`${base}/v1/chat/completions`, { method: "POST", body });
}

test("a request to the verified server is forwarded and its answer comes back", async (t) => {
  const honest = await upstream(t, MEASUREMENT);
  const { base, lines } = await startGate(t, honest.url);

  const response = await chat(base);

  assert.equal(response.status, 200);
  assert.equal(await response.text(), '{"answer":"ok"}');
  assert.deepEqual(honest.seen, ["POST /v1/chat/completions"]);
  assert.ok(lines.includes("DEV MODE: no hardware attestation"));
});

test("a request while the server is unverified gets 502 with the reason and the upstream sees nothing", async (t) => {
  const wrong = await upstream(t, WRONG);
  const { base } = await startGate(t, wrong.url);

  const response = await chat(base);

  assert.equal(response.status, 502);
  assert.deepEqual(await response.json(), {
    error: {
      type: "verifygate_refused",
      message: `dev server ${WRONG} is not the release's ${MEASUREMENT}`,
    },
  });
  assert.deepEqual(wrong.seen, []);
});

test("a server restarted with a new honest key is attested again once and the request goes through", async (t) => {
  const first = await upstream(t, MEASUREMENT);
  const { base, counts } = await startGate(t, first.url);
  assert.equal((await chat(base)).status, 200);
  await stop(first.server);
  const second = await upstream(t, MEASUREMENT, answerOk, Number(first.url.port));

  const response = await chat(base);

  assert.equal(response.status, 200);
  assert.equal(counts.attests, 2);
  assert.deepEqual(second.seen, ["POST /v1/chat/completions"]);
});

test("a server restarted with a different measurement gets 502 and sees nothing", async (t) => {
  const first = await upstream(t, MEASUREMENT);
  const { base } = await startGate(t, first.url);
  assert.equal((await chat(base)).status, 200);
  await stop(first.server);
  const second = await upstream(t, WRONG, answerOk, Number(first.url.port));

  const response = await chat(base);

  assert.equal(response.status, 502);
  const { error } = await response.json();
  assert.equal(error.message, `dev server ${WRONG} is not the release's ${MEASUREMENT}`);
  assert.deepEqual(second.seen, []);
});

test("only /v1/* is forwarded", async (t) => {
  const honest = await upstream(t, MEASUREMENT);
  const { base } = await startGate(t, honest.url);

  const response = await fetch(`${base}/slots`);

  assert.equal(response.status, 404);
  const { error } = await response.json();
  assert.equal(error.message, "only /v1/* is forwarded, not /slots");
  assert.deepEqual(honest.seen, []);
});

test("a streaming answer arrives in chunks as the server sends them", {
  timeout: 5000,
}, async (t) => {
  let finish = () => {};
  const streaming: Handler = (_request, response) => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.write("data: first\n\n");
    finish = () => response.end("data: [DONE]\n\n");
  };
  const honest = await upstream(t, MEASUREMENT, streaming);
  const { base } = await startGate(t, honest.url);

  const response = await chat(base);
  const reader = (response.body as ReadableStream<Uint8Array>).getReader();
  const first = await reader.read();
  // The server is still holding the rest, so the first chunk came through on its own.
  finish();
  let rest = "";
  for (let next = await reader.read(); !next.done; next = await reader.read()) {
    rest += Buffer.from(next.value).toString();
  }

  assert.equal(Buffer.from(first.value as Uint8Array).toString(), "data: first\n\n");
  assert.equal(rest, "data: [DONE]\n\n");
});

test("a request body over 1 MiB gets 413 and is not forwarded", async (t) => {
  const honest = await upstream(t, MEASUREMENT);
  const { base } = await startGate(t, honest.url);

  const response = await chat(base, "x".repeat(2 * 1024 * 1024));

  assert.equal(response.status, 413);
  assert.deepEqual(honest.seen, []);
});

test("a refused server is attested again on a request 10 seconds later, not before", async (t) => {
  const wrong = await upstream(t, WRONG);
  const clock = { now: 0 };
  const { base, counts } = await startGate(t, wrong.url, () => clock.now);
  const port = Number(wrong.url.port);
  await stop(wrong.server);
  await upstream(t, MEASUREMENT, answerOk, port);

  clock.now = 9_999;
  const early = await chat(base);
  clock.now = 10_000;
  const later = await chat(base);

  assert.equal(early.status, 502);
  assert.equal(later.status, 200);
  assert.equal(counts.attests, 2);
});

test("the status page shows the verified dev measurement and pin once a request has gone through", async (t) => {
  const honest = await upstream(t, MEASUREMENT);
  const { base } = await startGate(t, honest.url);
  assert.equal((await chat(base)).status, 200);

  const response = await fetch(`${base}/`);
  const page = await response.text();

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("content-type"), "text/html; charset=utf-8");
  assert.equal(response.headers.get("content-security-policy"), "default-src 'none'");
  assert.match(page, /DEV MODE: no hardware attestation/);
  assert.match(page, /dev release in the test/);
  assert.match(page, new RegExp(`verified at [\\s\\S]*${MEASUREMENT}`));
  assert.match(page, /Pinned key<\/dt><dd>sha256:[0-9a-f]{64}</);
});

test("opening the status page never attests and sends nothing to the server", async (t) => {
  const wrong = await upstream(t, WRONG);
  const clock = { now: 0 };
  const { base, counts } = await startGate(t, wrong.url, () => clock.now);
  const page = await (await fetch(`${base}/`)).text();
  clock.now = 60_000;

  await fetch(`${base}/`);

  assert.match(page, /refused at 1970-01-01T00:00:00.000Z: dev server 88/);
  assert.equal(counts.attests, 1);
  assert.deepEqual(wrong.seen, []);
});

test("the status page lists the last 20 refused requests, newest first", async (t) => {
  const wrong = await upstream(t, WRONG);
  const clock = { now: 0 };
  const { base } = await startGate(t, wrong.url, () => clock.now);
  for (let second = 1; second <= 21; second += 1) {
    clock.now = second * 1000;
    assert.equal((await chat(base)).status, 502);
  }

  const page = await (await fetch(`${base}/`)).text();
  const times = [...page.matchAll(/<li>(\S+) dev server 88/g)].map((match) => match[1]);

  assert.equal(times.length, 20);
  assert.equal(times[0], "1970-01-01T00:00:21.000Z");
  assert.equal(times[19], "1970-01-01T00:00:02.000Z");
});

// fetch won't set a Host header, so this sends one by hand.
async function withHost(base: string, path: string, host: string) {
  const request = httpRequest(`${base}${path}`, { headers: { host } }).end();
  const [response] = (await once(request, "response")) as [IncomingMessage];
  let body = "";
  for await (const chunk of response) body += chunk;
  return { status: response.statusCode, body };
}

test("a request whose Host is not 127.0.0.1 or localhost at the gateway's port gets 403 on / and /v1/*", async (t) => {
  const honest = await upstream(t, MEASUREMENT);
  const { base } = await startGate(t, honest.url);
  const port = new URL(base).port;

  for (const path of ["/", "/v1/models"]) {
    for (const host of ["rebind.example.com", `rebind.example.com:${port}`, "127.0.0.1:1"]) {
      const { status, body } = await withHost(base, path, host);
      assert.equal(status, 403);
      assert.equal(
        JSON.parse(body).error.message,
        `the Host header ${host} is not 127.0.0.1:${port} or localhost:${port}`,
      );
    }
  }
  assert.deepEqual(honest.seen, []);
});

test("a request whose Host is localhost at the gateway's port is served", async (t) => {
  const honest = await upstream(t, MEASUREMENT);
  const { base } = await startGate(t, honest.url);
  const port = new URL(base).port;

  assert.equal((await withHost(base, "/", `localhost:${port}`)).status, 200);
  assert.equal((await withHost(base, "/v1/models", `localhost:${port}`)).status, 200);
  assert.deepEqual(honest.seen, ["GET /v1/models"]);
});
