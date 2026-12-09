// The pinned agent against TLS servers made in the test: one with the pinned key, one without.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { type Agent, createServer, get } from "node:https";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { createServer as createTlsServer, type Server } from "node:tls";
import { pinnedAgent } from "../src/pin.ts";
import { devServer } from "./certs.ts";

const ROOT = generateKeyPairSync("ed25519");
const MEASUREMENT = "fb".repeat(32);

async function listen(server: Server): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return (server.address() as AddressInfo).port;
}

function fetchText(port: number, agent: Agent): Promise<string> {
  return new Promise((resolve, reject) => {
    get({ host: "127.0.0.1", port, path: "/v1/models", agent }, (response) => {
      response.setEncoding("utf8");
      let text = "";
      response.on("data", (chunk) => {
        text += chunk;
      });
      response.on("end", () => resolve(text));
    }).on("error", reject);
  });
}

test("a server whose key is the pin answers through the agent", async (t) => {
  const tls = devServer(ROOT.privateKey, MEASUREMENT);
  const server = createServer(tls, (_request, response) => response.end("models"));
  const port = await listen(server);
  const agent = pinnedAgent(tls.spkiSha256);
  t.after(() => {
    agent.destroy();
    server.close();
  });

  assert.equal(await fetchText(port, agent), "models");
});

test("a server whose key is not the pin never receives a byte after the handshake", async (t) => {
  const pinned = devServer(ROOT.privateKey, MEASUREMENT);
  const other = devServer(ROOT.privateKey, MEASUREMENT);
  let received = 0;
  let closed: Promise<unknown> = Promise.resolve();
  const server = createTlsServer(other, (socket) => {
    socket.on("data", (chunk) => {
      received += chunk.length;
      socket.destroy(); // so a leak fails this test instead of hanging it
    });
    closed = once(socket, "close");
  });
  const port = await listen(server);
  const agent = pinnedAgent(pinned.spkiSha256);
  t.after(() => {
    agent.destroy();
    server.close();
  });

  const error = await fetchText(port, agent).catch((caught: Error) => caught);
  await closed;

  assert.ok(error instanceof Error);
  assert.equal(error.name, "PinMismatch");
  assert.equal(
    error.message,
    `server key ${other.spkiSha256} is not the pinned ${pinned.spkiSha256}`,
  );
  assert.equal(received, 0);
});
