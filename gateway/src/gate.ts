// Takes the server, the release and how it was checked, a function that attests the server, a log
// and a clock. Gives back the local HTTP server: it forwards /v1/* over a pinned connection while
// the server is verified, answers 502 with the reason otherwise, and serves the status page on /.
// Only requests addressed to 127.0.0.1 or localhost at its own port are answered.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { type Agent, request as httpsRequest } from "node:https";
import { pipeline } from "node:stream";
import type { Evidence } from "./evidence.ts";
import { pinnedAgent } from "./pin.ts";
import type { Release } from "./release.ts";
import { DEV_MODE, type Status, statusPage } from "./status.ts";

const MAX_BODY = 1024 * 1024;
const RETRY_MS = 10_000;
const MAX_REFUSALS = 20;

type Pinned = { ok: true; agent: Agent } | { ok: false; reason: string };

export function gate(
  server: URL,
  release: Release,
  releaseCheck: string,
  attestServer: () => Promise<Evidence>,
  log: (line: string) => void,
  now = Date.now,
): Server {
  const status: Status = { mode: release.mode, server: server.host, releaseCheck, refusals: [] };
  let lastAttest = 0;
  const attestAndPin = async (): Promise<Pinned> => {
    lastAttest = now();
    const evidence = await attestServer();
    status.checked = { evidence, at: new Date(now()) };
    if (!evidence.ok) {
      log(`refused ${server.host}: ${evidence.reason}. Nothing was sent.`);
      return evidence;
    }
    const { facts } = evidence;
    log(
      facts.kind === "sgx"
        ? `${server.host} runs enclave ${facts.mrEnclave} (the release's), TCB ${facts.tcbStatus}` +
            ` (advisories ${facts.advisoryIds.join(", ") || "none"}), debug off`
        : `${server.host} runs dev measurement ${facts.measurement} (the release's)`,
    );
    log(`pinned server key sha256:${evidence.spkiSha256}`);
    return { ok: true, agent: pinnedAgent(evidence.spkiSha256) };
  };
  let pinned = attestAndPin();

  // Every 502 is a prompt that wasn't sent, so it goes on the status page.
  const refuseAndRecord = (response: ServerResponse, reason: string): void => {
    status.refusals.unshift({ reason, at: new Date(now()) });
    status.refusals.length = Math.min(status.refusals.length, MAX_REFUSALS);
    refuse(response, 502, reason);
  };

  const handle = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    // A web page that rebinds its own DNS name to 127.0.0.1 still sends its name as the Host.
    const port = request.socket.localPort;
    const host = request.headers.host;
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
      return refuse(
        response,
        403,
        `the Host header ${host} is not 127.0.0.1:${port} or localhost:${port}`,
      );
    }
    // Before the DEV MODE line, so a page refreshing every 5 seconds doesn't flood the log.
    if (request.url === "/") {
      response.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": "default-src 'none'",
      });
      return void response.end(statusPage(status));
    }
    if (release.mode === "dev") log(DEV_MODE);
    if (!request.url?.startsWith("/v1/")) {
      return refuse(response, 404, `only /v1/* is forwarded, not ${request.url}`);
    }
    const body = await readBody(request);
    if (body === undefined) {
      return refuse(response, 413, `the request body is over ${MAX_BODY} bytes`);
    }
    let current = await pinned;
    if (!current.ok && now() - lastAttest >= RETRY_MS) {
      pinned = attestAndPin();
      current = await pinned;
    }
    if (!current.ok) return refuseAndRecord(response, current.reason);
    let answer = await send(server, current.agent, request, body).catch((error: Error) => error);
    // The server came back with a new key, for example after a restart: attest it once more.
    if (answer instanceof Error && answer.name === "PinMismatch") {
      log(`${answer.message}; attesting again`);
      pinned = attestAndPin();
      current = await pinned;
      if (!current.ok) return refuseAndRecord(response, current.reason);
      answer = await send(server, current.agent, request, body).catch((error: Error) => error);
    }
    if (answer instanceof Error) {
      return refuseAndRecord(response, `the server didn't answer: ${answer.message}`);
    }
    response.writeHead(answer.statusCode ?? 502, answer.headers);
    // Piped as it arrives, so a streaming answer reaches the client chunk by chunk.
    pipeline(answer, response, () => {});
  };

  return createServer((request, response) => {
    handle(request, response).catch(() => response.destroy());
  });
}

// shortcut: buffers each request body (up to 1 MiB, 413 above) so it can be retried after a re-attest; stream request bodies if prompts grow past that.
async function readBody(request: IncomingMessage): Promise<Buffer | undefined> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size <= MAX_BODY) chunks.push(chunk);
  }
  return size > MAX_BODY ? undefined : Buffer.concat(chunks);
}

function send(
  server: URL,
  agent: Agent,
  request: IncomingMessage,
  body: Buffer,
): Promise<IncomingMessage> {
  return new Promise((resolve, reject) => {
    httpsRequest(
      {
        host: server.hostname,
        port: server.port || 443,
        method: request.method,
        path: request.url,
        headers: { ...request.headers, host: server.host },
        agent,
      },
      resolve,
    )
      .on("error", reject)
      .end(body);
  });
}

function refuse(response: ServerResponse, status: number, reason: string): void {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify({ error: { type: "verifygate_refused", message: reason } }));
}
