// Takes a server address, the release, the trust and policy to check against, and a function that
// fetches Intel's collateral for a quote. Connects once, reads the server's cert and gives back
// checkEvidence's answer: the facts and the key's pin, or the reason it refused.
import { connect } from "node:tls";
import type { Collateral } from "@phala/dcap-qvl";
import {
  checkEvidence,
  type Evidence,
  type Policy,
  readCert,
  SGX_QUOTE_OID,
  type Trust,
} from "./evidence.ts";
import type { Release } from "./release.ts";

const HANDSHAKE_TIMEOUT_MS = 10_000;

export async function attest(
  server: URL,
  release: Release,
  trust: Trust,
  policy: Policy,
  fetchCollateral: (quote: Buffer) => Promise<Collateral>,
  now = new Date(),
): Promise<Evidence> {
  let certDer: Buffer;
  try {
    certDer = await serverCert(server);
  } catch (error) {
    return { ok: false, reason: `can't reach ${server.host}: ${(error as Error).message}` };
  }
  try {
    const quote = readCert(certDer).evidence.find(({ oid }) => oid === SGX_QUOTE_OID)?.value;
    // Only an sgx release is checked against a quote, so dev mode never calls Intel.
    // shortcut: fetches fresh collateral on every attest instead of caching it until nextUpdate; cache it if attests get frequent.
    const collateral =
      quote !== undefined && release.mode === "sgx" ? await fetchCollateral(quote) : undefined;
    return checkEvidence(certDer, { ...trust, collateral }, policy, release, now);
  } catch (error) {
    return { ok: false, reason: (error as Error).message };
  }
}

function serverCert(server: URL): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    // Unverified on purpose: the cert is evidence to check, not a CA-signed identity.
    const socket = connect({
      host: server.hostname,
      port: Number(server.port || 443),
      rejectUnauthorized: false,
    });
    socket.setTimeout(HANDSHAKE_TIMEOUT_MS, () =>
      socket.destroy(new Error(`no TLS handshake within ${HANDSHAKE_TIMEOUT_MS / 1000} s`)),
    );
    socket.once("error", reject);
    socket.once("secureConnect", () => {
      const cert = socket.getPeerX509Certificate();
      socket.destroy();
      if (cert === undefined) {
        reject(new Error("the server sent no cert"));
        return;
      }
      resolve(cert.raw);
    });
  });
}
