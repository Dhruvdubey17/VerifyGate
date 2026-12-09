// Takes a pin, sha256 of the verified server's public key (SPKI DER) in hex.
// Gives back an https.Agent that hands a socket to a request only once the server's key matches it.
import { createHash, timingSafeEqual } from "node:crypto";
import { Agent } from "node:https";
import { type ConnectionOptions, connect } from "node:tls";

export function pinnedAgent(pin: string): Agent {
  const agent = new Agent({ keepAlive: true });
  agent.createConnection = (options, callback) => {
    // Safe only because the pin check below replaces the CA check, before any request byte is sent.
    const socket = connect({ ...options, rejectUnauthorized: false } as ConnectionOptions);
    const fail = (error: Error) => callback?.(error, socket);
    socket.once("error", fail);
    socket.once("secureConnect", () => {
      socket.off("error", fail);
      // A server with no cert hashes the empty key, which no pin matches.
      const key = socket
        .getPeerX509Certificate()
        ?.publicKey.export({ type: "spki", format: "der" });
      const seen = createHash("sha256")
        .update(key ?? "")
        .digest();
      if (timingSafeEqual(seen, Buffer.from(pin, "hex"))) {
        callback?.(null, socket);
        return;
      }
      socket.destroy();
      const mismatch = new Error(`server key ${seen.toString("hex")} is not the pinned ${pin}`);
      mismatch.name = "PinMismatch";
      callback?.(mismatch, socket);
    });
    return undefined;
  };
  return agent;
}
