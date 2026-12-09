// Takes a Sigstore bundle, the expected signer identity and a trusted root.
// Gives back the signed in-toto statement and its public-log index, or throws the reason.
import { bundleFromJSON } from "@sigstore/bundle";
import type { TrustedRoot } from "@sigstore/protobuf-specs";
import { toSignedEntity, toTrustMaterial, Verifier } from "@sigstore/verify";

const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";

export function verifyBundle(
  json: unknown,
  identity: string,
  trustedRoot: TrustedRoot,
  issuer = GITHUB_ISSUER,
): { statement: Buffer; logIndex: string } {
  const bundle = bundleFromJSON(json);
  if (bundle.content.$case !== "dsseEnvelope") {
    throw new Error("release bundle refused: it holds a plain signature, not a signed statement");
  }
  const entries = bundle.verificationMaterial.tlogEntries;
  if (entries.length === 0) {
    throw new Error("release bundle refused: it has no public log entry");
  }
  // The library also accepts the log's signed promise; we want the proof that the entry is in the log.
  if (entries.some((entry) => entry.inclusionProof?.checkpoint === undefined)) {
    throw new Error("release bundle refused: a log entry has no inclusion proof with a checkpoint");
  }
  try {
    new Verifier(toTrustMaterial(trustedRoot)).verify(toSignedEntity(bundle), {
      subjectAlternativeName: identity,
      extensions: { issuer },
    });
  } catch (error) {
    throw new Error(`release bundle refused: ${(error as Error).message}`);
  }
  return { statement: bundle.content.dsseEnvelope.payload, logIndex: entries[0].logIndex };
}
