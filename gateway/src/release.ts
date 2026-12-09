// Takes a Sigstore bundle, the expected signer identity and a trusted root.
// Gives back the signed in-toto statement and its public-log index, then the release.json inside it.
// A dev release is a local release.json with no signature, read on its own.
// Each step throws the reason when it refuses.
import { bundleFromJSON } from "@sigstore/bundle";
import type { TrustedRoot } from "@sigstore/protobuf-specs";
import { toSignedEntity, toTrustMaterial, Verifier } from "@sigstore/verify";

const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
const PREDICATE_TYPE = "https://github.com/Dhruvdubey17/VerifyGate/release/v1";
const SCHEMA = "verifygate.release/v1";
const HEX_64 = /^[0-9a-f]{64}$/;

export type Release = {
  schema: string;
  mode: string;
  mr_enclave?: string;
  dev_measurement?: string;
  [field: string]: unknown;
};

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

export function readRelease(statement: Buffer): Release {
  const { predicateType, predicate } = JSON.parse(statement.toString("utf8"));
  if (predicateType !== PREDICATE_TYPE) {
    throw new Error(`release refused: predicate type ${predicateType} is not VerifyGate's`);
  }
  if (predicate?.schema !== SCHEMA) {
    throw new Error(`release refused: schema ${predicate?.schema} is not ${SCHEMA}`);
  }
  // CI signs only enclave releases; a dev release is a local file checked against --dev-root.
  if (predicate.mode !== "sgx") {
    throw new Error(
      `release refused: a signed release must be mode sgx, not mode ${predicate.mode}`,
    );
  }
  if (typeof predicate.mr_enclave !== "string" || !HEX_64.test(predicate.mr_enclave)) {
    throw new Error("release refused: mr_enclave is not 64 lowercase hex characters");
  }
  return predicate;
}

// Unsigned, so only mode dev: the gateway checks a dev server against --dev-root, never an enclave.
export function readDevRelease(file: Buffer): Release {
  let release: Release;
  try {
    release = JSON.parse(file.toString("utf8"));
  } catch (error) {
    throw new Error(`release refused: the file is not JSON: ${(error as Error).message}`);
  }
  if (release?.schema !== SCHEMA) {
    throw new Error(`release refused: schema ${release?.schema} is not ${SCHEMA}`);
  }
  if (release.mode !== "dev") {
    throw new Error(
      `release refused: an unsigned release file must be mode dev, not mode ${release.mode}`,
    );
  }
  if (typeof release.dev_measurement !== "string" || !HEX_64.test(release.dev_measurement)) {
    throw new Error("release refused: dev_measurement is not 64 lowercase hex characters");
  }
  return release;
}
