// Takes what the gate knows: the mode, the server, how the release was checked, the last check and
// the last refusals. Gives back the status page as HTML, with every value escaped.
import type { Evidence } from "./evidence.ts";

export const DEV_MODE = "DEV MODE: no hardware attestation";

export type Refusal = { reason: string; at: Date };
export type Status = {
  mode: string;
  server: string;
  releaseCheck: string;
  // undefined until the first attest finishes
  checked?: { evidence: Evidence; at: Date };
  // newest first
  refusals: Refusal[];
};

export function statusPage(status: Status): string {
  const { mode, server, releaseCheck, checked, refusals } = status;
  const refusalItems = refusals.map(
    ({ reason, at }) => `<li>${at.toISOString()} ${escapeHtml(reason)}</li>`,
  );
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="5">
<title>VerifyGate</title>
</head>
<body>
${mode === "dev" ? `<p><strong>${DEV_MODE}</strong></p>` : ""}
<h1>VerifyGate</h1>
<dl>
<dt>Mode</dt><dd>${escapeHtml(mode)}</dd>
<dt>Server</dt><dd>${escapeHtml(server)}</dd>
<dt>Release</dt><dd>${escapeHtml(releaseCheck)}</dd>
${state(checked)}
</dl>
<h2>Last 20 refusals</h2>
${refusalItems.length > 0 ? `<ol>\n${refusalItems.join("\n")}\n</ol>` : "<p>None.</p>"}
</body>
</html>
`;
}

function state(checked: Status["checked"]): string {
  if (checked === undefined) return "<dt>State</dt><dd>checking the server</dd>";
  const { evidence, at } = checked;
  if (!evidence.ok) {
    return `<dt>State</dt><dd>refused at ${at.toISOString()}: ${escapeHtml(evidence.reason)}</dd>`;
  }
  const { facts } = evidence;
  const measured =
    facts.kind === "sgx"
      ? `<dt>Enclave</dt><dd>${escapeHtml(facts.mrEnclave)}</dd>
<dt>TCB status</dt><dd>${escapeHtml(facts.tcbStatus)}</dd>
<dt>Advisories</dt><dd>${escapeHtml(facts.advisoryIds.join(", ") || "none")}</dd>`
      : `<dt>Dev measurement</dt><dd>${escapeHtml(facts.measurement)}</dd>`;
  return `<dt>State</dt><dd>verified at ${at.toISOString()}</dd>
${measured}
<dt>Pinned key</dt><dd>sha256:${escapeHtml(evidence.spkiSha256)}</dd>`;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
