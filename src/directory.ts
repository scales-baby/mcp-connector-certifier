// The quick readiness check for Claude's Connectors Directory. It reads what a
// server says about itself signed out. Only the caller can send requests.
import type { SOURCES, Status } from "./certifier.js";
import { NO_REFRESH, type challengeIn, type discover } from "./discovery.js";
import { clip, printable, show, type Fields, type Findings } from "./rules.js";

export const DIRECTORY_CHECKS = {
  https: ["The server uses HTTPS", "submission"],
  challenge: ["Signed-out calls get a 401 that points to the sign-in metadata", "auth"],
  resource_metadata: ["Protected resource metadata names this exact URL", "auth"],
  server_metadata: ["Authorization server metadata is complete", "auth"],
  pkce: ["Metadata offers PKCE S256", "auth"],
  refresh_token: ["Metadata offers the refresh_token grant", "auth"],
  registration: ["Metadata offers a way for Claude to register", "auth"],
  policy_links: ["Metadata links to a privacy policy and documentation", "submission"],
} as const satisfies Record<string, readonly [title: string, source: keyof typeof SOURCES]>;

export type DirectoryCheckId = keyof typeof DIRECTORY_CHECKS;
export interface DirectoryResult {
  id: DirectoryCheckId;
  title: string;
  status: Status;
  detail: string;
  source: string;
}
export interface DirectoryCheck {
  // True only when nothing failed and nothing was left unproven.
  ready: boolean;
  passed: number;
  failed: number;
  warnings: number;
  blocked: number;
  notApplicable: number;
  checks: DirectoryResult[];
}
export interface DirectoryReport {
  version: string;
  endpoint: string;
  directoryCheck: DirectoryCheck;
}

interface Observation {
  endpoint: string;
  sources: typeof SOURCES;
  // Why this address cannot be submitted, whatever the server answers.
  unfit?: string;
  // Why no reply could be read. Nothing below the address is judged then.
  silent?: string;
  // Missing when there was no reply to read.
  seen?: {
    status: number;
    location: string | null;
    // The server started an MCP conversation without sign-in.
    open: boolean;
    challenge: ReturnType<typeof challengeIn>;
    discovery: Awaited<ReturnType<typeof discover>>;
    // A metadata request got no answer, a rate limit or a server error.
    unsure: boolean;
  };
  requireAuth?: boolean;
  safeUrl: (value: unknown) => URL | null;
}

const OAUTH = ["challenge", "resource_metadata", "server_metadata", "pkce", "refresh_token", "registration"] as const;
// The resource_ and op_ names are the registered ones. Servers use the others too.
const LINKS = {
  privacy: ["resource_policy_uri", "op_policy_uri", "policy_uri"],
  documentation: ["resource_documentation", "service_documentation", "client_uri"],
  terms: ["resource_tos_uri", "op_tos_uri", "tos_uri"],
} as const;

export function judgeDirectory({ endpoint, sources, unfit, silent, seen, requireAuth, safeUrl }: Observation): DirectoryCheck {
  const results = new Map<DirectoryCheckId, DirectoryResult>();
  const set = (id: DirectoryCheckId, status: Status, detail: string) => {
    const [title, source] = DIRECTORY_CHECKS[id];
    results.set(id, { id, title, status, detail: printable(detail), source: sources[source] });
  };
  const judge = (id: DirectoryCheckId, { fail, warn }: Findings, good: string) =>
    set(id, fail.length ? "fail" : warn.length ? "warn" : "pass", [...fail, ...warn].join("; ") || good);
  const fill = (status: "blocked" | "na", ids: readonly DirectoryCheckId[], why: string) => {
    for (const id of ids) if (!results.has(id)) set(id, status, why);
  };

  if (unfit || silent) set("https", "fail", [unfit, silent].filter(Boolean).join(" "));
  else set("https", "pass", new URL(endpoint).origin);

  if (!seen) fill("blocked", Object.keys(DIRECTORY_CHECKS) as DirectoryCheckId[], silent ? "The server did not answer" : "No request is sent over plain http");
  else {
    const { status, location, open, challenge, discovery, unsure } = seen;
    const { resource, issuer, server } = discovery;
    if (open) {
      if (requireAuth) set("challenge", "fail", "The server answered without sign-in, and --require-auth was used");
      if (resource) fill("blocked", ["challenge"], "The server starts without sign-in but has sign-in metadata. This check calls no tools, so run the full check to see whether protected tools answer 401.");
      else if (unsure) fill("blocked", OAUTH, "The server starts without sign-in, and its metadata addresses did not give a clear answer. Run again.");
      else fill("na", OAUTH, "The server starts without sign-in and has no OAuth metadata, which the directory accepts for public data");
    } else {
      const { fail, warn } = discovery.challengeFindings;
      const hint = location !== null ? ` It redirects to ${clip(location)}, so use the address that answers.` : status !== 401 && new URL(endpoint).pathname === "/" ? " Use the full MCP address, which often ends in /mcp." : "";
      // Claude can guess the well-known path, but its docs ask for the pointer.
      judge("challenge", { fail: [...fail, ...warn].map((m) => m + (hint && `.${hint}`)), warn: [] }, `HTTP 401 with resource_metadata ${clip(challenge.pointer ?? "")}`);
    }
    if (!results.has("resource_metadata")) judge("resource_metadata", discovery.resourceFindings, `resource is ${clip(show(resource?.resource))}`);
    if (issuer) judge("server_metadata", { fail: discovery.serverFindings.fail, warn: discovery.serverFindings.warn.filter((w) => w !== NO_REFRESH) }, `Issuer ${clip(issuer.href.replace(/\/$/, ""))}`);
    else fill("blocked", ["server_metadata"], "No authorization server to look up");
    if (server) {
      judge("pkce", discovery.pkceFindings, "S256 only");
      judge("refresh_token", { fail: discovery.refresh ? [] : [NO_REFRESH], warn: [] }, "Listed in grant_types_supported");
      judge("registration", { fail: registrationGap(server), warn: [] }, safeUrl(server.registration_endpoint) ? "Dynamic client registration (RFC 7591) is advertised. It was not called." : "Client ID metadata documents are offered. The directory accepts them in place of a registration_endpoint.");
    } else fill("blocked", OAUTH, "No authorization server metadata");
    judge("policy_links", links(resource, server && issuer?.origin === new URL(endpoint).origin ? server : null), "Privacy policy and documentation are linked. The submission form also asks for a support contact.");

    function registrationGap(doc: Fields): string[] {
      if (safeUrl(doc.registration_endpoint) || (discovery.cimd && discovery.publicClient)) return [];
      if (doc.registration_endpoint !== undefined) return [`registration_endpoint is not a usable https address: ${clip(show(doc.registration_endpoint))}`];
      return ["registration_endpoint is missing, and client ID metadata documents are not fully offered. Claude can then only sign in with a client you give Anthropic in the developer portal"];
    }
  }

  // A shared sign-in provider links to its own pages, so its metadata does not count.
  function links(resource: Fields | null, own: Fields | null): Findings {
    const has = (keys: readonly string[]) => keys.filter((key) => safeUrl(resource?.[key]) || safeUrl(own?.[key]));
    const found = [...has(LINKS.privacy), ...has(LINKS.documentation), ...has(LINKS.terms)];
    const missing = (["privacy", "documentation"] as const).filter((kind) => !has(LINKS[kind]).length).map((kind) => `a ${kind === "privacy" ? "privacy policy" : kind} link (${LINKS[kind].join(", ")})`);
    if (!missing.length) return { fail: [], warn: [] };
    return { fail: [], warn: [`Found ${found.join(", ") || "none"}. Missing: ${missing.join(" and ")}. The submission form asks for your privacy policy, documentation and support contact, so have them ready`] };
  }

  const checks = (Object.keys(DIRECTORY_CHECKS) as DirectoryCheckId[]).map((id) => results.get(id)!);
  const count = (s: Status) => checks.filter((c) => c.status === s).length;
  return { ready: count("fail") + count("blocked") === 0, passed: count("pass"), failed: count("fail"), warnings: count("warn"), blocked: count("blocked"), notApplicable: count("na"), checks };
}

export const directoryVerdict = ({ ready, failed }: DirectoryCheck) => (ready ? "ready" : failed ? "not_ready" : "incomplete");

export const LABEL: Record<Status, string> = { pass: "PASS   ", fail: "FAIL   ", warn: "WARN   ", blocked: "BLOCKED", na: "N/A    " };

export function formatDirectory({ endpoint, directoryCheck: d }: DirectoryReport): string {
  const lines = [`Claude Connectors Directory readiness, signed out: ${endpoint}`, ""];
  // Many checks can wait on one thing. Say it once.
  const waiting = new Map<string, number>();
  for (const { id, title, status, detail, source } of d.checks) {
    if (status === "blocked" || status === "na") {
      const key = LABEL[status] + detail;
      waiting.set(key, (waiting.get(key) ?? 0) + 1);
      continue;
    }
    lines.push(`  ${LABEL[status]} ${title}${status === "pass" ? "" : `  [${id}]`}`);
    // The dash also keeps server text from starting a line, where CI systems look for commands.
    if (status !== "pass") lines.push(`          - ${detail}`, `          - ${source}`);
  }
  for (const [why, n] of waiting) lines.push(`  ${why.slice(0, 7)} ${n} ${n === 1 ? "check" : "checks"}: ${why.slice(7)}`);
  lines.push(
    "",
    `${d.passed} passed, ${d.failed} failed, ${d.warnings} ${d.warnings === 1 ? "warning" : "warnings"}, ${d.blocked} blocked, ${d.notApplicable} not applicable`,
    d.ready
      ? "READY for the full check. These signed-out checks do not cover tools, sign-in or pages, so run that before you submit. Anthropic makes the final call."
      : d.failed
        ? "NOT READY. Fix every FAIL, then run again."
        : "INCOMPLETE. Nothing failed, but the blocked checks have not been proven.",
  );
  return lines.join("\n");
}
