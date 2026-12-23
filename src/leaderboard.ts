// public-discovery-v1, from scales-baby/mcp-oauth-benchmark/analysis.mjs.
// The fifth point is for advertised client setup, never an actual registration.
import { challengeIn, discover } from "./discovery.js";
import { clip, type Findings } from "./rules.js";

interface Observation {
  url: string;
  checkedAt: string;
  version: string;
  first: { status: number; headers: Headers; error?: string };
  initialized: boolean;
  safeUrl: (value: unknown) => URL | null;
  get: (url: string) => Promise<{ status: number; text: string; error?: string }>;
}

const grade = ({ fail, warn }: Findings) => fail.length ? "fail" : warn.length ? "warn" : "pass";

export async function leaderboard({ url, checkedAt, version, first, initialized, safeUrl, get }: Observation) {
  const target = new URL(url);
  const gated = first.status === 401;
  const publicStart = first.status >= 200 && first.status < 300 && initialized;
  const challenge = challengeIn(gated ? first.headers : new Headers(), safeUrl);
  const exclusions: string[] = [];
  let stopped = !!first.error;
  const done = new Set<string>();
  const seen = new Set([target.href]);
  const discovery = gated || publicStart ? await discover({
    endpoint: url, submitted: url, challenge, status: first.status, clip, safeUrl, legacyIssuer: false,
    async read(place, kind, via) {
      const u = new URL(place);
      const skipped = { status: 0, text: "" };
      if (stopped) return skipped;
      // Restrict discovery to metadata. Do not fetch arbitrary paths, private
      // query strings, or a URL already requested during this measurement.
      if (seen.has(u.href) || u.hash || u.search || (u.port && u.origin !== target.origin) ||
          (kind === "resource" && !/(?:^|\/)(?:oauth-)?protected-resource(?:\/|$)/.test(u.pathname))) {
        exclusions.push(`${kind}_${via}`);
        return skipped;
      }
      seen.add(u.href);
      const r = await get(place);
      if (!r.status || r.error || r.status === 429 || r.status >= 500) stopped = true;
      if (r.status && !r.error) done.add(kind);
      return r;
    },
  }) : null;
  const resource = discovery?.resource;
  const server = discovery?.server;
  const measured = (kind: string) => done.has(kind) && !exclusions.some((x) => x.startsWith(kind + "_"));
  const dcr = server ? safeUrl(server.registration_endpoint)?.protocol === "https:" : null;
  const automatic = server && discovery ? dcr || (discovery.cimd && discovery.publicClient) : null;
  const checks = {
    challenge: gated && discovery ? grade(discovery.challengeFindings) : "not_tested",
    resourceMetadata: discovery && measured("resource") ? publicStart && !resource ? "na" : grade(discovery.resourceFindings) : "not_tested",
    issuerMetadata: discovery && measured("authorization") ? grade(discovery.serverFindings) : "not_tested",
    pkce: discovery && server ? grade(discovery.pkceFindings) : "not_tested",
    publicRegistrationAdvertised: automatic,
  };
  const flags = [checks.challenge, checks.resourceMetadata, checks.issuerMetadata, checks.pkce];
  const incomplete = stopped || exclusions.length > 0;
  const complete = gated && !incomplete && !!resource && !!server;
  const score = complete && flags.every((x) => ["pass", "warn", "fail"].includes(x))
    ? flags.filter((x) => x === "pass").length + Number(automatic) : null;
  const coreDiscovery = complete && discovery
    ? discovery.resourceMatches && !!discovery.issuer && !discovery.serverFindings.fail.length && discovery.s256 : null;
  const gaps: string[] = [];
  if (!gated && !publicStart) gaps.push(first.status ? `http_${first.status}` : "no_answer");
  if (gated && discovery && !incomplete) {
    if (!challenge.pointer) gaps.push("pointer");
    if (!resource && done.has("resource")) gaps.push("resource_unreadable");
    if (resource && !discovery.resourceMatches) gaps.push("resource_mismatch");
    if (resource && !discovery.issuer) gaps.push("issuer_missing");
    if (discovery.multipleIssuers) gaps.push("multiple_issuers");
    if (!server && done.has("authorization")) gaps.push("issuer_unreadable");
    if (server) {
      if (!discovery.issuerMatches) gaps.push("issuer_mismatch");
      if (!safeUrl(server.authorization_endpoint) || !safeUrl(server.token_endpoint) || !discovery.code || !discovery.grant) gaps.push("authorization_code");
      if (!discovery.publicClient) gaps.push("public_client");
      if (!automatic) gaps.push("registration");
      if (!discovery.refresh) gaps.push("refresh");
      if (!discovery.s256) gaps.push("s256");
      else if (discovery.plain) gaps.push("pkce_extra");
    }
  }
  function outcome() {
    if (!gated) return publicStart ? "public_start" : "unresolved";
    if (incomplete) return "incomplete";
    if (score === 5) return "pass";
    if (flags.includes("fail")) return "discovery_gap";
    return score === null ? "incomplete" : "review";
  }
  const error = first.error;
  const origin = first.headers.get("access-control-allow-origin");
  const entry = {
    id: target.hostname, name: target.hostname, url, source: url, checkedAt,
    http: first.status || null, error: !error ? null : error === "body_limit" ? error : error.startsWith("no answer in ") ? "timeout" : "network_error",
    outcome: outcome(), score, maxScore: 5,
    coreDiscovery, resource: checks.resourceMetadata, issuer: checks.issuerMetadata,
    s256: server ? discovery.s256 : null, dcr, cimd: server ? discovery.cimd : null,
    allowOrigin: origin === null || origin === "*" || origin === "null" ? origin : "specific",
    gaps, exclusions,
  };
  return { version, profile: "public-discovery-v1", score, maxScore: entry.maxScore, outcome: entry.outcome, checks, entry };
}

export type Summary = Awaited<ReturnType<typeof leaderboard>>;

export function formatSummary({ entry: e, checks, profile }: Summary): string {
  const yn = (flag: boolean | null) => flag === null ? "n/a" : flag ? "yes" : "no";
  const score = e.score === null ? "Not scored" : `${e.score}/5`;
  const setup = checks.publicRegistrationAdvertised;
  return [
    `Signed-out OAuth discovery (${profile})`,
    "| Server | Score | First reply | S256 | DCR | CIMD | What we saw |",
    "| --- | :---: | :---: | :---: | :---: | :---: | --- |",
    `| ${e.name} | ${score} | ${e.http ?? e.error} | ${yn(e.s256)} | ${yn(e.dcr)} | ${yn(e.cimd)} | ${[...e.gaps, ...e.exclusions].join(", ") || e.outcome} |`,
    "",
    `  ${checks.challenge}  oauth.challenge`,
    `  ${checks.resourceMetadata}  oauth.resource_metadata`,
    `  ${checks.issuerMetadata}  oauth.server_metadata`,
    `  ${checks.pkce}  oauth.pkce_advertised`,
    `  ${setup === null ? "not_tested" : setup ? "pass" : "fail"}  publicRegistrationAdvertised (HTTPS DCR or public CIMD)`,
  ].join("\n");
}
