// Shared by the directory check and the signed-out leaderboard profile.
// Only the caller can send requests. This code reads metadata, never registers a client.
import { asFields, show, type Fields, type Findings } from "./rules.js";

export const NO_REFRESH = "the refresh_token grant is not listed, so people may have to sign in again when a token expires";

type Address = (value: unknown) => URL | null;
type Read = (url: string, kind: "resource" | "authorization", via: string) => Promise<{ status: number; text: string; error?: string }>;

export function challengeIn(headers: Headers, safeUrl: Address) {
  const header = headers.get("www-authenticate") ?? "";
  const param = (name: string) => header.match(new RegExp(`\\b${name}="([^"]*)"`, "i"))?.[1] ?? header.match(new RegExp(`\\b${name}=([^\\s,"]+)`, "i"))?.[1];
  const raw = /\bbearer\b/i.test(header) ? param("resource_metadata") : undefined;
  return { pointer: safeUrl(raw)?.href ?? null, raw, scope: param("scope") };
}

interface DiscoveryOptions {
  endpoint: string;
  submitted: string;
  challenge: ReturnType<typeof challengeIn>;
  status: number;
  safeUrl: Address;
  clip: (text: string) => string;
  read: Read;
  // A full check can also try a legacy issuer without a resource document.
  legacyIssuer: boolean;
  clientId?: string;
}

const document = (reply: { status: number; text: string }) => {
  if (reply.status !== 200) return null;
  try {
    return asFields(JSON.parse(reply.text));
  } catch {
    return null;
  }
};

export async function discover({ endpoint, submitted, challenge, status, safeUrl, clip, read, legacyIssuer, clientId }: DiscoveryOptions) {
  const { origin, pathname } = new URL(endpoint);
  const route = pathname.replace(/\/$/, "");
  const wellKnown = origin + "/.well-known/oauth-protected-resource";
  const resources = new Map<string, string>();
  if (challenge.pointer) resources.set(challenge.pointer, "challenge");
  if (route && !resources.has(wellKnown + route)) resources.set(wellKnown + route, "path");
  if (!resources.has(wellKnown)) resources.set(wellKnown, "root");
  let resource: Fields | null = null;
  let where = "";
  const resourceFindings: Findings = { fail: [], warn: [] };
  for (const [place, via] of resources) {
    const r = await read(place, "resource", via);
    resource = document(r);
    if (resource) {
      where = new URL(place).pathname;
      break;
    }
    if (place === challenge.pointer) resourceFindings.fail.push(`The 401 points to ${clip(place)}, which returned ${r.status === 200 ? "something that is not JSON" : said(r)}`);
  }
  const servers = Array.isArray(resource?.authorization_servers) ? resource.authorization_servers : [];
  const listed = safeUrl(servers[0]);
  const resourceMatches = resource?.resource === endpoint || resource?.resource === submitted || (route === "" && resource?.resource === `${origin}/`);
  if (resource) {
    if (!resourceMatches) resourceFindings.fail.push(`${where} says resource is ${clip(show(resource.resource))}, expected ${endpoint}`);
    if (!listed) resourceFindings.fail.push(`${where} lists no usable authorization_servers`);
    else if (servers.length > 1) resourceFindings.warn.push(`${servers.length} authorization servers are listed, and Claude only uses the first`);
    if (Array.isArray(resource.bearer_methods_supported) && resource.bearer_methods_supported.includes("query")) resourceFindings.fail.push(`${where} allows access tokens in the URL`);
  } else {
    const paths = [...new Set([wellKnown + route, wellKnown])].map((w) => new URL(w).pathname);
    resourceFindings.fail.push(`No protected resource metadata at ${paths.join(" or ")}`);
  }

  const challengeFindings: Findings = { fail: [], warn: [] };
  if (status !== 401) challengeFindings.fail.push(`HTTP ${status}, expected 401`);
  else if (challenge.raw !== undefined && !challenge.pointer) challengeFindings.fail.push(`resource_metadata is not a usable https address: ${clip(challenge.raw)}`);
  else if (!challenge.pointer) challengeFindings[resource ? "warn" : "fail"].push(`WWW-Authenticate has no Bearer resource_metadata pointer${resource ? ", so Claude has to guess the well-known path" : ""}`);

  const issuer = listed ?? (!resource && legacyIssuer ? new URL(origin) : null);
  let server: Fields | null = null;
  const serverFindings: Findings = { fail: [], warn: [] };
  if (issuer) {
    const tail = issuer.pathname.replace(/\/$/, "");
    const places = new Map([
      [`${issuer.origin}/.well-known/oauth-authorization-server${tail}`, "rfc8414"],
      [`${issuer.origin}/.well-known/openid-configuration${tail}`, "oidc"],
    ]);
    if (tail) places.set(`${issuer.origin}${tail}/.well-known/openid-configuration`, "oidc_path");
    const tried: string[] = [];
    for (const [place, via] of places) {
      const r = await read(place, "authorization", via);
      server = document(r);
      if (server) break;
      tried.push(`${new URL(place).pathname}: ${r.status === 200 ? "not JSON" : said(r)}`);
    }
    if (!server) serverFindings.fail = tried;
  }

  const offers = (key: string, value: string) => {
    const values = server?.[key];
    return Array.isArray(values) && values.includes(value);
  };
  const issuerMatches = typeof server?.issuer === "string" && server.issuer.replace(/\/$/, "") === issuer?.href.replace(/\/$/, "");
  const code = offers("response_types_supported", "code");
  const grant = server?.grant_types_supported === undefined || offers("grant_types_supported", "authorization_code");
  const refresh = offers("grant_types_supported", "refresh_token");
  const publicClient = offers("token_endpoint_auth_methods_supported", "none");
  const s256 = offers("code_challenge_methods_supported", "S256");
  const plain = offers("code_challenge_methods_supported", "plain");
  if (server && issuer) {
    if (!issuerMatches) serverFindings.fail.push(`issuer is ${clip(show(server.issuer))}, expected ${issuer.href.replace(/\/$/, "")}`);
    for (const key of ["authorization_endpoint", "token_endpoint"]) if (!safeUrl(server[key])) serverFindings.fail.push(`${key} is missing or not https`);
    if (!code) serverFindings.fail.push("response type code is not offered");
    if (!grant) serverFindings.fail.push("the authorization_code grant is not offered");
    if (!refresh) serverFindings.warn.push(NO_REFRESH);
    if (!clientId && !publicClient) serverFindings.warn.push("public clients (auth method none) are not listed, and Claude registers as one");
  }
  const pkceFindings: Findings = {
    fail: s256 ? [] : ["code_challenge_methods_supported does not list S256"],
    warn: plain ? ["the weaker plain method is also listed"] : [],
  };
  return {
    resource, issuer, server, offers, resourceFindings, serverFindings, challengeFindings, pkceFindings,
    resourceMatches, issuerMatches, multipleIssuers: servers.length > 1, code, grant, refresh, publicClient, s256, plain,
    cimd: server?.client_id_metadata_document_supported === true,
  };
}

function said(r: { status: number; error?: string }) {
  return r.status ? `HTTP ${r.status}` : (r.error ?? "no answer");
}
