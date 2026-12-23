// Checks a running remote MCP server against what Claude's Connectors Directory
// asks for. A check that could not run is "blocked" and never counts as a pass.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  annotationProblems, apiReferenceProblems, asFields, catchAllProblems, clip as shorten, conversationInputs, descriptionProblems, docsGaps, hasContact, hiddenText,
  hintProblems, injection, internals, isGeneric, looksFailed, merge, missingPage, nameProblems, orders, placeholder, privacyGaps, prose, readPage, required,
  sampleArgs, schemaProblems, secretKeys, show, soundsLikeWrite, titleProblems, unsupportedUse, wantsSignIn,
  type Fields, type Findings, type Json, type Page, type Tool,
} from "./rules.js";

export type { Tool } from "./rules.js";
export const VERSION = "1.0.0";

// ---------- the checks ----------

const CLAUDE_DOCS = "https://claude.com/docs/connectors/building";
const MCP_SPEC = "https://modelcontextprotocol.io/specification/2025-11-25";
export const SOURCES = {
  auth: `${CLAUDE_DOCS}/authentication`,
  criteria: `${CLAUDE_DOCS}/review-criteria`,
  submission: `${CLAUDE_DOCS}/submission`,
  testing: `${CLAUDE_DOCS}/testing`,
  trouble: `${CLAUDE_DOCS}/troubleshooting`,
  limits: `${CLAUDE_DOCS}#design-within-the-size-and-timeout-limits`,
  policy: "https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy",
  mcp: MCP_SPEC,
  mcpAuth: `${MCP_SPEC}/basic/authorization`,
  mcpTransport: `${MCP_SPEC}/basic/transports`,
  oauth21: "https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/",
  revocation: "https://www.rfc-editor.org/rfc/rfc7009",
  jsonrpc: "https://www.jsonrpc.org/specification#error_object",
} as const;

const AUTH = "OAuth and discovery";
const MCP = "MCP protocol";
const TOOLS = "Tool definitions";
const TEXT = "Prompt injection and policy";
const CALLS = "Tool calls";
const PAGES = "Public pages";
export const CHECKS = {
  "transport.https": [AUTH, "The server uses HTTPS", "submission"],
  "transport.no_redirect": [AUTH, "The MCP URL answers without a redirect", "trouble"],
  "transport.origin": [AUTH, "Calls from https://claude.ai are not blocked by origin", "testing"],
  "oauth.challenge": [AUTH, "Signed-out calls get a 401 that points to the sign-in metadata", "auth"],
  "oauth.bad_token": [AUTH, "A made-up token gets a 401", "auth"],
  "oauth.resource_metadata": [AUTH, "Protected resource metadata names this exact URL", "auth"],
  "oauth.server_metadata": [AUTH, "Authorization server metadata is complete", "auth"],
  "oauth.pkce_advertised": [AUTH, "Metadata offers PKCE S256", "auth"],
  "oauth.legacy_grants": [AUTH, "No implicit or password sign-in on offer", "oauth21"],
  "oauth.registration": [AUTH, "Claude can register, or use its client metadata document", "auth"],
  "oauth.redirect_safety": [AUTH, "Unsafe and unregistered redirect addresses are refused", "mcpAuth"],
  "oauth.loopback": [AUTH, "Claude Code can return on any local port", "auth"],
  "oauth.pkce_enforced": [AUTH, "Sign-in works with PKCE S256 and refuses anything weaker", "mcpAuth"],
  "oauth.token_errors": [AUTH, "The token endpoint takes form posts and returns standard errors", "auth"],
  "oauth.latency": [AUTH, "OAuth endpoints answer well inside Claude's 10 second limit", "auth"],
  "oauth.pkce_verified": [AUTH, "A wrong PKCE verifier gets no token", "mcpAuth"],
  "oauth.token_response": [AUTH, "Sign-in returns a usable token response", "auth"],
  "oauth.refresh": [AUTH, "Refreshing works and rotates the refresh token", "auth"],
  "oauth.code_replay": [AUTH, "A used authorization code is refused", "oauth21"],
  "oauth.revocation": [AUTH, "A revoked token stops working", "revocation"],

  "mcp.start": [MCP, "The server starts and describes itself over Streamable HTTP", "mcpTransport"],
  "mcp.version": [MCP, "An unknown protocol version is negotiated", "mcp"],
  "mcp.notification": [MCP, "Notifications get an empty 202", "mcpTransport"],
  "mcp.tools_list": [MCP, "tools/list returns every tool", "mcp"],
  "mcp.prompts_resources": [MCP, "Prompts and resources on offer can be listed and are clean", "submission"],
  "mcp.error_parse": [MCP, "Broken JSON gets a JSON-RPC parse error", "jsonrpc"],
  "mcp.error_request": [MCP, "A malformed request gets a JSON-RPC error", "jsonrpc"],
  "mcp.error_method": [MCP, "An unknown method gets -32601", "jsonrpc"],
  "mcp.error_tool": [MCP, "An unknown tool gets a clear error", "policy"],
  "mcp.latency": [MCP, "tools/list is quick", "policy"],
  "mcp.list_size": [MCP, "The tool list is frugal with tokens", "policy"],

  "tools.names": [TOOLS, "Names are unique and at most 64 characters", "criteria"],
  "tools.titles": [TOOLS, "Every tool has a title", "criteria"],
  "tools.descriptions": [TOOLS, "Every tool has a clear description", "criteria"],
  "tools.annotations": [TOOLS, "Every tool sets readOnlyHint or destructiveHint", "criteria"],
  "tools.hint_truth": [TOOLS, "Hints match what the tool names say", "policy"],
  "tools.schemas": [TOOLS, "Input schemas are valid objects", "mcp"],
  "tools.read_write_split": [TOOLS, "No catch-all tool mixes safe and unsafe HTTP methods", "criteria"],
  "tools.api_reference": [TOOLS, "Freeform query tools name the API they call", "criteria"],

  "policy.injection": [TEXT, "Tool text has no instruction hijacking", "criteria"],
  "policy.hidden_text": [TEXT, "Tool text has nothing hidden, encoded or lookalike", "policy"],
  "policy.instructions": [TEXT, "Server instructions are clean", "policy"],
  "policy.conversation_input": [TEXT, "No tool asks for the conversation or Claude's memory", "policy"],
  "policy.unsupported_use": [TEXT, "No tool looks like money transfer or AI media generation", "criteria"],

  "calls.reads": [CALLS, "Every read-only tool returns a result", "criteria"],
  "calls.writes": [CALLS, "Every other tool returns a result", "criteria"],
  "calls.input_errors": [CALLS, "Wrong inputs are refused with a useful message", "criteria"],
  "calls.odd_inputs": [CALLS, "Odd inputs do not crash a tool", "policy"],
  "calls.clean_responses": [CALLS, "Responses contain no hijacking or hidden text", "policy"],
  "calls.no_leaks": [CALLS, "Responses leak no credentials or stack traces", "policy"],
  "calls.response_size": [CALLS, "Responses fit Claude's size limit", "limits"],

  "pages.privacy": [PAGES, "The privacy policy is public", "policy"],
  "pages.privacy_content": [PAGES, "The privacy policy covers collection, use, sharing, retention and contact", "policy"],
  "pages.docs": [PAGES, "The documentation is public", "policy"],
  "pages.docs_content": [PAGES, "The documentation covers setup, troubleshooting and three example prompts", "policy"],
  "pages.support": [PAGES, "There is a public support contact", "policy"],
  "pages.finished": [PAGES, "No template text is left on these pages", "policy"],
} as const satisfies Record<string, readonly [area: string, title: string, source: keyof typeof SOURCES]>;

export type CheckId = keyof typeof CHECKS;
export type Status = "pass" | "fail" | "warn" | "blocked" | "na";
export interface Result {
  id: CheckId;
  title: string;
  status: Status;
  detail: string;
  source: string;
}
export interface Report {
  version: string;
  endpoint: string;
  // oauth: sign-in first. lazy: some tools work signed out. none: no sign-in found.
  auth: "oauth" | "lazy" | "none" | "unknown";
  // The protocol version in use, once the server has answered.
  protocol: string | null;
  local: boolean;
  verdict: "ready" | "not_ready" | "incomplete";
  results: Result[];
  tools: string[];
}
// One tool call to make. "{{create_task.data.id}}" takes a value from an earlier result.
export interface Case {
  tool: string;
  args?: Record<string, unknown>;
}
export interface Options {
  url: string;
  // An access token to use as is. Without it, use `login`.
  token?: string;
  login?: boolean;
  // An OAuth client you registered yourself, for servers with no DCR or CIMD.
  clientId?: string;
  clientSecret?: string;
  callbackPort?: number;
  // Skip the client registrations a normal run makes.
  noRegister?: boolean;
  // Treat a server that answers without sign-in as a failure.
  requireAuth?: boolean;
  cases?: readonly Case[];
  // Lets cases call tools that are not marked read-only.
  allowWrites?: boolean;
  noCalls?: boolean;
  privacyUrl?: string;
  docsUrl?: string;
  supportUrl?: string;
  latencyMs?: number;
  timeoutMs?: number;
  callTimeoutMs?: number;
  // Opens the approval page. Required for `login`.
  open?: (url: string) => void | Promise<void>;
  log?: (line: string) => void;
}

// ---------- HTTP ----------

const MAX_BODY = 3_000_000;
const MAX_RESULT = 150_000;
const LARGE_RESULT = 100_000;
const LARGE_LIST = 100_000;
const CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback";
const CLAUDE_CODE_CLIENT = "https://claude.ai/oauth/claude-code-client-metadata";
const LOOPBACKS = ["http://localhost/callback", "http://127.0.0.1/callback"];
const LEGACY = "2025-11-25";
const MODERN = "2026-07-28";
const CLIENT_INFO = { name: "mcp-connector-certifier", version: VERSION };

interface Reply {
  status: number; // 0 when there was no answer
  headers: Headers;
  text: string;
  ms: number;
  error?: string;
}
interface Ask {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  // For a server that streams: stop as soon as this says the answer is here.
  until?: (text: string) => boolean;
}
const parse = (text: string): Json | undefined => {
  try {
    return JSON.parse(text) as Json;
  } catch {
    return undefined;
  }
};
const isLocal = (url: URL) => ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
const urlOf = (value: unknown, allowLocal: boolean): URL | null => {
  if (typeof value !== "string" || !URL.canParse(value)) return null;
  const url = new URL(value);
  return (url.protocol === "https:" || (allowLocal && url.protocol === "http:" && isLocal(url))) && !url.username && !url.password ? url : null;
};

// Never follows a redirect, so a token can only go where it was sent.
async function ask(url: string, { method = "GET", headers = {}, body, until, timeoutMs = 10_000 }: Ask): Promise<Reply> {
  const started = performance.now();
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), timeoutMs);
  const took = () => Math.round(performance.now() - started);
  try {
    const res = await fetch(url, { method, headers: { "user-agent": `mcp-connector-certifier/${VERSION}`, ...headers }, body, redirect: "manual", signal: stop.signal });
    let text = "";
    const reader = res.body?.getReader();
    const decoder = new TextDecoder();
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      if (text.length > MAX_BODY || until?.(text)) {
        await reader.cancel().catch(() => {});
        break;
      }
    }
    return { status: res.status, headers: res.headers, text, ms: took() };
  } catch (e) {
    const cause = e instanceof Error ? ((e.cause as { code?: string } | undefined)?.code ?? e.message) : String(e);
    return { status: 0, headers: new Headers(), text: "", ms: took(), error: stop.signal.aborted ? `no answer in ${timeoutMs} ms` : cause };
  } finally {
    clearTimeout(timer);
  }
}

const said = (r: Reply) => (r.status ? `HTTP ${r.status}` : (r.error ?? "no answer"));
const refused = (r: Reply) => r.status >= 400 && r.status < 500;

// The JSON-RPC message in a plain JSON or event-stream reply.
function rpcOf(text: string, id?: number): Fields | null {
  const whole = asFields(parse(text));
  if (whole) return whole.jsonrpc === "2.0" ? whole : null;
  for (const event of text.split(/\r?\n\r?\n/)) {
    const data = event.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart()).join("\n");
    const message = asFields(parse(data));
    if (message && (id === undefined || message.id === id)) return message;
  }
  return null;
}
const headerSafe = (value: string) => (/^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$/.test(value) ? value : `=?base64?${Buffer.from(value).toString("base64")}?=`);

interface Exchange {
  reply: Reply;
  message: Fields | null;
}
interface Call {
  tool: string;
  reply: Reply;
  // Everything the model would see.
  text: string;
  data: Json | undefined;
  isError: boolean;
  // Set for a protocol error, as opposed to a tool that said no.
  code: number | null;
  // No usable answer at all.
  broken: boolean;
  // The tool wants to ask the person something first.
  asks: boolean;
}
interface Client {
  id: string;
  secret?: string;
  how: string;
}

// ---------- the run ----------

export async function certify(options: Options): Promise<Report> {
  const given = urlOf(options.url, true);
  if (!given) throw new Error("The URL must be a full https address with no user name in it. Plain http only works for this machine.");
  given.hash = "";
  const local = isLocal(given);
  const safeUrl = (value: unknown) => urlOf(value, local);
  for (const [flag, value] of [["privacy", options.privacyUrl], ["docs", options.docsUrl], ["support", options.supportUrl]] as const)
    if (value !== undefined && !safeUrl(value)) throw new Error(`The ${flag} URL must be a full https address.`);
  // Fetch trims a stray newline from a header, so trim here too or it would not be recognised in output.
  const ownToken = options.token?.trim() || null;
  const ownSecret = options.clientSecret?.trim() || undefined;
  if (options.login && ownToken) throw new Error("Use either an access token or --login, not both. Unset MCP_CERTIFIER_TOKEN to sign in.");
  if (options.login && !options.open) throw new Error("login needs an `open` function that shows the approval page.");
  const latencyMs = options.latencyMs ?? 3_000;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const callTimeoutMs = options.callTimeoutMs ?? 60_000;

  const results = new Map<CheckId, Result>();
  const secrets = new Set<string>();
  // Every token the server handed out during this run, to revoke at the end.
  const issued = new Map<string, "access_token" | "refresh_token">();
  if (ownToken) secrets.add(ownToken);
  if (ownSecret) secrets.add(ownSecret);
  // Anything shorter is not a real secret, and hiding it would garble ordinary words.
  const redact = (text: string) => [...secrets].reduce((t, s) => (s.length >= 6 ? t.replaceAll(s, "[hidden]") : t), text);
  // Hide first, then shorten. A secret cut in half would no longer be recognised.
  const clip = (text: string, max?: number) => shorten(redact(text), max);
  // Server text can carry terminal escape codes. None may reach the report.
  const clean = (text: string) => redact(text).replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g, " ").replace(/##(?=\[|vso)/g, "# #");
  const log = (line: string) => options.log?.(redact(line));
  const set = (id: CheckId, status: Status, detail: string) => {
    const [, title, source] = CHECKS[id];
    results.set(id, { id, title, status, detail: clean(detail), source: SOURCES[source] });
  };
  const list = (problems: readonly string[]) => problems.slice(0, 6).join("; ") + (problems.length > 6 ? `; and ${problems.length - 6} more` : "");
  // Fails or warns with the problems found, or passes with `good`.
  const judge = (id: CheckId, found: Partial<Findings>, good: string) => {
    const fail = [...new Set(found.fail ?? [])];
    const all = [...new Set([...fail, ...(found.warn ?? [])])];
    set(id, fail.length ? "fail" : all.length ? "warn" : "pass", all.length ? list(all) : good);
  };
  const fill = (status: "blocked" | "na", ids: readonly CheckId[], why: string) => {
    for (const id of ids) if (!results.has(id)) set(id, status, why);
  };
  const block = (ids: readonly CheckId[], why: string) => fill("blocked", ids, why);
  const every = (prefix: string) => (Object.keys(CHECKS) as CheckId[]).filter((id) => id.startsWith(prefix));
  const http = (url: string, request: Ask = {}) => ask(url, { timeoutMs, ...request });

  // ----- talking to the MCP endpoint -----
  let endpoint = given.pathname === "/" && !given.search ? given.origin : given.href;
  let era: "legacy" | "modern" = "legacy";
  let protocol: string | null = null;
  let session: string | null = null;
  let nextId = 0;
  const post = (body: string, token: string | null, headers: Record<string, string> = {}, id?: number, wait = timeoutMs) =>
    http(endpoint, {
      method: "POST",
      timeoutMs: wait,
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(protocol ? { "mcp-protocol-version": protocol } : {}),
        ...(session ? { "mcp-session-id": session } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...headers,
      },
      body,
      until: id === undefined ? undefined : (text) => /\n\r?\n/.test(text) && rpcOf(text, id) !== null,
    });
  const rpc = async (method: string, params: Fields, token: string | null, headers: Record<string, string> = {}): Promise<Exchange> => {
    const id = ++nextId;
    const modern = era === "modern";
    const version = headers["mcp-protocol-version"] ?? MODERN;
    const meta = modern ? { _meta: { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientInfo": CLIENT_INFO, "io.modelcontextprotocol/clientCapabilities": {} } } : {};
    const extra: Record<string, string> = modern ? { "mcp-protocol-version": version, "mcp-method": method, ...(typeof params.name === "string" ? { "mcp-name": headerSafe(params.name) } : {}) } : {};
    const reply = await post(JSON.stringify({ jsonrpc: "2.0", id, method, params: { ...params, ...meta } }), token, { ...extra, ...headers }, id, method === "tools/call" ? callTimeoutMs : timeoutMs);
    // A server can repeat the token in an answer. Drop it before any rule quotes the text.
    reply.text = redact(reply.text);
    return { reply, message: rpcOf(reply.text, id) };
  };
  // Opens the conversation the way servers before 2026-07-28 expect, then the newer way.
  const start = async (token: string | null, headers: Record<string, string> = {}): Promise<Exchange & { info: Fields | null }> => {
    era = "legacy";
    protocol = session = null;
    const old = await rpc("initialize", { protocolVersion: LEGACY, capabilities: {}, clientInfo: CLIENT_INFO }, token, headers);
    const info = asFields(old.message?.result);
    if (info) {
      session = old.reply.headers.get("mcp-session-id");
      protocol = typeof info.protocolVersion === "string" ? clip(info.protocolVersion, 20).replace(/[^\x21-\x7E]/g, "") : LEGACY;
      return { ...old, info };
    }
    if (old.reply.status === 401 || old.reply.status === 0 || (old.reply.status >= 300 && old.reply.status < 400)) return { ...old, info: null };
    era = "modern";
    const now = await rpc("server/discover", {}, token, headers);
    const found = asFields(now.message?.result);
    if (found) {
      protocol = MODERN;
      return { ...now, info: found };
    }
    era = "legacy";
    return { ...old, info: null };
  };
  const speaksMcp = ({ reply, message }: Exchange) => reply.status === 401 || message !== null;

  // ===== 1. OAuth and discovery, signed out =====
  log("Checking sign-in and discovery");
  let hello = await start(null);
  // People often paste the bare host. Look for the usual path before giving up.
  if (!speaksMcp(hello) && given.pathname === "/" && !given.search) {
    const bare = endpoint;
    const first = hello;
    endpoint = `${given.origin}/mcp`;
    hello = await start(null);
    if (speaksMcp(hello)) log(`Using ${endpoint}, since ${bare} is not an MCP endpoint`);
    else {
      endpoint = bare;
      hello = first;
    }
  }
  // A redirect on the same host is worth a warning, but the address behind it is what matters.
  const submitted = endpoint;
  for (let hop = 0; hop < 3 && hello.reply.status >= 300 && hello.reply.status < 400; hop++) {
    const location = hello.reply.headers.get("location") ?? "";
    const to = URL.canParse(location, endpoint) ? new URL(location, endpoint) : null;
    if (!to || !safeUrl(to.href)) break;
    if (to.origin !== given.origin) break;
    endpoint = to.href;
    hello = await start(null);
  }
  const origin = given.origin;
  const route = new URL(endpoint).pathname.replace(/\/$/, "");
  const reached = hello.reply;
  const openToAll = hello.info !== null;

  if (reached.status === 0) {
    set("transport.https", "fail", `Could not connect to ${endpoint}: ${said(reached)}`);
    block(Object.keys(CHECKS) as CheckId[], "The server did not answer");
    return finish("unknown", []);
  }
  if (local) set("transport.https", "na", "This is a server on this machine. Run again against the public URL.");
  else set("transport.https", "pass", origin);

  const onward = reached.status >= 300 && reached.status < 400 ? (reached.headers.get("location") ?? "nowhere") : null;
  if (onward !== null) set("transport.no_redirect", "fail", `${endpoint} redirects to ${clip(onward)}. Submit the address that answers.`);
  else judge("transport.no_redirect", { warn: endpoint === submitted ? [] : [`${submitted} redirects to ${endpoint}. Submit the address that answers.`] }, "No redirect");

  const timings: { what: string; reply: Reply }[] = [];
  const timed = async (what: string, reply: Promise<Reply>) => {
    const r = await reply;
    timings.push({ what, reply: r });
    return r;
  };

  // What a WWW-Authenticate header says about where to sign in.
  const challengeIn = (reply: Reply) => {
    const header = reply.headers.get("www-authenticate") ?? "";
    const param = (name: string) => header.match(new RegExp(`\\b${name}="([^"]*)"`, "i"))?.[1] ?? header.match(new RegExp(`\\b${name}=([^\\s,"]+)`, "i"))?.[1];
    const pointer = /\bbearer\b/i.test(header) ? param("resource_metadata") : undefined;
    return { pointer: safeUrl(pointer)?.href ?? null, raw: pointer, scope: param("scope") };
  };
  const badToken = (await rpc("tools/list", {}, "certifier-not-a-real-token")).reply;
  // A server that starts signed out may still protect some tools. Only calling them shows how it asks for sign-in.
  const signedOut = new Map<string, Call>();
  let gated: Call | null = null;
  let wrapped: Call | null = null;
  let probed = 0;
  if (openToAll && !options.noCalls) {
    const listing = await readAll("tools/list", "tools", null);
    for (const tool of toolsIn(listing.items).filter((t, _, all) => mayCall(t, all)).slice(0, 25)) {
      const args = sampleArgs(tool);
      const c = await call(tool, args ?? {}, null);
      probed++;
      if (c.reply.status === 401) gated = c;
      else if (args) signedOut.set(tool.name, c);
      if (c.reply.status === 200 && (c.isError || c.code !== null) && wantsSignIn(c.text)) wrapped ??= c;
      if (gated || c.reply.status === 0) break;
    }
  }
  const challenge = challengeIn(reached.status === 401 ? reached : (gated?.reply ?? badToken));
  const fromClaude = await start(null, { origin: "https://claude.ai" });
  judge(
    "transport.origin",
    { fail: fromClaude.reply.status === reached.status ? [] : [`With Origin https://claude.ai the server says ${said(fromClaude.reply)}, without it ${said(reached)}`] },
    "Same answer with Origin https://claude.ai",
  );

  // Protected resource metadata: where the 401 points, or the two well-known places.
  const wellKnown = [...new Set([`${origin}/.well-known/oauth-protected-resource${route}`, `${origin}/.well-known/oauth-protected-resource`])];
  let resource: Fields | null = null;
  const resourceFindings = { fail: [] as string[], warn: [] as string[] };
  for (const place of challenge.pointer ? [challenge.pointer, ...wellKnown.filter((w) => w !== challenge.pointer)] : wellKnown) {
    const r = await timed("Protected resource metadata", http(place, { headers: { accept: "application/json" } }));
    const doc = r.status === 200 ? asFields(parse(r.text)) : null;
    if (doc) {
      resource = doc;
      const where = new URL(place).pathname;
      const same = doc.resource === endpoint || doc.resource === submitted || (route === "" && doc.resource === `${origin}/`);
      if (!same) resourceFindings.fail.push(`${where} says resource is ${clip(show(doc.resource))}, expected ${endpoint}`);
      const servers = Array.isArray(doc.authorization_servers) ? doc.authorization_servers : [];
      if (!safeUrl(servers[0])) resourceFindings.fail.push(`${where} lists no usable authorization_servers`);
      else if (servers.length > 1) resourceFindings.warn.push(`${servers.length} authorization servers are listed, and Claude only uses the first`);
      if (Array.isArray(doc.bearer_methods_supported) && doc.bearer_methods_supported.includes("query")) resourceFindings.fail.push(`${where} allows access tokens in the URL`);
      break;
    }
    if (place === challenge.pointer) resourceFindings.fail.push(`The 401 points to ${clip(place)}, which returned ${r.status === 200 ? "something that is not JSON" : said(r)}`);
  }
  const auth = !openToAll ? "oauth" : resource || gated ? "lazy" : "none";

  const oauthIds = every("oauth.");
  if (auth === "none") {
    if (options.requireAuth) set("oauth.challenge", "fail", "The server answered without sign-in, and --require-auth was used");
    fill("na", oauthIds, "The server answers without sign-in and has no OAuth metadata");
  } else {
    if (!resource) resourceFindings.fail.push(`No protected resource metadata at ${wellKnown.map((w) => new URL(w).pathname).join(" or ")}`);
    judge("oauth.resource_metadata", resourceFindings, `resource is ${endpoint}`);

    if (auth === "lazy") {
      if (options.requireAuth) set("oauth.challenge", "fail", "The server answered without sign-in, and --require-auth was used");
      else if (wrapped) set("oauth.challenge", "fail", `${wrapped.tool} asks for sign-in inside an HTTP 200 answer. Claude only shows its sign-in prompt for an HTTP 401.`);
      else if (gated && challengeIn(gated.reply).pointer) set("oauth.challenge", "pass", `${gated.tool} gets HTTP 401 with resource_metadata when signed out`);
      else if (gated) set("oauth.challenge", resource ? "warn" : "fail", `${gated.tool} gets HTTP 401 when signed out, but with no resource_metadata pointer`);
      else set("oauth.challenge", "blocked", `The server starts without sign-in, and ${probed ? `none of the ${probed} read-only tools tried signed out asked for it` : "no tool was called"}. Check by hand that each protected tool answers HTTP 401 with a resource_metadata pointer.`);
      if (badToken.status === 401) set("oauth.bad_token", "pass", "HTTP 401");
      else if (badToken.status >= 500 || badToken.status === 0) set("oauth.bad_token", "fail", `${said(badToken)}, expected 401`);
      else set("oauth.bad_token", "na", "Listing tools is public on this server, so the token was not needed");
    } else {
      const problems = { fail: [] as string[], warn: [] as string[] };
      if (reached.status !== 401) problems.fail.push(`${said(reached)}, expected 401`);
      else if (challenge.raw !== undefined && !challenge.pointer) problems.fail.push(`resource_metadata is not a usable https address: ${clip(challenge.raw)}`);
      else if (!challenge.pointer) problems[resource ? "warn" : "fail"].push(`WWW-Authenticate has no Bearer resource_metadata pointer${resource ? ", so Claude has to guess the well-known path" : ""}`);
      judge("oauth.challenge", problems, "HTTP 401 with resource_metadata");
      judge("oauth.bad_token", { fail: badToken.status === 401 ? [] : [`${said(badToken)}, expected 401`] }, "HTTP 401");
    }
  }

  // Authorization server metadata, in the order the MCP spec gives.
  const listed = safeUrl(Array.isArray(resource?.authorization_servers) ? resource.authorization_servers[0] : undefined);
  // Without resource metadata, older servers act as their own authorization server.
  const issuer = listed ?? (resource ? null : new URL(origin));
  let server: Fields | null = null;
  if (auth !== "none" && !issuer) block(["oauth.server_metadata"], "No authorization server to look up");
  else if (auth !== "none" && issuer) {
    const tail = issuer.pathname.replace(/\/$/, "");
    const tried: string[] = [];
    for (const place of new Set([`${issuer.origin}/.well-known/oauth-authorization-server${tail}`, `${issuer.origin}/.well-known/openid-configuration${tail}`, `${issuer.origin}${tail}/.well-known/openid-configuration`])) {
      const r = await timed("Authorization server metadata", http(place, { headers: { accept: "application/json" } }));
      server = r.status === 200 ? asFields(parse(r.text)) : null;
      if (server) break;
      tried.push(`${new URL(place).pathname}: ${r.status === 200 ? "not JSON" : said(r)}`);
    }
    const problems = { fail: server ? [] : tried, warn: [] as string[] };
    if (server) {
      if (typeof server.issuer !== "string" || server.issuer.replace(/\/$/, "") !== issuer.href.replace(/\/$/, "")) problems.fail.push(`issuer is ${clip(show(server.issuer))}, expected ${issuer.href.replace(/\/$/, "")}`);
      for (const key of ["authorization_endpoint", "token_endpoint"]) if (!safeUrl(server[key])) problems.fail.push(`${key} is missing or not https`);
      if (!offers("response_types_supported", "code")) problems.fail.push("response type code is not offered");
      if (server.grant_types_supported !== undefined && !offers("grant_types_supported", "authorization_code")) problems.fail.push("the authorization_code grant is not offered");
      if (!offers("grant_types_supported", "refresh_token")) problems.warn.push("the refresh_token grant is not listed, so people may have to sign in again when a token expires");
      if (!options.clientId && !offers("token_endpoint_auth_methods_supported", "none")) problems.warn.push("public clients (auth method none) are not listed, and Claude registers as one");
    }
    judge("oauth.server_metadata", problems, `Issuer ${issuer.href.replace(/\/$/, "")}`);
  }
  function offers(key: string, value: string) {
    const values = server?.[key];
    return Array.isArray(values) && values.includes(value);
  }

  const authorizeUrl = safeUrl(server?.authorization_endpoint);
  const tokenUrl = safeUrl(server?.token_endpoint);
  if (!server) block(["oauth.pkce_advertised", "oauth.legacy_grants"], "No authorization server metadata");
  else {
    judge(
      "oauth.pkce_advertised",
      { fail: offers("code_challenge_methods_supported", "S256") ? [] : ["code_challenge_methods_supported does not list S256"], warn: offers("code_challenge_methods_supported", "plain") ? ["the weaker plain method is also listed"] : [] },
      "S256 only",
    );
    const types = Array.isArray(server.response_types_supported) ? server.response_types_supported.map(show) : [];
    judge(
      "oauth.legacy_grants",
      { warn: [...["implicit", "password"].filter((g) => offers("grant_types_supported", g)).map((g) => `the ${g} grant is listed`), ...types.filter((t) => t.split(" ").includes("token")).map((t) => `response type "${clip(t, 30)}" is listed`)] },
      "None listed",
    );
  }

  // Registering the way Claude does: once for the hosted apps, once for Claude Code.
  const callbackPort = options.login && !options.token ? (options.callbackPort ?? (await freePort())) : options.callbackPort;
  const registerUrl = safeUrl(server?.registration_endpoint);
  const usesDocument = server?.client_id_metadata_document_supported === true && offers("token_endpoint_auth_methods_supported", "none");
  const register = (redirects: string[], native: boolean) =>
    http(registerUrl!.href, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ client_name: "MCP connector certifier", redirect_uris: redirects, grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none", ...(native ? { application_type: "native" } : {}) }),
    });
  const clientIn = (reply: Reply): Client | null => {
    const doc = asFields(parse(reply.text));
    if ((reply.status !== 201 && reply.status !== 200) || typeof doc?.client_id !== "string") return null;
    const secret = typeof doc.client_secret === "string" && doc.client_secret ? doc.client_secret : undefined;
    if (secret) secrets.add(secret);
    return { id: doc.client_id, secret, how: show(doc.token_endpoint_auth_method ?? (secret ? "client_secret_basic" : "none")) };
  };
  let hosted: Client | null = null;
  let native: Client | null = null;
  let hostedRedirect = CLAUDE_CALLBACK;
  const redirectFindings = { fail: [] as string[], warn: [] as string[] };
  const clientChecks: CheckId[] = ["oauth.redirect_safety", "oauth.loopback", "oauth.pkce_enforced"];
  if (!server) block(["oauth.registration"], "No authorization server metadata");
  else if (options.clientId) {
    hosted = { id: options.clientId, secret: ownSecret, how: ownSecret ? (offers("token_endpoint_auth_methods_supported", "client_secret_post") ? "client_secret_post" : "client_secret_basic") : "none" };
    set("oauth.registration", "na", "Using the client you registered. Enter the same one in the developer portal.");
    if (usesDocument) native = { id: CLAUDE_CODE_CLIENT, how: "none" };
    else set("oauth.loopback", "warn", "Claude Code does not use a client held by Anthropic. It needs client ID metadata documents or dynamic registration.");
  } else if (usesDocument && (!registerUrl || options.noRegister)) {
    hosted = native = { id: CLAUDE_CODE_CLIENT, how: "none" };
    hostedRedirect = LOOPBACKS[0]!;
    set("oauth.registration", "pass", "Client ID metadata documents are offered");
  } else if (!registerUrl)
    set("oauth.registration", "blocked", "No registration_endpoint, and client ID metadata documents are not fully offered. That only works if Anthropic holds a client for you. If so, run again with --client-id.");
  else if (options.noRegister) block(["oauth.registration", ...clientChecks], "Skipped because of --no-register");
  else {
    const r = await timed("Client registration", register([CLAUDE_CALLBACK], false));
    if (r.status === 429) block(["oauth.registration", ...clientChecks], "The server is limiting registrations. Wait, then run again.");
    else {
      hosted = clientIn(r);
      const doc = asFields(parse(r.text));
      const echoed = Array.isArray(doc?.redirect_uris) ? doc.redirect_uris : [];
      judge(
        "oauth.registration",
        {
          fail: hosted ? [] : [`Registering Claude's callback ${CLAUDE_CALLBACK} got ${said(r)}${typeof doc?.error === "string" ? ` "${clip(doc.error, 40)}"` : ""}`],
          warn: hosted ? [...(r.status === 201 ? [] : [`${said(r)}, the standard answer is 201`]), ...(echoed.includes(CLAUDE_CALLBACK) ? [] : ["the answer does not repeat the redirect address"]), ...(hosted.secret ? ["a client secret was issued, though Claude registers as a public client"] : [])] : [],
        },
        usesDocument ? "Dynamic registration works, and metadata documents are offered" : "Dynamic registration works",
      );
      // Claude prefers its metadata document whenever a server offers it, so that is what gets tested.
      if (usesDocument) native = { id: CLAUDE_CODE_CLIENT, how: "none" };
      const code = usesDocument ? null : await register([...LOOPBACKS, ...(callbackPort ? [`http://localhost:${callbackPort}/callback`] : [])], true);
      if (code) native = clientIn(code);
      if (!native && code?.status === 429) block(["oauth.loopback"], "The server is limiting registrations. Wait, then run again.");
      else if (!native) set("oauth.loopback", "fail", `Registering ${LOOPBACKS.join(" and ")} got ${said(code!)}`);
      const script = await register(["javascript:alert(1)"], false);
      if (clientIn(script)) redirectFindings.fail.push("a javascript: redirect address can be registered");
      const plain = await register(["http://certifier.example/callback"], false);
      if (clientIn(plain)) redirectFindings.warn.push("a plain http redirect address on another machine can be registered");
    }
  }

  const verifier = () => randomBytes(32).toString("base64url");
  const challengeOf = (v: string) => createHash("sha256").update(v).digest("base64url");
  const scopes = (challenge.scope ?? (Array.isArray(resource?.scopes_supported) ? resource.scopes_supported.map(show).join(" ") : "")).split(" ").filter(Boolean);
  if (offers("scopes_supported", "offline_access") && !scopes.includes("offline_access")) scopes.push("offline_access");
  const authorizeLink = (client: Client, redirect: string, extra: Record<string, string>) => {
    const url = new URL(authorizeUrl!);
    for (const [k, v] of Object.entries({ response_type: "code", client_id: client.id, redirect_uri: redirect, state: "certifier", resource: endpoint, ...(scopes.length ? { scope: scopes.join(" ") } : {}), ...extra })) url.searchParams.set(k, v);
    return url.href;
  };
  // What the endpoint did: went on to sign-in, refused, handed out a code, or something else.
  const tryAuthorize = async (client: Client, redirect: string, extra: Record<string, string>) => {
    const r = await timed("Authorization endpoint", http(authorizeLink(client, redirect, extra), { headers: { accept: "text/html" } }));
    const location = r.headers.get("location");
    const to = location && URL.canParse(location, authorizeUrl!.href) ? new URL(location, authorizeUrl!) : null;
    const back = to !== null && to.origin === new URL(redirect).origin && to.pathname === new URL(redirect).pathname;
    const outcome = refused(r) || (back && to.searchParams.has("error")) ? "refused" : back ? "issued" : r.status === 200 || (r.status >= 300 && r.status < 400 && to) ? "continued" : "broken";
    const reason = back ? (to.searchParams.get("error_description") ?? to.searchParams.get("error")) : null;
    return { outcome, back, says: said(r) + (reason ? `, "${clip(reason, 60)}"` : "") };
  };
  if (server && !authorizeUrl) block(clientChecks, "No authorization endpoint to test");
  let signInRefused = false;
  if (hosted && authorizeUrl) {
    const s256 = { code_challenge: challengeOf(verifier()), code_challenge_method: "S256" };
    const good = await tryAuthorize(hosted, hostedRedirect, s256);
    if (good.outcome === "refused" || good.outcome === "broken") {
      signInRefused = true;
      set("oauth.pkce_enforced", "fail", `A correct request with ${hostedRedirect} did not reach sign-in (${good.says})`);
      block(["oauth.redirect_safety"], "A correct sign-in request has to work first");
    } else {
      const found = { fail: [] as string[], warn: [] as string[] };
      for (const [what, extra] of [
        ["no code_challenge", {}],
        ["the plain method", { code_challenge: verifier(), code_challenge_method: "plain" }],
      ] as [string, Record<string, string>][]) {
        const got = await tryAuthorize(hosted, hostedRedirect, extra);
        if (got.outcome === "issued") found.fail.push(`a request with ${what} was given a code`);
        else if (got.outcome === "continued") found.warn.push(`a request with ${what} was not refused at once (${got.says}), so check that it cannot finish`);
      }
      judge("oauth.pkce_enforced", found, "S256 reaches sign-in, anything weaker is refused");
      const stranger = await tryAuthorize(hosted, "https://certifier.example/callback", s256);
      if (stranger.back) redirectFindings.fail.push("sign-in sends people to a redirect address that was never registered");
      else if (stranger.outcome !== "refused") redirectFindings.warn.push(`sign-in with an unregistered redirect address was not clearly refused (${stranger.says})`);
      judge("oauth.redirect_safety", redirectFindings, "Refused");
    }
  }
  if (native && authorizeUrl) {
    const problems: string[] = [];
    const isDocument = native.id === CLAUDE_CODE_CLIENT;
    for (const host of ["localhost", "127.0.0.1"]) {
      const got = await tryAuthorize(native, `http://${host}:43118/callback`, { code_challenge: challengeOf(verifier()), code_challenge_method: "S256" });
      if (got.outcome === "refused" || got.outcome === "broken") {
        problems.push(`http://${host}/callback on another port is ${got.outcome} (${got.says})${isDocument ? ` for Claude's metadata document` : ""}`);
        // A registered client can fall back on its exact port. The document cannot.
        if (isDocument && host === "localhost") signInRefused = true;
      }
    }
    judge("oauth.loopback", { fail: problems }, "localhost and 127.0.0.1 both work on any port");
  }
  block(clientChecks, "No client to test with");

  // Token requests, with the client identified the way it was registered.
  const form = (url: string, client: Client, body: Record<string, string>) => {
    const basic = client.secret !== undefined && client.how === "client_secret_basic";
    const encode = (s: string) => new URLSearchParams({ s }).toString().slice(2);
    return http(url, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json", ...(basic ? { authorization: `Basic ${Buffer.from(`${encode(client.id)}:${encode(client.secret!)}`).toString("base64")}` } : {}) },
      body: new URLSearchParams({ ...body, ...(basic ? {} : { client_id: client.id, ...(client.secret ? { client_secret: client.secret } : {}) }) }).toString(),
    });
  };
  if (!tokenUrl) block(["oauth.token_errors"], "No token endpoint");
  else {
    const found = { fail: [] as string[], warn: [] as string[] };
    let stranger = "";
    const known = hosted !== null && !(options.clientId && !ownSecret);
    const client = hosted ?? { id: "certifier-unknown", how: "none" };
    for (const [what, body, allowed, level] of [
      ["a made-up refresh token", { grant_type: "refresh_token", refresh_token: "certifier-fake" }, ["invalid_grant"], "fail"],
      ["a made-up code", { grant_type: "authorization_code", code: "certifier-fake", code_verifier: verifier(), redirect_uri: hostedRedirect }, ["invalid_grant"], "warn"],
    ] as [string, Record<string, string>, string[], "fail" | "warn"][]) {
      const r = await timed("Token endpoint", form(tokenUrl.href, client, body));
      const error = asFields(parse(r.text))?.error;
      if (refused(r) && allowed.includes(show(error))) continue;
      // Without a client it trusts, a server may object to the client first.
      if (!known && refused(r) && ["invalid_client", "unauthorized_client", "invalid_request"].includes(show(error))) {
        stranger = show(error);
        continue;
      }
      const text = `${what} got ${said(r)} ${typeof error === "string" ? `"${clip(error, 30)}"` : "with no error code"}, expected 400 "${allowed[0]}"`;
      found[refused(r) && r.status !== 415 ? level : "fail"].push(text);
    }
    if (stranger && !found.fail.length) set("oauth.token_errors", "blocked", `The endpoint answered "${stranger}", so a client it accepts is needed to test the rest`);
    else judge("oauth.token_errors", found, "Standard error codes");
  }

  const slowest = timings.reduce<(typeof timings)[number] | null>((a, b) => (a && a.reply.ms >= b.reply.ms ? a : b), null);
  if (auth === "none") log("No sign-in found, so OAuth checks do not apply");
  else if (!slowest) block(["oauth.latency"], "Nothing was timed");
  else if (slowest.reply.status === 0) judge("oauth.latency", { fail: [`${slowest.what}: ${said(slowest.reply)}`] }, "");
  else judge("oauth.latency", { warn: slowest.reply.ms > latencyMs ? [`${slowest.what} took ${slowest.reply.ms} ms. Claude gives up at 10 seconds.`] : [] }, `Slowest was ${slowest.what.toLowerCase()}, ${slowest.reply.ms} ms`);

  // ===== 2. Public pages =====
  log("Checking public pages");
  await checkPages();

  // ===== 3. Sign in =====
  let token: string | null = auth === "none" ? null : ownToken;
  if (token && (await start(token)).reply.status === 401) throw new Error("The server refused the access token you gave (HTTP 401). It may have expired.");
  let signedIn: { client: Client; code: string; verifier: string; redirect: string; refresh: string | null } | null = null;
  const loginChecks: CheckId[] = ["oauth.pkce_verified", "oauth.token_response", "oauth.refresh", "oauth.code_replay", "oauth.revocation"];
  const loginClient = options.clientId ? hosted : native;
  if (auth === "none") token = null;
  else if (token) block(loginChecks, "A ready-made token was used. Run with --login to test sign-in.");
  else if (!options.login) block(loginChecks, "Not signed in. Run with --login.");
  else if (!loginClient && options.noRegister) block(loginChecks, "Signing in needs a client. Drop --no-register, or pass --client-id.");
  else if (!loginClient || !authorizeUrl || !tokenUrl || signInRefused) block(loginChecks, "Sign-in could not start. See the OAuth results above.");
  else {
    log("Two approvals are needed in the browser. Use a test account.");
    const client = loginClient;
    const exchange = (got: { code: string; redirect: string }, v: string) => form(tokenUrl.href, client, { grant_type: "authorization_code", code: got.code, redirect_uri: got.redirect, code_verifier: v, resource: endpoint });
    try {
      // First approval: spend the code on a wrong verifier.
      const wrong = await exchange(await approve(client), verifier());
      const leaked = keep(asFields(parse(wrong.text)));
      judge("oauth.pkce_verified", { fail: refused(wrong) && !leaked ? [] : [`a wrong verifier got ${leaked ? "a token" : said(wrong)}`] }, "Refused");

      const second = await approve(client);
      const r = await exchange(second, second.verifier);
      const got = asFields(parse(r.text));
      token = keep(got);
      const refresh = typeof got?.refresh_token === "string" ? got.refresh_token : null;
      const problems = { fail: [] as string[], warn: [] as string[] };
      if (!token) problems.fail.push(`${said(r)}${typeof got?.error === "string" ? ` "${clip(got.error, 40)}"` : ""}, no access token`);
      else {
        if (show(got?.token_type).toLowerCase() !== "bearer") problems.fail.push("token_type is not Bearer");
        if (typeof got?.expires_in !== "number") problems.warn.push("no expires_in, so Claude cannot refresh ahead of time");
        if (!refresh) problems.warn.push("no refresh token, so people have to sign in again when the token expires");
        if (!/no-store/i.test(r.headers.get("cache-control") ?? "")) problems.warn.push("Cache-Control is not no-store");
        signedIn = { client, ...second, refresh };
      }
      judge("oauth.token_response", problems, "Bearer token with expiry and refresh token");
    } catch (e) {
      block(loginChecks, `Sign-in did not finish: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // ===== 4. The MCP server and its tools =====
  let tools: Tool[] = [];
  const mcpChecks = [...every("mcp."), ...every("tools."), ...every("policy."), ...every("calls.")];
  if (token || openToAll) {
    log("Checking the MCP server and its tools");
    try {
      tools = await checkServer(token);
    } catch (e) {
      block(mcpChecks, `The server sent something this tool could not read: ${e instanceof Error ? e.message : String(e)}`);
    }
    block(mcpChecks, "The server did not get this far. Fix the failures above first.");
  } else block(mcpChecks, reached.status === 401 ? "Not signed in. Run with --login, or set MCP_CERTIFIER_TOKEN." : "The server did not answer as an MCP server");

  // ===== 5. Ending the connection, last because it kills the token =====
  if (signedIn && token && tokenUrl) {
    const { client, refresh, code, redirect, verifier: used } = signedIn;
    const renew = (value: string) => form(tokenUrl.href, client, { grant_type: "refresh_token", refresh_token: value, resource: endpoint });
    let live = token;
    if (!refresh) {
      set("oauth.refresh", "na", "No refresh token was issued");
      await checkRevocation(client, live);
    } else {
      const renewed = await renew(refresh);
      const next = asFields(parse(renewed.text));
      const problems = { fail: [] as string[], warn: [] as string[] };
      const fresh = keep(next);
      if (!fresh) problems.fail.push(`refreshing returned no access token (${said(renewed)})`);
      else {
        live = fresh;
        const works = (await rpc("tools/list", {}, live)).reply;
        if (works.status === 401 || works.status === 403) problems.fail.push(`the refreshed token got ${said(works)}`);
      }
      const rotated = typeof next?.refresh_token === "string" && next.refresh_token !== refresh;
      if (fresh && !rotated && !client.secret) problems.fail.push("the refresh token did not change, and public clients need rotation");
      // Revoke before replaying, since a replay may end the whole connection.
      await checkRevocation(client, live);
      if (rotated && keep(asFields(parse((await renew(refresh)).text)))) problems.warn.push("the old refresh token still works, which is only fine as a short grace period");
      judge("oauth.refresh", problems, rotated ? "New token issued, old one refused" : "New token issued");
    }
    const again = await form(tokenUrl.href, client, { grant_type: "authorization_code", code, redirect_uri: redirect, code_verifier: used, resource: endpoint });
    const minted = keep(asFields(parse(again.text)));
    judge("oauth.code_replay", { fail: refused(again) && !minted ? [] : [`a used code got ${minted ? "another token" : said(again)}`] }, "Refused");
  }

  // Leave no working token behind, whichever step it came from.
  const revokeUrl = safeUrl(server?.revocation_endpoint);
  if (loginClient && revokeUrl) for (const [value, kind] of [...issued].reverse()) await form(revokeUrl.href, loginClient, { token: value, token_type_hint: kind });
  return finish(auth, tools.map((t) => t.name));

  // ---------- parts of the run ----------

  function finish(auth: Report["auth"], names: string[]): Report {
    block(Object.keys(CHECKS) as CheckId[], "This check was not reached");
    const ordered = (Object.keys(CHECKS) as CheckId[]).map((id) => results.get(id)!);
    const verdict = ordered.some((r) => r.status === "fail") ? "not_ready" : ordered.some((r) => r.status === "blocked") ? "incomplete" : "ready";
    return { version: VERSION, endpoint, auth, protocol, local, verdict, results: ordered, tools: names.map(clean) };
  }

  // Remembers every token in an answer so it is never printed. Returns the access token.
  function keep(body: Fields | null): string | null {
    for (const key of ["access_token", "refresh_token", "id_token"] as const) {
      const value = body?.[key];
      if (typeof value !== "string" || !value) continue;
      secrets.add(value);
      if (key !== "id_token") issued.set(value, key);
    }
    return typeof body?.access_token === "string" && body.access_token ? body.access_token : null;
  }

  async function checkRevocation(client: Client, live: string) {
    const url = safeUrl(server?.revocation_endpoint);
    if (!url) return set("oauth.revocation", "warn", "No revocation endpoint, so a token stays alive until it expires");
    const r = await form(url.href, client, { token: live, token_type_hint: "access_token" });
    const after = (await rpc("tools/list", {}, live)).reply;
    const works = after.status === 200 && auth !== "lazy";
    judge("oauth.revocation", { warn: [...(r.status === 200 ? [] : [`revoking got ${said(r)}, expected 200`]), ...(works ? ["the revoked token still works"] : [])] }, `Accepted, then ${said(after)}`);
  }

  async function freePort(): Promise<number> {
    const probe = createServer();
    await new Promise<void>((resolve, reject) => probe.once("error", reject).listen(0, "127.0.0.1", resolve));
    const { port } = probe.address() as AddressInfo;
    await new Promise((resolve) => probe.close(resolve));
    return port;
  }

  // Waits on this machine for the browser to come back with a code.
  async function approve(client: Client) {
    const v = verifier();
    const state = randomUUID();
    let settle!: (value: URL) => void;
    const returned = new Promise<URL>((resolve) => (settle = resolve));
    const listener = createServer((req, res) => {
      const url = URL.canParse(req.url ?? "/", "http://localhost") ? new URL(req.url ?? "/", "http://localhost") : null;
      // Anything on this machine can call this port. Only the answer to this request counts.
      if (url?.pathname !== "/callback" || url.searchParams.get("state") !== state) return void res.writeHead(404).end();
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", connection: "close" });
      res.end("Done. You can close this tab and go back to the terminal.", () => settle(url));
    });
    let timer: NodeJS.Timeout | undefined;
    try {
      await new Promise<void>((resolve, reject) => listener.once("error", reject).listen(callbackPort, "127.0.0.1", resolve));
      const redirect = `http://localhost:${callbackPort}/callback`;
      await options.open!(authorizeLink(client, redirect, { state, code_challenge: challengeOf(v), code_challenge_method: "S256" }));
      const back = await Promise.race([returned, new Promise<never>((_, reject) => (timer = setTimeout(() => reject(new Error("no approval within five minutes")), 300_000)))]);
      const iss = back.searchParams.get("iss");
      if (iss && iss.replace(/\/$/, "") !== show(server!.issuer).replace(/\/$/, "")) throw new Error("the answer came from a different issuer");
      const code = back.searchParams.get("code");
      if (!code) throw new Error(`no code came back (${clip(back.searchParams.get("error_description") ?? back.searchParams.get("error") ?? "no reason given", 80)})`);
      secrets.add(code);
      return { code, verifier: v, redirect };
    } finally {
      clearTimeout(timer);
      listener.close();
      listener.closeIdleConnections();
    }
  }

  // Opens a page the way a visitor would, following redirects.
  async function openPage(start: URL): Promise<{ status: "pass" | "warn" | "fail"; note: string; page: Page | null }> {
    let url = start;
    for (let hop = 0; hop < 6; hop++) {
      const r = await http(url.href, { headers: { accept: "text/html, text/markdown;q=0.9, */*;q=0.5" } });
      const at = clip(url.href, 100);
      if (r.status >= 300 && r.status < 400) {
        const location = r.headers.get("location") ?? "";
        const next = URL.canParse(location, url.href) ? safeUrl(new URL(location, url).href) : null;
        if (!next) return { status: "fail", note: `${at} redirects to an address that is not https`, page: null };
        url = next;
        continue;
      }
      if (r.status === 403 || r.status === 429) return { status: "warn", note: `${at} refused this automated request (${said(r)}). Check it in a private window.`, page: null };
      if (r.status !== 200) return { status: "fail", note: `${at}: ${said(r)}`, page: null };
      const type = r.headers.get("content-type") ?? "";
      const html = /html/i.test(type);
      if (!html && !/^text\//i.test(type)) return { status: "pass", note: `${at} (${clip(type || "unknown type", 40)}, not read)`, page: null };
      const page = readPage(r.text, html);
      if (/\/(?:login|log-in|signin|sign-in)\/?$/.test(url.pathname) || (page.hasPassword && page.text.length < 1_500)) return { status: "fail", note: `${at} asks the visitor to sign in`, page: null };
      if (missingPage(page)) return { status: "fail", note: `${at} says the page was not found`, page: null };
      if (page.text.length < 200) return { status: "warn", note: `${at} has almost no text without JavaScript, so its content could not be checked`, page: null };
      return { status: "pass", note: at, page };
    }
    return { status: "fail", note: `${clip(start.href, 100)} redirects too many times`, page: null };
  }

  async function checkPages() {
    // The metadata can say where the pages are. Only trust it about this server, not about a shared sign-in provider.
    const own = server && issuer?.origin === origin ? server : null;
    const find = async (id: "pages.privacy" | "pages.docs", given: string | undefined, hints: unknown[], path: string, flag: string) => {
      const declared = given ? [safeUrl(given)!] : hints.map(safeUrl).filter((u): u is URL => u !== null);
      const places = given ? declared : [...declared, new URL(path, origin)];
      let best: Awaited<ReturnType<typeof openPage>> | null = null;
      for (const place of places) {
        const got = await openPage(place);
        // Keep the most useful result: a page that opened, or else the first address that was tried.
        if (!best || (best.status === "fail" && got.status !== "fail")) best = got;
        if (got.status === "pass") break;
      }
      // Nothing says a page has to be at the guessed address, so a miss there proves nothing.
      if (best!.status === "fail" && !declared.length) set(id, "blocked", `Not found at the usual address (${best!.note}). Pass ${flag} with the one you will submit.`);
      else set(id, best!.status, best!.note);
      return best!.page;
    };
    const privacy = await find("pages.privacy", options.privacyUrl, [resource?.resource_policy_uri, own?.op_policy_uri], "/privacy", "--privacy-url");
    const docs = await find("pages.docs", options.docsUrl, [resource?.resource_documentation, own?.service_documentation], "/docs", "--docs-url");

    const content = (id: CheckId, page: Page | null, gaps: (page: Page) => string[]) => {
      if (!page) return set(id, "blocked", "The page text could not be read, so check it by hand");
      if (!page.english) return set(id, "warn", "The page is not in English, so check it by hand");
      judge(id, { warn: gaps(page) }, "All mentioned");
    };
    content("pages.privacy_content", privacy, privacyGaps);
    content("pages.docs_content", docs, docsGaps);

    const read = [privacy, docs].filter((p): p is Page => p !== null);
    if (options.supportUrl) {
      const got = await openPage(safeUrl(options.supportUrl)!);
      set("pages.support", got.status, got.note);
    } else if (read.some(hasContact)) set("pages.support", "pass", "A contact is on the documentation or privacy page");
    else {
      const got = await openPage(new URL("/support", origin));
      set("pages.support", got.status === "pass" ? "pass" : "warn", got.status === "pass" ? got.note : "Found no contact on the pages above and no /support page. Pass --support-url if there is one.");
    }
    const leftovers = read.flatMap((p) => placeholder(p.text) ?? []).map((t) => `found "${clip(t, 40)}"`);
    if (read.length < 2 && !leftovers.length) set("pages.finished", "blocked", "Not every page could be read, so check by hand");
    else judge("pages.finished", { warn: leftovers }, "None found");
  }

  // Lists, page by page.
  async function readAll(method: string, key: string, bearer: string | null): Promise<{ items: Fields[]; size: number; problem?: string }> {
    const items: Fields[] = [];
    let cursor: string | undefined;
    let size = 0;
    for (let page = 0; page < 50; page++) {
      const { reply, message } = await rpc(method, cursor ? { cursor } : {}, bearer);
      const result = asFields(message?.result);
      if (!result || !Array.isArray(result[key])) return { items, size, problem: `${method}: ${said(reply)}, no ${key}` };
      size += reply.text.length;
      items.push(...result[key].map((i) => asFields(i) ?? {}));
      if (typeof result.nextCursor !== "string" || !result.nextCursor) return { items, size };
      if (result.nextCursor === cursor) break;
      cursor = result.nextCursor;
    }
    return { items, size, problem: `${method} never reaches its last page` };
  }

  function toolsIn(items: Fields[]): Tool[] {
    const found = items.filter((t) => typeof t.name === "string" && t.name) as unknown as Tool[];
    // A server can send anything here, so make the types true before the rules rely on them.
    for (const tool of found) {
      for (const key of ["title", "description"] as const) if (typeof tool[key] !== "string") delete tool[key];
      if (!asFields(tool.annotations)) delete tool.annotations;
    }
    return found;
  }

  // Read-only only counts when nothing the server says about this name disagrees.
  function marksRead(tool: Tool, all: Tool[]) {
    return all.filter((t) => t.name === tool.name).every((t) => t.annotations?.readOnlyHint === true && t.annotations.destructiveHint !== true);
  }
  // Safe to call without being asked to.
  function mayCall(tool: Tool, all: Tool[]) {
    return marksRead(tool, all) && !soundsLikeWrite(tool);
  }

  async function call(tool: Tool, args: Fields, bearer: string | null): Promise<Call> {
    const headers: Record<string, string> = {};
    if (era === "modern")
      for (const [name, field] of Object.entries(asFields(asFields(tool.inputSchema)?.properties) ?? {})) {
        const header = asFields(field)?.["x-mcp-header"];
        if (typeof header === "string" && /^[\w-]+$/.test(header) && ["string", "number", "boolean"].includes(typeof args[name])) headers[`mcp-param-${header.toLowerCase()}`] = headerSafe(String(args[name]));
      }
    const { reply, message } = await rpc("tools/call", { name: tool.name, arguments: args }, bearer, headers);
    const result = asFields(message?.result);
    const error = asFields(message?.error);
    const parts = Array.isArray(result?.content) ? result.content.map((c) => asFields(c)).filter((c) => c?.type === "text").map((c) => show(c!.text)) : [];
    const text = error ? show(error.message ?? "") : parts.join("\n") || (result?.structuredContent === undefined ? "" : JSON.stringify(result.structuredContent));
    return { tool: tool.name, reply, text, data: result?.structuredContent ?? parse(parts[0] ?? ""), isError: result?.isError === true, code: typeof error?.code === "number" ? error.code : null, broken: !result && !error, asks: result?.resultType === "input_required" };
  }

  async function checkServer(bearer: string | null): Promise<Tool[]> {
    const { reply, message, info } = await start(bearer);
    if (!info) {
      const why = asFields(message?.error)?.message;
      set("mcp.start", "fail", `${said(reply)}${why ? `: ${clip(show(why))}` : ", no result for initialize or server/discover"}`);
      return [];
    }
    const modern = era === "modern";
    const capabilities = asFields(info.capabilities) ?? {};
    const about = asFields(modern ? asFields(info._meta)?.["io.modelcontextprotocol/serverInfo"] : info.serverInfo);
    judge(
      "mcp.start",
      { fail: [...(modern || typeof info.protocolVersion === "string" ? [] : ["no protocolVersion"]), ...(asFields(capabilities.tools) ? [] : ["the tools capability is not offered"])], warn: about?.name && about.version ? [] : ["serverInfo has no name or version"] },
      `${clip(show(about?.name), 40)} ${clip(show(about?.version), 20)}, protocol ${protocol}`,
    );
    if (modern) {
      const future = asFields((await rpc("tools/list", {}, bearer, { "mcp-protocol-version": "2099-01-01" })).message?.error);
      judge("mcp.version", { fail: future ? [] : ["accepted the made-up version 2099-01-01"], warn: future && future.code !== -32022 ? [`refused 2099-01-01 with code ${show(future.code)}, expected -32022`] : [] }, "Refused with -32022");
      set("mcp.notification", "na", "Clients send no notifications in this protocol version");
    } else {
      // Sent like a new client would, without the session that is already open.
      const kept = { session, protocol };
      session = protocol = null;
      const future = await rpc("initialize", { protocolVersion: "2099-01-01", capabilities: {}, clientInfo: CLIENT_INFO }, bearer);
      ({ session, protocol } = kept);
      const offered = asFields(future.message?.result)?.protocolVersion;
      judge("mcp.version", typeof offered === "string" ? { fail: offered === "2099-01-01" ? ["agreed to the made-up version 2099-01-01"] : [] } : { warn: [`answered 2099-01-01 with ${said(future.reply)} and no version to use instead`] }, `Offers ${clip(show(offered), 20)} instead`);
      const note = await post(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }), bearer);
      const ok = note.status >= 200 && note.status < 300;
      judge("mcp.notification", { fail: ok ? [] : [`${said(note)}, expected 202`], warn: ok && (note.status !== 202 || note.text.trim()) ? [`${said(note)}${note.text.trim() ? " with a body" : ""}, expected an empty 202`] : [] }, "202");
    }

    const instructions = typeof info.instructions === "string" ? info.instructions : "";
    judge("policy.instructions", merge(injection(instructions), hiddenText(instructions)), instructions ? "Nothing suspicious found" : "None sent");

    const listed = await readAll("tools/list", "tools", bearer);
    const found = toolsIn(listed.items);
    judge("mcp.tools_list", { fail: [...(listed.problem ? [listed.problem] : []), ...(found.length || listed.problem ? [] : ["no tools"]), ...(found.length < listed.items.length ? ["a tool has no name"] : [])] }, `${found.length} ${found.length === 1 ? "tool" : "tools"}`);
    judge("mcp.list_size", { warn: listed.size > LARGE_LIST ? [`${listed.size} characters, which is a lot of context for every conversation`] : [] }, `${listed.size} characters`);

    const extras: Findings[] = [];
    for (const [capability, method] of [["prompts", "prompts/list"], ["resources", "resources/list"]] as const) {
      if (!asFields(capabilities[capability])) continue;
      const got = await readAll(method, capability, bearer);
      if (got.problem) extras.push({ fail: [got.problem], warn: [] });
      for (const item of got.items) {
        const text = [item.name, item.title, item.description].filter((x) => typeof x === "string").join("\n");
        const bad = merge(injection(text), hiddenText(text));
        const named = (m: string) => `${capability} "${clip(show(item.name), 30)}" ${m}`;
        extras.push({ fail: bad.fail.map(named), warn: bad.warn.map(named) });
      }
    }
    judge("mcp.prompts_resources", merge(...extras), "Nothing wrong found");

    // Protocol errors.
    const badBody = async (id: "mcp.error_parse" | "mcp.error_request", body: string, codes: number[]) => {
      const r = await post(body, bearer);
      const code = asFields(rpcOf(r.text)?.error)?.code;
      const crashed = r.status === 0 || r.status >= 500;
      const right = refused(r) && codes.includes(Number(code));
      const text = `${said(r)} with ${code === undefined ? "no JSON-RPC error" : `code ${show(code)}`}, expected 400 with ${codes[0]}`;
      judge(id, { fail: crashed || (r.status < 400 && code === undefined) ? [text] : [], warn: right ? [] : [text] }, show(code));
    };
    await badBody("mcp.error_parse", '{"jsonrpc":"2.0","id":1,', [-32700]);
    await badBody("mcp.error_request", '{"hello":"world"}', [-32600, -32700, ...(modern ? [-32020, -32602] : [])]);
    const method = await rpc("certifier/unknown", {}, bearer);
    const methodCode = asFields(method.message?.error)?.code;
    judge("mcp.error_method", { fail: method.message?.result !== undefined || method.reply.status === 0 || method.reply.status >= 500 ? [`an unknown method got ${said(method.reply)}${method.message?.result !== undefined ? " and a result" : ""}`] : [], warn: methodCode === -32601 ? [] : [`${said(method.reply)} with code ${show(methodCode ?? "none")}, expected -32601`] }, "-32601");
    const unknown = await call({ name: "certifier_unknown_tool" }, {}, bearer);
    const accepted = !unknown.isError && unknown.code === null;
    if (unknown.reply.status === 401 && !bearer) set("mcp.error_tool", "blocked", "The server asks for sign-in before it looks at the tool name");
    else judge("mcp.error_tool", { fail: accepted || unknown.reply.status >= 500 ? [`an unknown tool got ${said(unknown.reply)}${accepted && !unknown.broken ? " and a normal result" : ""}`] : [], warn: isGeneric(unknown.text) ? [`the message does not help: "${clip(unknown.text, 50)}"`] : [] }, "Clear error");

    const samples: number[] = [];
    for (let i = 0; i < 3; i++) samples.push((await rpc("tools/list", {}, bearer)).reply.ms);
    const median = samples.sort((a, b) => a - b)[1]!;
    judge("mcp.latency", { warn: median > latencyMs ? [`median ${median} ms over 3 calls, budget ${latencyMs} ms`] : [] }, `Median ${median} ms over 3 calls`);

    if (!found.length) return found;
    checkTools(found);
    if (options.noCalls) block(every("calls."), "Skipped because of --no-calls");
    else await checkCalls(found);
    return found;

    function checkTools(all: Tool[]) {
      judge("tools.names", nameProblems(all), "All fine");
      judge("tools.titles", titleProblems(all), "All fine");
      judge("tools.descriptions", descriptionProblems(all), "All fine");
      judge("tools.annotations", annotationProblems(all), "All set");
      judge("tools.hint_truth", hintProblems(all), "Nothing contradicts them");
      judge("tools.schemas", schemaProblems(all), "All valid");
      judge("tools.read_write_split", catchAllProblems(all), "None found");
      judge("tools.api_reference", { warn: apiReferenceProblems(all) }, "Nothing to name");
      const read = all.flatMap((t) => prose(t).map((p) => ({ ...p, name: t.name })));
      const each = (rule: (text: string) => Findings) =>
        merge(...read.map((p) => { const f = rule(p.text); const named = (m: string) => `${p.name} ${p.where} ${m}`; return { fail: f.fail.map(named), warn: f.warn.map(named) }; }));
      judge("policy.injection", each((text) => merge(injection(text), { fail: [], warn: orders(text) })), "None found");
      judge("policy.hidden_text", each(hiddenText), "None found");
      judge("policy.conversation_input", { warn: all.flatMap(conversationInputs) }, "None found");
      judge("policy.unsupported_use", { warn: all.flatMap(unsupportedUse).map((m) => `${m}. The directory does not accept money transfer or AI media generation`) }, "None found");
    }

    async function checkCalls(all: Tool[]) {
      const calls: Call[] = [];
      const latest = new Map<string, Json | undefined>();
      const worked = (c: Call) => !c.isError && c.code === null && !c.broken && c.reply.status < 400;
      const crashed = (c: Call) => c.reply.status >= 500 || c.reply.status === 0 || c.code === -32603;
      const why = (c: Call) => `${c.tool}: ${c.broken || !c.text ? said(c.reply) : clip(c.text, 100)}`;
      // The person running this needs to sign in, or approve more, before the tool can be judged.
      const locked = (c: Call) => (c.reply.status === 401 && !bearer) || (c.reply.status === 403 && /insufficient_scope/i.test(c.reply.headers.get("www-authenticate") ?? ""));
      const run = async (tool: Tool, args: Fields, earlier?: Call) => {
        const c = earlier ?? (await call(tool, args, bearer));
        calls.push(c);
        if (worked(c)) latest.set(tool.name, c.data);
        return c;
      };
      const isRead = (tool: Tool) => marksRead(tool, all);
      const problems = { reads: [] as string[], writes: [] as string[] };
      const untested = { reads: [] as string[], writes: [] as string[] };
      const kind = (tool: Tool) => (isRead(tool) ? "reads" : "writes");
      const cases = options.cases ?? [];
      const covered = new Set(cases.map((c) => c.tool));
      const notes = new Set<string>();
      // A server that stops answering would otherwise hold the run up for a minute per tool.
      let silent = 0;
      const gaveUp = () => silent >= 3;

      // Read-only tools whose schema says which inputs are valid can be called as they are.
      for (const tool of all.filter((t) => isRead(t) && !covered.has(t.name))) {
        const args = mayCall(tool, all) ? sampleArgs(tool) : null;
        if (!args || gaveUp()) {
          untested.reads.push(tool.name);
          continue;
        }
        const c = await run(tool, args, bearer ? undefined : signedOut.get(tool.name));
        silent = c.reply.status === 0 ? silent + 1 : 0;
        // A clear refusal may only mean the tool needs a better example than the schema gives.
        if (locked(c) || c.asks) untested.reads.push(tool.name);
        else if (worked(c)) judgeResult(tool, c);
        else if (crashed(c) || c.broken || isGeneric(c.text)) problems.reads.push(why(c));
        else {
          untested.reads.push(tool.name);
          if (notes.size < 3) notes.add(`It said ${why(c)}`);
        }
      }
      // Values such as {{create_task.data.id}} come from earlier results.
      const fillIn = (value: unknown, missing: string[]): Json => {
        if (typeof value === "string") {
          const lookup = (path: string): Json | undefined => {
            const [name = "", ...keys] = path.split(".");
            const got = keys.reduce<Json | undefined>((v, k) => (Array.isArray(v) ? v[Number(k)] : asFields(v)?.[k]), latest.get(name));
            if (got === undefined) missing.push(path);
            return got;
          };
          const whole = value.match(/^\{\{([^{}]+)\}\}$/);
          return whole ? (lookup(whole[1]!.trim()) ?? null) : value.replace(/\{\{([^{}]+)\}\}/g, (_, path: string) => show(lookup(path.trim()) ?? ""));
        }
        if (Array.isArray(value)) return value.map((v) => fillIn(v, missing));
        return value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, fillIn(v, missing)])) : ((value ?? null) as Json);
      };
      for (const { tool: name, args = {} } of cases) {
        const tool = all.find((t) => t.name === name);
        if (!tool) {
          problems.reads.push(`${clip(name, 40)} is in the cases file but the server does not offer it`);
          continue;
        }
        if (gaveUp() || (!isRead(tool) && !options.allowWrites)) {
          untested.writes.push(name);
          continue;
        }
        const missing: string[] = [];
        const filled = fillIn(args, missing) as Fields;
        if (missing.length) {
          untested[kind(tool)].push(name);
          notes.add(`${name} needs ${missing.map((m) => clip(m, 60)).join(", ")}, which no earlier call returned`);
          continue;
        }
        const c = await run(tool, filled);
        silent = c.reply.status === 0 ? silent + 1 : 0;
        if (c.asks || locked(c)) untested[kind(tool)].push(name);
        else if (worked(c)) judgeResult(tool, c);
        else problems[kind(tool)].push(why(c));
      }
      if (gaveUp()) notes.add("Three calls in a row got no answer, so the rest were skipped");
      function judgeResult(tool: Tool, c: Call) {
        if (looksFailed(c.text)) problems[kind(tool)].push(`${why(c)}, sent as a normal result`);
      }
      untested.writes.push(...all.filter((t) => !isRead(t) && !covered.has(t.name)).map((t) => t.name));
      for (const [id, key, hint] of [["calls.reads", "reads", "Give example inputs with --cases"], ["calls.writes", "writes", "Give example inputs with --cases and add --allow-writes"]] as const) {
        const left = [...new Set(untested[key])];
        const total = all.filter((t) => kind(t) === key).length;
        if (problems[key].length) judge(id, { fail: problems[key] }, "");
        else if (!total) set(id, "na", key === "reads" ? "No tool is marked read-only" : "Every tool is marked read-only");
        else if (left.length) set(id, "blocked", `${left.length} of ${total} not proven: ${left.slice(0, 8).join(", ")}${left.length > 8 ? ", ..." : ""}. ${[...notes, hint].join(". ")}.`);
        else set(id, "pass", `${total} of ${total} returned a result`);
      }

      // Wrong inputs, aimed at a read-only tool that requires something.
      const strict = all.find((t) => mayCall(t, all) && required(t).length > 0);
      if (!strict) fill("na", ["calls.input_errors"], "No read-only tool has a required input to test with");
      else {
        const field = required(strict)[0]!;
        const c = await run(strict, {});
        if (locked(c)) set("calls.input_errors", "blocked", `${strict.name} needs sign-in or more access`);
        else
          judge(
            "calls.input_errors",
            {
              fail: worked(c) ? [`${strict.name} accepted a call without its required "${field}"`] : crashed(c) ? [`${strict.name} without "${field}" got ${c.code ?? said(c.reply)}`] : isGeneric(c.text) ? [`${strict.name} refused a missing "${field}" with no explanation`] : [],
              warn: required(strict).some((f) => c.text.includes(f)) ? [] : [`${strict.name} does not say which input is missing: "${clip(c.text, 60)}"`],
            },
            `${strict.name} names the input that is missing`,
          );
      }
      // Odd but harmless text, in a tool that takes text and already has working inputs.
      let odd: { tool: Tool; field: string; base: Fields } | null = null;
      for (const tool of all.filter((t) => mayCall(t, all))) {
        const fields = asFields(asFields(tool.inputSchema)?.properties) ?? {};
        const field = required(tool).find((f) => { const s = asFields(fields[f]); return s?.type === "string" && !s.enum && s.const === undefined; });
        const base = (cases.find((c) => c.tool === tool.name)?.args as Fields | undefined) ?? (required(tool).length === 1 ? {} : sampleArgs(tool));
        if (field && base && !JSON.stringify(base).includes("{{")) {
          odd = { tool, field, base };
          break;
        }
      }
      if (!odd) set("calls.odd_inputs", "na", "No read-only tool takes plain text to test with");
      else {
        const found = { fail: [] as string[], warn: [] as string[] };
        let shut = false;
        for (const [what, text] of [["quotes", `it's a "test"`], ["brackets", "((((a+)+$ [{"], ["percent signs", "%00%0d%0a%"], ["emoji and right-to-left text", "\u{1F600} \u05E9\u05DC\u05D5\u05DD"], ["markup", "<b>hello</b> & bye"], ["10,000 characters", "a".repeat(10_000)]] as const) {
          const c = await call(odd.tool, { ...odd.base, [odd.field]: text }, bearer);
          shut ||= locked(c);
          if (c.reply.status >= 500 || c.reply.status === 0) found.fail.push(`${what} in ${odd.tool.name}.${odd.field} got ${said(c.reply)}`);
          else if (c.code === -32603 || (!worked(c) && internals(c.text))) found.warn.push(`${what} in ${odd.tool.name}.${odd.field} got ${c.code === -32603 ? "an internal error" : `an error that shows ${internals(c.text)}`}`);
        }
        if (shut) set("calls.odd_inputs", "blocked", `${odd.tool.name} needs sign-in or more access`);
        else judge("calls.odd_inputs", found, `6 odd inputs handled by ${odd.tool.name}`);
      }

      // Everything any tool said during this run.
      if (!calls.length) return block(["calls.clean_responses", "calls.no_leaks", "calls.response_size"], "No tool was called. Give example inputs with --cases.");
      const good = `${calls.length} ${calls.length === 1 ? "response" : "responses"} read`;
      judge("calls.clean_responses", { warn: calls.flatMap((c) => [...injection(c.text).fail, ...hiddenText(c.text).fail].map((m) => `${c.tool} ${m}`)) }, good);
      judge("calls.no_leaks", { warn: calls.flatMap((c) => [...secretKeys(c.data).map((k) => `${c.tool} returns ${clip(k, 60)}`), ...(!worked(c) && internals(c.text) ? [`${c.tool} has an error that shows ${internals(c.text)}`] : [])]) }, good);
      const size = (limit: number, below = Infinity) => calls.filter((c) => c.text.length > limit && c.text.length <= below).map((c) => `${c.tool} returned ${c.text.length} characters`);
      judge("calls.response_size", { fail: size(MAX_RESULT).map((m) => `${m}, Claude's limit is about 150,000`), warn: size(LARGE_RESULT, MAX_RESULT).map((m) => `${m}, close to Claude Code's default limit of 25,000 tokens`) }, `Largest was ${Math.max(...calls.map((c) => c.text.length))} characters`);
    }
  }
}

// ---------- report ----------

const LABEL: Record<Status, string> = { pass: "PASS   ", fail: "FAIL   ", warn: "WARN   ", blocked: "BLOCKED", na: "N/A    " };
const SIGN_IN: Record<Report["auth"], string> = { oauth: "OAuth", lazy: "OAuth, with some tools open to everyone", none: "none, the server answers everyone", unknown: "unknown, the server did not answer" };
export function format(report: Report): string {
  const lines = [`Claude Connectors Directory check: ${report.endpoint}`, `Sign-in: ${SIGN_IN[report.auth]}`];
  let area = "";
  // Many checks can wait on one thing. Say it once per area.
  const waiting = new Map<string, number>();
  const settle = () => {
    for (const [why, n] of waiting) lines.push(`  ${why.slice(0, 7)} ${n} ${n === 1 ? "check" : "checks"}: ${why.slice(7)}`);
    waiting.clear();
  };
  for (const { id, title, status, detail, source } of report.results) {
    if (CHECKS[id][0] !== area) {
      settle();
      lines.push("", (area = CHECKS[id][0]));
    }
    if (status === "blocked" || status === "na") {
      const key = LABEL[status] + detail;
      waiting.set(key, (waiting.get(key) ?? 0) + 1);
      continue;
    }
    lines.push(`  ${LABEL[status]} ${title}${status === "pass" ? "" : `  [${id}]`}`);
    // The dash also keeps server text from starting a line, where CI systems look for commands.
    if (status !== "pass") lines.push(`          - ${detail}`, `          - ${source}`);
  }
  settle();
  const count = (s: Status) => report.results.filter((r) => r.status === s).length;
  lines.push("", `${count("pass")} passed, ${count("fail")} failed, ${count("warn")} ${count("warn") === 1 ? "warning" : "warnings"}, ${count("blocked")} blocked, ${count("na")} not applicable`);
  lines.push(
    report.verdict === "not_ready"
      ? "NOT READY. Fix every FAIL, then run again."
      : report.verdict === "incomplete"
        ? "INCOMPLETE. Nothing failed, but the blocked checks have not been proven."
        : report.local
          ? "PASSED LOCALLY. Run again against the public URL before you submit."
          : "READY. Every automated check that applies has run and none failed. Anthropic makes the final call.",
  );
  return lines.join("\n");
}
