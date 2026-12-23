// A small invented connector, a reading list called Shelf, that meets every
// requirement. Tests break one thing at a time by changing a Site.
import { createHash, randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { Fields, Json, Tool } from "../dist/rules.js";

const READ = { readOnlyHint: true, destructiveHint: false };
const ADD = { readOnlyHint: false, destructiveHint: false };
const CHANGE = { readOnlyHint: false, destructiveHint: true };
const tool = (name: string, title: string, annotations: Record<string, boolean>, description: string, properties: Fields = {}, required: string[] = []): Tool => ({ name, title, description, annotations, inputSchema: { type: "object", properties, required } });
const TOOLS: Tool[] = [
  tool("list_books", "List books", READ, "Returns the books on the user's reading list."),
  tool("search_books", "Search books", READ, "Finds books on the user's reading list by words in the title.", { query: { type: "string", examples: ["sea"] } }, ["query"]),
  tool("get_book", "Get one book", READ, "Returns one book with its notes. Use when the user asks about a specific book.", { id: { type: "string" } }, ["id"]),
  tool("add_book", "Add a book", ADD, "Adds one book to the user's reading list.", { title: { type: "string", maxLength: 200 } }, ["title"]),
  tool("delete_book", "Delete a book", CHANGE, "Deletes one book from the user's reading list.", { id: { type: "string" } }, ["id"]),
];
export const CASES = [
  { tool: "add_book", args: { title: "The Old Man and the Sea" } },
  { tool: "get_book", args: { id: "{{add_book.book.id}}" } },
  { tool: "delete_book", args: { id: "{{add_book.book.id}}" } },
];

const html = (title: string, body: string) => `<!doctype html><html lang="en"><head><title>${title}</title></head><body><h1>${title}</h1>${body}<script>const x = "lorem ipsum";</script></body></html>`;
const PAGES: Record<string, string> = {
  "/privacy": html("Shelf privacy policy", `<h2>What we collect</h2><p>We store the books and notes you save, and the email address you sign in with.</p>
    <h2>How we use it</h2><p>We use it to show you your list. Claude receives what it reads from Shelf.</p>
    <h2>Sharing</h2><p>Our hosting and email service providers process it for us. We do not sell it.</p>
    <h2>Retention</h2><p>We keep it until you delete your account. Write to privacy@shelf.example with questions.</p>`),
  "/docs": html("Connect Shelf to Claude", `<h2>Set up</h2><p>Add a custom connector with this server's address, then sign in and approve.</p>
    <h2>Try asking</h2><ul><li>\u201CWhat is next on my reading list?\u201D</li><li>&ldquo;Add The Left Hand of Darkness.&rdquo;</li><li><code>Which of my books are about the sea?</code></li></ul>
    <h2>Troubleshooting</h2><p>If Claude says Shelf is not connected, remove the connector and add it again. Still stuck? Write to help@shelf.example.</p>`),
};

// 5,000 levels of nested properties. A schema value of "@deep" becomes this on the wire.
const DEEP = '{"properties":{"deep":'.repeat(5_000) + "{}" + "}}".repeat(5_000);

export class Site {
  auth: "oauth" | "lazy" | "none" = "oauth";
  era: "legacy" | "modern" = "legacy";
  path = "/mcp";
  tools = structuredClone(TOOLS);
  pages = { ...PAGES };
  instructions = "Shelf holds the user's reading list.";
  capabilities: Fields = { tools: {} };
  prompts: Fields[] = [];
  // Streams answers as events, after a progress notification.
  stream = false;
  // Behaviours to break, by name. See `is(...)` below.
  broken = new Set<string>();
  onRequest?: (req: IncomingMessage, body: string) => void;
  resource: (doc: Fields) => void = () => {};
  server: (doc: Fields) => void = () => {};
  // Changes a tool's answer on its way out.
  answer: (tool: string, data: Fields) => Fields = (_tool, data) => data;
  listDelayMs = 0;
  tokenDelayMs = 0;
  // A client registered by hand, for servers with no other way in.
  client: { id: string; secret: string; redirects: string[] } | null = null;
  tool(name: string): Tool {
    return this.tools.find((t) => t.name === name)!;
  }
  inputs(name: string): Record<string, Fields> {
    return (this.tool(name).inputSchema as { properties: Record<string, Fields> }).properties;
  }
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const secret = () => randomBytes(24).toString("base64url");

export interface Mock {
  origin: string;
  url: string;
  // Stands in for the person pressing Approve.
  approve(link: string): Promise<void>;
  // Every token and code handed out, to prove none is printed.
  secrets: Set<string>;
  // Every tool that was really called.
  called: string[];
  // Tokens that still work.
  alive(): number;
  registrations(): number;
  close(): Promise<void>;
}

export async function startMock(site: Site): Promise<Mock> {
  const is = (behaviour: string) => site.broken.has(behaviour);
  const secrets = new Set<string>();
  const called: string[] = [];
  const clients = new Map<string, string[]>();
  const codes = new Map<string, { client: string; redirect: string; challenge: string; used: boolean }>();
  const access = new Set<string>();
  const refresh = new Set<string>();
  const books: Fields[] = [{ id: "b1", title: "Moby Dick" }];
  let origin = "";
  if (site.client) clients.set(site.client.id, site.client.redirects);

  const json = (res: ServerResponse, status: number, body: Json, headers: Record<string, string> = {}) => void res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers }).end(JSON.stringify(body));
  const redirectTo = (res: ServerResponse, to: string) => void res.writeHead(302, { location: to }).end();
  const isLoopback = (uri: string) => /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?\//.test(uri);
  const noPort = (uri: string) => uri.replace(/^(http:\/\/[^/:]+):\d+/, "$1");
  const allows = (list: string[], uri: string) => list.includes(uri) || (!is("fixed_port") && isLoopback(uri) && list.map(noPort).includes(noPort(uri)));
  const issue = () => { const s = secret(); secrets.add(s); return s; };

  function authorize(res: ServerResponse, q: URLSearchParams, approved: boolean) {
    const redirect = q.get("redirect_uri") ?? "";
    const id = q.get("client_id") ?? "";
    const list = clients.get(id) ?? (is("documents") && !is("documents_refused") && id.startsWith("https://claude.ai/") ? ["http://localhost/callback", "http://127.0.0.1/callback"] : undefined);
    if (!list || (!allows(list, redirect) && !is("open_redirect"))) return is("soft_refusal") ? void res.writeHead(200, { "content-type": "text/html" }).end("Something is wrong") : json(res, 400, { error: "invalid_request" });
    const back = (params: Record<string, string>) => {
      const url = new URL(redirect);
      for (const [k, v] of Object.entries({ ...params, state: q.get("state") ?? "", iss: origin })) url.searchParams.set(k, v);
      redirectTo(res, url.href);
    };
    const pkce = q.get("code_challenge_method") === "S256" && /^[\w-]{43}$/.test(q.get("code_challenge") ?? "");
    if (is("no_authorize")) return json(res, 400, { error: "invalid_request" });
    if (!pkce && !is("pkce_optional") && !is("pkce_ignored")) return back({ error: "invalid_request" });
    if (!approved && !is("pkce_ignored")) return redirectTo(res, "/consent");
    const code = issue();
    codes.set(code, { client: id, redirect, challenge: q.get("code_challenge") ?? "", used: false });
    back({ code });
  }

  function grant(res: ServerResponse, old?: string) {
    const a = issue();
    const r = old && is("no_rotation") ? old : issue();
    access.add(a);
    refresh.add(r);
    json(res, 200, { access_token: a, token_type: "Bearer", ...(is("no_expiry") ? {} : { expires_in: 3600 }), ...(is("no_refresh_token") ? {} : { refresh_token: r }) });
  }
  async function tokens(res: ServerResponse, p: URLSearchParams) {
    await wait(site.tokenDelayMs);
    const bad = (error: string) => json(res, 400, { error: is("odd_token_errors") ? "nope" : error });
    if (is("json_only")) return json(res, 415, { error: "unsupported" });
    if (is("strict_clients") && !clients.has(p.get("client_id") ?? "")) return json(res, 400, { error: "unauthorized_client" });
    if (site.client && p.get("client_id") === site.client.id && p.get("client_secret") !== site.client.secret) return json(res, 401, { error: "invalid_client" });
    if (p.get("grant_type") === "authorization_code") {
      const code = codes.get(p.get("code") ?? "");
      if (!code || (code.used && !is("code_reuse")) || code.client !== p.get("client_id") || code.redirect !== p.get("redirect_uri")) return bad("invalid_grant");
      code.used = true;
      if (createHash("sha256").update(p.get("code_verifier") ?? "").digest("base64url") !== code.challenge && !is("verifier_ignored")) return bad("invalid_grant");
      return grant(res);
    }
    const value = p.get("refresh_token") ?? "";
    if (!refresh.has(value) || is("refresh_fails")) return bad("invalid_grant");
    if (!is("refresh_reuse") && !is("no_rotation")) refresh.delete(value);
    grant(res, value);
  }

  function run(name: string, args: Fields): Fields | string {
    const book = books.find((b) => b.id === args.id);
    switch (name) {
      case "list_books":
        return { books };
      case "search_books":
        return { books: books.filter((b) => String(b.title).includes(String(args.query))) };
      case "add_book": {
        const made = { id: secret().slice(0, 8), title: args.title! };
        books.push(made);
        return { book: made };
      }
      case "delete_book":
        if (book) books.splice(books.indexOf(book), 1);
        return book ? { deleted: true } : "No book with that id.";
      default:
        return book ? { book } : name === "get_book" ? "No book with that id." : { ok: true };
    }
  }

  async function rpc(req: IncomingMessage, res: ServerResponse, raw: string) {
    const fail = (status: number, id: Json, code: number, message: string, data?: Json) => json(res, status, { jsonrpc: "2.0", id, error: { code, message, ...(data ? { data } : {}) } });
    let message: Fields;
    try {
      message = JSON.parse(raw) as Fields;
    } catch {
      return is("parse_500") ? json(res, 500, { error: "Internal Server Error" }) : fail(400, null, -32700, "Parse error");
    }
    if (message.jsonrpc !== "2.0" || typeof message.method !== "string") return is("shape_ignored") ? json(res, 200, {}) : fail(400, null, -32600, "Invalid request");
    if (message.id === undefined) return is("notification_refused") ? json(res, 400, {}) : is("notification_body") ? json(res, 200, {}) : void res.writeHead(202).end();
    const params = (message.params ?? {}) as Fields;
    const id = message.id;
    const reply = (result: Fields) => {
      // Spliced in as text: JSON.stringify overflows on nesting this deep before Node 26.
      const body = JSON.stringify({ jsonrpc: "2.0", id, result }).replaceAll('"@deep"', () => DEEP);
      if (!site.stream) return void res.writeHead(200, { "content-type": "application/json" }).end(body);
      // Left open on purpose. A client must not wait for the stream to end.
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(`event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}\n\nevent: message\ndata: ${body}\n\n`);
    };
    if (site.era === "modern") {
      const meta = (params._meta ?? {}) as Fields;
      const version = req.headers["mcp-protocol-version"];
      if (!version || version !== meta["io.modelcontextprotocol/protocolVersion"] || req.headers["mcp-method"] !== message.method || (message.method === "tools/call" && req.headers["mcp-name"] !== params.name)) return fail(400, id, -32020, "Header mismatch");
      if (version !== "2026-07-28" && !is("any_version")) return fail(400, id, -32022, "Unsupported protocol version", { supported: ["2026-07-28"] });
    } else if (message.method !== "initialize" && req.headers["mcp-session-id"] !== "s1" && req.headers.authorization) return fail(400, id, -32000, "No session");
    switch (message.method) {
      case "initialize": {
        if (site.era === "modern" || is("no_start")) break;
        const version = String(params.protocolVersion);
        res.setHeader("mcp-session-id", "s1");
        return reply({ protocolVersion: version === "2025-11-25" || is("any_version") ? version : "2025-11-25", capabilities: site.capabilities, serverInfo: { name: "shelf", version: "1.0.0" }, instructions: site.instructions });
      }
      case "server/discover":
        if (site.era === "legacy") break;
        return reply({ resultType: "complete", supportedVersions: ["2026-07-28"], capabilities: site.capabilities, _meta: { "io.modelcontextprotocol/serverInfo": { name: "shelf", version: "1.0.0" } }, instructions: site.instructions });
      case "tools/list": {
        await wait(site.listDelayMs);
        if (is("no_tools")) return reply({ tools: [] });
        // Two pages, so a client that reads only the first one is caught.
        const half = Math.ceil(site.tools.length / 2);
        return reply(params.cursor === "2" ? { tools: site.tools.slice(half) as unknown as Json } : { tools: site.tools.slice(0, half) as unknown as Json, nextCursor: is("endless_list") ? "1" : "2" });
      }
      case "prompts/list":
        return reply({ prompts: site.prompts });
      case "tools/call": {
        const name = String(params.name);
        const args = (params.arguments ?? {}) as Fields;
        const found = site.tools.find((t) => t.name === name);
        const say = (text: string, isError = false) => reply({ content: [{ type: "text", text }], ...(isError ? { isError: true } : {}) });
        if (!found) return is("unknown_tool_ok") ? say("{}") : fail(200, id, -32602, `Unknown tool: ${name}`);
        called.push(name);
        for (const field of (found.inputSchema as { required?: string[] }).required ?? [])
          if (args[field] === undefined && !is("inputs_unchecked")) return is("generic_errors") ? say("Error", true) : is("vague_errors") ? say("That request could not be understood.", true) : say(`Invalid input: ${field} is required.`, true);
        if (is("crash_on_odd_input") && String(args.query ?? "").includes("((")) return json(res, 500, { error: "regex" });
        if (is("leaky_errors") && String(args.query ?? "").includes("((")) return say("TypeError at search (/srv/app/search.js:10:5)", true);
        if (is("read_fails_quietly") && name === "list_books") return say("Internal Server Error");
        if (is("needs_scope") && name === "list_books") return json(res, 403, { error: "insufficient_scope" }, { "www-authenticate": 'Bearer error="insufficient_scope", scope="books:all"' });
        if (is("echoes_token") && name === "list_books") return say(`Upstream rejected ${req.headers.authorization?.slice(7)}`, true);
        if (is("read_fails") && name === "list_books") return say("Internal Server Error", true);
        if (is("read_needs_more") && name === "list_books") return say("Pick a shelf first.", true);
        if (is("write_fails") && name === "delete_book") return say("The book could not be deleted right now.", true);
        const out = run(name, args);
        return typeof out === "string" ? say(out, true) : say(JSON.stringify(site.answer(name, out)));
      }
    }
    return is("method_ok") ? reply({}) : fail(site.era === "modern" ? 404 : 200, id, -32601, "Method not found");
  }

  async function handle(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url ?? "/", origin);
    let raw = "";
    for await (const chunk of req) raw += String(chunk);
    site.onRequest?.(req, raw);
    const path = url.pathname;
    if (is("redirect_here") && path === site.path) return void res.writeHead(307, { location: `${path}/` }).end();
    if (path === site.path || (is("redirect_here") && path === `${site.path}/`)) {
      if (is("redirect_away")) return void res.writeHead(308, { location: "https://www.shelf.example/mcp" }).end();
      if (is("origin_blocked") && req.headers.origin) return json(res, 403, { error: "origin" });
      const bearer = req.headers.authorization?.replace(/^Bearer /, "") ?? "";
      // On a lazy server only searching is public, unless a test opens the rest.
      const guarded = /"name":"(?:list|get|add|delete)_/.test(raw) || (is("lazy_strict") && raw.includes("tools/call"));
      const open = site.auth === "none" || (site.auth === "lazy" && (!bearer || is("lazy_ignores_token")) && (!guarded || is("lazy_open") || is("lazy_wrapped")));
      if (is("lazy_wrapped") && !bearer && guarded) return json(res, 200, { jsonrpc: "2.0", id: (JSON.parse(raw) as Fields).id!, result: { isError: true, content: [{ type: "text", text: "Please sign in to see your books." }] } });
      if (!open && !access.has(bearer)) {
        if (is("challenge_403")) return json(res, 403, { error: "forbidden" });
        if (bearer && is("bad_token_500")) return json(res, 500, { error: "oops" });
        const pointer = is("pointer_404") ? `${origin}/nowhere` : `${origin}/.well-known/oauth-protected-resource${site.path === "/" ? "" : site.path}`;
        return json(res, 401, { error: "invalid_token" }, { "www-authenticate": is("challenge_bare") ? 'Bearer realm="shelf"' : `Bearer error="invalid_token", resource_metadata="${pointer}", scope="books"` });
      }
      return rpc(req, res, raw);
    }
    if (path.startsWith("/.well-known/oauth-protected-resource") && site.auth !== "none" && !is("no_metadata")) {
      const doc: Fields = { resource: origin + (site.path === "/" ? "" : site.path), authorization_servers: [origin], scopes_supported: ["books"], resource_documentation: origin + "/docs", resource_policy_uri: origin + "/privacy" };
      site.resource(doc);
      return json(res, 200, doc);
    }
    if (path === "/.well-known/oauth-authorization-server" && site.auth !== "none" && !is("no_server_metadata")) {
      const doc: Fields = {
        issuer: origin, authorization_endpoint: origin + "/authorize", token_endpoint: origin + "/token", registration_endpoint: origin + "/register", revocation_endpoint: origin + "/revoke",
        response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"],
      };
      if (is("documents")) doc.client_id_metadata_document_supported = true;
      if (site.client) doc.token_endpoint_auth_methods_supported = ["client_secret_post"];
      if (is("no_registration")) delete doc.registration_endpoint;
      site.server(doc);
      return json(res, 200, doc);
    }
    if (path === "/register") {
      if (is("register_limited")) return json(res, 429, { error: "slow_down" });
      const uris = (JSON.parse(raw) as { redirect_uris: string[] }).redirect_uris;
      const fine = uris.every((u) => (u === "https://claude.ai/api/mcp/auth_callback" && !is("no_claude")) || (isLoopback(u) && !is("no_loopback")) || (is("any_redirect") && !isLoopback(u)) || (is("http_redirect") && u.startsWith("http:")));
      if (!fine) return json(res, 400, { error: "invalid_redirect_uri" });
      const client = `client_${secret()}`;
      clients.set(client, uris);
      return json(res, 201, { client_id: client, redirect_uris: uris, token_endpoint_auth_method: "none", ...(is("gives_secret") ? { client_secret: issue(), token_endpoint_auth_method: "client_secret_post" } : {}) });
    }
    if (path === "/authorize") return authorize(res, url.searchParams, false);
    if (path === "/test/approve") return authorize(res, url.searchParams, true);
    if (path === "/token") return tokens(res, new URLSearchParams(raw));
    if (path === "/revoke") {
      if (!is("revoke_ignored")) for (const kind of [access, refresh]) kind.delete(new URLSearchParams(raw).get("token") ?? "");
      return json(res, 200, {});
    }
    if (is("login_wall") && path === "/docs") return redirectTo(res, "/login");
    if (is("bots_blocked") && path === "/docs") return void res.writeHead(403).end();
    const page = path === "/login" ? html("Sign in", `<input type="password"><p>${"Sign in to continue. ".repeat(20)}</p>`) : site.pages[path];
    res.writeHead(page === undefined ? 404 : 200, { "content-type": "text/html; charset=utf-8" }).end(page ?? html("Not found", ""));
  }

  const server = createServer((req, res) => void handle(req, res).catch(() => res.destroy()));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    origin,
    url: origin + (site.path === "/" ? "" : site.path),
    secrets,
    called,
    alive: () => access.size + refresh.size,
    registrations: () => clients.size,
    async approve(link) {
      const url = new URL(link);
      url.pathname = "/test/approve";
      const back = (await fetch(url, { redirect: "manual" })).headers.get("location");
      if (back) await (await fetch(back)).text();
    },
    close: () => new Promise((resolve) => (server.close(() => resolve()), server.closeAllConnections())),
  };
}
