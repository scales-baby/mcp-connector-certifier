// Proves --directory-check. A good server is ready, each planted fault is caught
// by the check meant to catch it, and nothing but signed-out reads is ever sent.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { SOURCES, VERSION, directoryCheck, formatDirectory, type DirectoryReport, type Status } from "../dist/certifier.js";
import { DIRECTORY_CHECKS, type DirectoryCheckId } from "../dist/directory.js";
import { Site, startMock, type Mock } from "./mock-server.mts";

const root = fileURLToPath(new URL("..", import.meta.url));
const ids = Object.keys(DIRECTORY_CHECKS) as DirectoryCheckId[];
const PUBLIC = "https://shelf.example";

// Lets a mock on this machine answer for https://shelf.example, so a run can end
// READY. Everything else, including the 401 and the documents, is real HTTP.
const bridge = (origin: string) => `
  const real = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (!String(url).startsWith("${PUBLIC}")) return real(url, init);
    const r = await real(String(url).replace("${PUBLIC}", "${origin}"), init);
    const swap = (text) => text.replaceAll("${origin}", "${PUBLIC}");
    const headers = [...r.headers].filter(([k]) => k !== "content-length").map(([k, v]) => [k, swap(v)]);
    return new Response(r.status === 202 || r.status === 204 ? null : swap(await r.text()), { status: r.status, headers });
  };`;

const command = (args: string[], env: Record<string, string> = {}) =>
  new Promise<{ code: number; out: string; stdout: string }>((resolve) =>
    execFile(process.execPath, [join(root, "dist/cli.js"), ...args], { env: { ...process.env, MCP_CERTIFIER_TOKEN: "", MCP_CERTIFIER_CLIENT_SECRET: "", ...env } }, (e, stdout, stderr) => resolve({ code: e ? Number(e.code) : 0, out: stdout + stderr, stdout })),
  );

const linked = (s: Site) => { s.server = (d) => { d.service_documentation = `${String(d.issuer)}/docs`; }; };
const breaks = (...behaviours: string[]) => (s: Site) => behaviours.forEach((b) => s.broken.add(b));
const server = (change: (doc: Record<string, unknown>) => void) => (s: Site) => { s.server = change; };
const resource = (change: (doc: Record<string, unknown>) => void) => (s: Site) => { s.resource = change; };

// Runs the command against a mock that answers as https://shelf.example.
async function onPublic<T>(change: (s: Site) => void, use: (run: (...args: string[]) => ReturnType<typeof command>, mock: Mock, requests: string[]) => Promise<T>): Promise<T> {
  const s = new Site();
  change(s);
  const requests: string[] = [];
  s.onRequest = (req, body) => {
    for (const key of ["authorization", "cookie", "origin", "mcp-session-id"]) if (req.headers[key]) requests.push(key);
    requests.push([req.method, req.url, body ? JSON.parse(body).method : ""].join(" ").trim());
  };
  const mock = await startMock(s);
  const dir = mkdtempSync(join(tmpdir(), "certifier-"));
  try {
    const file = join(dir, "bridge.mjs");
    writeFileSync(file, bridge(mock.origin));
    return await use((...args) => command(["--url", PUBLIC + s.path, "--directory-check", ...args], { NODE_OPTIONS: `--import=${pathToFileURL(file)}`, MCP_CERTIFIER_TOKEN: "unused-secret", MCP_CERTIFIER_CLIENT_SECRET: "unused-secret" }), mock, requests);
  } finally {
    rmSync(dir, { recursive: true });
    await mock.close();
  }
}
const read = async (change: (s: Site) => void, ...args: string[]) =>
  onPublic(change, async (run, mock) => {
    const { code, stdout, out } = await run("--json", ...args);
    assert.notEqual(code, 3, out);
    assert.equal(mock.registrations(), 0);
    assert.deepEqual(mock.called, []);
    return { code, report: JSON.parse(stdout) as DirectoryReport & { badgeMarkdown: string } };
  });
const having = ({ directoryCheck: d }: DirectoryReport, status: Status) => d.checks.filter((c) => c.status === status).map((c) => c.id);
const detail = ({ directoryCheck: d }: DirectoryReport, id: DirectoryCheckId) => d.checks.find((c) => c.id === id)!.detail;

test("a server with everything in place is ready, from three signed-out reads", async () => {
  await onPublic(linked, async (run, mock, requests) => {
    const { code, stdout } = await run();
    assert.equal(code, 0, stdout);
    assert.deepEqual(requests, ["POST /mcp initialize", "GET /.well-known/oauth-protected-resource/mcp", "GET /.well-known/oauth-authorization-server"]);
    assert.equal(mock.registrations(), 0);
    assert.deepEqual(mock.called, []);
    for (const id of ids) assert.ok(stdout.includes(`  PASS    ${DIRECTORY_CHECKS[id][0]}\n`), id);
    assert.match(stdout, /8 passed, 0 failed, 0 warnings, 0 blocked, 0 not applicable\nREADY for the full check\./);
    assert.match(stdout.trimEnd().split("\n").at(-1)!, /^\[!\[MCP OAuth Check\]\(https:\/\/nest\.scales\.baby\/api\/mcp-badge\?status=ready\)\]/);
    assert.doesNotMatch(stdout, /unused-secret/);
  });
});

test("--json holds one directoryCheck object, and the counts match the list", async () => {
  const { code, report } = await read(linked);
  assert.equal(code, 0);
  assert.equal(report.version, VERSION);
  assert.equal(report.endpoint, `${PUBLIC}/mcp`);
  const { checks, ...counts } = report.directoryCheck;
  assert.deepEqual(counts, { ready: true, passed: 8, failed: 0, warnings: 0, blocked: 0, notApplicable: 0 });
  assert.deepEqual(checks.map(({ id, title, source }) => [id, title, source]), ids.map((id) => [id, DIRECTORY_CHECKS[id][0], SOURCES[DIRECTORY_CHECKS[id][1]]]));
  assert.match(report.badgeMarkdown, /status=ready/);
});

describe("planted faults", { concurrency: 4 }, () => {
  interface Fault { change: (s: Site) => void; fail?: DirectoryCheckId[]; warn?: DirectoryCheckId[]; blocked?: DirectoryCheckId[]; says: RegExp; about?: DirectoryCheckId }
  const auth = ["server_metadata", "pkce", "refresh_token", "registration"] as DirectoryCheckId[];
  const FAULTS: Record<string, Fault> = {
    "a 401 with no resource_metadata pointer": { change: breaks("challenge_bare"), fail: ["challenge"], says: /no Bearer resource_metadata pointer/ },
    "a 403 in place of the 401": { change: breaks("challenge_403"), fail: ["challenge"], says: /HTTP 403, expected 401/ },
    "a redirect": { change: breaks("redirect_here"), fail: ["challenge"], says: /HTTP 307, expected 401\. It redirects to \/mcp\/, so use/ },
    "a pointer that leads nowhere": { change: breaks("pointer_404"), fail: ["resource_metadata"], says: /which returned HTTP 404/ },
    "a resource that names another URL": { change: resource((d) => { d.resource = `${PUBLIC}/other`; }), fail: ["resource_metadata"], says: /expected https:\/\/shelf\.example\/mcp/ },
    "no authorization server listed": { change: resource((d) => { delete d.authorization_servers; }), fail: ["resource_metadata"], blocked: auth, says: /no usable authorization_servers/ },
    "no authorization server metadata": { change: breaks("no_server_metadata"), fail: ["server_metadata"], blocked: auth.slice(1), says: /oauth-authorization-server: HTTP 404/ },
    "an issuer that does not match": { change: server((d) => { d.issuer = "https://other.example"; }), fail: ["server_metadata"], says: /issuer is https:\/\/other\.example/ },
    "no S256": { change: server((d) => { d.code_challenge_methods_supported = ["plain"]; }), fail: ["pkce"], says: /does not list S256/ },
    "no PKCE methods at all": { change: server((d) => { delete d.code_challenge_methods_supported; }), fail: ["pkce"], says: /does not list S256/ },
    "S256 next to plain": { change: server((d) => { d.code_challenge_methods_supported = ["S256", "plain"]; }), warn: ["pkce"], says: /weaker plain method/ },
    "no refresh_token grant": { change: server((d) => { d.grant_types_supported = ["authorization_code"]; }), fail: ["refresh_token"], says: /refresh_token grant is not listed/ },
    "no list of grants": { change: server((d) => { delete d.grant_types_supported; }), fail: ["refresh_token"], says: /refresh_token grant is not listed/ },
    "public clients not listed": { change: server((d) => { delete d.token_endpoint_auth_methods_supported; }), warn: ["server_metadata"], says: /auth method none/ },
    "no registration_endpoint": { change: breaks("no_registration"), fail: ["registration"], says: /registration_endpoint is missing/ },
    "a plain http registration_endpoint": { change: server((d) => { d.registration_endpoint = "http://shelf.example/register"; }), fail: ["registration"], says: /not a usable https address: http:/ },
    "metadata documents without auth method none": { change: (s) => { s.broken.add("documents").add("no_registration"); s.server = (d) => { d.token_endpoint_auth_methods_supported = ["private_key_jwt"]; }; }, fail: ["registration"], warn: ["server_metadata"], about: "registration", says: /not fully offered/ },
    "no privacy policy link": { change: resource((d) => { delete d.resource_policy_uri; }), warn: ["policy_links"], says: /Found resource_documentation\. Missing: a privacy policy link \(resource_policy_uri, op_policy_uri, policy_uri\)\./ },
    "no documentation link": { change: resource((d) => { delete d.resource_documentation; }), warn: ["policy_links"], says: /Found resource_policy_uri\. Missing: a documentation link/ },
    "no links at all": { change: resource((d) => { delete d.resource_documentation; delete d.resource_policy_uri; }), warn: ["policy_links"], says: /Found none\. Missing: a privacy policy link .* and a documentation link/ },
    "a plain http policy link": { change: resource((d) => { d.resource_policy_uri = "http://shelf.example/privacy"; }), warn: ["policy_links"], says: /Missing: a privacy policy link/ },
  };
  for (const [name, { change, fail = [], warn = [], blocked = [], says, about = fail[0] ?? warn[0]! }] of Object.entries(FAULTS))
    test(name, async () => {
      const { code, report } = await read(change);
      assert.deepEqual([having(report, "fail"), having(report, "warn"), having(report, "blocked")], [fail, warn, blocked], formatDirectory(report));
      assert.match(detail(report, about), says);
      assert.equal(report.directoryCheck.ready, fail.length === 0);
      assert.equal(code, fail.length ? 1 : 0);
      assert.match(report.badgeMarkdown, fail.length ? /status=needs-work/ : /status=ready/);
    });

  test("several faults at once are all reported", async () => {
    const { report } = await read((s) => { s.broken.add("challenge_bare").add("no_registration"); s.server = (d) => { delete d.code_challenge_methods_supported; d.grant_types_supported = ["authorization_code"]; }; });
    assert.deepEqual(having(report, "fail"), ["challenge", "pkce", "refresh_token", "registration"]);
    assert.equal(report.directoryCheck.failed, 4);
  });
});

describe("servers the directory also accepts", { concurrency: 4 }, () => {
  test("client metadata documents in place of a registration_endpoint", async () => {
    const { report } = await read(breaks("documents", "no_registration"));
    assert.equal(report.directoryCheck.passed, 8);
    assert.match(detail(report, "registration"), /Client ID metadata documents/);
  });
  test("the policy_uri, client_uri and tos_uri names count as links", async () => {
    const names = (d: Record<string, unknown>) => { d.policy_uri = `${PUBLIC}/privacy`; d.client_uri = PUBLIC; };
    const { report } = await read((s) => { s.resource = (d) => { delete d.resource_policy_uri; delete d.resource_documentation; }; s.server = names; });
    assert.equal(report.directoryCheck.passed, 8);
    const terms = await read((s) => { s.resource = (d) => { delete d.resource_policy_uri; delete d.resource_documentation; }; s.server = (d) => { d.tos_uri = `${PUBLIC}/terms`; }; });
    assert.match(detail(terms.report, "policy_links"), /Found tos_uri\. Missing: a privacy policy link/);
  });
  test("an endpoint at the root", async () => {
    const { report } = await onPublic((s) => { linked(s); s.path = "/"; }, async (run) => ({ report: JSON.parse((await run("--json")).stdout) as DirectoryReport }));
    assert.equal(report.directoryCheck.passed, 8);
    assert.equal(report.endpoint, PUBLIC);
  });
  for (const era of ["legacy", "modern"] as const)
    test(`no sign-in at all, ${era} protocol`, async () => {
      const open = (s: Site) => { s.auth = "none"; s.era = era; };
      const { code, report } = await read(open);
      assert.equal(code, 0);
      assert.deepEqual(having(report, "na"), ids.slice(1, 7));
      assert.deepEqual(having(report, "warn"), ["policy_links"]);
      assert.equal(report.directoryCheck.ready, true);
      const strict = await read(open, "--require-auth");
      assert.equal(strict.code, 1);
      assert.deepEqual(having(strict.report, "fail"), ["challenge"]);
    });
});

test("a server that starts signed out but has sign-in metadata is not proven", async () => {
  const lazy = (s: Site) => { s.auth = "lazy"; };
  const { code, report } = await read(lazy);
  assert.equal(code, 2);
  assert.deepEqual(having(report, "blocked"), ["challenge"]);
  assert.equal(report.directoryCheck.ready, false);
  assert.match(report.badgeMarkdown, /status=blocked/);
  assert.equal((await read(lazy, "--allow-incomplete")).code, 0);
});

test("a newer server that only knows server/discover is asked that way", async () => {
  const methods: string[] = [];
  let origin = "";
  const modern = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += String(chunk);
    if (req.method !== "POST") return void res.writeHead(404).end();
    const { method } = JSON.parse(raw) as { method: string };
    methods.push(method);
    if (req.headers["mcp-method"] !== method) return void res.writeHead(400).end();
    res.writeHead(401, { "www-authenticate": `Bearer resource_metadata="${origin}/meta"` }).end();
  });
  await new Promise<void>((resolve) => modern.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(modern.address() as AddressInfo).port}`;
  try {
    const report = await directoryCheck(`${origin}/mcp`);
    assert.deepEqual(methods, ["initialize", "server/discover"]);
    assert.ok(having(report, "pass").includes("challenge"));
  } finally {
    modern.closeAllConnections();
    modern.close();
  }
});

test("a provider on another host does not lend its own links", async () => {
  const provider = createServer((_req, res) => {
    const issuer = `http://127.0.0.1:${(provider.address() as AddressInfo).port}`;
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ issuer, authorization_endpoint: `${issuer}/a`, token_endpoint: `${issuer}/t`, registration_endpoint: `${issuer}/r`, response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"], service_documentation: `${issuer}/docs`, op_policy_uri: `${issuer}/privacy` }));
  });
  await new Promise<void>((resolve) => provider.listen(0, "127.0.0.1", resolve));
  const s = new Site();
  s.resource = (d) => { d.authorization_servers = [`http://127.0.0.1:${(provider.address() as AddressInfo).port}`]; delete d.resource_policy_uri; delete d.resource_documentation; };
  const mock = await startMock(s);
  try {
    const report = await directoryCheck(mock.url);
    assert.deepEqual(having(report, "warn"), ["policy_links"]);
    assert.match(detail(report, "policy_links"), /Found none/);
    assert.deepEqual(having(report, "fail"), ["https"]);
  } finally {
    provider.closeAllConnections();
    provider.close();
    await mock.close();
  }
});

test("a plain http address is refused without a request", async () => {
  const real = globalThis.fetch;
  let sent = 0;
  globalThis.fetch = async () => { sent++; throw new Error("no request expected"); };
  try {
    const report = await directoryCheck("http://shelf.example/mcp#x");
    assert.equal(sent, 0);
    assert.equal(report.endpoint, "http://shelf.example/mcp");
    assert.deepEqual(having(report, "fail"), ["https"]);
    assert.deepEqual(having(report, "blocked"), ids.slice(1));
    assert.equal(report.directoryCheck.ready, false);
  } finally {
    globalThis.fetch = real;
  }
  const run = await command(["--url", "http://shelf.example/mcp", "--directory-check"]);
  assert.equal(run.code, 1);
  assert.match(run.stdout, /FAIL {4}The server uses HTTPS {2}\[https\]\n {10}- This is a plain http address/);
  assert.match(run.stdout, /BLOCKED 7 checks: No request is sent over plain http/);
});

test("a server on this machine is checked in full but is never ready", async () => {
  const mock = await startMock(new Site());
  const report = await directoryCheck(mock.url);
  assert.deepEqual(having(report, "fail"), ["https"]);
  assert.equal(report.directoryCheck.passed, 7);
  assert.equal(report.directoryCheck.ready, false);
  await mock.close();
  const gone = await directoryCheck(mock.url);
  assert.deepEqual(having(gone, "blocked"), ids.slice(1));
  assert.match(detail(gone, "https"), /on this machine.*Could not connect/);
});

test("a server that never answers is not ready", async () => {
  const silent = createServer(() => {});
  await new Promise<void>((resolve) => silent.listen(0, "127.0.0.1", resolve));
  try {
    const report = await directoryCheck(`http://127.0.0.1:${(silent.address() as AddressInfo).port}/mcp`, { timeoutMs: 300 });
    assert.match(detail(report, "https"), /no answer in 300 ms/);
    assert.equal(report.directoryCheck.blocked, 7);
  } finally {
    silent.closeAllConnections();
    silent.close();
  }
});

test("terminal codes in server text never reach the report", async () => {
  const { report } = await read(resource((d) => { d.resource = "\u001B[31mred\u202E ##vso[x]"; }));
  assert.match(detail(report, "resource_metadata"), /red/);
  assert.doesNotMatch(formatDirectory(report), /\u001B|\u202E|##vso/);
});

test("--summary and --directory-check share one report, JSON object and badge", async () => {
  await onPublic(linked, async (run) => {
    const { code, stdout } = await run("--summary");
    assert.equal(code, 0, stdout);
    assert.match(stdout, /\| shelf\.example \| 5\/5 \|[^]*Connectors Directory readiness[^]*READY for the full check/);
    assert.equal(stdout.match(/MCP OAuth Check/g)?.length, 1);
    assert.match(stdout.trimEnd().split("\n").at(-1)!, /score=100/);
    const report = JSON.parse((await run("--summary", "--json", "-", "--no-badge")).stdout);
    assert.equal(report.score, 5);
    assert.equal(report.entry.url, `${PUBLIC}/mcp`);
    assert.equal(report.directoryCheck.ready, true);
    assert.equal(report.badgeMarkdown, undefined);
  });
  // Either part can fail the run.
  assert.equal((await read(breaks("challenge_bare"), "--summary")).code, 1);
  assert.equal((await read(breaks("documents", "no_registration"), "--summary")).code, 0);
});

test("--strict fails on a warning, and a saved file matches the screen", async () => {
  const bare = resource((d) => { delete d.resource_policy_uri; });
  assert.equal((await read(bare)).code, 0);
  assert.equal((await read(bare, "--strict")).code, 1);
  const dir = mkdtempSync(join(tmpdir(), "certifier-"));
  try {
    const file = join(dir, "report.json");
    await onPublic(bare, async (run) => {
      const { stdout } = await run("--json", file);
      const report = JSON.parse(readFileSync(file, "utf8")) as DirectoryReport & { badgeMarkdown: string };
      assert.equal(stdout, `${formatDirectory(report)}\n\n${report.badgeMarkdown}\n`);
      assert.match(stdout, /7 passed, 0 failed, 1 warning,/);
    });
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("sign-in, tool call and page options are refused", async () => {
  for (const extra of [["--login"], ["--allow-writes"], ["--cases", "x.json"], ["--client-id", "x"], ["--privacy-url", "https://shelf.example/privacy"]]) {
    const run = await command(["--url", `${PUBLIC}/mcp`, "--directory-check", ...extra]);
    assert.equal(run.code, 3, extra[0]);
    assert.match(run.out, /--directory-check only reads signed-out OAuth metadata/);
  }
  assert.equal((await command(["--url", "https://user:pass@shelf.example/mcp", "--directory-check"])).code, 3);
});

test("the README covers every readiness check and the changelog covers this version", async () => {
  const usage = (await command(["--help"])).stdout;
  const readme = readFileSync(join(root, "README.md"), "utf8");
  const rows = [...readme.matchAll(/^\| `([a-z_]+)` \| (.+?) \|/gm)].map((m) => [m[1], m[2]]);
  assert.deepEqual(rows, ids.map((id) => [id, DIRECTORY_CHECKS[id][0]]));
  assert.ok(readme.includes(usage.trim()), "the README options are out of date");
  assert.ok(readFileSync(join(root, "CHANGELOG.md"), "utf8").includes(`## ${VERSION}`));
});
