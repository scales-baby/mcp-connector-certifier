#!/usr/bin/env node
// Exit codes: 0 ready, 1 something failed, 2 incomplete, 3 could not run.
import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { badge } from "./badge.js";
import { VERSION, certify, directoryCheck, format, formatDirectory, summarize, type Case, type DirectoryReport, type Report } from "./certifier.js";
import { directoryVerdict } from "./directory.js";
import { formatSummary, type Summary } from "./leaderboard.js";

const USAGE = `Usage: mcp-connector-certifier --url <url> [options]

Checks a remote MCP server against Claude's Connectors Directory requirements.

  --url <url>            Your MCP server, for example https://mcp.example.com/mcp

Sign in
  --login                Sign in through your browser (two approvals)
  --client-id <id>       Use an OAuth client you registered, if you have no DCR or CIMD
  --callback-port <n>    Local port for --login. The redirect is http://localhost:<n>/callback
  --no-register          Do not register OAuth clients on the server
  --require-auth         Fail if the server answers without sign-in

Tool calls
  --cases <file>         JSON list of calls: [{ "tool": "get_item", "args": { "id": "1" } }]
  --allow-writes         Also run cases for tools not marked read-only. Use a test account
  --no-calls             Do not call any real tool

Pages
  --privacy-url <url>    Default: your OAuth metadata, then /privacy
  --docs-url <url>       Default: your OAuth metadata, then /docs
  --support-url <url>    Default: a contact on those pages, then /support

Result
  --directory-check      Only a quick signed-out check of what the directory needs
  --summary              Only the five signed-out OAuth discovery checks
  --no-badge             Omit the README badge and checker link
  --json [file]          Write JSON only to stdout, or also save it to a file
  --allow-incomplete     Exit 0 when nothing failed but some checks could not run
  --strict               Exit 1 on warnings too, except in a summary score
  --latency-ms <n>       Warn above this response time. Default 3000
  --version, --help

Environment
  MCP_CERTIFIER_TOKEN          An access token to use in place of --login
  MCP_CERTIFIER_CLIENT_SECRET  The secret for --client-id, if it has one

Exit codes: 0 ready, 1 failed, 2 incomplete, 3 could not run.`;

function readCases(file: string): Case[] {
  let cases: unknown;
  try {
    cases = JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    throw new Error(`Could not read ${file}: ${e instanceof Error ? e.message : String(e)}`);
  }
  const isCase = (c: unknown): c is Case => {
    if (typeof c !== "object" || c === null || typeof (c as Case).tool !== "string") return false;
    const { args } = c as Case;
    return args === undefined || (typeof args === "object" && args !== null && !Array.isArray(args));
  };
  if (!Array.isArray(cases) || !cases.every(isCase)) throw new Error(`${file} must be a list like [{ "tool": "get_item", "args": { "id": "1" } }]`);
  return cases;
}

function openInBrowser(link: string) {
  console.error(`Open this link if the browser does not:\n  ${link}`);
  const [command, args] = process.platform === "darwin" ? ["open", [link]] : process.platform === "win32" ? ["rundll32", ["url.dll,FileProtocolHandler", link]] : ["xdg-open", [link]];
  execFile(command as string, args as string[], () => {});
}

function output(report: Report | Summary | DirectoryReport | (Summary & DirectoryReport), file: string | undefined, noBadge = false) {
  const link = noBadge ? undefined
    : "entry" in report ? badge(report.entry.url, report.score)
    : badge(report.endpoint, "directoryCheck" in report ? directoryVerdict(report.directoryCheck) : report.verdict);
  if (file) {
    const json = JSON.stringify({ ...report, ...link }, null, 2);
    if (file === "-") return console.log(json);
    writeFileSync(file, json + "\n");
  }
  const parts = [];
  if ("entry" in report) parts.push(formatSummary(report));
  if ("directoryCheck" in report) parts.push(formatDirectory(report));
  if ("results" in report) parts.push(format(report));
  console.log(parts.join("\n\n"));
  if (link) console.log("\n" + link.badgeMarkdown);
}

async function main(): Promise<number> {
  // Preserve --json <file>. A bare --json or --json - is machine-only stdout.
  const args = process.argv.slice(2);
  const { values } = parseArgs({
    args: args.map((arg, i) => arg === "--json" && (i === args.length - 1 || /^-./.test(args[i + 1]!)) ? "--json=-" : arg),
    options: {
      summary: { type: "boolean" }, "directory-check": { type: "boolean" }, "no-badge": { type: "boolean" },
      url: { type: "string" }, login: { type: "boolean" }, "client-id": { type: "string" }, "callback-port": { type: "string" }, "no-register": { type: "boolean" },
      "require-auth": { type: "boolean" }, cases: { type: "string" }, "allow-writes": { type: "boolean" }, "no-calls": { type: "boolean" }, "privacy-url": { type: "string" },
      "docs-url": { type: "string" }, "support-url": { type: "string" }, json: { type: "string" }, "allow-incomplete": { type: "boolean" }, strict: { type: "boolean" },
      "latency-ms": { type: "string" }, version: { type: "boolean", short: "v" }, help: { type: "boolean", short: "h" },
    },
  });
  if (values.help || values.version) {
    console.log(values.help ? USAGE : VERSION);
    return 0;
  }
  if (!values.url) throw new Error("--url is required. See --help.");
  if (values.summary) {
    if (values.login || values["client-id"] || values.cases || values["allow-writes"] || values["callback-port"]) {
      throw new Error("--summary only reads signed-out OAuth metadata. Remove sign-in and tool call options.");
    }
  }
  if (values["directory-check"] && ["login", "client-id", "cases", "allow-writes", "callback-port", "privacy-url", "docs-url", "support-url"].some((flag) => values[flag as keyof typeof values])) {
    throw new Error("--directory-check only reads signed-out OAuth metadata. Remove sign-in, tool call and page options.");
  }
  if (values.summary || values["directory-check"]) {
    const summary = values.summary ? await summarize(values.url) : undefined;
    const directory = values["directory-check"] ? await directoryCheck(values.url, { requireAuth: values["require-auth"] }) : undefined;
    output({ ...summary, ...directory } as Summary | DirectoryReport, values.json, values["no-badge"]);
    const failed =
      (summary && summary.score !== 5 && (summary.score !== null || (values["require-auth"] && summary.outcome === "public_start"))) ||
      (directory && (directory.directoryCheck.failed > 0 || (values.strict && directory.directoryCheck.warnings > 0)));
    if (failed) return 1;
    const unproven = summary?.score === null || directory?.directoryCheck.ready === false;
    return unproven && !values["allow-incomplete"] ? 2 : 0;
  }
  const whole = (flag: "latency-ms" | "callback-port", max: number) => {
    const text = values[flag];
    if (text === undefined) return undefined;
    if (!/^\d+$/.test(text) || Number(text) < 1 || Number(text) > max) throw new Error(`--${flag} must be a whole number from 1 to ${max}.`);
    return Number(text);
  };
  const report = await certify({
    url: values.url, token: process.env.MCP_CERTIFIER_TOKEN || undefined, login: values.login, clientId: values["client-id"], clientSecret: process.env.MCP_CERTIFIER_CLIENT_SECRET || undefined,
    callbackPort: whole("callback-port", 65_535), noRegister: values["no-register"], requireAuth: values["require-auth"], cases: values.cases ? readCases(values.cases) : undefined,
    allowWrites: values["allow-writes"], noCalls: values["no-calls"], privacyUrl: values["privacy-url"], docsUrl: values["docs-url"], supportUrl: values["support-url"],
    latencyMs: whole("latency-ms", 600_000), open: openInBrowser, log: (line) => console.error(line),
  });
  output(report, values.json, values["no-badge"]);
  if (report.verdict === "not_ready" || (values.strict && report.results.some((r) => r.status === "warn"))) return 1;
  return report.verdict === "ready" || values["allow-incomplete"] ? 0 : 2;
}

main().then(
  (code) => (process.exitCode = code),
  (e: unknown) => {
    console.error(e instanceof Error ? e.message : String(e));
    process.exitCode = 3;
  },
);
