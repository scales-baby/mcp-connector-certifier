# mcp-connector-certifier

[![Release](https://img.shields.io/github/v/release/scales-baby/mcp-connector-certifier)](https://github.com/scales-baby/mcp-connector-certifier/releases/latest)
[![CI](https://github.com/scales-baby/mcp-connector-certifier/actions/workflows/ci.yml/badge.svg)](https://github.com/scales-baby/mcp-connector-certifier/actions/workflows/ci.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Zero runtime dependencies](https://img.shields.io/badge/runtime_dependencies-0-brightgreen)

Find out what is wrong with your remote MCP server before you submit it to [Claude's Connectors Directory](https://claude.com/docs/connectors/directory).

> **[Try it in your browser](https://nest.scales.baby/mcp-checker/)**. Paste your server's URL to run the public, signed-out checks. It is free, with no install or sign-up.
>
> We also build Nest (`https://nest.scales.baby/mcp`), which is live in Claude's Connectors Directory, the [Official MCP Registry](https://registry.modelcontextprotocol.io/?q=io.github.scales-baby/nest) and [Glama](https://glama.ai/mcp/connectors/io.github.scales-baby/nest).

Or run the full checker from your terminal:

```sh
npx --allow-remote=all https://github.com/scales-baby/mcp-connector-certifier/releases/download/v1.2.0/mcp-connector-certifier-1.2.0.tgz --url https://your-mcp.example.com/mcp
```

It is not on npm yet, so it installs from the GitHub release. npm 12 blocks installs from a URL with `EALLOWREMOTE` unless you pass `--allow-remote=all`. The flag applies to that one command, and npm 10 and 11 accept it too.

To get the short command used below, run:

```sh
npm install -g --allow-remote=all https://github.com/scales-baby/mcp-connector-certifier/releases/download/v1.2.0/mcp-connector-certifier-1.2.0.tgz
```

It runs 57 checks on OAuth 2.1, PKCE, Streamable HTTP, tool annotations, prompt injection wording, and your privacy and docs pages. Each problem comes with a link to the rule behind it:

```
OAuth and discovery
  PASS    The server uses HTTPS
  PASS    Signed-out calls get a 401 that points to the sign-in metadata
  FAIL    Protected resource metadata names this exact URL  [oauth.resource_metadata]
          - /.well-known/oauth-protected-resource/mcp says resource is https://your-mcp.example.com/, expected https://your-mcp.example.com/mcp
          - https://claude.com/docs/connectors/building/authentication
```

You need Node 22 or later. If your privacy policy and docs are not at `/privacy` and `/docs` on the same host, add `--privacy-url` and `--docs-url`.

It works with servers that use OAuth, servers where only some tools need sign-in, and servers with no sign-in. It speaks both the MCP 2025-11-25 handshake and the newer 2026-07-28 protocol, which has none.

## Check directory readiness

Use `--directory-check` for a quick signed-out answer before you submit. It needs no account and changes nothing on your server.

```sh
npx --yes --allow-remote=all https://github.com/scales-baby/mcp-connector-certifier/releases/download/v1.2.0/mcp-connector-certifier-1.2.0.tgz --url https://your-mcp.example.com/mcp --directory-check
```

```
  PASS    The server uses HTTPS
  PASS    Signed-out calls get a 401 that points to the sign-in metadata
  PASS    Protected resource metadata names this exact URL
  PASS    Authorization server metadata is complete
  PASS    Metadata offers PKCE S256
  FAIL    Metadata offers the refresh_token grant  [refresh_token]
          - the refresh_token grant is not listed, so people may have to sign in again when a token expires
          - https://claude.com/docs/connectors/building/authentication
  PASS    Metadata offers a way for Claude to register
  PASS    Metadata links to a privacy policy and documentation

7 passed, 1 failed, 0 warnings, 0 blocked, 0 not applicable
NOT READY. Fix every FAIL, then run again.
```

| Check | What it proves | Fails when |
| --- | --- | --- |
| `https` | The server uses HTTPS | The address is plain http, does not answer, or is on this machine |
| `challenge` | Signed-out calls get a 401 that points to the sign-in metadata | There is no 401, or its `WWW-Authenticate` header has no Bearer `resource_metadata` pointer ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)) |
| `resource_metadata` | Protected resource metadata names this exact URL | The document is missing, names another URL, or lists no authorization server |
| `server_metadata` | Authorization server metadata is complete | The document ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) or OpenID Connect) is missing, or its issuer, endpoints or code flow are wrong |
| `pkce` | Metadata offers PKCE S256 | `S256` is not listed |
| `refresh_token` | Metadata offers the refresh_token grant | `refresh_token` is not in `grant_types_supported` |
| `registration` | Metadata offers a way for Claude to register | There is no https `registration_endpoint` ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)) and no client ID metadata document support |
| `policy_links` | Metadata links to a privacy policy and documentation | Never. It warns and names the missing links, because you can also enter them in the submission form |

It sends a signed-out `initialize`, sometimes a `server/discover` for newer servers, and up to six metadata GETs. It never signs in, registers a client, calls a tool or opens your pages, and it ignores environment credentials. A plain http address gets no request at all.

This check is stricter than Anthropic's docs in two places. Claude can sometimes guess the metadata address without the pointer, and a missing refresh grant only makes people sign in more often. Both count as a failure here because they cause trouble for real users. If Anthropic holds an OAuth client for you, a failed `registration` check does not apply to you.

A server with no sign-in can still be ready, and its OAuth checks show as not applicable. Add `--require-auth` if yours should ask for sign-in. If only some of your tools need sign-in, the `challenge` check stays blocked until you run the full check.

The exit code is 0 when ready, 1 when something failed and 2 when something could not be proven. `--strict` also exits 1 on warnings. `--allow-incomplete` accepts blocked checks.

Add `--json` for a machine-readable result. Add `--summary` to get the leaderboard score in the same report.

```json
{
  "version": "1.2.0",
  "endpoint": "https://your-mcp.example.com/mcp",
  "directoryCheck": {
    "ready": false,
    "passed": 7,
    "failed": 1,
    "warnings": 0,
    "blocked": 0,
    "notApplicable": 0,
    "checks": [{ "id": "https", "title": "The server uses HTTPS", "status": "pass", "detail": "https://your-mcp.example.com", "source": "https://claude.com/docs/connectors/building/submission" }]
  }
}
```

The example shows one of the eight `checks`. The badge fields described below are included too.

Ready here means ready for the [full check](#run-the-full-check), which covers your tools, sign-in and pages. To try the public checks without installing anything, use the [Nest MCP checker](https://nest.scales.baby/mcp-checker/).

## Check your leaderboard score

Use `--summary` for the five signed-out OAuth checks in the [remote MCP benchmark](https://github.com/scales-baby/mcp-oauth-benchmark). Give it the exact URL a client would use.

```sh
npx --yes --allow-remote=all https://github.com/scales-baby/mcp-connector-certifier/releases/download/v1.2.0/mcp-connector-certifier-1.2.0.tgz --url https://your-mcp.example.com/mcp --summary
```

A server can earn one point for each of these signals.

1. The signed-out `initialize` gets a 401 with a Bearer `resource_metadata` pointer.
2. The protected resource metadata names that endpoint and identifies its issuer.
3. The issuer metadata passes the authorization checks, including public clients and refresh tokens.
4. PKCE advertises `S256` without `plain`.
5. The issuer advertises an HTTPS registration endpoint (DCR) or client ID metadata documents (CIMD) with token auth method `none`.

A warning loses the point. A public start, an unresolved endpoint or an incomplete discovery chain gets **Not scored**. The exit code is 0 for 5/5, 1 for a lower score and 2 for an unscored run. Use `--allow-incomplete` to accept an unscored run or `--require-auth` to fail a public start.

The summary sends one signed-out `initialize` and up to six metadata GETs with a three-second budget. It ignores environment credentials and skips redirects, sign-in, registration, tools and page checks. A 5/5 measures discovery only. Compare it with the [Nest leaderboard](https://nest.scales.baby/mcp-leaderboard/).

## Copy a README badge

Copy the last line of a human-readable report into your README. For example, a 5/5 summary produces a line like this one.

```md
[![MCP OAuth Check](https://nest.scales.baby/api/mcp-badge?score=100)](https://nest.scales.baby/mcp-checker/?url=https%3A%2F%2Fyour-mcp.example.com%2Fmcp)
```

The badge is a snapshot. Each discovery point is worth 20/100. Full runs and directory checks show `ready`, `needs-work` or `blocked` according to the verdict. With `--summary`, the badge shows the score. Unscored summaries show `blocked`. Rerun the command to update the badge.

The CLI builds this text locally. Rendering the image sends only the score or status to Nest. The link includes your endpoint and opens the [checker](https://nest.scales.baby/mcp-checker/) with the address filled in. Only publish public URLs. Keep credentials out of URLs and review paths and query parameters before sharing. Use `--no-badge` to omit the line and both JSON link fields.

```sh
mcp-connector-certifier --url https://your-mcp.example.com/mcp --summary --json
mcp-connector-certifier --url https://your-mcp.example.com/mcp --summary --json report.json --no-badge
```

`--json` alone writes a single JSON object to stdout. `--json report.json` saves a file alongside the human-readable output. Both include `badgeMarkdown` and `checkerUrl` by default. Summary JSON includes the five `checks`, a nullable `score`, `maxScore`, `outcome` and an `entry` matching the [leaderboard data](https://github.com/scales-baby/mcp-oauth-benchmark/blob/main/leaderboard-data.json). Local entries use the host as the name and the endpoint as the source.

## Run the full check

If your server needs sign-in, the command above only sees it from the outside. To check your tools as well, sign in with a **test account**:

```sh
mcp-connector-certifier --url https://your-mcp.example.com/mcp --login
```

Your browser opens twice. The first approval is used to prove that a wrong PKCE verifier is refused. The second one signs in.

Your authorization server has to accept `http://localhost:<port>/callback`, which Claude Code needs as well.

The run calls each tool marked `readOnlyHint: true` when the schema gives it valid inputs, through no required inputs, or `default`, `examples` or `enum` values. For the rest, give it examples:

```json
[
  { "tool": "create_task", "args": { "title": "Test task" } },
  { "tool": "get_task", "args": { "id": "{{create_task.task.id}}" } },
  { "tool": "delete_task", "args": { "id": "{{create_task.task.id}}" } }
]
```

```sh
mcp-connector-certifier --url https://your-mcp.example.com/mcp --login --cases cases.json --allow-writes
```

`{{create_task.task.id}}` takes a value from an earlier result. Tools that are not marked read-only are never called unless they are in your cases file and you pass `--allow-writes`. Neither are tools whose name sounds like a write, or whose hints contradict each other, unless they are in your cases file.

If your server needs no sign-in, or leaves some tools open, the first command already calls its read-only tools. `--no-calls` turns that off.

## Read the result

| Result | Exit code | Meaning |
| --- | --- | --- |
| `READY` | 0 | Every check that applies has run, and none failed |
| `NOT READY` | 1 | At least one check failed |
| `INCOMPLETE` | 2 | Nothing failed, but some checks could not run |
| | 3 | The command could not run |

- **FAIL** breaks a written requirement in Anthropic's docs, the MCP spec or OAuth.
- **WARN** is advice, or something that needs a human look. Wording checks are pattern matching, so they can be wrong.
- **BLOCKED** means the check did not run. It never counts as a pass.

## Use it in GitHub Actions

```yaml
name: Connector check
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:
jobs:
  certify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v7
        with:
          node-version: 24
      - run: npx --yes --allow-remote=all https://github.com/scales-baby/mcp-connector-certifier/releases/download/v1.2.0/mcp-connector-certifier-1.2.0.tgz --url https://your-mcp.example.com/mcp --no-register --allow-incomplete --no-badge
        env:
          MCP_CERTIFIER_TOKEN: ${{ secrets.MCP_TEST_TOKEN }}
```

CI has no browser, so the sign-in checks stay blocked there. `--allow-incomplete` lets the job pass when nothing failed. Leave out the token to check only what is public. If you use one, it has to be valid when the job runs, or the command exits with 3.

## What the full check does to your server

- It registers up to two OAuth clients per run, the way Claude does, and tries to register two unsafe ones that your server should refuse. `--no-register` turns this off.
- It sends broken requests, made-up tokens and odd text such as unmatched brackets and a 10,000 character string.
- It revokes every token it got from `--login` when it is done, if your server has a revocation endpoint.
- It talks only to your server, your sign-in provider and your public pages. There is no telemetry. Tokens are removed from the output.

Only run it against servers you are allowed to test.

## Options

```
Usage: mcp-connector-certifier --url <url> [options]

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

Exit codes: 0 ready, 1 failed, 2 incomplete, 3 could not run.
```

## Every check

### OAuth and discovery

| Check | What it proves | Rule |
| --- | --- | --- |
| `transport.https` | The server uses HTTPS | [Submission](https://claude.com/docs/connectors/building/submission) |
| `transport.no_redirect` | The MCP URL answers without a redirect | [Troubleshooting](https://claude.com/docs/connectors/building/troubleshooting) |
| `transport.origin` | Calls from https://claude.ai are not blocked by origin | [Testing](https://claude.com/docs/connectors/building/testing) |
| `oauth.challenge` | Signed-out calls get a 401 that points to the sign-in metadata | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.bad_token` | A made-up token gets a 401 | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.resource_metadata` | Protected resource metadata names this exact URL | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.server_metadata` | Authorization server metadata is complete | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.pkce_advertised` | Metadata offers PKCE S256 | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.legacy_grants` | No implicit or password sign-in on offer | [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) |
| `oauth.registration` | Claude can register, or use its client metadata document | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.redirect_safety` | Unsafe and unregistered redirect addresses are refused | [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) |
| `oauth.loopback` | Claude Code can return on any local port | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.pkce_enforced` | Sign-in works with PKCE S256 and refuses anything weaker | [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) |
| `oauth.token_errors` | The token endpoint takes form posts and returns standard errors | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.latency` | OAuth endpoints answer well inside Claude's 10 second limit | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.pkce_verified` | A wrong PKCE verifier gets no token | [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) |
| `oauth.token_response` | Sign-in returns a usable token response | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.refresh` | Refreshing works and rotates the refresh token | [Claude authentication](https://claude.com/docs/connectors/building/authentication) |
| `oauth.code_replay` | A used authorization code is refused | [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) |
| `oauth.revocation` | A revoked token stops working | [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) |

### MCP protocol

| Check | What it proves | Rule |
| --- | --- | --- |
| `mcp.start` | The server starts and describes itself over Streamable HTTP | [MCP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) |
| `mcp.version` | An unknown protocol version is negotiated | [MCP spec](https://modelcontextprotocol.io/specification/2025-11-25) |
| `mcp.notification` | Notifications get an empty 202 | [MCP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) |
| `mcp.tools_list` | tools/list returns every tool | [MCP spec](https://modelcontextprotocol.io/specification/2025-11-25) |
| `mcp.prompts_resources` | Prompts and resources on offer can be listed and are clean | [Submission](https://claude.com/docs/connectors/building/submission) |
| `mcp.error_parse` | Broken JSON gets a JSON-RPC parse error | [JSON-RPC](https://www.jsonrpc.org/specification#error_object) |
| `mcp.error_request` | A malformed request gets a JSON-RPC error | [JSON-RPC](https://www.jsonrpc.org/specification#error_object) |
| `mcp.error_method` | An unknown method gets -32601 | [JSON-RPC](https://www.jsonrpc.org/specification#error_object) |
| `mcp.error_tool` | An unknown tool gets a clear error | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `mcp.latency` | tools/list is quick | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `mcp.list_size` | The tool list is frugal with tokens | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |

### Tool definitions

| Check | What it proves | Rule |
| --- | --- | --- |
| `tools.names` | Names are unique and at most 64 characters | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `tools.titles` | Every tool has a title | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `tools.descriptions` | Every tool has a clear description | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `tools.annotations` | Every tool sets readOnlyHint or destructiveHint | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `tools.hint_truth` | Hints match what the tool names say | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `tools.schemas` | Input schemas are valid objects | [MCP spec](https://modelcontextprotocol.io/specification/2025-11-25) |
| `tools.read_write_split` | No catch-all tool mixes safe and unsafe HTTP methods | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `tools.api_reference` | Freeform query tools name the API they call | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |

### Prompt injection and policy

| Check | What it proves | Rule |
| --- | --- | --- |
| `policy.injection` | Tool text has no instruction hijacking | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `policy.hidden_text` | Tool text has nothing hidden, encoded or lookalike | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `policy.instructions` | Server instructions are clean | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `policy.conversation_input` | No tool asks for the conversation or Claude's memory | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `policy.unsupported_use` | No tool looks like money transfer or AI media generation | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |

### Tool calls

| Check | What it proves | Rule |
| --- | --- | --- |
| `calls.reads` | Every read-only tool returns a result | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `calls.writes` | Every other tool returns a result | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `calls.input_errors` | Wrong inputs are refused with a useful message | [Review criteria](https://claude.com/docs/connectors/building/review-criteria) |
| `calls.odd_inputs` | Odd inputs do not crash a tool | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `calls.clean_responses` | Responses contain no hijacking or hidden text | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `calls.no_leaks` | Responses leak no credentials or stack traces | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `calls.response_size` | Responses fit Claude's size limit | [Claude limits](https://claude.com/docs/connectors/building#design-within-the-size-and-timeout-limits) |

### Public pages

| Check | What it proves | Rule |
| --- | --- | --- |
| `pages.privacy` | The privacy policy is public | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `pages.privacy_content` | The privacy policy covers collection, use, sharing, retention and contact | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `pages.docs` | The documentation is public | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `pages.docs_content` | The documentation covers setup, troubleshooting and three example prompts | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `pages.support` | There is a public support contact | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |
| `pages.finished` | No template text is left on these pages | [Directory policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy) |

## Use it from code

```ts
import { certify, format } from "mcp-connector-certifier";

const report = await certify({ url: "https://your-mcp.example.com/mcp" });
console.log(format(report));
if (report.verdict === "not_ready") process.exitCode = 1;
```

`directoryCheck(url)` and `formatDirectory(report)` do the same for the readiness check.

## What it cannot tell you

A pass is not approval. Anthropic makes the final call. This tool cannot tell whether a description is honest, whether you own the API you call, or how your connector feels in a real chat. Before you submit, [add your server as a custom connector](https://claude.com/docs/connectors/building/testing) and use every tool once.

The rules were checked against Anthropic's docs in December 2026. If one has changed, please [open an issue](https://github.com/scales-baby/mcp-connector-certifier/issues) with a link.

## Contribute

```sh
npm ci
npm test
```

Each check has at least one planted fault in `tests/certifier.test.mts` that proves it works. The readiness checks have theirs in `tests/directory.test.mts`. Please add one with any new check.

## License

[MIT](LICENSE). This is an independent project, not made or endorsed by Anthropic.

Built while shipping [Nest](https://nest.scales.baby), a zero-install personal OS for Claude.
