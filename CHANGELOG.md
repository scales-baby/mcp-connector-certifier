# Changelog

## 1.2.0 (2026-12-23)

- New `--directory-check` flag. It checks signed out whether a remote MCP server has what Claude's Connectors Directory needs: HTTPS, a 401 that points to the protected resource metadata, authorization server metadata, PKCE `S256`, the `refresh_token` grant, client registration, and links to a privacy policy and documentation.
- It only reads public metadata. It never signs in, registers a client or calls a tool.
- `--json` adds a `directoryCheck` object with `ready`, `passed`, `failed`, `warnings`, `blocked`, `notApplicable` and the list of `checks`.
- It works with `--summary`, `--strict`, `--require-auth`, `--allow-incomplete` and the README badge, which links to the [Nest MCP checker](https://nest.scales.baby/mcp-checker/).
- New exports for code: `directoryCheck` and `formatDirectory`.

## 1.1.0 (2026-12-23)

- New `--summary` flag with the five signed-out OAuth checks from the [remote MCP leaderboard](https://nest.scales.baby/mcp-leaderboard/).
- Every report ends with a README badge. `--no-badge` leaves it out.
- A bare `--json` writes only JSON to stdout.

## 1.0.0 (2026-12-23)

- First release, with 57 checks on OAuth, the MCP protocol, tools, tool calls and public pages.
