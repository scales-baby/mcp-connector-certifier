import type { Report } from "./certifier.js";

const NEST = "https://nest.scales.baby";
const status = { ready: "ready", not_ready: "needs-work", incomplete: "blocked" } as const;

export function badge(endpoint: string, result: Report["verdict"] | number | null) {
  const query = typeof result === "number" ? `score=${result * 20}` : `status=${result === null ? "blocked" : status[result]}`;
  const image = `${NEST}/api/mcp-badge?${query}`;
  const checker = new URL("/mcp-checker/", NEST);
  // Keep Markdown delimiters inside the parameter, never in the link syntax.
  // Do not turn credentials or a signed link into a shareable URL.
  const url = new URL(endpoint);
  url.hash = "";
  const sensitive = [...url.searchParams.keys()].some((key) => /token|secret|password|signature|credential|key|^(?:sig|code|auth)$/i.test(key));
  if (!sensitive && !url.username && !url.password) {
    checker.searchParams.set("url", url.pathname === "/" && !url.search ? url.origin : url.href);
  }
  const checkerUrl = checker.href;
  return { badgeMarkdown: `[![MCP OAuth Check](${image})](${checkerUrl})`, checkerUrl };
}
