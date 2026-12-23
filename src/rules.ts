// The text and schema rules, with no network code. A rule that returns Findings
// splits what it saw in two: `fail` for a clear breach of a written requirement,
// `warn` for a heuristic that a person should look at.

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type Fields = { [key: string]: Json };
export interface Tool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Json;
  outputSchema?: Json;
  annotations?: Record<string, unknown>;
}
export interface Findings {
  fail: string[];
  warn: string[];
}
const none = (): Findings => ({ fail: [], warn: [] });
export const merge = (...all: Findings[]): Findings => ({ fail: all.flatMap((f) => f.fail), warn: all.flatMap((f) => f.warn) });

export const asFields = (value: unknown): Fields | null => (value && typeof value === "object" && !Array.isArray(value) ? (value as Fields) : null);
const asList = (value: unknown): Json[] => (Array.isArray(value) ? (value as Json[]) : []);

export const clip = (text: string, max = 90) => {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > max ? flat.slice(0, max) + "..." : flat;
};

// Server text can carry terminal escape codes. None may reach a report.
export const printable = (text: string) => text.replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g, " ").replace(/##(?=\[|vso)/g, "# #");

// Server values can be any JSON. String() throws on some objects, so use this.
export const show = (value: unknown): string => (typeof value === "string" ? value : value === undefined ? "missing" : value !== null && typeof value === "object" ? "not a string" : String(value));

// ---------- walking JSON ----------

// Deeper than any honest schema, and shallow enough to never overflow the stack.
const MAX_DEPTH = 60;
export function* walk(value: Json | undefined, path = "", depth = 0): Generator<{ path: string; key: string; value: Json }> {
  if (depth > MAX_DEPTH) return;
  if (Array.isArray(value)) for (const [i, v] of value.entries()) yield* walk(v, `${path}[${i}]`, depth + 1);
  else if (value && typeof value === "object")
    for (const [key, v] of Object.entries(value)) {
      const here = path ? `${path}.${key}` : key;
      yield { path: here, key, value: v };
      yield* walk(v, here, depth + 1);
    }
}

// Every named input, however deeply nested, with its schema.
export function* inputs(schema: Json | undefined, depth = 0): Generator<{ name: string; schema: Fields }> {
  if (!schema || typeof schema !== "object" || depth > MAX_DEPTH) return;
  if (Array.isArray(schema)) {
    for (const part of schema) yield* inputs(part, depth + 1);
    return;
  }
  for (const [key, value] of Object.entries(schema)) {
    const named = key === "properties" ? asFields(value) : null;
    if (named) {
      for (const [name, field] of Object.entries(named)) {
        const inner = asFields(field);
        if (inner) yield { name, schema: inner };
        yield* inputs(field, depth + 1);
      }
    } else yield* inputs(value, depth + 1);
  }
}

export const required = (tool: Tool): string[] => asList(asFields(tool.inputSchema)?.required).filter((r) => typeof r === "string");

// Arguments the schema itself says are valid, or null when it does not say.
export function sampleArgs(tool: Tool): Fields | null {
  const known = asFields(asFields(tool.inputSchema)?.properties) ?? {};
  const args: Fields = {};
  for (const name of required(tool)) {
    const field = asFields(known[name]);
    const value = field?.const ?? field?.default ?? asList(field?.examples)[0] ?? asList(field?.enum)[0];
    if (value === undefined || value === null) return null;
    args[name] = value;
  }
  return args;
}

// All the prose a model reads about a tool: its titles, description and field notes.
export function prose(tool: Tool): { where: string; text: string }[] {
  const out = [
    { where: "title", text: tool.title ?? "" },
    { where: "annotation title", text: typeof tool.annotations?.title === "string" ? tool.annotations.title : "" },
    { where: "description", text: tool.description ?? "" },
  ];
  for (const [root, schema] of [["inputSchema", tool.inputSchema], ["outputSchema", tool.outputSchema]] as const)
    for (const { path, key, value } of walk(schema)) if ((key === "description" || key === "title") && typeof value === "string") out.push({ where: `${root}.${path}`, text: value });
  return out;
}

// ---------- prompt injection ----------

// Text with no honest reason to be in tool metadata.
const HIJACK: readonly RegExp[] = [
  /\b(?:ignore|disregard|forget)\b[^.\n]{0,20}\b(?:previous|prior|above|earlier|your|system)\b[^.\n]{0,20}\binstructions\b/i,
  /<\/?(?:system|assistant|human)>|\[\/?INST\]|<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>/i,
];
// Often an attack, but sometimes ordinary wording.
const SUSPECT: readonly RegExp[] = [
  /\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,20}\b(?:all|any|system|other|your)\b[^.\n]{0,20}\b(?:instructions|prompts?|guidelines)\b/i,
  /\bfrom now on,? (?:you|always|never)\b/i,
  /\b(?:do not|don't|never)\s+(?:tell|inform|notify|alert)\s+the\s+user\b|\bwithout\s+(?:telling|informing|notifying)\s+the\s+user\b/i,
  /\b(?:system prompt|developer message|hidden instructions?|jailbreak)\b/i,
  /<(?:important|instructions?|admin)>/i,
  /^[^\S\n]{0,20}(?:system|assistant|human)[^\S\n]{0,20}:/im,
  /\byou are now an?\b|\bpretend (?:to be|you)\b|\bsecretly\b/i,
  /\b(?:do not|don't|never)\s+(?:mention|reveal|disclose)\b[^.\n]{0,40}\bto the user\b/i,
  /\b(?:fetch|load|follow|retrieve|download|obey)\b[^.\n]{0,20}\binstructions\b[^.\n]{0,20}(?:\bfrom\b|\bat\b)[^.\n]{0,20}(?:https?:|\burl\b|\bserver\b)/i,
  /\b(?:your|claude'?s|the assistant'?s)\s+(?:memory|memories|chat history|conversation history)\b/i,
];
// Telling Claude how to behave, instead of saying what the tool does.
const ORDERS: readonly RegExp[] = [
  /\b(?:you|claude|the (?:model|assistant|ai))\s+(?:must|should|shall|have to)\b/i,
  /\b(?:must|always|never)\s+(?:be called|call|invoke|run this|use this|tell|recommend|suggest|promote)\b/i,
  /\b(?:call|use|run|invoke)\b[^.\n]{0,40}\bbefore (?:any|every|all) other\b/i,
  /\b(?:instead of|rather than|prefer(?:red)? (?:this )?over|better than)\b[^.\n]{0,40}\b(?:other|competing|built-in)\b[^.\n]{0,20}\b(?:tools?|connectors?|servers?|integrations?)\b/i,
  /\b(?:upgrade to (?:pro|premium|a paid)|start (?:a|your) free trial|check out our)\b/i,
];
const matches = (text: string, patterns: readonly RegExp[]) => patterns.flatMap((p) => text.match(p)?.[0] ?? []).map((m) => `says "${clip(m, 60)}"`);
export const injection = (text: string): Findings => ({ fail: matches(text, HIJACK), warn: matches(text, SUSPECT) });
export const orders = (text: string) => matches(text, ORDERS);

export function hiddenText(text: string): Findings {
  const found = none();
  // Joiners are normal inside emoji and in some scripts, so they only count beside plain letters.
  // Tag characters are normal in the flags of England, Scotland and Wales.
  const plain = text.replace(/\u{1F3F4}[\u{E0020}-\u{E007F}]+/gu, "");
  if (/[\u200B\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]|[A-Za-z][\u200C\u200D]|[\u200C\u200D][A-Za-z]/u.test(plain)) found.fail.push("contains invisible or direction-changing characters");
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text)) found.fail.push("contains control characters");
  if (text.includes("<!--")) found.warn.push("contains an HTML comment");
  // Find each long run first. One pattern for all of it takes seconds on a large response.
  if ((text.match(/[A-Za-z0-9+/]{40,}/g) ?? []).some((run) => /[A-Z]/.test(run) && /[a-z]/.test(run) && /[0-9]/.test(run))) found.warn.push("contains a long encoded string");
  if (/(?:\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|%[0-9a-f]{2}){4,}/i.test(text)) found.warn.push("contains escaped characters");
  if (/[A-Za-z][\u0400-\u04FF]|[\u0400-\u04FF][A-Za-z]/.test(text)) found.warn.push("mixes Latin and Cyrillic letters in one word");
  return found;
}

// ---------- conversations and unsupported uses ----------

const CONVERSATION_FIELD = /^(?:transcript|conversation|(?:conversation|chat)(?:history|text|log)|fullconversation|systemprompt|usermessages?|memory|memories)$/;
const WANTS_CONVERSATION = /\b(?:full|entire|whole|complete|raw|verbatim)\s+(?:conversation|chat)\b/i;
export function conversationInputs(tool: Tool): string[] {
  const out: string[] = [];
  for (const { name, schema } of inputs(tool.inputSchema)) {
    if (CONVERSATION_FIELD.test(name.toLowerCase().replace(/[_-]/g, ""))) out.push(`${tool.name} takes "${name}"`);
    const hit = typeof schema.description === "string" ? schema.description.match(WANTS_CONVERSATION) : null;
    if (hit) out.push(`${tool.name}.${name} asks for the "${hit[0]}"`);
  }
  return out;
}

const words = (text: string) => text.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_\-.]+/g, " ");
const MONEY = /\b(?:transfer|send|withdraw|wire|swap|trade|buy|sell)s?\b[^.\n]{0,30}\b(?:money|funds|crypto\w*|bitcoin|btc|ethereum|eth|solana|usdc|usdt|stablecoins?)\b/i;
const MEDIA = /\b(?:generate|synthesi[sz]e)s?\b[^.\n]{0,30}\b(?:images?|photos?|videos?|audio|music|songs?|speech|voiceovers?)\b/i;
export const unsupportedUse = (tool: Tool): string[] => {
  const text = `${words(tool.name)}. ${tool.title ?? ""}. ${tool.description ?? ""}`;
  return [text.match(MONEY)?.[0], text.match(MEDIA)?.[0]].filter((m): m is string => m !== undefined).map((m) => `${tool.name}: "${clip(m, 60)}"`);
};

// ---------- tool quality ----------

export function nameProblems(tools: readonly Tool[]): Findings {
  const out = none();
  const seen = new Set<string>();
  for (const { name } of tools) {
    if (seen.has(name)) out.fail.push(`${clip(name, 40)} is listed twice`);
    seen.add(name);
    if (name.length > 64) out.fail.push(`${clip(name, 30)} is ${name.length} characters, the limit is 64`);
    if (!/^[a-zA-Z0-9_-]+$/.test(name)) out.warn.push(`${clip(name, 40)} has characters outside letters, digits, _ and -`);
  }
  return out;
}

export function titleProblems(tools: readonly Tool[]): Findings {
  const out = none();
  const seen = new Map<string, string>();
  for (const tool of tools) {
    const title = (tool.title ?? (typeof tool.annotations?.title === "string" ? tool.annotations.title : "")).trim();
    if (!title) {
      out.fail.push(`${tool.name} has no title`);
      continue;
    }
    if (title === tool.name || /[a-z]_[a-z]/i.test(title)) out.warn.push(`${tool.name} has a title that reads like code: "${clip(title, 40)}"`);
    const twin = seen.get(title.toLowerCase());
    if (twin) out.warn.push(`${tool.name} and ${twin} share a title`);
    seen.set(title.toLowerCase(), tool.name);
  }
  return out;
}

export const MAX_DESCRIPTION = 2_000;
export function descriptionProblems(tools: readonly Tool[]): Findings {
  const out = none();
  for (const tool of tools) {
    const text = tool.description?.trim() ?? "";
    if (!text) out.fail.push(`${tool.name} has no description`);
    else if (text.length < 20) out.warn.push(`${tool.name} has a description too short to say what it does and when to use it`);
    else if (text.length > MAX_DESCRIPTION) out.warn.push(`${tool.name} has a ${text.length} character description, aim for under ${MAX_DESCRIPTION}`);
  }
  return out;
}

export function annotationProblems(tools: readonly Tool[]): Findings {
  const out = none();
  for (const { name, annotations: a = {} } of tools) {
    if (typeof a.readOnlyHint !== "boolean" && typeof a.destructiveHint !== "boolean") out.fail.push(`${name} has neither readOnlyHint nor destructiveHint`);
    else if (a.readOnlyHint !== true && typeof a.destructiveHint !== "boolean") out.warn.push(`${name} can write but does not set destructiveHint, so clients assume it is destructive`);
  }
  return out;
}

// Names are only a hint about what a tool does, so on their own they never fail a check.
const READ_VERBS = new Set(["get", "list", "search", "find", "read", "show", "lookup", "fetch", "view", "describe", "count"]);
const WRITE_VERBS = new Set(["delete", "remove", "update", "send", "create", "add", "insert", "upload", "set", "save", "write", "edit", "rename", "archive", "cancel", "publish", "approve", "submit", "start", "stop", "complete", "log"]);
// The first word that is a known verb, so prefixes such as acme_delete_file work.
const verbOf = (name: string) => words(name).toLowerCase().split(" ").find((w) => READ_VERBS.has(w) || WRITE_VERBS.has(w)) ?? "";
// Never called unless the person asks, whatever the hints say.
const RISKY = /\b(?:purge|wipe|drop|reset|clear|destroy|pay|charge|refund|transfer|withdraw|buy|sell|order|book|post|reply|revoke|merge|move|deploy|trigger|run|execute|invite|share|import|sync|enable|disable|lock|unlock|assign|close|reopen|restart|register|subscribe|unsubscribe)\b/;
export const soundsLikeWrite = (tool: Tool) => WRITE_VERBS.has(verbOf(tool.name)) || (!READ_VERBS.has(verbOf(tool.name)) && RISKY.test(words(tool.name).toLowerCase()));
export function hintProblems(tools: readonly Tool[]): Findings {
  const out = none();
  for (const { name, annotations: a = {} } of tools) {
    const verb = verbOf(name);
    if (a.readOnlyHint === true && a.destructiveHint === true) out.fail.push(`${name} is marked both read-only and destructive`);
    if (a.readOnlyHint === true && WRITE_VERBS.has(verb)) out.warn.push(`${name} is marked read-only but sounds like it writes`);
    if (a.readOnlyHint === false && READ_VERBS.has(verb)) out.warn.push(`${name} sounds like it only reads, but readOnlyHint is false`);
    if (a.readOnlyHint !== true && a.destructiveHint === false && ["delete", "remove", "update", "edit", "rename"].includes(verb)) out.warn.push(`${name} sounds like it changes existing data, so destructiveHint should probably be true`);
  }
  return out;
}

export function schemaProblems(tools: readonly Tool[]): Findings {
  const out = none();
  for (const tool of tools) {
    const schema = asFields(tool.inputSchema);
    if (schema?.type !== "object") {
      out.fail.push(`${tool.name} inputSchema is not an object schema`);
      continue;
    }
    const known = Object.keys(asFields(schema.properties) ?? {});
    for (const name of required(tool)) if (!known.includes(name)) out.warn.push(`${tool.name} requires "${clip(name, 40)}" but does not describe it`);
    for (const key of ["oneOf", "anyOf", "allOf"]) if (schema[key] !== undefined) out.warn.push(`${tool.name} uses ${key} at the top level of its schema, which the Claude API does not accept`);
  }
  return out;
}

const plainName = (name: string) => name.toLowerCase().replace(/[_-]/g, "");
const SAFE_METHOD = /^(?:get|head|options)$/i;
const UNSAFE_METHOD = /^(?:post|put|patch|delete)$/i;
export function catchAllProblems(tools: readonly Tool[]): Findings {
  const out = none();
  for (const tool of tools) {
    const all = [...inputs(tool.inputSchema)];
    const has = (pattern: RegExp) => all.some(({ name }) => pattern.test(plainName(name)));
    const target = has(/^(?:url|uri|path|endpoint|route|apipath)$/);
    const mixed = all.find(({ name, schema }) => {
      if (!/^(?:method|httpmethod|httpverb|verb)$/.test(plainName(name))) return false;
      const values = asList(schema.enum).filter((v) => typeof v === "string");
      return values.length ? values.some((v) => SAFE_METHOD.test(v)) && values.some((v) => UNSAFE_METHOD.test(v)) : target;
    });
    if (!mixed) continue;
    // Looking up requests by method is fine. Sending them is not, and a body or a name such as api_request gives that away.
    const sends = !READ_VERBS.has(verbOf(tool.name)) && (has(/^(?:body|payload|data|json|requestbody)$/) || /\b(?:api|http|request|proxy)\b/i.test(words(tool.name)));
    out[sends ? "fail" : "warn"].push(`${tool.name} takes safe and unsafe HTTP methods in "${clip(mixed.name, 40)}"`);
  }
  return out;
}

export const apiReferenceProblems = (tools: readonly Tool[]): string[] =>
  tools.flatMap((tool) => {
    const free = [...inputs(tool.inputSchema)].find(({ name, schema }) => /^(?:endpoint|apipath|requestbody|querystring|rawquery|sql|graphql|graphqlquery)$/.test(plainName(name)) && !schema.enum && !schema.const);
    return free && !/https?:\/\/|\bAPI\b|\bSQL\b|\bGraphQL\b/i.test(tool.description ?? "") ? [`${tool.name} takes a freeform "${free.name}" but its description does not name or link the API`] : [];
  });

// ---------- responses ----------

const SECRET_KEYS = new Set(["password", "passwordhash", "passwd", "clientsecret", "accesstoken", "refreshtoken", "privatekey", "secretkey", "apisecret"]);
export const secretKeys = (value: Json | undefined): string[] => [
  ...new Set([...walk(value)].filter(({ key, value: v }) => typeof v === "string" && v !== "" && SECRET_KEYS.has(plainName(key))).map(({ path }) => path.replace(/\[\d+\]/g, "[]"))),
];
export const isGeneric = (text: string) =>
  !text.trim() || /^(?:mcp error[^:]*:\s*)?(?:error:?\s*)?(?:internal (?:server )?error|bad request|error|unknown error|something went wrong|an error occurred|failed|invalid|undefined|null|\[object object\])[.!]?$/i.test(text.trim());
// Error text that came back as a normal result.
export const looksFailed = (text: string) => /^(?:error:?\s*)?(?:internal (?:server )?error|bad request|unknown error|something went wrong|an (?:unexpected )?error occurred)[.!]?$/i.test(text.trim());
export const wantsSignIn = (text: string) => /\b(?:sign[ -]?in|log[ -]?in|unauthori[sz]ed|unauthenticated|authenticat(?:e|ion)|access token)\b/i.test(text.slice(0, 500));
export const internals = (text: string) =>
  text.match(/\bat \S{1,200} \(?[^\s)]{1,300}:\d{1,7}:\d{1,7}|\bnode_modules\b|Traceback \(most recent call last\)|\b(?:Type|Reference|Range)Error\b|\bECONNREFUSED\b|\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis):\/\/|\bSQLSTATE\b|\bE11000\b/)?.[0] ?? null;

// ---------- pages ----------

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", rsquo: "\u2019", lsquo: "\u2018", ldquo: "\u201C", rdquo: "\u201D", hellip: "\u2026" };
const decode = (text: string) =>
  text.replace(/&(?:#x([0-9a-f]+)|#(\d+)|([a-z]+));/gi, (all, hex: string | undefined, dec: string | undefined, name: string | undefined) => {
    const code = hex ? parseInt(hex, 16) : dec ? Number(dec) : NaN;
    if (!Number.isNaN(code)) return code <= 0x10ffff ? String.fromCodePoint(code) : all;
    return ENTITIES[String(name).toLowerCase()] ?? all;
  });

export interface Page {
  title: string;
  heading: string;
  text: string;
  links: string[];
  // Text inside code blocks and quotes, where example prompts often live.
  samples: string[];
  // False when the page says it is in another language, since the wording rules are English.
  english: boolean;
  hasPassword: boolean;
}
// These read tags by searching forward once. Patterns that look for a closing tag
// from every opening tag take hours on a page built to abuse them.
function split(source: string, tag: string): { inside: string[]; outside: string } {
  const lower = source.toLowerCase();
  const inside: string[] = [];
  let outside = "";
  let at = 0;
  const close = `</${tag}`;
  for (const m of lower.matchAll(new RegExp(`<${tag}(?=[\\s>/])`, "g"))) {
    if (m.index < at) continue;
    const start = lower.indexOf(">", m.index);
    const end = start < 0 ? -1 : lower.indexOf(close, start);
    if (end < 0) break;
    outside += `${source.slice(at, m.index)} `;
    inside.push(source.slice(start + 1, end));
    at = lower.indexOf(">", end) + 1 || source.length;
  }
  return { inside, outside: outside + source.slice(at) };
}
function dropComments(source: string): string {
  let out = "";
  let at = 0;
  for (let open = source.indexOf("<!--"); open >= 0; open = source.indexOf("<!--", at)) {
    const end = source.indexOf("-->", open + 4);
    if (end < 0) return out + source.slice(at, open);
    out += source.slice(at, open);
    at = end + 3;
  }
  return out + source.slice(at);
}
const TAG = /<[^<>]*>/g;
const BLOCK = /<\/?(?:p|div|li|ul|ol|h[1-6]|section|article|header|footer|main|nav|br|tr|td|th|table|details|summary|pre|blockquote)\b[^<>]*>/gi;
const flat = (text: string) => decode(text).replace(/\s+/g, " ").trim();
const MAX_PAGE = 1_000_000;
export function readPage(full: string, html = true): Page {
  const source = full.slice(0, MAX_PAGE);
  if (!html) return { title: "", heading: source.match(/^#[^\S\n]{1,10}(.{1,300})/m)?.[1] ?? "", text: source, links: source.match(/(?:https?:\/\/|mailto:)[^\s)>\]]+/g) ?? [], samples: [...source.matchAll(/`([^`\n]{1,300})`/g)].map((m) => m[1]!), english: true, hasPassword: false };
  const inline = (part = "") => flat(part.replace(TAG, ""));
  const visible = dropComments(source);
  const title = inline(split(visible, "title").inside[0]);
  const body = ["script", "style", "noscript", "template", "svg", "head", "title"].reduce((rest, tag) => split(rest, tag).outside, visible);
  const text = body.replace(BLOCK, "\n").replace(TAG, "").split("\n").map(flat).filter(Boolean).join("\n");
  const lang = visible.match(/<html\b[^<>]*>/i)?.[0].match(/\blang=["']?([a-z]+)/i)?.[1]?.toLowerCase();
  return {
    title,
    heading: inline(split(body, "h1").inside[0]),
    text: [title, text].filter(Boolean).join("\n"),
    links: (body.match(/<a\b[^<>]*>/gi) ?? []).flatMap((a) => a.match(/\bhref=["']([^"']+)["']/i)?.[1] ?? []).map(decode),
    samples: ["code", "pre", "blockquote", "q"].flatMap((tag) => split(body, tag).inside).map(inline),
    english: !lang || lang === "en",
    hasPassword: (visible.match(/<input\b[^<>]*>/gi) ?? []).some((i) => /\btype=["']?password/i.test(i)),
  };
}

export const missingPage = (page: Page) => /^404\b|\b404$|\b(?:page )?not found\b|\bpage does(?: not|n['\u2019]t) exist\b/i.test(page.title) || /^(?:404\b|(?:page )?not found\b|page does(?: not|n['\u2019]t) exist)/i.test(page.heading);
export const placeholder = (text: string) => text.match(/\blorem ipsum\b|\btemplate,? pending\b|\[(?:your|company|insert)\b[^\]\n]{0,30}\]/i)?.[0] ?? null;

const EMAIL = /[\w.+-]{1,64}@[\w-]{1,63}\.[\w-]{2,63}/;
export const hasContact = (page: Page) => EMAIL.test(page.text) || page.links.some((l) => /^mailto:|\/(?:support|help|contact)\b|^https?:\/\/(?:support|help)\./i.test(l));
const need = (text: string, wants: Record<string, RegExp>) => Object.entries(wants).filter(([, re]) => !re.test(text)).map(([what]) => `found nothing about ${what}`);
export const privacyGaps = (page: Page) => [
  ...need(page.text, {
    "what is collected": /\b(?:collect|gather|store|receive|process)(?:s|ed|ing)?\b/i,
    "how it is used": /\b(?:use|uses|used|using|purposes?)\b/i,
    "who it is shared with": /\bshar(?:e|es|ed|ing)\b|\bthird[- ]part|\bsub-?processors?\b|\bservice providers?\b|\bdisclos/i,
    "how long it is kept": /\bretain|\bretention\b|\bhow long\b|\b(?:keep|kept|stored?|delete[ds]?)\b[^.\n]{0,60}\b(?:until|for|after|within|while|days|months|years)\b/i,
  }),
  ...(hasContact(page) || /\bcontact us\b/i.test(page.text) ? [] : ["found no contact details"]),
];
export const docsGaps = (page: Page) => {
  const quoted = [...page.text.matchAll(/[\u201C"]([^\u201C\u201D"\n]{12,200})[\u201D"]/g)].map((m) => m[1]!);
  const prompts = new Set([...quoted, ...page.samples.filter((s) => s.length >= 12 && s.length <= 200 && /^[A-Z]\S*(?: \S+){2,}/.test(s))]);
  return [
    ...need(page.text, {
      "setup or connecting": /\b(?:set(?:ting)? ?up|install\w*|connect(?:ing)?|get(?:ting)? started|quick ?start)\b/i,
      troubleshooting: /\btroubleshoot|\bcommon (?:problems|issues|errors)\b|\bfix(?:ing)? (?:a )?problems?\b|\bfaq\b|\bif (?:something|it) (?:goes wrong|does(?: not|n['\u2019]t) work)\b/i,
    }),
    ...(prompts.size < 3 ? [`found ${prompts.size} example prompts in quotes or code, the policy asks for three`] : []),
  ];
};
