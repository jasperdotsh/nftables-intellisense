import type { Analysis, SymbolDef } from "./analyzer.ts";
import { tableKey } from "./analyzer.ts";
import type { Token } from "./lexer.ts";
import {
  CHAIN_BODY_KEYWORDS,
  CHAIN_TYPES,
  COMMAND_OBJECTS,
  COMMAND_VERBS,
  CT_KEYS,
  DATA_TYPES,
  EXPRESSION_KEYWORDS,
  FAMILIES,
  FAMILY_NAMES,
  FIB_KEYS,
  FLOWTABLE_BODY_KEYWORDS,
  HOOKS_BY_FAMILY,
  HOOK_DOCS,
  META_KEYS,
  POLICIES,
  PRIORITIES,
  PROTOCOLS,
  PROTOCOL_MAP,
  SET_BODY_KEYWORDS,
  SET_FLAGS,
  SET_POLICIES,
  STATEMENTS,
  TABLE_BODY_KEYWORDS,
  TABLE_FLAGS,
  TOP_LEVEL_KEYWORDS,
  UNQUALIFIED_META,
  VERDICTS,
  META_MAP,
  type Doc,
  type FieldDoc,
} from "./knowledge.ts";
import type { Block, Context, Node, Statement } from "./parser.ts";
import { walkRule, walkTypeof, type Expect, type RuleSink } from "./rules.ts";
import { comparePositions, type Position } from "./types.ts";

export type CompletionKind =
  | "keyword"
  | "field"
  | "value"
  | "variable"
  | "set"
  | "chain"
  | "table"
  | "type"
  | "snippet"
  | "verdict"
  | "module"
  | "property";

export interface CompletionItem {
  label: string;
  kind: CompletionKind;
  detail?: string;
  documentation?: string;
  /** Text to insert (defaults to label). */
  insertText?: string;
  /** If true, insertText uses LSP snippet syntax ($1, ${1:x}, $0). */
  snippet?: boolean;
  /** Sort key; lower sorts first. */
  sortText?: string;
}

export interface CompletionResult {
  items: CompletionItem[];
  /** The word being completed (to compute the replace range). */
  prefixStart: Position;
}

const nullSink: RuleSink = { diagnostic() {}, info() {}, chainRef() {} };

function docItems(docs: readonly Doc[], kind: CompletionKind, detail?: string, sort = "1"): CompletionItem[] {
  return docs.map((d) => ({
    label: d.name,
    kind,
    detail,
    documentation: d.doc + (d.example ? `\n\n\`\`\`nft\n${d.example}\n\`\`\`` : ""),
    sortText: sort + d.name,
  }));
}

function wordItems(words: readonly string[], kind: CompletionKind, detail?: string, sort = "1"): CompletionItem[] {
  return words.map((w) => ({ label: w, kind, detail, sortText: sort + w }));
}

function fieldItems(fields: readonly FieldDoc[], owner: string): CompletionItem[] {
  return fields.map((f) => ({
    label: f.name,
    kind: "field" as const,
    detail: `${owner} ${f.name}${f.type ? ` (${f.type})` : ""}`,
    documentation: f.doc,
    sortText: "1" + f.name,
  }));
}

const SNIPPETS_ROOT: CompletionItem[] = [
  {
    label: "table (snippet)",
    kind: "snippet",
    detail: "table with input/forward/output chains",
    insertText:
      "table ${1|inet,ip,ip6,arp,bridge,netdev|} ${2:filter} {\n\tchain input {\n\t\ttype filter hook input priority filter; policy ${3|drop,accept|};\n\n\t\tct state established,related accept\n\t\tct state invalid drop\n\t\tiifname \"lo\" accept\n\t\t$0\n\t}\n\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n\n\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n}",
    snippet: true,
    sortText: "0table",
  },
  { label: "define (snippet)", kind: "snippet", detail: "define NAME = value", insertText: "define ${1:NAME} = ${2:value}", snippet: true, sortText: "0define" },
  { label: "include (snippet)", kind: "snippet", detail: 'include "file"', insertText: 'include "${1:/etc/nftables.d/*.nft}"', snippet: true, sortText: "0include" },
  { label: "flush ruleset", kind: "snippet", detail: "Remove all tables", insertText: "flush ruleset", sortText: "0flush" },
];

function tableSnippets(family: string): CompletionItem[] {
  const hooks = (HOOKS_BY_FAMILY[family] ?? []).join(",");
  const types = CHAIN_TYPES.filter((t) => t.families.includes(family)).map((t) => t.name).join(",");
  return [
    {
      label: "chain (base chain)",
      kind: "snippet",
      detail: "chain attached to a netfilter hook",
      insertText: `chain \${1:input} {\n\ttype \${2|${types}|} hook \${3|${hooks}|} priority \${4:filter}; policy \${5|accept,drop|};\n\t$0\n}`,
      snippet: true,
      sortText: "0chain-base",
    },
    { label: "chain (regular)", kind: "snippet", detail: "chain used as jump/goto target", insertText: "chain ${1:name} {\n\t$0\n}", snippet: true, sortText: "0chain-reg" },
    {
      label: "set (snippet)",
      kind: "snippet",
      detail: "named set",
      insertText: "set ${1:name} {\n\ttype ${2|ipv4_addr,ipv6_addr,inet_service,ether_addr,ifname,mark|}\n\t${3:flags interval}\n\telements = { $0 }\n}",
      snippet: true,
      sortText: "0set",
    },
    {
      label: "map (snippet)",
      kind: "snippet",
      detail: "named map",
      insertText: "map ${1:name} {\n\ttype ${2:inet_service} : ${3:verdict}\n\telements = { $0 }\n}",
      snippet: true,
      sortText: "0map",
    },
  ];
}

function statementItems(): CompletionItem[] {
  return [
    ...docItems(VERDICTS, "verdict", "verdict", "3"),
    ...docItems(STATEMENTS, "keyword", "statement", "4"),
    ...docItems(EXPRESSION_KEYWORDS, "keyword", "expression", "2"),
    ...PROTOCOLS.map((p) => ({ label: p.name, kind: "module" as const, detail: "protocol header", documentation: p.doc, sortText: "2" + p.name })),
    ...[...UNQUALIFIED_META].map((m) => ({ label: m, kind: "field" as const, detail: "meta (unqualified)", documentation: META_MAP.get(m)?.doc, sortText: "2" + m })),
    { label: "ct state established,related accept", kind: "snippet", detail: "accept established connections", insertText: "ct state established,related accept", sortText: "5ct-est" },
    { label: "log prefix", kind: "snippet", detail: "log with prefix", insertText: 'log prefix "${1:nft: }" ${2|level warn,level info,group 0|}', snippet: true, sortText: "5log" },
  ];
}

function variableItems(a: Analysis, pos: Position): CompletionItem[] {
  const seen = new Set<string>();
  const items: CompletionItem[] = [];
  for (const v of [...a.variables].reverse()) {
    if (seen.has(v.name)) continue;
    if (v.uri === a.uri && v.visibleFrom && comparePositions(v.visibleFrom, pos) > 0) continue;
    seen.add(v.name);
    items.push({ label: `$${v.name}`, kind: "variable", detail: v.value, documentation: v.detail, insertText: `$${v.name}`, sortText: "0" + v.name });
  }
  return items;
}

function setItems(a: Analysis, table: string | undefined): CompletionItem[] {
  const t = table ? a.tables.get(table) : undefined;
  if (!t) return [];
  const items: CompletionItem[] = [];
  for (const [name, defs] of [...t.sets, ...t.flowtables]) {
    items.push({ label: `@${name}`, kind: "set", detail: defs[0].kind, documentation: setDoc(defs[0]), insertText: `@${name}`, sortText: "0" + name });
  }
  return items;
}

function setDoc(def: SymbolDef): string {
  return "```nft\n" + def.detail + "\n```";
}

function chainItems(a: Analysis, table: string | undefined): CompletionItem[] {
  const t = table ? a.tables.get(table) : undefined;
  if (!t) return [];
  const items: CompletionItem[] = [];
  for (const [name, defs] of t.chains) {
    const base = defs.some((d) => d.block && a.chainBases.get(d.block)?.hook);
    if (base) continue; // cannot jump to base chains
    items.push({ label: name, kind: "chain", detail: defs[0].detail, sortText: "0" + name });
  }
  return items;
}

function expectItems(e: Expect, a: Analysis, table: string | undefined, pos: Position): CompletionItem[] {
  switch (e.kind) {
    case "statement":
      return statementItems();
    case "field": {
      const p = PROTOCOL_MAP.get(e.proto);
      return p ? fieldItems(p.fields, e.proto) : [];
    }
    case "metaKey":
      return fieldItems(META_KEYS, "meta");
    case "ctKey":
      return fieldItems(CT_KEYS, "ct");
    case "fibKey":
      return fieldItems(FIB_KEYS, "fib");
    case "value": {
      const items: CompletionItem[] = [];
      if (e.field?.values) items.push(...wordItems(e.field.values, "value", e.label ?? e.field.name, "0"));
      items.push(...variableItems(a, pos).map((i) => ({ ...i, sortText: "1" + i.label })));
      items.push(...setItems(a, table).map((i) => ({ ...i, sortText: "2" + i.label })));
      return items;
    }
    case "verdict":
      return docItems(VERDICTS, "verdict", "verdict");
    case "chain":
      return chainItems(a, table);
    case "setref":
      return setItems(a, table);
    case "options":
      return docItems(e.options, "keyword");
    case "words":
      return wordItems(e.words, "value", e.doc);
    case "none":
      return [];
  }
}

/** Finds the innermost block containing the position. */
function blockAt(nodes: Node[], pos: Position): Block | null {
  for (const n of nodes) {
    if (n.type !== "block") continue;
    const afterOpen = comparePositions(n.open.range.end, pos) <= 0;
    const beforeClose = !n.close || comparePositions(pos, n.close.range.start) <= 0;
    if (afterOpen && beforeClose) return blockAt(n.body, pos) ?? n;
  }
  return null;
}

/** Finds a block whose header (the part before `{`) contains the position. */
function headerAt(nodes: Node[], pos: Position): Block | undefined {
  for (const n of nodes) {
    if (n.type !== "block") continue;
    if (comparePositions(n.header[0].range.start, pos) < 0 && comparePositions(pos, n.open.range.start) <= 0) return n;
    const afterOpen = comparePositions(n.open.range.end, pos) <= 0;
    const beforeClose = !n.close || comparePositions(pos, n.close.range.start) <= 0;
    if (afterOpen && beforeClose) return headerAt(n.body, pos);
  }
  return undefined;
}

function statementAt(nodes: Node[], pos: Position): Statement | undefined {
  for (const n of nodes) {
    if (n.type !== "statement") continue;
    if (comparePositions(n.tokens[0].range.start, pos) >= 0) continue;
    const end = n.terminator ? n.terminator.range.start : n.tokens[n.tokens.length - 1].range.end;
    if (comparePositions(pos, end) <= 0 || (!n.terminator && pos.line === end.line)) return n;
  }
  return undefined;
}

export function complete(a: Analysis, pos: Position, triggerCharacter?: string): CompletionResult {
  const tokens = a.parsed.tokens;
  // Token at / before the cursor.
  let prefixTok: Token | undefined;
  for (const t of tokens) {
    if (comparePositions(t.range.start, pos) >= 0) break;
    if (comparePositions(pos, t.range.end) <= 0) {
      if (t.kind === "comment" || (t.kind === "string" && (comparePositions(pos, t.range.end) < 0 || t.unterminated))) {
        return { items: [], prefixStart: pos };
      }
      if (t.kind === "word" || t.kind === "variable" || t.kind === "setref") prefixTok = t;
    }
  }
  const prefixStart = prefixTok ? prefixTok.range.start : pos;

  if (prefixTok?.kind === "variable") return { items: variableItems(a, pos), prefixStart };

  // Inside a block header (`table i| hello {`): complete the header like a
  // statement of the enclosing context.
  const header = headerAt(a.parsed.nodes, pos);
  const block = header ? header.parent : blockAt(a.parsed.nodes, pos);
  const ctx: Context = block ? block.kind : "root";
  const table = block ? tableKey(block.family, block.tableName) : undefined;
  const stmtTokens = header ? header.header : statementAt(block ? block.body : a.parsed.nodes, pos)?.tokens;
  const before = stmtTokens ? stmtTokens.filter((t) => comparePositions(t.range.end, prefixStart) <= 0 && t !== prefixTok) : [];

  let items = completeIn(ctx, block, before, a, table, pos, header);
  if (prefixTok?.kind === "setref") items = items.filter((i) => i.kind === "set").length ? items.filter((i) => i.kind === "set") : setItems(a, table);
  // Typing a space after a finished statement should not pop up the generic list.
  if (triggerCharacter === " " && before.length > 0 && items.length > 40) items = [];
  return { items, prefixStart };
}

function lastWord(ts: Token[]): string | undefined {
  return ts.length ? ts[ts.length - 1].text : undefined;
}

function completeIn(ctx: Context, block: Block | null, before: Token[], a: Analysis, table: string | undefined, pos: Position, editing?: Block): CompletionItem[] {
  const first = before[0]?.text;
  const last = lastWord(before);
  const family = block?.family ?? "ip";

  if (first === "define" || first === "redefine") {
    return before.length >= 3 ? variableItems(a, pos) : [];
  }

  switch (ctx) {
    case "root":
      return completeRoot(before, a, pos, editing);
    case "table":
      if (before.length === 0) return [...tableSnippets(family), ...docItems(TABLE_BODY_KEYWORDS, "keyword", "table body")];
      if (first === "flags") return docItems(TABLE_FLAGS, "value", "table flag");
      if (first === "ct" && before.length === 1) return wordItems(["helper", "timeout", "expectation"], "keyword");
      return [];
    case "chain": {
      if (before.length === 0) return [...docItems(CHAIN_BODY_KEYWORDS, "property", "chain property", "6"), ...statementItems()];
      if (first && ["type", "hook", "priority", "policy", "device", "devices"].includes(first)) return completeChainProps(before, block!, a);
      const r = walkRule(before, nullSink, true);
      const items = expectItems(r.expect, a, table, pos);
      if (r.alsoStatement && r.expect.kind !== "statement") items.push(...statementItems().map((i) => ({ ...i, sortText: "9" + i.sortText })));
      return items;
    }
    case "set":
    case "map": {
      if (before.length === 0) return docItems(SET_BODY_KEYWORDS, "property", `${ctx} property`);
      if (first === "type") return last === "type" || last === "." || last === ":" ? docItems(DATA_TYPES, "type", "data type") : [];
      if (first === "typeof") {
        const r = walkTypeof(before.slice(1), nullSink, true);
        return before.length === 1 ? statementItems().filter((i) => i.kind === "module" || i.kind === "field" || i.label === "meta" || i.label === "ct") : expectItems(r.expect, a, table, pos);
      }
      if (first === "flags") return docItems(SET_FLAGS, "value", "set flag");
      if (first === "policy") return docItems(SET_POLICIES, "value", "set policy");
      if (first === "elements") return before.length === 1 ? [{ label: "= { }", kind: "snippet", insertText: "= { $0 }", snippet: true }] : variableItems(a, pos);
      return [];
    }
    case "flowtable":
      if (before.length === 0) return docItems(FLOWTABLE_BODY_KEYWORDS, "property", "flowtable property");
      if (last === "hook") return wordItems(["ingress"], "value");
      if (last === "ingress") return wordItems(["priority"], "keyword");
      if (first === "flags") return wordItems(["offload"], "value");
      return [];
    case "object":
      if (before.length === 0) return wordItems(["type", "protocol", "l3proto", "policy", "packets", "bytes", "rate", "comment"], "property");
      return [];
  }
}

function completeChainProps(before: Token[], block: Block, a: Analysis): CompletionItem[] {
  const family = block.family;
  const last = before[before.length - 1].text;
  const words = before.map((t) => t.text);
  const typeIdx = words.lastIndexOf("type");
  const chainType = typeIdx >= 0 ? words[typeIdx + 1] : a.chainBases.get(block)?.type;
  const hookIdx = words.lastIndexOf("hook");
  const hook = hookIdx >= 0 ? words[hookIdx + 1] : undefined;
  switch (last) {
    case "type":
      return CHAIN_TYPES.filter((t) => t.families.includes(family)).map((t) => ({ label: t.name, kind: "value" as const, detail: "chain type", documentation: t.doc, sortText: "0" + t.name }));
    case "hook": {
      const ct = CHAIN_TYPES.find((t) => t.name === chainType);
      const hooks = (HOOKS_BY_FAMILY[family] ?? []).filter((h) => !ct?.hooks || ct.hooks.includes(h));
      return hooks.map((h) => ({ label: h, kind: "value" as const, detail: `hook (${family})`, documentation: HOOK_DOCS[h], sortText: "0" + h }));
    }
    case "priority": {
      const prios = PRIORITIES.filter((p) => p.families.includes(family) && (!p.hooks || !hook || p.hooks.includes(hook)));
      return prios.map((p) => ({ label: p.name, kind: "value" as const, detail: `priority ${p.value}`, documentation: p.doc, sortText: String(1000 + p.value).padStart(5, "0") }));
    }
    case "policy":
      return docItems(POLICIES, "value", "chain policy");
  }
  if (typeIdx >= 0 && before.length === typeIdx + 2) return wordItems(["hook"], "keyword");
  if (hookIdx >= 0 && before.length === hookIdx + 2) return wordItems(family === "netdev" || hook === "ingress" ? ["device", "priority"] : ["priority"], "keyword");
  return [];
}

/** `editing`: the block whose header is being edited (never suggested as its own name). */
function completeRoot(before: Token[], a: Analysis, pos: Position, editing?: Block): CompletionItem[] {
  if (before.length === 0) return [...SNIPPETS_ROOT, ...docItems(TOP_LEVEL_KEYWORDS, "keyword", "command")];
  const first = before[0].text;
  const tableNames = (family?: string) =>
    [...a.tables.values()].filter((t) => !family || t.family === family).map((t) => ({ label: t.name, kind: "table" as const, detail: `table ${t.family} ${t.name}`, sortText: "0" + t.name }));
  const families = () => docItems(FAMILIES, "keyword", "address family");

  if (first === "table") {
    // `table [family] <name>`: suggest the family, then existing tables of that family
    // (re-declaring a table extends it), but never the table being edited itself.
    const others = (family: string) =>
      tableNames(family).filter((t) => !(editing?.kind === "table" && editing.family === family && editing.name === t.label));
    if (before.length === 1) return [...families(), ...others("ip")];
    if (before.length === 2 && FAMILY_NAMES.has(before[1].text)) return others(before[1].text);
    return [];
  }
  if (first === "chain") {
    if (before.length === 1) return [...families(), ...tableNames()];
    if (before.length === 2 && FAMILY_NAMES.has(before[1].text)) return tableNames(before[1].text);
    return [];
  }
  if (first === "include" || first === "undefine") return first === "undefine" ? variableItems(a, pos).map((i) => ({ ...i, insertText: i.label.slice(1), label: i.label.slice(1) })) : [];
  if (!COMMAND_VERBS.has(first)) return [];
  if (before.length === 1) {
    const objs = first === "flush" ? COMMAND_OBJECTS.filter((o) => ["ruleset", "table", "chain", "set", "map", "flowtable"].includes(o.name)) : COMMAND_OBJECTS;
    return docItems(objs, "keyword", "object");
  }
  const obj = before[1].text;
  if (obj === "ruleset") return [];
  const args = before.slice(2);
  let fam: string | undefined;
  let k = 0;
  if (args[0] && FAMILY_NAMES.has(args[0].text)) {
    fam = args[0].text;
    k = 1;
  }
  if (args.length === 0) return [...families(), ...tableNames()];
  if (args.length === k) return tableNames(fam);
  const tname = args[k].text;
  const tkey = tableKey(fam ?? "ip", tname);
  if (args.length === k + 1) {
    if (obj === "rule" || obj === "chain") return chainItems(a, tkey).concat(
      [...(a.tables.get(tkey)?.chains.keys() ?? [])].filter((n) => !chainItems(a, tkey).some((c) => c.label === n)).map((n) => ({ label: n, kind: "chain" as const })),
    );
    if (obj === "set" || obj === "map" || obj === "element") return [...(a.tables.get(tkey)?.sets.keys() ?? [])].map((n) => ({ label: n, kind: "set" as const }));
    return [];
  }
  if (obj === "rule" && (first === "add" || first === "insert" || first === "replace" || first === "create")) {
    let r = k + 2;
    while (args[r] && ["position", "handle", "index"].includes(args[r].text)) r += 2;
    const ruleTokens = args.slice(r);
    const res = walkRule(ruleTokens, nullSink, true);
    const items = expectItems(res.expect, a, tkey, pos);
    if (res.alsoStatement && res.expect.kind !== "statement") items.push(...statementItems().map((i) => ({ ...i, sortText: "9" + i.sortText })));
    return items;
  }
  return [];
}
