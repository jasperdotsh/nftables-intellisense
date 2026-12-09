// Semantic analysis of a parsed nft document: symbol table (tables, chains,
// sets, variables), references, validation diagnostics and hover information.

import { classifyWord, type Token } from "./lexer.ts";
import {
  CHAIN_BODY_KEYWORDS,
  CHAIN_TYPES,
  COMMAND_OBJECTS,
  COMMAND_VERBS,
  DATA_TYPES,
  DATA_TYPE_NAMES,
  FAMILIES,
  FAMILY_NAMES,
  FLOWTABLE_BODY_KEYWORDS,
  HOOKS_BY_FAMILY,
  HOOK_DOCS,
  POLICIES,
  PRIORITIES,
  SET_BODY_KEYWORDS,
  SET_FLAGS,
  SET_POLICIES,
  TABLE_BODY_KEYWORDS,
  TABLE_FLAGS,
  TOP_LEVEL_KEYWORDS,
  docFor,
  type Doc,
} from "./knowledge.ts";
import { parse, unquote, type Block, type Node, type ParsedDocument, type Statement } from "./parser.ts";
import { isRawPayload, walkRule, walkTypeof, type HoverInfo, type RuleSink } from "./rules.ts";
import { comparePositions, DiagnosticSeverity, type Diagnostic, type Position, type Range } from "./types.ts";
import { suggest } from "./util.ts";

export type SymbolKind = "table" | "chain" | "set" | "map" | "flowtable" | "object" | "variable";

export interface SymbolDef {
  kind: SymbolKind;
  name: string;
  uri: string;
  /** Range of the name (selection range). */
  nameRange: Range;
  /** Range of the whole declaration. */
  range: Range;
  /** One-line summary, e.g. "chain input — type filter hook input priority filter". */
  detail: string;
  /** Token of the name in the declaring document (only for the analysed document). */
  token?: Token;
  block?: Block;
  /** Table key (`family name`) the symbol belongs to. */
  table?: string;
  /** Variables: textual value. */
  value?: string;
  /** Variables: scope block (null = root). */
  scope?: Block | null;
  /** Variables: position from which the variable is visible in the analysed document. */
  visibleFrom?: Position;
  references: Reference[];
}

export interface Reference {
  kind: SymbolKind;
  name: string;
  token: Token;
  target?: SymbolDef;
}

export interface TableSym {
  family: string;
  name: string;
  defs: SymbolDef[];
  chains: Map<string, SymbolDef[]>;
  sets: Map<string, SymbolDef[]>;
  flowtables: Map<string, SymbolDef[]>;
  objects: Map<string, SymbolDef[]>;
}

export interface ChainBase {
  type?: string;
  hook?: string;
  priority?: string;
  policy?: string;
}

export interface Analysis {
  uri: string;
  parsed: ParsedDocument;
  diagnostics: Diagnostic[];
  tables: Map<string, TableSym>;
  variables: SymbolDef[];
  /** Symbols declared in this document. */
  definitions: SymbolDef[];
  references: Reference[];
  info: Map<Token, HoverInfo>;
  chainBases: Map<Block, ChainBase>;
  /** Included documents (resolved). */
  includes: { token: Token; uris: string[] }[];
}

export interface IncludedFile {
  uri: string;
  text: string;
}

export interface AnalyzeOptions {
  /** Resolves an include path. Return undefined if it cannot be resolved. */
  resolveInclude?: (path: string, fromUri: string) => IncludedFile[] | undefined;
  /** Internal: recursion guard. */
  seen?: Set<string>;
  depth?: number;
}

export const tableKey = (family: string, name: string): string => `${family} ${name}`;

function tokensText(tokens: Token[]): string {
  let s = "";
  for (const t of tokens) s += (s && t.spaceBefore ? " " : "") + t.text;
  return s;
}

function blockAncestors(b: Block | null): Set<Block | null> {
  const s = new Set<Block | null>([null]);
  for (let x = b; x; x = x.parent) s.add(x);
  return s;
}

export function analyze(text: string, uri: string, options: AnalyzeOptions = {}): Analysis {
  const parsed = parse(text);
  const diagnostics: Diagnostic[] = [...parsed.diagnostics];
  const tables = new Map<string, TableSym>();
  const variables: SymbolDef[] = [];
  const definitions: SymbolDef[] = [];
  const references: Reference[] = [];
  const info = new Map<Token, HoverInfo>();
  const chainBases = new Map<Block, ChainBase>();
  const includes: { token: Token; uris: string[] }[] = [];
  const seen = options.seen ?? new Set<string>([uri]);
  const depth = options.depth ?? 0;
  let unresolvedIncludes = false;
  /** chain refs with the table they must be resolved in. */
  const chainRefs: { token: Token; table?: string }[] = [];
  const setRefs: { token: Token; table?: string }[] = [];
  const varRefs: { token: Token; scope: Block | null }[] = [];

  const diag = (range: Range, message: string, severity: DiagnosticSeverity, code: string, suggestions?: string[]) =>
    diagnostics.push({ range, message, severity, code, suggestions: suggestions?.length ? suggestions : undefined });
  const err = (t: Token, message: string, code: string, suggestions?: string[]) => diag(t.range, message, DiagnosticSeverity.Error, code, suggestions);
  const setInfo = (t: Token | undefined, d: Doc | HoverInfo | undefined, title?: string) => {
    if (!t || !d) return;
    info.set(t, "title" in d ? d : { title: title ?? d.name, doc: d.doc, example: d.example });
  };

  const getTable = (family: string, name: string): TableSym => {
    const key = tableKey(family, name);
    let t = tables.get(key);
    if (!t) {
      t = { family, name, defs: [], chains: new Map(), sets: new Map(), flowtables: new Map(), objects: new Map() };
      tables.set(key, t);
    }
    return t;
  };

  const addTo = (map: Map<string, SymbolDef[]>, def: SymbolDef) => {
    const list = map.get(def.name) ?? [];
    list.push(def);
    map.set(def.name, list);
  };

  const declare = (def: SymbolDef) => {
    definitions.push(def);
    if (def.kind === "variable") {
      variables.push(def);
      return;
    }
    if (def.kind === "table") {
      const [family, ...rest] = def.table!.split(" ");
      getTable(family, rest.join(" ")).defs.push(def);
      return;
    }
    const [family, ...rest] = def.table!.split(" ");
    const t = getTable(family, rest.join(" "));
    if (def.kind === "chain") addTo(t.chains, def);
    else if (def.kind === "set" || def.kind === "map") addTo(t.sets, def);
    else if (def.kind === "flowtable") addTo(t.flowtables, def);
    else addTo(t.objects, def);
  };

  const makeSink = (table: string | undefined): RuleSink => ({
    diagnostic: (t, message, severity, code, suggestions, end) =>
      diag(end ? { start: t.range.start, end: end.range.end } : t.range, message, severity, code, suggestions),
    info: (t, i) => info.set(t, i),
    chainRef: (t) => chainRefs.push({ token: t, table }),
  });

  // Collect $var and @set references from every statement / header token.
  const collectRefs = (tokens: Token[], scope: Block | null, table: string | undefined) => {
    tokens.forEach((t, i) => {
      if (t.kind === "variable") varRefs.push({ token: t, scope });
      else if (t.kind === "setref" && !isRawPayload(tokens, i)) setRefs.push({ token: t, table });
    });
  };

  // --- declarations ---------------------------------------------------------

  const visitBlock = (b: Block) => {
    const tkey = tableKey(b.family, b.tableName);
    collectRefs(b.header, b.parent, b.kind === "table" ? undefined : tkey);
    if (b.nameToken === undefined) {
      err(b.keyword, `Missing name for ${b.kind}`, "syntax");
    }
    // Header hover + validation.
    if (b.kind === "table") {
      setInfo(b.keyword, docFor(TOP_LEVEL_KEYWORDS, "table"));
      const args = b.header.slice(b.header.indexOf(b.keyword) + 1);
      if (args.length >= 2 && args[0].kind === "word") {
        if (FAMILY_NAMES.has(args[0].text)) setInfo(args[0], docFor(FAMILIES, args[0].text), `family ${args[0].text}`);
        else err(args[0], `Unknown address family '${args[0].text}'. Expected one of: ${[...FAMILY_NAMES].join(", ")}`, "unknown-family", suggest(args[0].text, FAMILY_NAMES));
      }
    } else {
      setInfo(b.keyword, docFor(TABLE_BODY_KEYWORDS, b.keyword.text));
      if (b.context === "root") {
        const args = b.header.slice(b.header.indexOf(b.keyword) + (b.objectKind?.startsWith("ct ") ? 2 : 1));
        if (args.length >= 3 && args[0].kind === "word" && !FAMILY_NAMES.has(args[0].text)) {
          err(args[0], `Unknown address family '${args[0].text}'`, "unknown-family", suggest(args[0].text, FAMILY_NAMES));
        } else if (args.length >= 3) {
          setInfo(args[0], docFor(FAMILIES, args[0].text), `family ${args[0].text}`);
        }
        if (args.length < 2) err(b.keyword, `Top-level ${b.kind} needs a table: '${b.keyword.text} [family] <table> <name> { ... }'`, "syntax");
      }
    }
    if (b.nameToken) {
      const def: SymbolDef = {
        kind: b.kind,
        name: b.name,
        uri,
        nameRange: b.nameToken.range,
        range: b.range,
        detail: tokensText(b.header),
        token: b.nameToken,
        block: b,
        table: tkey,
        references: [],
      };
      declare(def);
      if (b.kind === "chain") def.detail = chainDetail(b);
    }

    switch (b.kind) {
      case "table":
        for (const n of b.body) visitTableItem(n, b);
        break;
      case "chain":
        visitChain(b);
        break;
      case "set":
      case "map":
        visitSet(b);
        break;
      case "flowtable":
        visitFlowtable(b);
        break;
      case "object":
        for (const n of b.body) if (n.type === "statement") collectRefs(n.tokens, b, tkey);
        break;
    }
  };

  const chainDetail = (b: Block): string => {
    const props = b.body.find((n): n is Statement => n.type === "statement" && n.tokens[0]?.text === "type");
    return `chain ${b.name}` + (props ? ` — ${tokensText(props.tokens)}` : "");
  };

  const visitTableItem = (n: Node, table: Block) => {
    if (n.type === "block") return visitBlock(n);
    const tkey = tableKey(table.family, table.name);
    collectRefs(n.tokens, table, tkey);
    const first = n.tokens[0];
    if (first.kind !== "word") return err(first, `Unexpected '${first.text}' in table body`, "syntax");
    switch (first.text) {
      case "define":
      case "redefine":
        return visitDefine(n, table);
      case "undefine":
        return;
      case "flags": {
        setInfo(first, docFor(TABLE_BODY_KEYWORDS, "flags"));
        for (const t of n.tokens.slice(1)) {
          if (t.kind !== "word") continue;
          const d = docFor(TABLE_FLAGS, t.text);
          if (d) setInfo(t, d, `table flag ${t.text}`);
          else err(t, `Unknown table flag '${t.text}'. Expected one of: dormant, owner, persist`, "unknown-value", suggest(t.text, TABLE_FLAGS.map((f) => f.name)));
        }
        return;
      }
      case "comment":
        setInfo(first, docFor(TABLE_BODY_KEYWORDS, "comment"));
        return;
      case "chain": case "set": case "map": case "flowtable":
        // Declaration without body: `chain foo` (valid for chains).
        if (n.tokens[1] && (first.text === "chain")) {
          declare({
            kind: "chain", name: unquote(n.tokens[1].text), uri, nameRange: n.tokens[1].range, range: n.range,
            detail: `chain ${n.tokens[1].text}`, token: n.tokens[1], table: tkey, references: [],
          });
          return;
        }
        return err(first, `Expected '{' after ${first.text} declaration`, "syntax");
    }
    const names = TABLE_BODY_KEYWORDS.map((k) => k.name);
    const sugg = suggest(first.text, names);
    err(first, `Unexpected '${first.text}' in table body. Expected one of: ${names.join(", ")}`, "unknown-statement", sugg);
  };

  const visitDefine = (n: Statement, scope: Block | null) => {
    const [kw, name, eq, ...value] = n.tokens;
    setInfo(kw, docFor(TOP_LEVEL_KEYWORDS, kw.text));
    if (!name || name.kind !== "word") return err(kw, `Expected variable name after '${kw.text}'`, "syntax");
    if (!eq || eq.text !== "=") return err(name, `Expected '=' after '${kw.text} ${name.text}'`, "syntax");
    if (value.length === 0) return err(eq, "Expected value after '='", "syntax");
    if (kw.text === "define") {
      const anc = blockAncestors(scope);
      const dup = variables.find((v) => v.name === name.text && v.uri === uri && v.scope === scope);
      if (dup && anc.has(dup.scope ?? null)) {
        diag(name.range, `Variable '${name.text}' is already defined. Use 'redefine' to change it`, DiagnosticSeverity.Warning, "duplicate-definition");
      }
    }
    declare({
      kind: "variable",
      name: name.text,
      uri,
      nameRange: name.range,
      range: n.range,
      detail: `define ${name.text} = ${tokensText(value)}`,
      value: tokensText(value),
      token: name,
      scope,
      visibleFrom: n.range.end,
      references: [],
    });
  };

  const visitChain = (b: Block) => {
    const tkey = tableKey(b.family, b.tableName);
    const base: ChainBase = {};
    chainBases.set(b, base);
    let typeTok: Token | undefined, hookTok: Token | undefined, prioTok: Token | undefined, policyTok: Token | undefined;
    let hasDevice = false;
    for (const n of b.body) {
      if (n.type === "block") {
        err(n.keyword, `${n.kind} declarations are not allowed inside a chain`, "syntax");
        continue;
      }
      collectRefs(n.tokens, b, tkey);
      const first = n.tokens[0];
      const w = first.kind === "word" ? first.text : "";
      if (w === "define" || w === "redefine") {
        visitDefine(n, b);
        continue;
      }
      if (w === "undefine") continue;
      if (w === "type" || w === "hook" || w === "priority" || w === "policy" || w === "device" || w === "devices" ||
          (w === "comment" && n.tokens.length === 2)) {
        const ts = n.tokens;
        for (let i = 0; i < ts.length; i++) {
          const t = ts[i];
          if (t.kind !== "word") continue;
          const next = ts[i + 1];
          switch (t.text) {
            case "type": {
              setInfo(t, docFor(CHAIN_BODY_KEYWORDS, "type"), "chain type");
              if (!next) { err(t, "Expected chain type (filter, nat, route)", "incomplete"); break; }
              typeTok = next; base.type = next.text;
              const ct = docFor(CHAIN_TYPES, next.text);
              if (ct) setInfo(next, ct, `chain type ${next.text}`);
              i++;
              break;
            }
            case "hook": {
              setInfo(t, docFor(CHAIN_BODY_KEYWORDS, "hook"), "hook");
              if (!next) { err(t, "Expected hook name", "incomplete"); break; }
              hookTok = next; base.hook = next.text;
              if (HOOK_DOCS[next.text]) setInfo(next, { title: `hook ${next.text}`, doc: HOOK_DOCS[next.text] });
              i++;
              break;
            }
            case "device": {
              setInfo(t, docFor(CHAIN_BODY_KEYWORDS, "device"));
              hasDevice = true;
              i++;
              break;
            }
            case "devices": {
              setInfo(t, docFor(CHAIN_BODY_KEYWORDS, "devices"));
              hasDevice = true;
              // Skip `= { eth0, tap1 }` (or `= $var`); `priority` may follow on the same line.
              let j = i + 1;
              if (ts[j]?.text === "=") j++;
              if (ts[j]?.kind === "lbrace") {
                let depth = 0;
                for (; j < ts.length; j++) {
                  if (ts[j].kind === "lbrace") depth++;
                  else if (ts[j].kind === "rbrace" && --depth === 0) break;
                }
              }
              i = j;
              break;
            }
            case "priority": {
              setInfo(t, docFor(CHAIN_BODY_KEYWORDS, "priority"), "priority");
              if (!next) { err(t, "Expected priority value", "incomplete"); break; }
              prioTok = next;
              const end = parsePriority(ts, i + 1, b, base);
              i = end - 1;
              break;
            }
            case "policy": {
              setInfo(t, docFor(CHAIN_BODY_KEYWORDS, "policy"), "policy");
              if (!next) { err(t, "Expected policy (accept or drop)", "incomplete"); break; }
              policyTok = next; base.policy = next.text;
              const p = docFor(POLICIES, next.text);
              if (p) setInfo(next, p, `policy ${next.text}`);
              else if (next.kind !== "variable") err(next, `Invalid chain policy '${next.text}'. Expected 'accept' or 'drop'`, "unknown-value", suggest(next.text, ["accept", "drop"]));
              i++;
              break;
            }
            case "comment":
              setInfo(t, docFor(CHAIN_BODY_KEYWORDS, "comment"));
              i++;
              break;
            default:
              err(t, `Unexpected '${t.text}' in chain properties`, "syntax", suggest(t.text, ["type", "hook", "priority", "policy", "device", "devices"]));
          }
        }
        continue;
      }
      walkRule(n.tokens, makeSink(tkey), false);
    }

    // Base chain validation.
    const family = b.family;
    if (typeTok && typeTok.kind === "word") {
      const ct = docFor(CHAIN_TYPES, typeTok.text) as (typeof CHAIN_TYPES)[number] | undefined;
      if (!ct) err(typeTok, `Unknown chain type '${typeTok.text}'. Expected one of: filter, nat, route`, "unknown-value", suggest(typeTok.text, CHAIN_TYPES.map((c) => c.name)));
      else if (!ct.families.includes(family)) err(typeTok, `Chain type '${ct.name}' is not supported in the '${family}' family (supported: ${ct.families.join(", ")})`, "invalid-chain-type");
      else if (hookTok && ct.hooks && !ct.hooks.includes(hookTok.text) && HOOKS_BY_FAMILY[family]?.includes(hookTok.text)) {
        err(hookTok, `Hook '${hookTok.text}' is not valid for '${ct.name}' chains (valid: ${ct.hooks.join(", ")})`, "invalid-hook");
      }
    }
    if (hookTok && hookTok.kind === "word") {
      const hooks = HOOKS_BY_FAMILY[family] ?? [];
      if (!hooks.includes(hookTok.text)) {
        err(hookTok, `Hook '${hookTok.text}' is not valid in the '${family}' family. Expected one of: ${hooks.join(", ")}`, "invalid-hook", suggest(hookTok.text, hooks));
      }
      if (!typeTok) err(hookTok, "Base chain needs a 'type' (e.g. 'type filter hook input priority filter')", "missing-type");
      if (!prioTok) err(hookTok, "Base chain needs a 'priority' (e.g. 'priority filter' or 'priority 0')", "missing-priority");
      if ((hookTok.text === "ingress" || hookTok.text === "egress") && family === "netdev" && !hasDevice) {
        diag(hookTok.range, `'${hookTok.text}' chains in the netdev family should specify 'device' or 'devices'`, DiagnosticSeverity.Warning, "missing-device");
      }
    } else if (typeTok) {
      err(typeTok, "Base chain needs a 'hook' (e.g. 'type filter hook input priority filter')", "missing-hook");
    }
    if (policyTok && !hookTok) {
      err(policyTok, "Only base chains (with 'type ... hook ...') can have a policy", "policy-on-regular-chain");
    }
  };

  const parsePriority = (ts: Token[], start: number, b: Block, base: ChainBase): number => {
    let i = start;
    let t = ts[i];
    if (!t) return i;
    let text = "";
    if (t.kind === "op" && (t.text === "-" || t.text === "+")) {
      text += t.text;
      t = ts[++i];
      if (!t) return i;
    }
    if (t.kind === "word") {
      const m = /^([a-z]+)([+-]\d+)?$/.exec(t.text);
      if (classifyWord(t.text) === "number") {
        text += t.text;
      } else if (m) {
        const valid = PRIORITIES.filter((p) => p.families.includes(b.family));
        const p = valid.find((x) => x.name === m[1]);
        if (!p) {
          const known = PRIORITIES.find((x) => x.name === m[1]);
          const names = [...new Set(valid.map((v) => v.name))];
          if (known) err(t, `Priority '${m[1]}' is not available in the '${b.family}' family (available: ${names.join(", ")})`, "invalid-priority");
          else err(t, `Unknown priority '${m[1]}'. Use a number or one of: ${names.join(", ")}`, "invalid-priority", suggest(m[1], names));
        } else {
          setInfo(t, { title: `priority ${p.name}`, doc: `${p.doc}\n\nValue: \`${p.value}\` in the ${b.family} family.` });
        }
        text += t.text;
      } else {
        err(t, `Invalid priority '${t.text}'`, "invalid-priority");
      }
    } else if (t.kind !== "variable") {
      err(t, `Invalid priority '${t.text}'`, "invalid-priority");
    }
    i++;
    // Optional offset: `filter + 10`
    if (ts[i]?.kind === "op" && (ts[i].text === "+" || ts[i].text === "-")) {
      text += ` ${ts[i].text} `;
      i++;
      if (ts[i]?.kind === "word" && classifyWord(ts[i].text) === "number") {
        text += ts[i].text;
        i++;
      } else if (ts[i]) {
        err(ts[i], "Expected a number as priority offset", "invalid-priority");
      }
    }
    base.priority = text;
    return i;
  };

  const visitSet = (b: Block) => {
    const tkey = tableKey(b.family, b.tableName);
    let hasType = false;
    let interval = false;
    let rangeToken: Token | undefined;
    for (const n of b.body) {
      if (n.type === "block") {
        err(n.keyword, `Unexpected ${n.kind} declaration inside ${b.kind}`, "syntax");
        continue;
      }
      collectRefs(n.tokens, b, tkey);
      const [first, ...rest] = n.tokens;
      if (first.kind !== "word") {
        err(first, `Unexpected '${first.text}' in ${b.kind} body`, "syntax");
        continue;
      }
      const kw = docFor(SET_BODY_KEYWORDS, first.text);
      if (!kw) {
        const names = SET_BODY_KEYWORDS.map((k) => k.name);
        err(first, `Unknown ${b.kind} property '${first.text}'. Expected one of: ${names.join(", ")}`, "unknown-statement", suggest(first.text, names));
        continue;
      }
      setInfo(first, kw, `${b.kind} ${kw.name}`);
      switch (first.text) {
        case "type": {
          hasType = true;
          let sawColon = false;
          for (const t of rest) {
            if (t.kind === "op" && t.text === ":") sawColon = true;
            if (t.kind !== "word") continue;
            const d = docFor(DATA_TYPES, t.text);
            if (d) setInfo(t, d, `type ${t.text}`);
            else if (!DATA_TYPE_NAMES.has(t.text)) {
              diag(t.range, `Unknown data type '${t.text}'`, DiagnosticSeverity.Warning, "unknown-type", suggest(t.text, DATA_TYPE_NAMES));
            }
          }
          if (rest.length === 0) err(first, "Expected data type after 'type'", "incomplete");
          if (b.kind === "map" && !sawColon && rest.length) err(first, "Map type must have the form 'type KEY : VALUE'", "map-type");
          if (b.kind === "set" && sawColon) err(first, "Sets cannot have a value type; declare a 'map' instead", "set-type");
          break;
        }
        case "typeof": {
          hasType = true;
          walkTypeof(rest, makeSink(tkey), false);
          if (b.kind === "map" && !rest.some((t) => t.text === ":")) err(first, "Map typeof must have the form 'typeof KEY : VALUE'", "map-type");
          break;
        }
        case "flags":
          for (const t of rest) {
            if (t.kind !== "word") continue;
            const f = docFor(SET_FLAGS, t.text);
            if (f) {
              setInfo(t, f, `flag ${t.text}`);
              if (t.text === "interval") interval = true;
            } else {
              err(t, `Unknown set flag '${t.text}'. Expected one of: constant, interval, timeout, dynamic`, "unknown-value", suggest(t.text, SET_FLAGS.map((x) => x.name)));
            }
          }
          break;
        case "policy": {
          const p = rest[0];
          if (!p) err(first, "Expected 'performance' or 'memory'", "incomplete");
          else if (!docFor(SET_POLICIES, p.text)) err(p, `Unknown set policy '${p.text}'. Expected 'performance' or 'memory'`, "unknown-value", suggest(p.text, ["performance", "memory"]));
          else setInfo(p, docFor(SET_POLICIES, p.text));
          break;
        }
        case "elements": {
          if (rest[0]?.text !== "=") err(first, "Expected '=' after 'elements'", "syntax");
          let afterColon = false;
          for (let i = 1; i < rest.length; i++) {
            const t = rest[i];
            if (t.text === ",") afterColon = false;
            else if (t.text === ":") afterColon = true;
            else if (!afterColon && !rangeToken) {
              if (t.kind === "word" && (/\/\d+$/.test(t.text) || classifyWord(t.text) === "range")) rangeToken = t;
              else if (t.kind === "op" && t.text === "-" && rest[i - 1]?.kind === "word" && rest[i + 1]?.kind === "word") rangeToken = t;
            }
            if (afterColon && t.kind === "word" && (t.text === "jump" || t.text === "goto") && rest[i + 1]) {
              chainRefs.push({ token: rest[i + 1], table: tkey });
            }
          }
          break;
        }
        case "timeout": case "gc-interval": case "size":
          if (rest.length === 0) err(first, `Expected value after '${first.text}'`, "incomplete");
          break;
      }
    }
    if (!hasType && b.nameToken) {
      err(b.nameToken, `${b.kind === "map" ? "Map" : "Set"} '${b.name}' needs a 'type' or 'typeof' declaration`, "missing-type");
    }
    if (rangeToken && !interval) {
      err(rangeToken, `Prefixes and ranges in ${b.kind} elements require 'flags interval'`, "missing-interval-flag");
    }
  };

  const visitFlowtable = (b: Block) => {
    const tkey = tableKey(b.family, b.tableName);
    for (const n of b.body) {
      if (n.type === "block") continue;
      collectRefs(n.tokens, b, tkey);
      const [first, ...rest] = n.tokens;
      const kw = docFor(FLOWTABLE_BODY_KEYWORDS, first.text);
      if (!kw) {
        const names = FLOWTABLE_BODY_KEYWORDS.map((k) => k.name);
        err(first, `Unknown flowtable property '${first.text}'. Expected one of: ${names.join(", ")}`, "unknown-statement", suggest(first.text, names));
        continue;
      }
      setInfo(first, kw, `flowtable ${kw.name}`);
      // `hook ingress priority 0` may be on one line.
      for (let i = 0; i < n.tokens.length; i++) {
        const t = n.tokens[i];
        if (t.text === "hook" && n.tokens[i + 1] && n.tokens[i + 1].text !== "ingress") {
          err(n.tokens[i + 1], "Flowtables only support the 'ingress' hook", "invalid-hook", ["ingress"]);
        }
        if (t.text === "priority" && i > 0) setInfo(t, docFor(FLOWTABLE_BODY_KEYWORDS, "priority"));
      }
      if (first.text === "flags" && rest[0] && rest[0].text !== "offload") {
        err(rest[0], `Unknown flowtable flag '${rest[0].text}'. Expected 'offload'`, "unknown-value", ["offload"]);
      }
    }
  };

  // --- root -----------------------------------------------------------------

  const visitRootStatement = (n: Statement) => {
    const ts = n.tokens;
    const first = ts[0];
    if (first.kind !== "word") {
      collectRefs(ts, null, undefined);
      return err(first, `Unexpected '${first.text}'`, "syntax");
    }
    const w = first.text;
    if (w === "define" || w === "redefine") {
      collectRefs(ts.slice(2), null, undefined);
      return visitDefine(n, null);
    }
    if (w === "undefine") {
      setInfo(first, docFor(TOP_LEVEL_KEYWORDS, w));
      return;
    }
    if (w === "include") {
      setInfo(first, docFor(TOP_LEVEL_KEYWORDS, w));
      const p = ts[1];
      if (!p || p.kind !== "string") return err(first, "Expected a quoted path after 'include'", "syntax");
      const path = unquote(p.text);
      if (!options.resolveInclude || depth > 8) return;
      const files = options.resolveInclude(path, uri);
      if (!files) {
        unresolvedIncludes = true;
        diag(p.range, `Cannot resolve include '${path}'`, DiagnosticSeverity.Information, "unresolved-include");
        return;
      }
      includes.push({ token: p, uris: files.map((f) => f.uri) });
      for (const f of files) {
        if (seen.has(f.uri)) continue;
        seen.add(f.uri);
        const sub = analyze(f.text, f.uri, { ...options, seen, depth: depth + 1 });
        if (sub.diagnostics.some((d) => d.code === "unresolved-include")) unresolvedIncludes = true;
        // Import variables (visible after the include statement) and symbols.
        for (const v of sub.variables) {
          if (v.scope !== null && v.uri === f.uri) continue;
          variables.push({ ...v, scope: null, visibleFrom: n.range.end, token: undefined, references: v.references });
        }
        for (const [key, t] of sub.tables) {
          const mine = getTable(t.family, t.name);
          mine.defs.push(...t.defs);
          for (const [k, defs] of t.chains) for (const d of defs) addTo(mine.chains, d);
          for (const [k, defs] of t.sets) for (const d of defs) addTo(mine.sets, d);
          for (const [k, defs] of t.flowtables) for (const d of defs) addTo(mine.flowtables, d);
          for (const [k, defs] of t.objects) for (const d of defs) addTo(mine.objects, d);
          void key;
        }
      }
      return;
    }
    collectRefs(ts, null, undefined);
    if (w === "table" || w === "chain" || COMMAND_VERBS.has(w)) return visitCommand(n);
    const names = [...TOP_LEVEL_KEYWORDS.map((k) => k.name)];
    err(first, `Unknown command '${w}'. Expected one of: ${names.join(", ")}`, "unknown-statement", suggest(w, [...names, ...COMMAND_VERBS]));
  };

  /** `add rule inet filter input tcp dport 22 accept`, `add chain inet filter foo`, `flush ruleset`, ... */
  const visitCommand = (n: Statement) => {
    const ts = n.tokens;
    let i = 0;
    let verb = "add";
    if (COMMAND_VERBS.has(ts[0].text)) {
      verb = ts[0].text;
      setInfo(ts[0], docFor(TOP_LEVEL_KEYWORDS, verb));
      i++;
    }
    const objTok = ts[i];
    if (!objTok) return err(ts[0], `Expected object after '${verb}' (table, chain, rule, set, element, ...)`, "incomplete");
    const obj = objTok.text;
    const objDoc = docFor(COMMAND_OBJECTS, obj);
    if (!objDoc) {
      if (verb === "list" || verb === "monitor" || verb === "describe" || verb === "export" || verb === "import") return;
      return err(objTok, `Unknown object '${obj}' after '${verb}'`, "unknown-statement", suggest(obj, COMMAND_OBJECTS.map((o) => o.name)));
    }
    setInfo(objTok, objDoc);
    i++;
    if (obj === "ruleset" || obj.endsWith("s")) return;
    // [family] table
    const args = ts.slice(i);
    let family = "ip";
    let a = 0;
    if (args[a]?.kind === "word" && FAMILY_NAMES.has(args[a].text) && args.length > (obj === "table" ? 1 : 2)) {
      setInfo(args[a], docFor(FAMILIES, args[a].text), `family ${args[a].text}`);
      family = args[a].text;
      a++;
    }
    const tableTok = args[a];
    if (!tableTok) return err(objTok, `Expected table name after '${verb} ${obj}'`, "incomplete");
    const tname = unquote(tableTok.text);
    const tkey = tableKey(family, tname);
    a++;
    if (obj === "table") {
      if (verb === "add" || verb === "create" || ts[0].text === "table") {
        declare({ kind: "table", name: tname, uri, nameRange: tableTok.range, range: n.range, detail: tokensText(ts), token: tableTok, table: tkey, references: [] });
      }
      return;
    }
    const nameTok = args[a];
    if (obj === "chain" && nameTok && (verb === "add" || verb === "create" || ts[0].text === "chain")) {
      declare({ kind: "chain", name: unquote(nameTok.text), uri, nameRange: nameTok.range, range: n.range, detail: tokensText(ts), token: nameTok, table: tkey, references: [] });
      return;
    }
    if ((obj === "set" || obj === "map" || obj === "element") && nameTok) {
      setRefs.push({ token: nameTok, table: tkey });
      return;
    }
    if (obj === "rule") {
      if (!nameTok) return err(tableTok, "Expected chain name", "incomplete");
      chainRefs.push({ token: nameTok, table: tkey });
      let r = i + a + 1;
      while (ts[r] && ["position", "handle", "index"].includes(ts[r].text)) r += 2;
      if (verb === "delete" || verb === "destroy" || verb === "reset") return;
      const ruleTokens = ts.slice(r);
      if (ruleTokens.length === 0) return err(nameTok, "Expected rule statements", "incomplete");
      walkRule(ruleTokens, makeSink(tkey), false);
    }
  };

  // --- run --------------------------------------------------------------------

  for (const n of parsed.nodes) {
    if (n.type === "block") visitBlock(n);
    else visitRootStatement(n);
  }

  const unresolvedSeverity = unresolvedIncludes || includes.length > 0 ? DiagnosticSeverity.Warning : DiagnosticSeverity.Error;

  // Resolve variable references.
  for (const { token, scope } of varRefs) {
    const name = token.text.slice(1);
    if (!name) {
      err(token, "Expected variable name after '$'", "syntax");
      continue;
    }
    const anc = blockAncestors(scope);
    const candidates = variables.filter((v) => v.name === name);
    const visible = candidates.filter((v) => anc.has(v.scope ?? null) && comparePositions(v.visibleFrom!, token.range.start) <= 0);
    const target = visible[visible.length - 1];
    references.push({ kind: "variable", name, token, target });
    if (target) {
      target.references.push({ kind: "variable", name, token, target });
    } else if (candidates.some((v) => anc.has(v.scope ?? null))) {
      err(token, `Variable '$${name}' is used before it is defined`, "undefined-variable");
    } else {
      diag(token.range, `Undefined variable '$${name}'`, unresolvedIncludes ? DiagnosticSeverity.Warning : DiagnosticSeverity.Error, "undefined-variable",
        suggest(name, variables.filter((v) => anc.has(v.scope ?? null)).map((v) => v.name)).map((s) => `$${s}`));
    }
  }

  // Resolve set / map / flowtable references.
  for (const { token, table } of setRefs) {
    const name = token.kind === "setref" ? token.text.slice(1) : unquote(token.text);
    const t = table ? tables.get(table) : undefined;
    const defs = t ? t.sets.get(name) ?? t.flowtables.get(name) : undefined;
    const target = defs?.[0];
    const kind: SymbolKind = target?.kind ?? "set";
    references.push({ kind, name, token, target });
    if (target) target.references.push({ kind, name, token, target });
    else if (t && t.defs.length > 0 && token.kind === "setref") {
      diag(token.range, `Unknown set or map '@${name}' in table ${table}`, unresolvedSeverity, "undefined-set",
        suggest(name, [...t.sets.keys(), ...t.flowtables.keys()]).map((s) => `@${s}`));
    }
  }

  // Resolve chain references.
  for (const { token, table } of chainRefs) {
    const name = unquote(token.text);
    const t = table ? tables.get(table) : undefined;
    const target = t?.chains.get(name)?.[0];
    references.push({ kind: "chain", name, token, target });
    if (target) target.references.push({ kind: "chain", name, token, target });
    else if (t && t.defs.length > 0) {
      diag(token.range, `Unknown chain '${name}' in table ${table}`, unresolvedSeverity, "undefined-chain", suggest(name, t.chains.keys()));
    }
  }

  // Unused symbols (only for documents that contain rules/tables).
  if (tables.size > 0) {
    for (const v of definitions) {
      if (v.kind === "variable" && v.token && !variables.some((o) => o.name === v.name && o.references.length > 0)) {
        diagnostics.push({ range: v.nameRange, message: `Variable '${v.name}' is never used`, severity: DiagnosticSeverity.Hint, code: "unused", unnecessary: true });
      }
    }
    for (const d of definitions) {
      if (d.kind !== "chain" || !d.block || d.references.length > 0) continue;
      const base = chainBases.get(d.block);
      if (base && !base.hook) {
        diagnostics.push({ range: d.nameRange, message: `Chain '${d.name}' is not a base chain and is never jumped to`, severity: DiagnosticSeverity.Hint, code: "unused", unnecessary: true });
      }
    }
  }

  return { uri, parsed, diagnostics, tables, variables, definitions, references, info, chainBases, includes };
}
