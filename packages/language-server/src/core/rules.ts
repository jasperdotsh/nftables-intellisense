// Walks the tokens of a rule (inside a chain, or after `add rule ...`) and
// understands its statements: payload/meta/ct expressions, relations, verdicts
// and action statements. Used for diagnostics, hover info and completion.

import { classifyWord, type Token } from "./lexer.ts";
import {
  CT_MAP,
  EXPRESSION_KEYWORDS,
  FIB_KEYS,
  LOG_LEVELS,
  LOG_OPTIONS,
  META_MAP,
  NAT_FLAGS,
  PROTOCOL_MAP,
  RATE_UNITS,
  BYTE_UNITS,
  REJECT_CODES,
  REJECT_WITH,
  STATEMENTS,
  UNQUALIFIED_META,
  VERDICTS,
  VERDICT_NAMES,
  docFor,
  type Doc,
  type FieldDoc,
} from "./knowledge.ts";
import { DiagnosticSeverity } from "./types.ts";
import { suggest } from "./util.ts";

export type Expect =
  | { kind: "statement" }
  | { kind: "field"; proto: string }
  | { kind: "metaKey" }
  | { kind: "ctKey" }
  | { kind: "fibKey" }
  | { kind: "value"; field?: FieldDoc; label?: string }
  | { kind: "verdict" }
  | { kind: "chain" }
  | { kind: "setref" }
  | { kind: "options"; options: readonly Doc[] }
  | { kind: "words"; words: readonly string[]; doc?: string }
  | { kind: "none" };

export interface HoverInfo {
  title: string;
  doc: string;
  example?: string;
}

export interface RuleSink {
  /** Reports a problem on `token` (or on the span `token`..`endToken`). */
  diagnostic(token: Token, message: string, severity: DiagnosticSeverity, code: string, suggestions?: string[], endToken?: Token): void;
  info(token: Token, info: HoverInfo): void;
  chainRef(token: Token): void;
}

export interface WalkResult {
  /** What may follow the last token (for completion). */
  expect: Expect;
  /** Whether statement starters are also valid at the end position. */
  alsoStatement: boolean;
}

class End {
  expect: Expect;
  alsoStatement: boolean;
  constructor(expect: Expect, alsoStatement: boolean) {
    this.expect = expect;
    this.alsoStatement = alsoStatement;
  }
}

const REL_OPS = new Set(["==", "!=", "<", ">", "<=", ">="]);
const REL_WORDS = new Set(["eq", "ne", "lt", "gt", "le", "ge"]);
const BIN_OPS = new Set(["&", "|", "^", "<<", ">>"]);
const VALUE_JOIN_OPS = new Set([",", "-", "/", "|", "&", "^", ".", ":"]);
const LOOSE_EXPRESSIONS = new Set(["socket", "osf", "exthdr", "ipsec", "tunnel", "vxlan", "geneve", "gretap"]);
const OPTION_SUBFIELDS = new Set(["kind", "length", "size", "count", "value", "left", "right", "tsval", "tsecr", "subtype", "type", "ptr", "addr", "ttl"]);

const STATEMENT_START_WORDS: string[] = [
  ...VERDICTS.map((v) => v.name),
  ...STATEMENTS.map((s) => s.name),
  ...EXPRESSION_KEYWORDS.map((e) => e.name),
  ...PROTOCOL_MAP.keys(),
  ...UNQUALIFIED_META,
  "reject",
  ...LOOSE_EXPRESSIONS,
];
export const STATEMENT_STARTERS: ReadonlySet<string> = new Set(STATEMENT_START_WORDS);

function fieldInfo(owner: string, f: FieldDoc): HoverInfo {
  let doc = f.doc;
  if (f.type) doc += `\n\nType: \`${f.type}\``;
  if (f.values?.length) doc += `\n\nValues: ${f.values.map((v) => `\`${v}\``).join(", ")}`;
  return { title: `${owner} ${f.name}`, doc, example: f.example };
}

function docInfo(d: Doc, title = d.name): HoverInfo {
  return { title, doc: d.doc, example: d.example };
}

export const RAW_PAYLOAD_BASES: ReadonlySet<string> = new Set(["ll", "nh", "th", "ih"]);

/** `@nh,0,8` is a raw payload expression, not a set reference. */
export function isRawPayload(ts: Token[], i: number): boolean {
  const t = ts[i];
  return t?.kind === "setref" && RAW_PAYLOAD_BASES.has(t.text.slice(1)) && ts[i + 1]?.kind === "op" && ts[i + 1].text === ",";
}

export function walkRule(tokens: Token[], sink: RuleSink, complete: boolean): WalkResult {
  const w = new Walker(tokens, sink, complete);
  try {
    w.statements();
    return { expect: { kind: "statement" }, alsoStatement: true };
  } catch (e) {
    if (e instanceof End) return { expect: e.expect, alsoStatement: e.alsoStatement };
    throw e;
  }
}

/** Parses a list of expressions (as used after `typeof`) for hover info. */
export function walkTypeof(tokens: Token[], sink: RuleSink, complete: boolean): WalkResult {
  const w = new Walker(tokens, sink, complete);
  try {
    while (w.i < tokens.length) {
      w.expression();
      if (w.peekOp(".") || w.peekOp(":")) w.i++;
      else if (w.i < tokens.length) w.i++;
      if (w.i >= tokens.length && complete && (tokens[tokens.length - 1].text === "." || tokens[tokens.length - 1].text === ":")) {
        throw new End({ kind: "statement" }, false);
      }
    }
    return { expect: { kind: "none" }, alsoStatement: false };
  } catch (e) {
    if (e instanceof End) return { expect: e.expect, alsoStatement: e.alsoStatement };
    throw e;
  }
}

class Walker {
  i = 0;
  ts: Token[];
  sink: RuleSink;
  complete: boolean;

  constructor(ts: Token[], sink: RuleSink, complete: boolean) {
    this.ts = ts;
    this.sink = sink;
    this.complete = complete;
  }

  get atEnd(): boolean {
    return this.i >= this.ts.length;
  }

  peek(offset = 0): Token | undefined {
    return this.ts[this.i + offset];
  }

  peekWord(offset = 0): string | undefined {
    const t = this.ts[this.i + offset];
    return t && t.kind === "word" ? t.text : undefined;
  }

  peekOp(op: string): boolean {
    const t = this.ts[this.i];
    return !!t && t.kind === "op" && t.text === op;
  }

  /** Requires another token; at end of input reports / records the expectation. */
  need(expect: Expect, what: string, alsoStatement = false): Token {
    if (this.i < this.ts.length) return this.ts[this.i];
    if (!this.complete && this.ts.length) {
      this.sink.diagnostic(this.ts[this.ts.length - 1], `Expected ${what}`, DiagnosticSeverity.Error, "incomplete");
    }
    throw new End(expect, alsoStatement);
  }

  /** At end of input in completion mode, records an optional continuation. */
  optionalEnd(expect: Expect): boolean {
    if (this.atEnd && this.complete) throw new End(expect, true);
    return this.atEnd;
  }

  statements(): void {
    while (!this.atEnd) this.statement();
  }

  statement(): void {
    const t = this.ts[this.i];
    if (t.kind !== "word") {
      // Prefix negation or stray tokens: consume generously.
      if (t.kind === "op" && t.text === "!") {
        this.i++;
        return;
      }
      if (t.kind === "lbrace") {
        this.group(undefined, false);
        return;
      }
      if (t.kind === "setref" && isRawPayload(this.ts, this.i)) {
        const label = this.rawPayload();
        this.relation(undefined, label);
        return;
      }
      if (t.kind === "string" || t.kind === "variable" || t.kind === "setref") {
        this.i++;
        return;
      }
      this.sink.diagnostic(t, `Unexpected '${t.text}'`, DiagnosticSeverity.Error, "syntax");
      this.i++;
      return;
    }
    const word = t.text;

    if (VERDICT_NAMES.has(word)) return this.verdict();
    if (PROTOCOL_MAP.has(word) || word === "meta" || word === "ct" || word === "fib" || UNQUALIFIED_META.has(word) ||
        word === "numgen" || word === "jhash" || word === "symhash" || LOOSE_EXPRESSIONS.has(word)) {
      // `meta mark set ...`, `ct mark set ...` are statements but parse like relations.
      const field = this.expression();
      this.relation(field.field, field.label);
      return;
    }
    switch (word) {
      case "counter": return this.counter();
      case "log": return this.log();
      case "limit": return this.limit();
      case "quota": return this.quota();
      case "snat": case "dnat": case "masquerade": case "redirect": case "tproxy": return this.nat();
      case "notrack": this.info(t, docFor(STATEMENTS, word)!); this.i++; return;
      case "dup": case "fwd": return this.dupFwd();
      case "comment": return this.comment();
      case "add": case "update": case "delete": case "set": return this.setStatement();
      case "flow": return this.flow();
      case "synproxy": return this.synproxy();
      case "meter": return this.meter();
      case "last": return this.last();
      case "xt": this.i = this.ts.length; return;
    }
    const sugg = suggest(word, STATEMENT_START_WORDS);
    this.sink.diagnostic(
      t,
      `Unknown statement or expression '${word}'` + (sugg.length ? `. Did you mean '${sugg[0]}'?` : ""),
      DiagnosticSeverity.Error,
      "unknown-statement",
      sugg,
    );
    this.i++;
    // Skip the arguments of the unknown statement to avoid cascading errors.
    while (!this.atEnd && !(this.peek()!.kind === "word" && STATEMENT_STARTERS.has(this.peek()!.text))) this.i++;
  }

  info(t: Token, d: Doc | HoverInfo): void {
    if ("title" in d) this.sink.info(t, d);
    else this.sink.info(t, docInfo(d));
  }

  verdict(): void {
    const t = this.ts[this.i];
    const word = t.text;
    this.info(t, docFor(VERDICTS, word)!);
    this.i++;
    if (word === "jump" || word === "goto") {
      const target = this.need({ kind: "chain" }, `chain name after '${word}'`);
      if (target.kind === "word" || target.kind === "string") {
        this.sink.chainRef(target);
        this.i++;
      } else if (target.kind === "variable") {
        this.i++;
      } else {
        this.sink.diagnostic(target, `Expected chain name after '${word}'`, DiagnosticSeverity.Error, "syntax");
      }
      return;
    }
    if (word === "reject") return this.rejectArgs();
    if (word === "queue") return this.queueArgs();
  }

  rejectArgs(): void {
    if (this.optionalEnd({ kind: "words", words: ["with"] })) return;
    if (this.peekWord() !== "with") return;
    this.sink.info(this.peek()!, { title: "reject with", doc: "Type of rejection to send." });
    this.i++;
    const kindTok = this.need({ kind: "options", options: REJECT_WITH }, "'icmp', 'icmpv6', 'icmpx' or 'tcp reset'");
    const kind = kindTok.text;
    const codes = REJECT_CODES[kind];
    if (!codes) {
      this.sink.diagnostic(kindTok, `Unknown reject type '${kind}'. Expected icmp, icmpv6, icmpx or tcp`, DiagnosticSeverity.Error, "unknown-value", suggest(kind, Object.keys(REJECT_CODES)));
      this.i++;
      return;
    }
    this.info(kindTok, docFor(REJECT_WITH, kind)!);
    this.i++;
    if (this.peekWord() === "type") this.i++;
    const codeTok = this.need({ kind: "words", words: codes, doc: `${kind} reject code` }, `${kind} reject code`);
    if (codeTok.kind === "word" && classifyWord(codeTok.text) !== "number" && !codes.includes(codeTok.text)) {
      const sugg = suggest(codeTok.text, codes);
      this.sink.diagnostic(codeTok, `Unknown ${kind} reject code '${codeTok.text}'. Expected one of: ${codes.join(", ")}`, DiagnosticSeverity.Error, "unknown-value", sugg);
    }
    this.i++;
  }

  queueArgs(): void {
    const opts: Doc[] = [
      { name: "num", doc: "Queue number or range (`num 0-3`)." },
      { name: "to", doc: "Queue number expression." },
      { name: "flags", doc: "Queue flags: bypass, fanout." },
      { name: "bypass", doc: "Let packets go through if no userspace application is connected." },
      { name: "fanout", doc: "Distribute packets between several queues." },
    ];
    for (;;) {
      if (this.optionalEnd({ kind: "options", options: opts })) return;
      const w = this.peekWord();
      if (w === "num" || w === "to") {
        this.i++;
        this.value(undefined, `queue ${w}`);
      } else if (w === "flags" || w === "bypass" || w === "fanout") {
        this.i++;
        while (this.peekOp(",") || this.peekWord() === "bypass" || this.peekWord() === "fanout") this.i++;
      } else return;
    }
  }

  /** Parses an expression (left-hand side). Returns the field doc of the result, if known. */
  expression(): { field?: FieldDoc; label: string } {
    const t = this.need({ kind: "statement" }, "expression");
    if (t.kind !== "word") {
      this.i++;
      return { label: t.text };
    }
    const word = t.text;
    const proto = PROTOCOL_MAP.get(word);
    if (proto) {
      this.info(t, { title: word, doc: proto.doc });
      this.i++;
      const ft = this.need({ kind: "field", proto: word }, `${word} header field`);
      const field = proto.fields.find((f) => f.name === ft.text);
      if (!field) {
        const names = proto.fields.map((f) => f.name);
        const sugg = suggest(ft.text, names);
        this.sink.diagnostic(
          ft,
          `Unknown ${word} field '${ft.text}'.` + (sugg.length ? ` Did you mean '${sugg[0]}'?` : ` Expected one of: ${names.join(", ")}`),
          DiagnosticSeverity.Error,
          "unknown-field",
          sugg,
        );
        this.i++;
        return { label: `${word} ${ft.text}` };
      }
      this.sink.info(ft, fieldInfo(word, field));
      this.i++;
      // Sub-selectors: `arp saddr ip`, `rt ip nexthop`, `tcp option maxseg size`, `sctp chunk data type`.
      if (word === "arp" && (field.name === "saddr" || field.name === "daddr") && (this.peekWord() === "ip" || this.peekWord() === "ether")) this.i++;
      if (word === "rt" && (field.name === "ip" || field.name === "ip6") && this.peekWord() === "nexthop") this.i++;
      if (field.name === "option" || field.name === "chunk") {
        if (!this.atEnd && this.peek()!.kind === "word") this.i++;
        if (this.peekWord() && OPTION_SUBFIELDS.has(this.peekWord()!)) this.i++;
      }
      if (word === "srh" && this.peekOp("[")) this.skipBalanced("[", "]");
      return { field, label: `${word} ${field.name}` };
    }
    if (word === "meta") {
      this.info(t, docFor(EXPRESSION_KEYWORDS, "meta")!);
      this.i++;
      const kt = this.need({ kind: "metaKey" }, "meta key");
      const key = META_MAP.get(kt.text);
      if (!key) {
        const sugg = suggest(kt.text, [...META_MAP.keys()]);
        this.sink.diagnostic(kt, `Unknown meta key '${kt.text}'` + (sugg.length ? `. Did you mean '${sugg[0]}'?` : ""), DiagnosticSeverity.Error, "unknown-field", sugg);
        this.i++;
        return { label: `meta ${kt.text}` };
      }
      this.sink.info(kt, fieldInfo("meta", key));
      this.i++;
      return { field: key, label: `meta ${key.name}` };
    }
    if (UNQUALIFIED_META.has(word)) {
      const key = META_MAP.get(word)!;
      this.sink.info(t, fieldInfo("meta", key));
      this.i++;
      return { field: key, label: word };
    }
    if (word === "ct") {
      this.info(t, docFor(EXPRESSION_KEYWORDS, "ct")!);
      this.i++;
      let kt = this.need({ kind: "ctKey" }, "conntrack key");
      if (kt.text === "original" || kt.text === "reply") {
        this.sink.info(kt, fieldInfo("ct", CT_MAP.get(kt.text)!));
        this.i++;
        kt = this.need({ kind: "ctKey" }, "conntrack key");
      }
      if (kt.text === "ip" || kt.text === "ip6") {
        this.i++;
        kt = this.need({ kind: "ctKey" }, "conntrack key");
      }
      const key = CT_MAP.get(kt.text);
      if (!key) {
        const sugg = suggest(kt.text, [...CT_MAP.keys()]);
        this.sink.diagnostic(kt, `Unknown conntrack key '${kt.text}'` + (sugg.length ? `. Did you mean '${sugg[0]}'?` : ""), DiagnosticSeverity.Error, "unknown-field", sugg);
        this.i++;
        return { label: `ct ${kt.text}` };
      }
      this.sink.info(kt, fieldInfo("ct", key));
      this.i++;
      return { field: key, label: `ct ${key.name}` };
    }
    if (word === "fib") {
      this.info(t, docFor(EXPRESSION_KEYWORDS, "fib")!);
      this.i++;
      let result: FieldDoc | undefined;
      for (;;) {
        const kt = this.need({ kind: "fibKey" }, "fib key");
        const key = FIB_KEYS.find((k) => k.name === kt.text);
        if (!key) {
          this.sink.diagnostic(kt, `Unknown fib key '${kt.text}'`, DiagnosticSeverity.Error, "unknown-field", suggest(kt.text, FIB_KEYS.map((k) => k.name)));
          this.i++;
          break;
        }
        this.sink.info(kt, fieldInfo("fib", key));
        this.i++;
        if (this.peekOp(".")) {
          this.i++;
          continue;
        }
        // Lookup flags are followed by a result key (`fib saddr . iif oif`).
        const next = this.peekWord();
        if (next && FIB_KEYS.some((k) => k.name === next)) continue;
        result = key;
        break;
      }
      return { field: result, label: "fib" };
    }
    if (word === "numgen") {
      this.info(t, docFor(EXPRESSION_KEYWORDS, "numgen")!);
      this.i++;
      const mode = this.need({ kind: "words", words: ["inc", "random"] }, "'inc' or 'random'");
      if (mode.text !== "inc" && mode.text !== "random") {
        this.sink.diagnostic(mode, `Expected 'inc' or 'random' after numgen`, DiagnosticSeverity.Error, "syntax", suggest(mode.text, ["inc", "random"]));
      } else {
        this.sink.info(mode, { title: `numgen ${mode.text}`, doc: mode.text === "inc" ? "Incremental counter (round robin)." : "Random number." });
      }
      this.i++;
      this.hashTail();
      return { label: "numgen" };
    }
    if (word === "jhash") {
      this.info(t, docFor(EXPRESSION_KEYWORDS, "jhash")!);
      this.i++;
      this.expression();
      while (this.peekOp(".")) {
        this.i++;
        this.expression();
      }
      this.hashTail();
      return { label: "jhash" };
    }
    if (word === "symhash") {
      this.info(t, docFor(EXPRESSION_KEYWORDS, "symhash")!);
      this.i++;
      this.hashTail();
      return { label: "symhash" };
    }
    if (LOOSE_EXPRESSIONS.has(word)) {
      const d = docFor(EXPRESSION_KEYWORDS, word);
      if (d) this.info(t, d);
      this.i++;
      // Consume keyword-ish arguments until a relation/value follows.
      while (!this.atEnd && this.peek()!.kind === "word" && !REL_WORDS.has(this.peekWord()!) &&
             classifyWord(this.peekWord()!) === "identifier" && !["exists", "missing", "set"].includes(this.peekWord()!) &&
             !(this.ts[this.i + 1] === undefined || this.ts[this.i + 1].kind !== "word" && this.ts[this.i + 1].kind !== "op")) {
        this.i++;
        if (this.peekWord() === "level" || this.peekWord() === "spnum") this.i += 2;
      }
      return { label: word };
    }
    // Value-ish token used as expression; consume one.
    this.i++;
    return { label: word };
  }

  /** Raw payload expression `@base,offset,length`. */
  rawPayload(): string {
    const t = this.ts[this.i];
    this.sink.info(t, {
      title: "raw payload",
      doc: "Raw payload expression `@base,offset,length`. Base is `ll` (link layer), `nh` (network header), `th` (transport header) or `ih` (inner header); offset and length are in bits.",
      example: "@nh,0,8 0x45",
    });
    const start = this.i;
    this.i++;
    while (this.peekOp(",") && this.ts[this.i + 1]) this.i += 2;
    return this.ts.slice(start, this.i).map((x) => x.text).join("");
  }

  hashTail(): void {
    const opts: Doc[] = [
      { name: "mod", doc: "Modulus." },
      { name: "seed", doc: "Hash seed." },
      { name: "offset", doc: "Offset added to the result." },
    ];
    for (;;) {
      if (this.optionalEnd({ kind: "options", options: opts })) return;
      const w = this.peekWord();
      if (w === "mod" || w === "seed" || w === "offset") {
        this.sink.info(this.peek()!, docInfo(opts.find((o) => o.name === w)!));
        this.i++;
        const n = this.need({ kind: "none" }, `number after '${w}'`);
        if (n.kind === "word" && classifyWord(n.text) !== "number") {
          this.sink.diagnostic(n, `Expected a number after '${w}'`, DiagnosticSeverity.Error, "syntax");
        }
        this.i++;
      } else return;
    }
  }

  relation(field: FieldDoc | undefined, label: string): void {
    const valueExpect: Expect = { kind: "value", field, label };
    // Concatenations: `ip saddr . tcp dport`.
    while (this.peekOp(".")) {
      this.i++;
      this.expression();
      field = undefined;
    }
    while (!this.atEnd && this.peek()!.kind === "op" && BIN_OPS.has(this.peek()!.text)) {
      this.i++;
      this.primary(field);
    }
    const t = this.need(valueExpect, `value after '${label}'`);
    if (t.kind === "word" && (t.text === "map" || t.text === "vmap")) return this.map();
    if (t.kind === "word" && t.text === "set") {
      this.sink.info(t, { title: "set", doc: `Assign a new value to \`${label}\`.` });
      this.i++;
      this.value(field, label);
      return;
    }
    if ((t.kind === "op" && REL_OPS.has(t.text)) || (t.kind === "word" && REL_WORDS.has(t.text))) {
      this.i++;
    }
    this.value(field, label);
  }

  value(field: FieldDoc | undefined, label: string): void {
    const t = this.need({ kind: "value", field, label }, `value for '${label}'`);
    if (t.kind === "word" && VERDICT_NAMES.has(t.text)) {
      this.sink.diagnostic(t, `Missing value for '${label}' before '${t.text}'`, DiagnosticSeverity.Error, "missing-value");
      return;
    }
    const start = this.i;
    let commaList = false;
    this.primary(field);
    for (;;) {
      if (this.atEnd) {
        // `ct state established,` → still a value; otherwise statements may follow.
        const last = this.ts[this.ts.length - 1];
        if (this.complete && last.kind === "op" && VALUE_JOIN_OPS.has(last.text)) throw new End({ kind: "value", field, label }, false);
        break;
      }
      const n = this.peek()!;
      if (n.kind === "op" && VALUE_JOIN_OPS.has(n.text) || n.kind === "op" && BIN_OPS.has(n.text)) {
        if (n.text === ",") commaList = true;
        this.i++;
        this.need({ kind: "value", field, label }, `value after '${n.text}'`);
        this.primary(n.text === "." ? undefined : field);
        continue;
      }
      if (n.kind === "word" && (n.text === "map" || n.text === "vmap")) {
        this.map();
        continue;
      }
      break;
    }
    if (commaList && field && !field.bitmask) this.reportBracelessList(start, this.i, field, label);
  }

  /**
   * `tcp dport 22,80` is only valid for bitmask types (`ct state a,b`, `tcp flags a,b`).
   * Everything else needs an anonymous set: `tcp dport { 22, 80 }`.
   */
  reportBracelessList(start: number, end: number, field: FieldDoc, label: string): void {
    const tokens = this.ts.slice(start, end);
    const items: string[] = [];
    let cur = "";
    for (const t of tokens) {
      if (t.kind === "op" && t.text === ",") {
        items.push(cur);
        cur = "";
      } else {
        cur += (cur && t.spaceBefore ? " " : "") + t.text;
      }
    }
    items.push(cur);
    const fix = `{ ${items.join(", ")} }`;
    this.sink.diagnostic(
      tokens[0],
      `Lists without braces only work for bitmask types like 'ct state' or 'tcp flags'. Use a set: '${label} ${fix}'`,
      DiagnosticSeverity.Error,
      "braceless-list",
      [fix],
      tokens[tokens.length - 1],
    );
  }

  primary(field: FieldDoc | undefined): void {
    const t = this.ts[this.i];
    if (!t) return;
    switch (t.kind) {
      case "word": {
        const word = t.text;
        const next = this.ts[this.i + 1];
        const nextWord = next && next.kind === "word" ? next.text : undefined;
        const proto = PROTOCOL_MAP.get(word);
        if ((proto && nextWord && proto.fields.some((f) => f.name === nextWord)) ||
            (word === "meta" && nextWord && META_MAP.has(nextWord)) ||
            (word === "ct" && nextWord && CT_MAP.has(nextWord)) ||
            word === "numgen" || word === "jhash" || word === "symhash" ||
            (word === "fib" && nextWord && FIB_KEYS.some((k) => k.name === nextWord))) {
          this.expression();
          return;
        }
        if (field?.values?.includes(word)) {
          this.sink.info(t, { title: word, doc: `Value of \`${field.name}\`${field.type ? ` (\`${field.type}\`)` : ""}.` });
        } else if (field?.strictValues && classifyWord(word) === "identifier") {
          const sugg = suggest(word, field.values ?? []);
          this.sink.diagnostic(
            t,
            `Invalid value '${word}' for '${field.name}'. Expected one of: ${(field.values ?? []).join(", ")}`,
            DiagnosticSeverity.Error,
            "unknown-value",
            sugg,
          );
        }
        this.i++;
        return;
      }
      case "string":
      case "variable":
      case "setref":
        this.i++;
        return;
      case "lbrace":
        this.group(field, false);
        return;
      case "op":
        if (t.text === "(") {
          this.skipBalanced("(", ")");
          return;
        }
        if (t.text === "[") {
          // `[2001:db8::1]:443`
          this.skipBalanced("[", "]");
          return;
        }
        if (t.text === "!" || t.text === "-" || t.text === ":" || t.text === "~") {
          this.i++;
          this.need({ kind: "value", field }, "value");
          this.primary(field);
          return;
        }
        this.sink.diagnostic(t, `Unexpected '${t.text}'`, DiagnosticSeverity.Error, "syntax");
        this.i++;
        return;
      default:
        this.sink.diagnostic(t, `Unexpected '${t.text}'`, DiagnosticSeverity.Error, "syntax");
        this.i++;
    }
  }

  skipBalanced(open: string, close: string): void {
    let depth = 0;
    while (!this.atEnd) {
      const t = this.ts[this.i++];
      if (t.text === open) depth++;
      else if (t.text === close && --depth === 0) return;
    }
  }

  map(): void {
    const t = this.ts[this.i];
    const vmap = t.text === "vmap";
    this.sink.info(t, vmap
      ? { title: "vmap", doc: "Verdict map: look up the expression and apply the resulting verdict.", example: "tcp dport vmap { 22 : accept, 23 : drop }" }
      : { title: "map", doc: "Look up the expression in a map and use the result as value.", example: "dnat to tcp dport map { 80 : 10.0.0.1, 8080 : 10.0.0.2 }" });
    this.i++;
    const n = this.need({ kind: "setref" }, `'{' or @map after '${t.text}'`);
    if (n.kind === "lbrace") this.group(undefined, vmap);
    else if (n.kind === "setref" || n.kind === "variable") this.i++;
    else this.sink.diagnostic(n, `Expected '{ ... }' or @map after '${t.text}'`, DiagnosticSeverity.Error, "syntax");
  }

  /** Anonymous set / map / verdict map `{ ... }`. */
  group(field: FieldDoc | undefined, vmap: boolean): void {
    this.i++; // {
    let afterColon = false;
    let prev: Token | undefined;
    while (!this.atEnd) {
      const t = this.ts[this.i];
      if (t.kind === "rbrace") {
        this.i++;
        return;
      }
      if (t.kind === "lbrace") {
        this.group(undefined, false);
        prev = t;
        continue;
      }
      if (t.kind === "op" && t.text === ",") afterColon = false;
      else if (t.kind === "op" && t.text === ":") afterColon = true;
      else if (t.kind === "word") {
        if (prev && prev.kind === "word" && (prev.text === "jump" || prev.text === "goto")) {
          this.sink.chainRef(t);
        } else if (VERDICT_NAMES.has(t.text) && (afterColon || !field)) {
          this.info(t, docFor(VERDICTS, t.text)!);
        } else if (vmap && afterColon) {
          this.sink.diagnostic(t, `Invalid verdict '${t.text}' in verdict map`, DiagnosticSeverity.Error, "unknown-value", suggest(t.text, [...VERDICT_NAMES]));
        } else if (!afterColon && field?.values?.includes(t.text)) {
          this.sink.info(t, { title: t.text, doc: `Value of \`${field.name}\`.` });
        } else if (!afterColon && field?.strictValues && classifyWord(t.text) === "identifier" && !["timeout", "expires", "counter", "comment"].includes(t.text)) {
          this.sink.diagnostic(t, `Invalid value '${t.text}' for '${field.name}'. Expected one of: ${(field.values ?? []).join(", ")}`, DiagnosticSeverity.Error, "unknown-value", suggest(t.text, field.values ?? []));
        }
      }
      prev = t;
      this.i++;
    }
    // Unclosed group at end of input (completion inside braces).
    if (this.complete) {
      if (prev && prev.kind === "word" && (prev.text === "jump" || prev.text === "goto")) throw new End({ kind: "chain" }, false);
      if (vmap && afterColon) throw new End({ kind: "verdict" }, false);
      throw new End({ kind: "value", field }, false);
    }
  }

  // --- statements -------------------------------------------------------------

  counter(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "counter")!);
    this.i++;
    const opts: Doc[] = [
      { name: "name", doc: "Reference a named counter object." },
      { name: "packets", doc: "Initial packet count." },
      { name: "bytes", doc: "Initial byte count." },
    ];
    for (;;) {
      if (this.optionalEnd({ kind: "options", options: opts })) return;
      const w = this.peekWord();
      if (w === "packets" || w === "bytes" || w === "name") {
        this.i++;
        this.need({ kind: "none" }, `value after '${w}'`);
        this.i++;
      } else return;
    }
  }

  log(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "log")!);
    this.i++;
    for (;;) {
      if (this.optionalEnd({ kind: "options", options: LOG_OPTIONS })) return;
      const t = this.peek()!;
      const opt = t.kind === "word" ? LOG_OPTIONS.find((o) => o.name === t.text) : undefined;
      if (!opt) return;
      this.info(t, { title: `log ${opt.name}`, doc: opt.doc });
      this.i++;
      if (opt.name === "level") {
        const lv = this.need({ kind: "words", words: LOG_LEVELS, doc: "Log level" }, "log level");
        if (lv.kind === "word" && !(LOG_LEVELS as readonly string[]).includes(lv.text)) {
          this.sink.diagnostic(lv, `Unknown log level '${lv.text}'. Expected one of: ${LOG_LEVELS.join(", ")}`, DiagnosticSeverity.Error, "unknown-value", suggest(lv.text, LOG_LEVELS));
        }
        this.i++;
      } else if (opt.name === "flags") {
        const flagWords = ["tcp", "ip", "sequence", "options", "skuid", "ether", "all"];
        this.need({ kind: "words", words: flagWords }, "log flags");
        while (!this.atEnd && (this.peekOp(",") || flagWords.includes(this.peekWord() ?? ""))) this.i++;
      } else {
        const v = this.need({ kind: "none" }, `value after 'log ${opt.name}'`);
        if (opt.name === "prefix" && v.kind !== "string" && v.kind !== "variable") {
          this.sink.diagnostic(v, "Log prefix must be a quoted string", DiagnosticSeverity.Error, "syntax");
        }
        this.i++;
      }
    }
  }

  limit(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "limit")!);
    this.i++;
    const head = this.need({ kind: "words", words: ["rate", "name"] }, "'rate' or 'name' after 'limit'");
    if (head.text === "name") {
      this.i++;
      this.need({ kind: "none" }, "limit name");
      this.i++;
      return;
    }
    if (head.text !== "rate") {
      this.sink.diagnostic(head, `Expected 'rate' after 'limit'`, DiagnosticSeverity.Error, "syntax", ["rate"]);
      return;
    }
    this.i++;
    if (this.peekWord() === "over" || this.peekWord() === "until") this.i++;
    const rateWords = RATE_UNITS.map((u) => `/${u}`);
    let r = this.need({ kind: "words", words: ["over"] }, "rate such as 10/second");
    // `10/second` or `10 mbytes/second` (lexed as one or two words)
    if (r.kind === "word" && /^\d+$/.test(r.text)) {
      this.i++;
      r = this.need({ kind: "words", words: [...rateWords, ...BYTE_UNITS.map((b) => `${b}/second`)] }, "rate unit such as /second");
      if (r.kind === "op" && r.text === "/") {
        this.i++;
        r = this.need({ kind: "words", words: RATE_UNITS }, "time unit");
        this.checkUnit(r, r.text);
        this.i++;
      } else if (r.kind === "word") {
        const m = /^(\w+)\/(\w+)$/.exec(r.text);
        if (m) {
          if (!(BYTE_UNITS as readonly string[]).includes(m[1])) this.sink.diagnostic(r, `Unknown byte unit '${m[1]}'. Expected one of: ${BYTE_UNITS.join(", ")}`, DiagnosticSeverity.Error, "unknown-value", suggest(m[1], BYTE_UNITS).map((b) => `${b}/${m[2]}`));
          this.checkUnit(r, m[2]);
        } else {
          this.sink.diagnostic(r, "Expected a rate such as '10/second' or '10 mbytes/second'", DiagnosticSeverity.Error, "syntax");
        }
        this.i++;
      }
    } else if (r.kind === "word") {
      const m = /^(\d+)\/(\w+)$/.exec(r.text);
      if (m) this.checkUnit(r, m[2]);
      else if (r.kind === "word" && classifyWord(r.text) !== "identifier" || r.kind !== "word") this.sink.diagnostic(r, "Expected a rate such as '10/second'", DiagnosticSeverity.Error, "syntax");
      this.i++;
    } else {
      this.i++;
    }
    if (this.optionalEnd({ kind: "words", words: ["burst"] })) return;
    if (this.peekWord() === "burst") {
      this.i++;
      this.need({ kind: "none" }, "burst size");
      this.i++;
      if (this.peekWord() && ["packets", ...BYTE_UNITS].includes(this.peekWord()!)) this.i++;
    }
  }

  checkUnit(t: Token, unit: string): void {
    if (!(RATE_UNITS as readonly string[]).includes(unit)) {
      // Suggestions replace the whole token (`10/sec` → `10/second`).
      const sugg = suggest(unit, RATE_UNITS).map((u) => t.text.slice(0, t.text.length - unit.length) + u);
      this.sink.diagnostic(t, `Unknown time unit '${unit}'. Expected one of: ${RATE_UNITS.join(", ")}`, DiagnosticSeverity.Error, "unknown-value", sugg);
    }
  }

  quota(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "quota")!);
    this.i++;
    if (this.peekWord() === "name") {
      this.i += 2;
      return;
    }
    if (this.peekWord() === "over" || this.peekWord() === "until") this.i++;
    this.need({ kind: "none" }, "quota size");
    this.i++;
    if (this.peekWord() && (BYTE_UNITS as readonly string[]).includes(this.peekWord()!)) this.i++;
    if (this.peekWord() === "used") {
      this.i += 2;
      if (this.peekWord() && (BYTE_UNITS as readonly string[]).includes(this.peekWord()!)) this.i++;
    }
  }

  nat(): void {
    const t = this.ts[this.i];
    const kind = t.text;
    this.info(t, docFor(STATEMENTS, kind)!);
    this.i++;
    if (this.peekWord() === "ip" || this.peekWord() === "ip6") {
      // `dnat ip to ...`, but not `dnat ip saddr ...` (invalid anyway)
      if (this.ts[this.i + 1]?.text === "to" || this.ts[this.i + 1]?.text === "prefix" || this.ts[this.i + 1]?.text === "addr") this.i++;
    }
    const needsTo = kind === "snat" || kind === "dnat" || kind === "tproxy";
    if (this.optionalEnd({ kind: "options", options: [{ name: "to", doc: "Target address / port." }, ...(needsTo ? [] : NAT_FLAGS)] })) return;
    if (this.peekWord() === "prefix") this.i++;
    if (this.peekWord() === "to") {
      this.sink.info(this.peek()!, { title: `${kind} to`, doc: "NAT target: address, address:port, :port, range, or an expression/map." });
      this.i++;
      this.value(undefined, `${kind} to`);
    } else if (needsTo && !this.atEnd) {
      this.sink.diagnostic(t, `'${kind}' requires 'to <address>'`, DiagnosticSeverity.Error, "syntax", ["to"]);
    } else if (needsTo && !this.complete) {
      this.sink.diagnostic(t, `'${kind}' requires 'to <address>'`, DiagnosticSeverity.Error, "incomplete");
    }
    this.natFlags();
  }

  natFlags(): void {
    const names = NAT_FLAGS.map((f) => f.name);
    for (;;) {
      if (this.optionalEnd({ kind: "options", options: NAT_FLAGS })) return;
      const w = this.peekWord();
      if (w && names.includes(w)) {
        this.info(this.peek()!, docFor(NAT_FLAGS, w)!);
        this.i++;
        if (this.peekOp(",")) this.i++;
      } else if (w === "flags") {
        this.i++;
      } else return;
    }
  }

  dupFwd(): void {
    const t = this.ts[this.i];
    this.info(t, docFor(STATEMENTS, t.text)!);
    this.i++;
    if (this.peekWord() === "ip" || this.peekWord() === "ip6") this.i++;
    const to = this.need({ kind: "words", words: ["to"] }, `'to' after '${t.text}'`);
    if (to.text !== "to") {
      this.sink.diagnostic(to, `Expected 'to' after '${t.text}'`, DiagnosticSeverity.Error, "syntax", ["to"]);
      return;
    }
    this.i++;
    this.value(undefined, `${t.text} to`);
    if (this.optionalEnd({ kind: "words", words: ["device"] })) return;
    if (this.peekWord() === "device") {
      this.i++;
      this.value(undefined, "device");
    }
  }

  comment(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "comment")!);
    this.i++;
    const s = this.need({ kind: "none" }, "comment string");
    if (s.kind !== "string" && s.kind !== "variable") {
      this.sink.diagnostic(s, "Comment must be a quoted string", DiagnosticSeverity.Error, "syntax");
    }
    this.i++;
  }

  setStatement(): void {
    const t = this.ts[this.i];
    this.info(t, docFor(STATEMENTS, t.text)!);
    this.i++;
    if (t.text === "set") {
      // legacy: set add|update <expr> @set
      if (this.peekWord() === "add" || this.peekWord() === "update") this.i++;
      while (!this.atEnd && this.peek()!.kind !== "setref") this.i++;
      if (!this.atEnd) this.i++;
      return;
    }
    const ref = this.need({ kind: "setref" }, `@set after '${t.text}'`);
    if (ref.kind !== "setref") {
      this.sink.diagnostic(ref, `Expected @set after '${t.text}'`, DiagnosticSeverity.Error, "syntax");
      return;
    }
    this.i++;
    const g = this.need({ kind: "none" }, "'{ element }'");
    if (g.kind === "lbrace") {
      // Elements are expressions: walk them for hover info.
      const start = ++this.i;
      let depth = 1;
      while (!this.atEnd && depth > 0) {
        const k = this.ts[this.i].kind;
        if (k === "lbrace") depth++;
        else if (k === "rbrace") depth--;
        this.i++;
      }
      const inner = this.ts.slice(start, depth === 0 ? this.i - 1 : this.i);
      const sub = new Walker(inner, this.sink, false);
      try {
        while (!sub.atEnd) {
          const w = sub.peekWord();
          if (w && (PROTOCOL_MAP.has(w) || w === "meta" || w === "ct" || UNQUALIFIED_META.has(w))) sub.expression();
          else if (w === "limit") sub.limit();
          else if (w === "counter") sub.counter();
          else sub.i++;
        }
      } catch (e) {
        if (!(e instanceof End)) throw e;
      }
      if (depth > 0 && this.complete) throw new End({ kind: "statement" }, false);
    } else {
      this.sink.diagnostic(g, "Expected '{ element }'", DiagnosticSeverity.Error, "syntax");
    }
  }

  flow(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "flow")!);
    this.i++;
    const op = this.need({ kind: "words", words: ["add", "offload"] }, "'add' after 'flow'");
    if (op.text === "add" || op.text === "offload") this.i++;
    const ref = this.need({ kind: "setref" }, "@flowtable");
    if (ref.kind === "setref") this.i++;
  }

  synproxy(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "synproxy")!);
    this.i++;
    const words = ["mss", "wscale", "timestamp", "sack-perm", "name"];
    for (;;) {
      if (this.optionalEnd({ kind: "words", words })) return;
      const w = this.peekWord();
      if (w === "mss" || w === "wscale" || w === "name") this.i += 2;
      else if (w === "timestamp" || w === "sack-perm") this.i++;
      else return;
    }
  }

  meter(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "meter")!);
    this.i++;
    while (!this.atEnd && this.peek()!.kind !== "lbrace") this.i++;
    if (!this.atEnd) this.skipBraces();
  }

  skipBraces(): void {
    let depth = 0;
    while (!this.atEnd) {
      const k = this.ts[this.i++].kind;
      if (k === "lbrace") depth++;
      else if (k === "rbrace" && --depth === 0) return;
    }
  }

  last(): void {
    this.info(this.ts[this.i], docFor(STATEMENTS, "last")!);
    this.i++;
    if (this.peekWord() === "used") {
      this.i++;
      if (!this.atEnd) this.i++;
    }
  }
}
