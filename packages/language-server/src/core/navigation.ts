import type { Analysis, Reference, SymbolDef, SymbolKind } from "./analyzer.ts";
import type { Token } from "./lexer.ts";
import { walkNodes, type Block, type Node } from "./parser.ts";
import { comparePositions, type Position, type Range } from "./types.ts";

export interface Location {
  uri: string;
  range: Range;
}

/** Token whose range contains the position (end-inclusive for identifiers). */
export function tokenAt(a: Analysis, pos: Position): Token | undefined {
  let candidate: Token | undefined;
  for (const t of a.parsed.tokens) {
    if (comparePositions(t.range.start, pos) > 0) break;
    if (t.kind === "newline") continue;
    const cmpEnd = comparePositions(pos, t.range.end);
    if (cmpEnd < 0) return t;
    if (cmpEnd === 0 && (t.kind === "word" || t.kind === "variable" || t.kind === "setref" || t.kind === "string")) candidate = t;
  }
  return candidate;
}

export interface SymbolAtResult {
  token: Token;
  /** The resolved definition (may be in another file). */
  def?: SymbolDef;
  ref?: Reference;
}

export function symbolAt(a: Analysis, pos: Position): SymbolAtResult | undefined {
  const token = tokenAt(a, pos);
  if (!token) return undefined;
  const ref = a.references.find((r) => r.token === token);
  if (ref) return { token, def: ref.target, ref };
  const def = a.definitions.find((d) => d.token === token);
  if (def) return { token, def };
  return undefined;
}

/** All definitions that represent the same symbol (e.g. a chain declared in two blocks). */
function sameSymbolDefs(a: Analysis, def: SymbolDef): SymbolDef[] {
  if (def.kind === "variable") return a.variables.filter((v) => v.name === def.name && v.uri === def.uri && v.scope === def.scope);
  const t = def.table ? a.tables.get(def.table) : undefined;
  if (!t) return [def];
  const map = def.kind === "chain" ? t.chains : def.kind === "set" || def.kind === "map" ? t.sets : def.kind === "flowtable" ? t.flowtables : def.kind === "table" ? undefined : t.objects;
  if (def.kind === "table") return t.defs;
  return map?.get(def.name) ?? [def];
}

export function definition(a: Analysis, pos: Position): Location[] {
  const s = symbolAt(a, pos);
  if (s?.def) return sameSymbolDefs(a, s.def).map((d) => ({ uri: d.uri, range: d.nameRange }));
  // Includes: jump to the included file(s).
  const tok = tokenAt(a, pos);
  const inc = tok && a.includes.find((i) => i.token === tok);
  if (inc) return inc.uris.map((uri) => ({ uri, range: { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } } }));
  return [];
}

function refsOf(a: Analysis, def: SymbolDef): Reference[] {
  const defs = new Set(sameSymbolDefs(a, def));
  return a.references.filter((r) => r.target && (defs.has(r.target) || (r.target.kind === def.kind && r.target.name === def.name && r.target.table === def.table && def.kind !== "variable")));
}

export function references(a: Analysis, pos: Position, includeDeclaration: boolean): Location[] {
  const s = symbolAt(a, pos);
  if (!s?.def) return [];
  const out: Location[] = [];
  if (includeDeclaration) for (const d of sameSymbolDefs(a, s.def)) out.push({ uri: d.uri, range: d.nameRange });
  for (const r of refsOf(a, s.def)) out.push({ uri: a.uri, range: r.token.range });
  return out;
}

export interface TextEdit {
  range: Range;
  newText: string;
}

export function prepareRename(a: Analysis, pos: Position): { range: Range; placeholder: string } | undefined {
  const s = symbolAt(a, pos);
  if (!s?.def) return undefined;
  const t = s.token;
  if (t.kind === "variable" || t.kind === "setref") {
    return { range: { start: { line: t.range.start.line, character: t.range.start.character + 1 }, end: t.range.end }, placeholder: t.text.slice(1) };
  }
  return { range: t.range, placeholder: s.def.name };
}

export function rename(a: Analysis, pos: Position, newName: string): Map<string, TextEdit[]> | undefined {
  const s = symbolAt(a, pos);
  if (!s?.def) return undefined;
  const name = newName.replace(/^[$@]/, "");
  const edits = new Map<string, TextEdit[]>();
  const add = (uri: string, e: TextEdit) => {
    const list = edits.get(uri) ?? [];
    if (!list.some((x) => comparePositions(x.range.start, e.range.start) === 0)) list.push(e);
    edits.set(uri, list);
  };
  for (const d of sameSymbolDefs(a, s.def)) add(d.uri, { range: d.nameRange, newText: name });
  for (const r of refsOf(a, s.def)) {
    const t = r.token;
    const prefix = t.kind === "variable" ? "$" : t.kind === "setref" ? "@" : "";
    add(a.uri, { range: t.range, newText: prefix + name });
  }
  return edits;
}

export interface DocumentSymbol {
  name: string;
  detail?: string;
  kind: SymbolKind;
  range: Range;
  selectionRange: Range;
  children: DocumentSymbol[];
}

export function documentSymbols(a: Analysis): DocumentSymbol[] {
  const byToken = new Map<Token, SymbolDef>();
  for (const d of a.definitions) if (d.token) byToken.set(d.token, d);

  const fromNodes = (nodes: Node[]): DocumentSymbol[] => {
    const out: DocumentSymbol[] = [];
    for (const n of nodes) {
      if (n.type === "block") {
        if (!n.nameToken) continue;
        const def = byToken.get(n.nameToken);
        out.push({
          name: n.kind === "table" ? `${n.family} ${n.name}` : n.name,
          detail: n.kind === "object" ? n.objectKind : def?.kind === "chain" ? def.detail.replace(/^chain \S+( — )?/, "") || n.kind : n.kind,
          kind: n.kind,
          range: n.range,
          selectionRange: n.nameToken.range,
          children: fromNodes(n.body),
        });
      } else {
        const def = n.tokens[1] && byToken.get(n.tokens[1]);
        if (def) out.push({ name: def.name, detail: def.kind === "variable" ? def.value : def.detail, kind: def.kind, range: n.range, selectionRange: def.nameRange, children: [] });
      }
    }
    return out;
  };
  return fromNodes(a.parsed.nodes);
}

export interface FoldingRange {
  startLine: number;
  endLine: number;
  kind?: "comment" | "region";
}

export function foldingRanges(a: Analysis): FoldingRange[] {
  const out: FoldingRange[] = [];
  walkNodes(a.parsed.nodes, (n) => {
    if (n.type === "block") {
      const b = n as Block;
      const end = b.close ? b.close.range.start.line : b.range.end.line;
      if (end > b.open.range.start.line) out.push({ startLine: b.open.range.start.line, endLine: end - (b.close ? 1 : 0) });
    }
  });
  // Multi-line anonymous sets / maps and consecutive comment lines.
  const stack: Token[] = [];
  let commentStart = -1;
  let commentEnd = -1;
  for (const t of a.parsed.tokens) {
    if (t.kind === "comment") {
      if (commentStart >= 0 && t.range.start.line === commentEnd + 1) commentEnd = t.range.start.line;
      else {
        if (commentEnd > commentStart) out.push({ startLine: commentStart, endLine: commentEnd, kind: "comment" });
        commentStart = commentEnd = t.range.start.line;
      }
    }
  }
  if (commentEnd > commentStart) out.push({ startLine: commentStart, endLine: commentEnd, kind: "comment" });
  const blockBraces = new Set<Token>();
  walkNodes(a.parsed.nodes, (n) => {
    if (n.type === "block") {
      blockBraces.add(n.open);
      if (n.close) blockBraces.add(n.close);
    }
  });
  for (const t of a.parsed.tokens) {
    if (blockBraces.has(t)) continue;
    if (t.kind === "lbrace") stack.push(t);
    else if (t.kind === "rbrace") {
      const open = stack.pop();
      if (open && t.range.start.line > open.range.start.line) out.push({ startLine: open.range.start.line, endLine: t.range.start.line - 1 });
    }
  }
  return out;
}
