import { tokenize, type Token } from "./lexer.ts";
import { CT_OBJECT_KINDS, FAMILY_NAMES, OBJECT_KINDS } from "./knowledge.ts";
import { DiagnosticSeverity, type Diagnostic, type Position, type Range } from "./types.ts";

export type BlockKind = "table" | "chain" | "set" | "map" | "flowtable" | "object";
export type Context = "root" | BlockKind;

export interface Statement {
  type: "statement";
  /** Significant tokens (no comments / newlines / line continuations). */
  tokens: Token[];
  parent: Block | null;
  context: Context;
  range: Range;
  /** Token that terminated the statement (newline, `;`, `}` or undefined at EOF). */
  terminator?: Token;
}

export interface Block {
  type: "block";
  kind: BlockKind;
  /** Tokens before `{` (including the optional command verb). */
  header: Token[];
  keyword: Token;
  nameToken?: Token;
  name: string;
  /** Address family of the table this block belongs to. */
  family: string;
  /** Name of the table this block belongs to (the block's own name for tables). */
  tableName: string;
  /** For objects: e.g. "counter", "ct helper". */
  objectKind?: string;
  open: Token;
  close?: Token;
  body: Node[];
  parent: Block | null;
  context: Context;
  range: Range;
}

export type Node = Statement | Block;

export interface ParsedDocument {
  text: string;
  tokens: Token[];
  nodes: Node[];
  diagnostics: Diagnostic[];
}

const BLOCK_KEYWORDS_IN_TABLE = new Set(["chain", "set", "map", "flowtable", ...OBJECT_KINDS]);

/** Strips a leading command verb (add/create/...) from root statements. */
function headWords(tokens: Token[], ctx: Context): Token[] {
  if (ctx === "root" && tokens.length > 0 && (tokens[0].text === "add" || tokens[0].text === "create")) {
    return tokens.slice(1);
  }
  return tokens;
}

interface BlockHeader {
  kind: BlockKind;
  keyword: Token;
  objectKind?: string;
  args: Token[];
}

function blockHeader(tokens: Token[], ctx: Context): BlockHeader | undefined {
  if (ctx !== "root" && ctx !== "table") return undefined;
  const words = headWords(tokens, ctx);
  if (words.length < 2) return undefined;
  const kw = words[0];
  if (kw.kind !== "word") return undefined;
  const k = kw.text;
  if (k === "table") return ctx === "root" ? { kind: "table", keyword: kw, args: words.slice(1) } : undefined;
  if (k === "ct" && words.length >= 3 && CT_OBJECT_KINDS.has(words[1].text)) {
    return { kind: "object", keyword: kw, objectKind: `ct ${words[1].text}`, args: words.slice(2) };
  }
  if (!BLOCK_KEYWORDS_IN_TABLE.has(k)) return undefined;
  if (OBJECT_KINDS.has(k)) return { kind: "object", keyword: kw, objectKind: k, args: words.slice(1) };
  return { kind: k as BlockKind, keyword: kw, args: words.slice(1) };
}

function rangeOf(first: Token, last: Token): Range {
  return { start: first.range.start, end: last.range.end };
}

const isName = (t: Token | undefined): boolean => !!t && (t.kind === "word" || t.kind === "string" || t.kind === "variable");

export function unquote(text: string): string {
  return text.startsWith('"') ? text.slice(1, text.endsWith('"') && text.length > 1 ? -1 : undefined) : text;
}

export function parse(text: string): ParsedDocument {
  const tokens = tokenize(text);
  const diagnostics: Diagnostic[] = [];
  let i = 0;

  const error = (range: Range, message: string, code: string) =>
    diagnostics.push({ range, message, code, severity: DiagnosticSeverity.Error });

  for (const t of tokens) {
    if (t.kind === "error") error(t.range, `Unexpected character '${t.text}'`, "syntax");
    if (t.kind === "string" && t.unterminated) error(t.range, "Unterminated string", "syntax");
  }

  const docEnd: Position = tokens.length ? tokens[tokens.length - 1].range.end : { line: 0, character: 0 };

  function parseBody(ctx: Context, parent: Block | null, family: string, tableName: string): Node[] {
    const nodes: Node[] = [];
    while (i < tokens.length) {
      const t = tokens[i];
      if (t.kind === "newline" || t.kind === "semicolon" || t.kind === "comment") {
        i++;
        continue;
      }
      if (t.kind === "rbrace") {
        if (parent) return nodes;
        error(t.range, "Unexpected '}' without matching '{'", "syntax");
        i++;
        continue;
      }
      const node = parseStatementOrBlock(ctx, parent, family, tableName);
      if (node) nodes.push(node);
    }
    return nodes;
  }

  function parseStatementOrBlock(ctx: Context, parent: Block | null, family: string, tableName: string): Node | undefined {
    const collected: Token[] = [];
    const stack: Token[] = [];
    while (i < tokens.length) {
      const t = tokens[i];
      if (t.kind === "comment") {
        i++;
        continue;
      }
      if ((t.kind === "newline" || t.kind === "semicolon") && stack.length === 0) {
        i++;
        return finishStatement(collected, ctx, parent, t);
      }
      if (t.kind === "newline") {
        i++;
        continue;
      }
      if (t.kind === "lbrace") {
        if (stack.length === 0) {
          const header = blockHeader(collected, ctx);
          if (header) {
            i++;
            return parseBlock(header, collected, t, ctx, parent, family, tableName);
          }
        }
        stack.push(t);
        collected.push(t);
        i++;
        continue;
      }
      if (t.kind === "rbrace") {
        // Close any parens opened inside the brace group.
        while (stack.length && stack[stack.length - 1].kind !== "lbrace") stack.pop();
        if (stack.length === 0) {
          // Closes the enclosing block; do not consume.
          return finishStatement(collected, ctx, parent, t);
        }
        stack.pop();
        collected.push(t);
        i++;
        continue;
      }
      if (t.kind === "op" && (t.text === "(" || t.text === "[")) stack.push(t);
      if (t.kind === "op" && (t.text === ")" || t.text === "]")) {
        const want = t.text === ")" ? "(" : "[";
        if (stack.length && stack[stack.length - 1].text === want) stack.pop();
        else error(t.range, `Unmatched '${t.text}'`, "syntax");
      }
      collected.push(t);
      i++;
    }
    for (const open of stack) error(open.range, `Unclosed '${open.text}'`, "syntax");
    return finishStatement(collected, ctx, parent, undefined);
  }

  function finishStatement(collected: Token[], ctx: Context, parent: Block | null, terminator: Token | undefined): Statement | undefined {
    if (collected.length === 0) return undefined;
    return {
      type: "statement",
      tokens: collected,
      parent,
      context: ctx,
      range: rangeOf(collected[0], collected[collected.length - 1]),
      terminator,
    };
  }

  function parseBlock(
    header: BlockHeader,
    headerTokens: Token[],
    open: Token,
    ctx: Context,
    parent: Block | null,
    family: string,
    tableName: string,
  ): Block {
    const args = header.args.filter(isName);
    let name = "";
    let nameToken: Token | undefined;
    let blockFamily = family;
    let blockTable = tableName;

    if (header.kind === "table") {
      if (args.length >= 2 && FAMILY_NAMES.has(args[0].text)) {
        blockFamily = args[0].text;
        nameToken = args[1];
      } else {
        blockFamily = "ip";
        nameToken = args[args.length - 1];
      }
      name = nameToken ? unquote(nameToken.text) : "";
      blockTable = name;
    } else {
      nameToken = args[args.length - 1];
      name = nameToken ? unquote(nameToken.text) : "";
      if (ctx === "root") {
        // `chain [family] table name { ... }`
        const rest = args.slice(0, -1);
        if (rest.length >= 2 && FAMILY_NAMES.has(rest[0].text)) {
          blockFamily = rest[0].text;
          blockTable = unquote(rest[1].text);
        } else if (rest.length >= 1) {
          blockFamily = "ip";
          blockTable = unquote(rest[0].text);
        }
      }
    }

    const block: Block = {
      type: "block",
      kind: header.kind,
      header: headerTokens,
      keyword: header.keyword,
      nameToken,
      name,
      family: blockFamily,
      tableName: blockTable,
      objectKind: header.objectKind,
      open,
      body: [],
      parent,
      context: ctx,
      range: { start: headerTokens[0].range.start, end: docEnd },
    };
    block.body = parseBody(header.kind, block, blockFamily, blockTable);
    if (i < tokens.length && tokens[i].kind === "rbrace") {
      block.close = tokens[i];
      block.range = { start: block.range.start, end: tokens[i].range.end };
      i++;
    } else {
      error(open.range, `Unclosed '{' of ${header.objectKind ?? header.kind} '${name}'`, "syntax");
    }
    return block;
  }

  const nodes = parseBody("root", null, "ip", "");
  return { text, tokens, nodes, diagnostics };
}

/** Visits every node of the tree in document order. */
export function walkNodes(nodes: Node[], fn: (node: Node) => void): void {
  for (const n of nodes) {
    fn(n);
    if (n.type === "block") walkNodes(n.body, fn);
  }
}
