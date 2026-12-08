import type { Position, Range } from "./types.ts";

export type TokenKind =
  | "word" // identifiers, keywords, numbers, addresses, ranges, times ...
  | "string" // "quoted"
  | "variable" // $name
  | "setref" // @name
  | "op" // operators and punctuation
  | "lbrace"
  | "rbrace"
  | "newline"
  | "semicolon"
  | "comment"
  | "error";

export interface Token {
  kind: TokenKind;
  text: string;
  /** Offset into the source (UTF-16 code units). */
  offset: number;
  range: Range;
  /** True when the token was terminated by end of input (unterminated string). */
  unterminated?: boolean;
  /** True if whitespace (or a line continuation) precedes the token. */
  spaceBefore: boolean;
}

const OPS3: string[] = [];
const OPS2 = ["==", "!=", "<=", ">=", "<<", ">>"];
const OPS1 = "<>&|^!=,()[].:-/*+~";

function isWordStart(c: string): boolean {
  return /[A-Za-z0-9_]/.test(c);
}

function isWordPart(c: string): boolean {
  return /[A-Za-z0-9_\-./:*]/.test(c);
}

/**
 * Tokenizes an nft source file. The lexer never fails: unknown characters are
 * returned as `error` tokens so callers can report them.
 */
export function tokenize(src: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = 0;
  let col = 0;
  let spaceBefore = true;

  const pos = (): Position => ({ line, character: col });

  const advance = (n: number) => {
    for (let k = 0; k < n; k++) {
      if (src[i] === "\n") {
        line++;
        col = 0;
      } else {
        col++;
      }
      i++;
    }
  };

  const push = (kind: TokenKind, start: number, startPos: Position, extra?: Partial<Token>) => {
    tokens.push({
      kind,
      text: src.slice(start, i),
      offset: start,
      range: { start: startPos, end: pos() },
      spaceBefore,
      ...extra,
    });
    spaceBefore = false;
  };

  while (i < src.length) {
    const c = src[i];
    const start = i;
    const startPos = pos();

    if (c === " " || c === "\t" || c === "\r" || c === "\f" || c === "\v") {
      advance(1);
      spaceBefore = true;
      continue;
    }
    // Line continuation: backslash followed by optional whitespace and a newline.
    if (c === "\\") {
      const m = /^\\[ \t]*\r?\n/.exec(src.slice(i, i + 64));
      if (m) {
        advance(m[0].length);
        spaceBefore = true;
        continue;
      }
      advance(1);
      push("error", start, startPos);
      continue;
    }
    if (c === "\n") {
      advance(1);
      push("newline", start, startPos);
      spaceBefore = true;
      continue;
    }
    if (c === "#") {
      while (i < src.length && src[i] !== "\n") advance(1);
      push("comment", start, startPos);
      continue;
    }
    if (c === ";") {
      advance(1);
      push("semicolon", start, startPos);
      continue;
    }
    if (c === "{") {
      advance(1);
      push("lbrace", start, startPos);
      continue;
    }
    if (c === "}") {
      advance(1);
      push("rbrace", start, startPos);
      continue;
    }
    if (c === '"') {
      advance(1);
      let terminated = false;
      while (i < src.length) {
        const d = src[i];
        if (d === "\\" && i + 1 < src.length && src[i + 1] !== "\n") {
          advance(2);
          continue;
        }
        if (d === '"') {
          advance(1);
          terminated = true;
          break;
        }
        if (d === "\n") break;
        advance(1);
      }
      push("string", start, startPos, terminated ? undefined : { unterminated: true });
      continue;
    }
    if ((c === "$" || c === "@") && i + 1 <= src.length) {
      advance(1);
      while (i < src.length && /[A-Za-z0-9_]/.test(src[i])) advance(1);
      push(c === "$" ? "variable" : "setref", start, startPos);
      continue;
    }
    // IPv6 addresses may start with "::".
    if (isWordStart(c) || (c === ":" && src[i + 1] === ":" && /[0-9A-Fa-f:/\s]/.test(src[i + 2] ?? " "))) {
      while (i < src.length && isWordPart(src[i])) advance(1);
      // Trailing ":" / "." / "-" belong to the following operator, not the word
      // (e.g. `22: accept`), unless the word is IPv6-ish ("fe80::").
      let text = src.slice(start, i);
      while (/[:.\-]$/.test(text) && !/::$/.test(text) && text.length > 1) {
        i--;
        col--;
        text = text.slice(0, -1);
      }
      push("word", start, startPos);
      continue;
    }
    const three = src.slice(i, i + 3);
    if (OPS3.includes(three)) {
      advance(3);
      push("op", start, startPos);
      continue;
    }
    const two = src.slice(i, i + 2);
    if (OPS2.includes(two)) {
      advance(2);
      push("op", start, startPos);
      continue;
    }
    if (OPS1.includes(c)) {
      advance(1);
      push("op", start, startPos);
      continue;
    }
    advance(1);
    push("error", start, startPos);
  }
  return tokens;
}

export type WordClass =
  | "number"
  | "ipv4"
  | "ipv6"
  | "mac"
  | "time"
  | "range"
  | "identifier"
  | "other";

const TIME_RE = /^(\d+d)?(\d+h)?(\d+m)?(\d+s)?(\d+ms)?$/;

/** Classifies a word token into a literal category. */
export function classifyWord(text: string): WordClass {
  if (/^(0x[0-9a-fA-F]+|\d+)$/.test(text)) return "number";
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?(:\d+(-\d+)?)?$/.test(text)) return "ipv4";
  if (/^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(text)) return "mac";
  if (/^[0-9a-fA-F:]*::?[0-9a-fA-F:.]*(\/\d{1,3})?$/.test(text) && text.includes(":") && /^[0-9a-fA-F:]/.test(text)) {
    return "ipv6";
  }
  if (text.length > 0 && TIME_RE.test(text) && /[a-z]$/.test(text)) return "time";
  if (/^(0x[0-9a-fA-F]+|\d+)-(0x[0-9a-fA-F]+|\d+)$/.test(text)) return "range";
  if (/^\d{1,3}(\.\d{1,3}){3}-\d{1,3}(\.\d{1,3}){3}$/.test(text)) return "range";
  if (/^[A-Za-z_][A-Za-z0-9_\-]*$/.test(text)) return "identifier";
  return "other";
}
