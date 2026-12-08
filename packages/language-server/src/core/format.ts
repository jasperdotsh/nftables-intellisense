import { tokenize } from "./lexer.ts";

export interface FormatOptions {
  insertSpaces: boolean;
  tabSize: number;
}

/**
 * Re-indents an nft file based on brace nesting, trims trailing whitespace,
 * collapses runs of blank lines and ensures a final newline. Line contents
 * are otherwise left untouched, so formatting is always safe.
 */
export function format(text: string, options: FormatOptions): string {
  const unit = options.insertSpaces ? " ".repeat(options.tabSize) : "\t";
  const tokens = tokenize(text);
  const lines = text.split(/\r?\n/);

  // Depth at the first significant token of each line.
  const firstTokenDepth = new Map<number, { depth: number; closes: boolean }>();
  let depth = 0;
  for (const t of tokens) {
    if (t.kind === "newline") continue;
    const line = t.range.start.line;
    if (!firstTokenDepth.has(line)) firstTokenDepth.set(line, { depth, closes: t.kind === "rbrace" });
    if (t.kind === "lbrace") depth++;
    else if (t.kind === "rbrace") depth = Math.max(0, depth - 1);
  }
  // Lines inside multi-line strings cannot occur (strings end at newline).

  const out: string[] = [];
  let blankRun = 0;
  let prevContinues = false;
  let stmtDepth = 0;
  for (let i = 0; i < lines.length; i++) {
    const content = lines[i].trim();
    if (content === "") {
      prevContinues = false;
      if (++blankRun > 1) continue;
      out.push("");
      continue;
    }
    blankRun = 0;
    const info = firstTokenDepth.get(i) ?? { depth: 0, closes: false };
    let level = info.depth - (info.closes ? 1 : 0);
    if (prevContinues) {
      // Continuation line (`\`): indent one extra level unless a brace already did.
      if (info.depth <= stmtDepth) level = stmtDepth + 1;
    } else {
      stmtDepth = info.depth;
    }
    out.push(unit.repeat(Math.max(0, level)) + content);
    prevContinues = /\\$/.test(content) && !content.startsWith("#");
  }
  while (out.length && out[out.length - 1] === "") out.pop();
  while (out.length && out[0] === "") out.shift();
  return out.join("\n") + "\n";
}
