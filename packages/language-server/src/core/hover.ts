import type { Analysis, SymbolDef } from "./analyzer.ts";
import { symbolAt, tokenAt } from "./navigation.ts";
import type { Position, Range } from "./types.ts";

export interface Hover {
  /** Markdown content. */
  contents: string;
  range: Range;
}

function fileName(uri: string): string {
  return decodeURIComponent(uri.replace(/^file:\/\//, "")).split("/").pop() ?? uri;
}

function blockSource(a: Analysis, def: SymbolDef, maxLines = 14): string {
  if (def.uri !== a.uri || !def.block) return def.detail;
  const lines = a.parsed.text.split("\n").slice(def.range.start.line, def.range.end.line + 1);
  const indent = Math.min(...lines.filter((l) => l.trim()).map((l) => /^\s*/.exec(l)![0].length));
  const out = lines.map((l) => l.slice(indent));
  return out.length > maxLines ? [...out.slice(0, maxLines - 1), "\t…", out[out.length - 1]].join("\n") : out.join("\n");
}

function symbolHover(a: Analysis, def: SymbolDef): string {
  const where = def.uri !== a.uri ? `\n\n*Defined in \`${fileName(def.uri)}\`*` : "";
  switch (def.kind) {
    case "variable":
      return "```nft\n" + `define ${def.name} = ${def.value ?? ""}` + "\n```" + `\n\nVariable, used ${def.references.length} time(s).${where}`;
    case "set":
    case "map":
    case "flowtable":
    case "object":
    case "chain": {
      const t = def.table ? ` in table \`${def.table}\`` : "";
      return "```nft\n" + blockSource(a, def) + "\n```" + `\n\n${def.kind[0].toUpperCase() + def.kind.slice(1)}${t}.${where}`;
    }
    case "table":
      return "```nft\n" + `table ${def.table}` + "\n```" + where;
  }
}

export function hover(a: Analysis, pos: Position): Hover | undefined {
  const s = symbolAt(a, pos);
  if (s?.def) return { contents: symbolHover(a, s.def), range: s.token.range };
  const t = tokenAt(a, pos);
  if (!t) return undefined;
  if (s?.ref && !s.def) {
    const kind = s.ref.kind;
    return { contents: `Unresolved ${kind} \`${s.ref.name}\``, range: t.range };
  }
  const info = a.info.get(t);
  if (!info) return undefined;
  let md = `**${info.title}**\n\n${info.doc}`;
  if (info.example) md += "\n\n```nft\n" + info.example + "\n```";
  return { contents: md, range: t.range };
}
