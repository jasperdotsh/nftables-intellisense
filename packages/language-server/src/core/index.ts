// Public, editor-agnostic API of the nftables language core.
// Frontends (LSP server, tests, potential native IDE plugins) use only this.

export * from "./types.ts";
export { tokenize, classifyWord, type Token, type TokenKind } from "./lexer.ts";
export { parse, type ParsedDocument, type Block, type Statement, type Node } from "./parser.ts";
export { analyze, tableKey, type Analysis, type AnalyzeOptions, type IncludedFile, type SymbolDef, type SymbolKind } from "./analyzer.ts";
export { complete, type CompletionItem, type CompletionKind, type CompletionResult } from "./completion.ts";
export { hover, type Hover } from "./hover.ts";
export {
  definition,
  references,
  rename,
  prepareRename,
  documentSymbols,
  foldingRanges,
  tokenAt,
  type Location,
  type TextEdit,
  type DocumentSymbol,
  type FoldingRange,
} from "./navigation.ts";
export { format, type FormatOptions } from "./format.ts";
