// LSP frontend for the nftables language core. Speaks LSP over stdio
// (default) and can be used by any LSP client: Zed, VS Code, IntelliJ (LSP4IJ),
// Neovim, Helix, ...

import { execFile } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  CodeActionKind,
  CompletionItemKind,
  createConnection,
  DiagnosticSeverity as LspSeverity,
  DiagnosticTag,
  FoldingRangeKind,
  InsertTextFormat,
  MarkupKind,
  ProposedFeatures,
  SymbolKind as LspSymbolKind,
  TextDocuments,
  TextDocumentSyncKind,
  TextEdit as LspTextEdit,
  type CodeAction,
  type CompletionItem as LspCompletionItem,
  type Diagnostic as LspDiagnostic,
  type DocumentSymbol as LspDocumentSymbol,
  type InitializeResult,
} from "vscode-languageserver/node";
import { TextDocument } from "vscode-languageserver-textdocument";
import {
  analyze,
  complete,
  definition,
  documentSymbols,
  foldingRanges,
  format,
  hover,
  prepareRename,
  references,
  rename,
  type Analysis,
  type CompletionKind,
  type Diagnostic,
  type DocumentSymbol,
  type IncludedFile,
  type SymbolKind,
} from "./core/index.ts";

declare const __VERSION__: string;
const VERSION = typeof __VERSION__ !== "undefined" ? __VERSION__ : "dev";

interface Settings {
  /** Run `nft -c -f <file>` on save and report its errors (needs nft and usually root). */
  validateWithNft: boolean;
  /** Command used for validation. */
  nftPath: string;
  /** Additional include search directories (nft's -I). */
  includePaths: string[];
}

const defaultSettings: Settings = {
  validateWithNft: false,
  nftPath: "nft",
  includePaths: ["/etc", "/etc/nftables", "/etc/nftables.d"],
};

if (process.argv.includes("--version") || process.argv.includes("-v")) {
  process.stdout.write(`nft-language-server ${VERSION}\n`);
  process.exit(0);
}
if (!process.argv.some((a) => a === "--stdio" || a.startsWith("--node-ipc") || a.startsWith("--socket") || a.startsWith("--pipe"))) {
  process.argv.push("--stdio");
}

const connection = createConnection(ProposedFeatures.all);
const documents = new TextDocuments(TextDocument);
let settings: Settings = { ...defaultSettings };
let hasConfigurationCapability = false;
const analyses = new Map<string, Analysis>();
const nftDiagnostics = new Map<string, LspDiagnostic[]>();
const timers = new Map<string, NodeJS.Timeout>();

function mergeSettings(raw: unknown): Settings {
  const s = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const nested = (s.nft && typeof s.nft === "object" ? s.nft : s) as Partial<Settings>;
  return {
    validateWithNft: typeof nested.validateWithNft === "boolean" ? nested.validateWithNft : defaultSettings.validateWithNft,
    nftPath: typeof nested.nftPath === "string" ? nested.nftPath : defaultSettings.nftPath,
    includePaths: Array.isArray(nested.includePaths) ? nested.includePaths.filter((p) => typeof p === "string") : defaultSettings.includePaths,
  };
}

// --- includes ----------------------------------------------------------------

function uriToPath(uri: string): string | undefined {
  try {
    return uri.startsWith("file:") ? fileURLToPath(uri) : undefined;
  } catch {
    return undefined;
  }
}

function readFileAsIncluded(path: string): IncludedFile | undefined {
  const uri = pathToFileURL(path).toString();
  const open = documents.get(uri);
  if (open) return { uri, text: open.getText() };
  try {
    if (!statSync(path).isFile()) return undefined;
    return { uri, text: readFileSync(path, "utf8") };
  } catch {
    return undefined;
  }
}

function globToRegExp(glob: string): RegExp {
  return new RegExp("^" + glob.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
}

function expand(path: string): string[] {
  if (!/[*?[]/.test(path)) return existsSync(path) ? [path] : [];
  const dir = dirname(path);
  const re = globToRegExp(path.slice(dir.length + 1));
  try {
    return readdirSync(dir).filter((f) => re.test(f)).sort().map((f) => join(dir, f));
  } catch {
    return [];
  }
}

function resolveInclude(includePath: string, fromUri: string): IncludedFile[] | undefined {
  const from = uriToPath(fromUri);
  const bases = isAbsolute(includePath) ? [""] : [from ? dirname(from) : undefined, ...settings.includePaths].filter((b): b is string => b !== undefined);
  for (const base of bases) {
    const candidates = expand(base ? resolve(base, includePath) : includePath);
    if (candidates.length) {
      return candidates.map(readFileAsIncluded).filter((f): f is IncludedFile => !!f);
    }
  }
  // A wildcard include that matches nothing is not an error in nft.
  return /[*?]/.test(includePath) ? [] : undefined;
}

// --- analysis ----------------------------------------------------------------

function getAnalysis(uri: string): Analysis | undefined {
  const cached = analyses.get(uri);
  if (cached) return cached;
  const doc = documents.get(uri);
  if (!doc) return undefined;
  const a = analyze(doc.getText(), uri, { resolveInclude });
  analyses.set(uri, a);
  return a;
}

function toLspDiagnostic(d: Diagnostic): LspDiagnostic {
  return {
    range: d.range,
    severity: d.severity as LspSeverity,
    message: d.message,
    code: d.code,
    source: "nft",
    tags: d.unnecessary ? [DiagnosticTag.Unnecessary] : undefined,
    data: d.suggestions ? { suggestions: d.suggestions } : undefined,
  };
}

function validate(uri: string): void {
  analyses.delete(uri);
  const a = getAnalysis(uri);
  if (!a) return;
  const diagnostics = a.diagnostics.map(toLspDiagnostic);
  diagnostics.push(...(nftDiagnostics.get(uri) ?? []));
  void connection.sendDiagnostics({ uri, diagnostics });
}

function scheduleValidate(uri: string): void {
  clearTimeout(timers.get(uri));
  timers.set(uri, setTimeout(() => {
    timers.delete(uri);
    validate(uri);
  }, 150));
}

/** Optional validation with the real nft binary (`nft -c -f file`). */
function validateWithNft(uri: string): void {
  const path = uriToPath(uri);
  if (!settings.validateWithNft || !path) return;
  execFile(settings.nftPath, ["-c", "-f", path], { timeout: 10_000 }, (error, _stdout, stderr) => {
    const out: LspDiagnostic[] = [];
    if (error && (error as NodeJS.ErrnoException).code === "ENOENT") {
      connection.console.warn(`nft validation enabled but '${settings.nftPath}' was not found`);
    }
    // Format: /path/file.nft:12:9-14: Error: syntax error, unexpected ...
    for (const line of stderr.split("\n")) {
      const m = /^(.*?):(\d+):(\d+)-(\d+): (Error|Warning): (.*)$/.exec(line);
      if (!m || resolve(m[1]) !== resolve(path)) continue;
      const l = Number(m[2]) - 1;
      out.push({
        range: { start: { line: l, character: Number(m[3]) - 1 }, end: { line: l, character: Number(m[4]) } },
        severity: m[5] === "Error" ? LspSeverity.Error : LspSeverity.Warning,
        message: m[6],
        source: "nft -c",
      });
    }
    if (error && out.length === 0 && stderr.trim() && !/Operation not permitted/.test(stderr)) {
      out.push({ range: { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } }, severity: LspSeverity.Error, message: stderr.trim().split("\n")[0], source: "nft -c" });
    }
    nftDiagnostics.set(uri, out);
    validate(uri);
  });
}

// --- protocol ----------------------------------------------------------------

connection.onInitialize((params): InitializeResult => {
  hasConfigurationCapability = !!params.capabilities.workspace?.configuration;
  settings = mergeSettings(params.initializationOptions);
  return {
    capabilities: {
      textDocumentSync: { openClose: true, change: TextDocumentSyncKind.Incremental, save: { includeText: false } },
      completionProvider: { triggerCharacters: [" ", "$", "@"], resolveProvider: false },
      hoverProvider: true,
      definitionProvider: true,
      referencesProvider: true,
      renameProvider: { prepareProvider: true },
      documentSymbolProvider: true,
      documentFormattingProvider: true,
      foldingRangeProvider: true,
      codeActionProvider: { codeActionKinds: [CodeActionKind.QuickFix] },
    },
    serverInfo: { name: "nft-language-server", version: VERSION },
  };
});

connection.onInitialized(async () => {
  if (hasConfigurationCapability) await refreshConfiguration();
});

async function refreshConfiguration(): Promise<void> {
  try {
    const cfg = await connection.workspace.getConfiguration("nft");
    if (cfg) settings = mergeSettings(cfg);
  } catch {
    // client does not support configuration requests
  }
}

connection.onDidChangeConfiguration(async (change) => {
  if (hasConfigurationCapability) await refreshConfiguration();
  else settings = mergeSettings(change.settings);
  for (const doc of documents.all()) validate(doc.uri);
});

documents.onDidChangeContent((e) => {
  nftDiagnostics.delete(e.document.uri);
  // Files including this one may change too: drop all cached analyses.
  analyses.clear();
  scheduleValidate(e.document.uri);
});
documents.onDidSave((e) => validateWithNft(e.document.uri));
documents.onDidClose((e) => {
  analyses.delete(e.document.uri);
  nftDiagnostics.delete(e.document.uri);
  void connection.sendDiagnostics({ uri: e.document.uri, diagnostics: [] });
});

const completionKinds: Record<CompletionKind, CompletionItemKind> = {
  keyword: CompletionItemKind.Keyword,
  field: CompletionItemKind.Field,
  value: CompletionItemKind.EnumMember,
  variable: CompletionItemKind.Variable,
  set: CompletionItemKind.Struct,
  chain: CompletionItemKind.Function,
  table: CompletionItemKind.Module,
  type: CompletionItemKind.TypeParameter,
  snippet: CompletionItemKind.Snippet,
  verdict: CompletionItemKind.Constant,
  module: CompletionItemKind.Module,
  property: CompletionItemKind.Property,
};

connection.onCompletion((params): LspCompletionItem[] => {
  const a = getAnalysis(params.textDocument.uri);
  if (!a) return [];
  const result = complete(a, params.position, params.context?.triggerCharacter);
  const range = { start: result.prefixStart, end: params.position };
  return result.items.map((i) => ({
    label: i.label,
    kind: completionKinds[i.kind],
    detail: i.detail,
    documentation: i.documentation ? { kind: MarkupKind.Markdown, value: i.documentation } : undefined,
    textEdit: LspTextEdit.replace(range, i.insertText ?? i.label),
    insertTextFormat: i.snippet ? InsertTextFormat.Snippet : InsertTextFormat.PlainText,
    sortText: i.sortText,
    filterText: i.insertText && !i.snippet ? i.insertText : i.label,
  }));
});

connection.onHover((params) => {
  const a = getAnalysis(params.textDocument.uri);
  const h = a && hover(a, params.position);
  return h ? { contents: { kind: MarkupKind.Markdown, value: h.contents }, range: h.range } : null;
});

connection.onDefinition((params) => {
  const a = getAnalysis(params.textDocument.uri);
  return a ? definition(a, params.position) : [];
});

connection.onReferences((params) => {
  const a = getAnalysis(params.textDocument.uri);
  return a ? references(a, params.position, params.context.includeDeclaration) : [];
});

connection.onPrepareRename((params) => {
  const a = getAnalysis(params.textDocument.uri);
  return (a && prepareRename(a, params.position)) ?? null;
});

connection.onRenameRequest((params) => {
  const a = getAnalysis(params.textDocument.uri);
  const edits = a && rename(a, params.position, params.newName);
  if (!edits) return null;
  return { changes: Object.fromEntries(edits) };
});

const symbolKinds: Record<SymbolKind, LspSymbolKind> = {
  table: LspSymbolKind.Namespace,
  chain: LspSymbolKind.Function,
  set: LspSymbolKind.Array,
  map: LspSymbolKind.Object,
  flowtable: LspSymbolKind.Event,
  object: LspSymbolKind.Struct,
  variable: LspSymbolKind.Variable,
};

function toLspSymbol(s: DocumentSymbol): LspDocumentSymbol {
  return {
    name: s.name || "<unnamed>",
    detail: s.detail,
    kind: symbolKinds[s.kind],
    range: s.range,
    selectionRange: s.selectionRange,
    children: s.children.map(toLspSymbol),
  };
}

connection.onDocumentSymbol((params) => {
  const a = getAnalysis(params.textDocument.uri);
  return a ? documentSymbols(a).map(toLspSymbol) : [];
});

connection.onFoldingRanges((params) => {
  const a = getAnalysis(params.textDocument.uri);
  return a ? foldingRanges(a).map((f) => ({ startLine: f.startLine, endLine: f.endLine, kind: f.kind === "comment" ? FoldingRangeKind.Comment : undefined })) : [];
});

connection.onDocumentFormatting((params) => {
  const doc = documents.get(params.textDocument.uri);
  if (!doc) return [];
  const text = doc.getText();
  const formatted = format(text, { insertSpaces: params.options.insertSpaces, tabSize: params.options.tabSize });
  if (formatted === text) return [];
  return [LspTextEdit.replace({ start: { line: 0, character: 0 }, end: doc.positionAt(text.length) }, formatted)];
});

connection.onCodeAction((params): CodeAction[] => {
  const actions: CodeAction[] = [];
  for (const d of params.context.diagnostics) {
    const suggestions = (d.data as { suggestions?: string[] } | undefined)?.suggestions;
    if (!suggestions) continue;
    suggestions.forEach((s, idx) => {
      actions.push({
        title: `Change to '${s}'`,
        kind: CodeActionKind.QuickFix,
        diagnostics: [d],
        isPreferred: idx === 0,
        edit: { changes: { [params.textDocument.uri]: [LspTextEdit.replace(d.range, s)] } },
      });
    });
  }
  return actions;
});

documents.listen(connection);
connection.listen();
