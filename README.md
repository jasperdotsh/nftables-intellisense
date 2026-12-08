# nft-intellisense

Editor support for **nftables** (`nft` rulesets, `.nft` files): syntax highlighting,
context-aware completion, hover documentation, diagnostics with quick fixes,
go to definition, find references, rename, outline, folding and formatting.

The tooling is split into editor-agnostic parts and thin editor integrations,
so the same language logic can back Zed, VS Code, IntelliJ, Neovim or Helix.

```
packages/language-server/     LSP server (TypeScript, bundled to one file, runs on Node ≥ 18)
  src/core/                   pure language core: lexer, parser, analyzer, completion, hover, ...
  src/core/knowledge.ts       the nftables "spec": families, hooks, expressions, statements, docs
  src/server.ts               LSP glue (vscode-languageserver), stdio transport
grammars/tree-sitter-nftables tree-sitter grammar + queries (highlighting, folds, indents)
editors/zed/                  Zed extension (manifest, Zed queries, small Rust/wasm launcher)
examples/                     sample rulesets
```

## Features

| Feature | Details |
| --- | --- |
| Diagnostics | unbalanced braces, unterminated strings, unknown statements, unknown header fields (`tcp dprot`), invalid values (`ct state establshed`), invalid hooks/types/priorities per family, missing `priority`, policy on regular chains, undefined `$variables`, `@sets` and `jump` targets, sets without `type`, ranges without `flags interval`, invalid log levels, reject codes, rate units, unused variables/chains |
| Quick fixes | "Did you mean …" replacements for typos |
| Completion | context aware: top-level commands, families, chain types/hooks/priorities valid for the table's family, protocol fields, meta/ct keys, enum values (`ct state`, `icmp type`, `tcp flags`, …), verdicts, chain names after `jump`/`goto`, `$variables`, `@sets`, set data types and flags, snippets |
| Hover | docs for keywords, fields and values, variable values, set/chain definitions |
| Navigation | go to definition / references / rename for variables, sets, maps, chains; follows `include` (incl. wildcards) |
| Formatting | re-indents by nesting (also `\` continuations), trims whitespace |
| Optional | `nft -c -f` validation on save (`validateWithNft`) |

## Development

```sh
npm install
npm run build        # bundles packages/language-server/dist/server.cjs
npm test             # unit tests + end-to-end LSP test
npm run typecheck
```

The grammar has its own toolchain, see `grammars/tree-sitter-nftables/README.md`.

### Zed

See [`editors/zed/README.md`](editors/zed/README.md).

### Server settings

All editors pass these settings via the `nft` configuration section (or as
initialization options):

| Setting | Default | Description |
| --- | --- | --- |
| `validateWithNft` | `false` | Run `nft -c -f <file>` on save and show its errors (needs `nft`, usually root) |
| `nftPath` | `"nft"` | Path to the nft binary |
| `includePaths` | `["/etc", "/etc/nftables", "/etc/nftables.d"]` | Extra include search directories (relative includes are first resolved next to the file) |

## Adding more editors

The server speaks plain LSP over stdio (`nft-language-server --stdio`), so new
integrations only need to start it and register the `nftables` language:

- **VS Code**: an extension that bundles `dist/server.cjs` and starts it with
  `vscode-languageclient` (`TransportKind.stdio` or `ipc`). For highlighting, VS Code
  needs a TextMate grammar (it does not use tree-sitter); semantic highlighting from
  the server is a possible later addition.
- **IntelliJ**: use [LSP4IJ](https://github.com/redhat-developer/lsp4ij) (works in
  all IDEs, Community included) or the native LSP API (Ultimate) to run
  `node server.cjs --stdio`. Highlighting via a TextMate bundle or a small lexer.
- **Neovim / Helix**: use the tree-sitter grammar and queries from
  `grammars/tree-sitter-nftables` and configure `nft-language-server --stdio`.
