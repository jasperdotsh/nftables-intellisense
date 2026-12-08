# nftables for Zed

Zed extension for nftables: tree-sitter highlighting/outline/indentation plus the
`nft-language-server` for completion, hover, diagnostics, navigation and formatting.

## How the server is found

1. `lsp.nft-language-server.binary.path` in Zed settings
2. `nft-language-server` on your `PATH`
3. the `nft-language-server` npm package, installed automatically and run with Zed's Node.js

Until the npm package is published, use option 1 or 2 with a local build:

```sh
npm install && npm run build          # in the repository root
cd packages/language-server && npm link   # puts nft-language-server on PATH
```

or in Zed's `settings.json`:

```json
{
  "lsp": {
    "nft-language-server": {
      "binary": {
        "path": "node",
        "arguments": ["/path/to/nft-intellisense/packages/language-server/dist/server.cjs", "--stdio"]
      },
      "settings": {
        "validateWithNft": false
      }
    }
  }
}
```

## Installing as a dev extension

Prerequisite: Rust installed via [rustup](https://rustup.rs) (Zed builds the extension to `wasm32-wasip2`).

1. The grammar is referenced by git revision. For local development, set in
   `extension.toml`:
   ```toml
   [grammars.nftables]
   repository = "file:///path/to/nft-intellisense"
   rev = "<output of git rev-parse HEAD>"
   path = "grammars/tree-sitter-nftables"
   ```
   (the grammar must be committed at that revision).
2. In Zed: `zed: install dev extension` and select this `editors/zed` directory.
3. Open a `.nft` file (or a file starting with `#!/usr/sbin/nft -f`).

Logs: `zed: open log`, or start Zed with `zed --foreground`.
