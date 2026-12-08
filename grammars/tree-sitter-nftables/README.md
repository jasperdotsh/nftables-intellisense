# tree-sitter-nftables

A [tree-sitter](https://tree-sitter.github.io/) grammar for the nftables ruleset
language (`nft`, `.nft` files).

The grammar is intended for syntax highlighting, bracket matching, indentation,
outline and folding. It is deliberately permissive: structural constructs
(`table`, `chain`, `set`, `map`, `flowtable`, stateful objects, `define`,
`include`) get dedicated nodes with a `name` field, while rules, properties
and CLI commands are flat sequences of expression tokens. Keywords are not
reserved; keyword highlighting is done in `queries/highlights.scm` with
predicates. Semantic validation is left to the language server.

## Development

```sh
npm install
# if the CLI binary was not downloaded (install scripts disabled):
(cd node_modules/tree-sitter-cli && node install.js)

npx tree-sitter generate
npx tree-sitter test
npx tree-sitter parse ../../examples/firewall.nft
```

The generated `src/parser.c`, `src/tree_sitter/*.h`, `src/grammar.json` and
`src/node-types.json` are committed so that editors (e.g. Zed) can compile the
parser directly from the repository. Regenerate them after changing
`grammar.js`.
