/**
 * @file nftables (nft ruleset language) grammar for tree-sitter
 * @license MIT
 *
 * Design notes
 * ------------
 * This grammar is used for syntax highlighting, brackets, indentation,
 * outline and folding only. Semantic validation lives in the language
 * server, so the grammar is deliberately permissive:
 *
 *  - Structural constructs (table/chain/set/map/flowtable/stateful objects,
 *    define/include) get dedicated nodes with a `name` field.
 *  - Everything else (rules, chain properties, set properties, CLI commands)
 *    is a flat sequence of expression tokens.
 *  - nft keywords are not reserved. Identifiers are tokenized generically;
 *    the few structural keywords are contextual thanks to `word`, and all
 *    other keyword highlighting is done in queries with predicates.
 *  - Newlines and `;` separate statements. Newlines are allowed freely inside
 *    `{ ... }`, `( ... )` and `[ ... ]`. A backslash before a newline is a
 *    line continuation and treated as whitespace.
 */

/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

const HEX4 = '[0-9a-fA-F]{1,4}';
const IPV4 = '[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}';
const PREFIX = '(\\/[0-9]+)?';

const FAMILIES = ['ip', 'ip6', 'inet', 'arp', 'bridge', 'netdev'];

module.exports = grammar({
  name: 'nftables',

  word: $ => $.identifier,

  extras: $ => [
    /[ \t\r\f\v ﻿]/,
    $.comment,
    // backslash-newline line continuation
    /\\\r?\n/,
  ],

  conflicts: $ => [],

  rules: {
    source_file: $ => statementList(
      $,
      $._top_level_statement,
      $._top_level_block_statement,
    ),

    // ------------------------------------------------------------------
    // Statements
    //
    // Declarations come in two variants that produce the same node: one
    // ending in a `{ ... }` body (which needs no separator afterwards, so
    // `table a { } table b { }` works) and a bare one (`table inet filter`).
    // ------------------------------------------------------------------

    _top_level_statement: $ => choice(
      $._common_statement,
      alias($._table_declaration_bare, $.table_declaration),
      alias($._chain_declaration_bare, $.chain_declaration),
      alias($._set_declaration_bare, $.set_declaration),
      alias($._map_declaration_bare, $.map_declaration),
      alias($._flowtable_declaration_bare, $.flowtable_declaration),
      alias($._object_declaration_bare, $.object_declaration),
      $.command,
    ),

    _top_level_block_statement: $ => choice(
      $.table_declaration,
      $._table_block_statement,
    ),

    _table_statement: $ => choice(
      $._common_statement,
      alias($._chain_declaration_bare, $.chain_declaration),
      alias($._set_declaration_bare, $.set_declaration),
      alias($._map_declaration_bare, $.map_declaration),
      alias($._flowtable_declaration_bare, $.flowtable_declaration),
      alias($._object_declaration_bare, $.object_declaration),
      $.property,
    ),

    _table_block_statement: $ => choice(
      $.chain_declaration,
      $.set_declaration,
      $.map_declaration,
      $.flowtable_declaration,
      $.object_declaration,
    ),

    _chain_statement: $ => choice($._common_statement, $.rule),

    _property_statement: $ => choice($._common_statement, $.property),

    _common_statement: $ => choice(
      $.include_statement,
      $.define_declaration,
      $.undefine_statement,
    ),

    include_statement: $ => seq('include', field('path', $.string)),

    define_declaration: $ => seq(
      choice('define', 'redefine'),
      field('name', $.identifier),
      '=',
      field('value', repeat1($._token)),
    ),

    undefine_statement: $ => seq('undefine', field('name', $.identifier)),

    // `table [family] NAME { ... }`
    table_declaration: $ => seq(
      $._table_head,
      field('body', alias($.table_block, $.block)),
    ),
    _table_declaration_bare: $ => $._table_head,
    _table_head: $ => seq(
      'table',
      optional(field('family', $.family)),
      field('name', $._name),
    ),

    // `chain [family] [table] NAME { ... }`
    chain_declaration: $ => seq(
      $._chain_head,
      field('body', alias($.chain_block, $.block)),
    ),
    _chain_declaration_bare: $ => $._chain_head,
    _chain_head: $ => seq('chain', qualifiedName($)),

    set_declaration: $ => seq(
      $._set_head,
      field('body', alias($.property_block, $.block)),
    ),
    _set_declaration_bare: $ => $._set_head,
    _set_head: $ => seq('set', qualifiedName($)),

    map_declaration: $ => seq(
      $._map_head,
      field('body', alias($.property_block, $.block)),
    ),
    _map_declaration_bare: $ => $._map_head,
    _map_head: $ => seq('map', qualifiedName($)),

    flowtable_declaration: $ => seq(
      $._flowtable_head,
      field('body', alias($.property_block, $.block)),
    ),
    _flowtable_declaration_bare: $ => $._flowtable_head,
    _flowtable_head: $ => seq('flowtable', qualifiedName($)),

    // Named stateful objects (`counter`, `quota`, `ct helper`, ...).
    object_declaration: $ => seq(
      $._object_head,
      field('body', alias($.property_block, $.block)),
    ),
    _object_declaration_bare: $ => $._object_head,
    _object_head: $ => seq(field('kind', $.object_kind), qualifiedName($)),

    object_kind: $ => choice(
      'counter',
      'quota',
      'limit',
      'secmark',
      'synproxy',
      seq('ct', choice('helper', 'timeout', 'expectation')),
    ),

    family: $ => choice(...FAMILIES),

    table_block: $ => seq(
      '{',
      statementList($, $._table_statement, $._table_block_statement),
      '}',
    ),
    chain_block: $ => seq('{', statementList($, $._chain_statement), '}'),
    property_block: $ => seq(
      '{',
      statementList($, $._property_statement),
      '}',
    ),

    // A rule (or chain property such as `type filter hook input priority 0`)
    rule: $ => repeat1($._token),

    // A generic statement inside table/set/map/flowtable/object bodies,
    // e.g. `flags interval`, `elements = { ... }`, `comment "..."`.
    property: $ => seq($._property_head, repeat($._token)),

    _property_head: $ => choice(
      $.identifier,
      $.variable,
      $.string,
      $.number,
      $.time,
    ),

    // A CLI-style command outside of any block:
    // `add rule inet filter input tcp dport 22 accept`, `flush ruleset`, ...
    command: $ => seq($.identifier, repeat($._token)),

    _name: $ => choice(
      $.identifier,
      $.string,
      $.variable,
      alias(choice(...FAMILIES), $.identifier),
    ),

    // ------------------------------------------------------------------
    // Expressions (flat token soup)
    // ------------------------------------------------------------------

    _token: $ => choice(
      $.identifier,
      $.variable,
      $.set_reference,
      $.string,
      $.number,
      $.time,
      $.ipv4_address,
      $.ipv6_address,
      $.mac_address,
      $.set_expression,
      $.parenthesized_expression,
      $.bracketed_expression,
      $.operator,
      ',',
    ),

    // `{ a, b, c }`, `{ 22 : accept, 80 : drop }`, also arbitrary nested
    // content such as `{ type filter hook input priority 0; }` in CLI commands.
    set_expression: $ => seq(
      '{',
      repeat(choice($._token, ';', $._newline)),
      '}',
    ),

    parenthesized_expression: $ => seq(
      '(',
      repeat(choice($._token, $._newline)),
      ')',
    ),

    bracketed_expression: $ => seq(
      '[',
      repeat(choice($._token, $._newline)),
      ']',
    ),

    operator: _ => choice(
      '==', '!=', '<=', '>=', '<', '>',
      '&&', '||', '&', '|', '^', '!', '~',
      '<<', '>>',
      '.', ':', '=', '-', '+', '*', '/', '%',
    ),

    // ------------------------------------------------------------------
    // Tokens
    // ------------------------------------------------------------------

    // nft identifiers may contain `/`, `-`, `.` (e.g. `mbytes/second`,
    // `nd-neighbor-solicit`, `eth0.100`), but never end with them.
    identifier: _ => /[a-zA-Z_]([a-zA-Z0-9_\/\-.]*[a-zA-Z0-9_])?/,

    variable: _ => /\$[a-zA-Z_][a-zA-Z0-9_]*/,

    set_reference: _ => /@[a-zA-Z_][a-zA-Z0-9_]*/,

    string: _ => choice(
      /"([^"\\\n]|\\.)*"/,
      /'([^'\\\n]|\\.)*'/,
    ),

    number: _ => token(choice(
      /0[xX][0-9a-fA-F]+/,
      /[0-9]+/,
    )),

    // `10s`, `1h30m`, `500ms`, `7d`
    time: _ => /[0-9]+(ms|[smhdw])([0-9]+(ms|[smhdw]))*/,

    ipv4_address: _ => token(new RegExp(IPV4 + PREFIX)),

    // IPv6 addresses either have 8 groups or contain `::`. Requiring that
    // keeps `22:80`-like input from being taken as an address.
    ipv6_address: _ => token(choice(
      new RegExp(`(${HEX4}:){7}${HEX4}${PREFIX}`),
      new RegExp(
        `(${HEX4}(:${HEX4})*)?::((${HEX4}(:${HEX4})*(:${IPV4})?)|${IPV4})?${PREFIX}`,
      ),
    )),

    mac_address: _ => /[0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2}){5}/,

    comment: _ => token(seq('#', /[^\n]*/)),

    _newline: _ => '\n',
  },
});

/**
 * `[family] [table] name` as used by chain/set/map/flowtable/object
 * declarations (the table qualifier appears in the CLI form
 * `chain inet filter input { ... }`).
 *
 * @param {GrammarSymbols<string>} $
 */
function qualifiedName($) {
  return seq(
    optional(field('family', $.family)),
    optional(field('table', choice($.identifier, $.variable, $.string))),
    field('name', $._name),
  );
}

/**
 * A list of statements separated by newlines or `;`, with optional
 * leading/trailing separators.
 *
 * @param {GrammarSymbols<string>} $
 * @param {RuleOrLiteral} item statement that must be followed by a separator
 * @param {RuleOrLiteral} [blockItem] statement ending in `}` (no separator needed)
 */
function statementList($, item, blockItem) {
  const sep = choice($._newline, ';');
  const entries = [sep, seq(item, sep)];
  if (blockItem) entries.push(blockItem);
  return seq(repeat(choice(...entries)), optional(item));
}
