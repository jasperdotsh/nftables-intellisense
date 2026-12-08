(table_declaration
  "table" @context
  family: (_)? @context
  name: (_) @name) @item

(chain_declaration
  "chain" @context
  family: (_)? @context
  table: (_)? @context
  name: (_) @name) @item

(set_declaration
  "set" @context
  family: (_)? @context
  table: (_)? @context
  name: (_) @name) @item

(map_declaration
  "map" @context
  family: (_)? @context
  table: (_)? @context
  name: (_) @name) @item

(flowtable_declaration
  "flowtable" @context
  family: (_)? @context
  table: (_)? @context
  name: (_) @name) @item

(object_declaration
  kind: (_) @context
  family: (_)? @context
  table: (_)? @context
  name: (_) @name) @item

(define_declaration
  ["define" "redefine"] @context
  name: (_) @name) @item
