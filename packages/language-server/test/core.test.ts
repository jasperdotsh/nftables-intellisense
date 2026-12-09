import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { analyze, complete, definition, documentSymbols, format, hover, references, rename, type Position } from "../src/core/index.ts";

const examples = new URL("../../../examples/", import.meta.url);

/** Splits `text` at the `|` cursor marker. */
function withCursor(src: string): { text: string; pos: Position } {
  const idx = src.indexOf("|");
  const text = src.slice(0, idx) + src.slice(idx + 1);
  const before = text.slice(0, idx).split("\n");
  return { text, pos: { line: before.length - 1, character: before[before.length - 1].length } };
}

function labels(src: string): string[] {
  const { text, pos } = withCursor(src);
  return complete(analyze(text, "file:///t.nft"), pos).items.map((i) => i.label);
}

function errors(text: string): string[] {
  return analyze(text, "file:///t.nft").diagnostics.filter((d) => d.severity <= 2).map((d) => `${d.range.start.line + 1}:${d.code}`);
}

test("example files have no errors or warnings", () => {
  for (const f of ["firewall.nft", "load-balancer.nft"]) {
    const text = readFileSync(new URL(f, examples), "utf8");
    const diags = analyze(text, `file:///${f}`).diagnostics.filter((d) => d.severity <= 2);
    assert.deepEqual(diags.map((d) => `${d.range.start.line + 1}: ${d.message}`), [], f);
  }
});

test("reports typos with suggestions", () => {
  const a = analyze("table inet f {\n chain c {\n  tcp dprot 22 ct state establshed accept\n }\n}\n", "file:///t.nft");
  const dport = a.diagnostics.find((d) => d.code === "unknown-field");
  assert.ok(dport);
  assert.deepEqual(dport.suggestions?.[0], "dport");
  const state = a.diagnostics.find((d) => d.code === "unknown-value");
  assert.equal(state?.suggestions?.[0], "established");
});

test("validates base chains", () => {
  assert.deepEqual(errors("table ip t {\n chain c {\n  type nat hook forward priority dstnat; policy accept;\n }\n}\n"), ["3:invalid-hook"]);
  assert.deepEqual(errors("table netdev t {\n chain c {\n  type filter hook input priority 0; device eth0;\n }\n}\n"), ["3:invalid-hook"]);
  assert.deepEqual(errors("table ip t {\n chain c {\n  type filter hook input\n }\n}\n"), ["3:missing-priority"]);
  assert.deepEqual(errors("table ip t {\n chain c {\n  policy drop\n }\n jump c\n}\n").slice(0, 1), ["3:policy-on-regular-chain"]);
  assert.deepEqual(errors("table bridge t {\n chain c {\n  type filter hook input priority mangle;\n }\n}\n"), ["3:invalid-priority"]);
  assert.deepEqual(errors("table ip t {\n chain c {\n  type filter hook input priority filter + 10; policy drop;\n }\n}\n"), []);
  assert.deepEqual(errors('table netdev t {\n chain c {\n  type filter hook ingress devices = { "eth0", "tap1" } priority filter; policy accept;\n }\n}\n'), []);
  assert.deepEqual(errors("table netdev t {\n chain c {\n  type filter hook ingress device eth0 priority 0;\n }\n}\n"), []);
});

test("resolves variables, sets and chains", () => {
  const text = `define lan = 10.0.0.0/8
table inet f {
  set allowed { type ipv4_addr; }
  chain in { type filter hook input priority 0; ip saddr $lan jump other; ip saddr @allowed accept; }
  chain other { ip saddr $wan drop; ip daddr @missing drop; goto nowhere; }
}
`;
  assert.deepEqual(errors(text), ["5:undefined-variable", "5:undefined-set", "5:undefined-chain"]);
});

test("variable used before definition", () => {
  assert.deepEqual(errors("table ip t {\n chain c {\n  ip saddr $x accept\n }\n}\ndefine x = 1.2.3.4\n"), ["3:undefined-variable"]);
});

test("set validation", () => {
  assert.deepEqual(errors("table ip t {\n set s {\n  type ipv4_addr\n  elements = { 10.0.0.0/8 }\n }\n}\n"), ["4:missing-interval-flag"]);
  assert.deepEqual(errors("table ip t {\n map m {\n  type ipv4_addr\n }\n}\n"), ["3:map-type"]);
  assert.deepEqual(errors("table ip t {\n set s {\n  type ipv4_addr\n  flags intervall\n }\n}\n"), ["4:unknown-value"]);
});

test("statements", () => {
  assert.deepEqual(errors('table ip t {\n chain c {\n  limit rate 10/sec log prefix "x" level warning reject with icmp port-unreach\n }\n}\n'), [
    "3:unknown-value",
    "3:unknown-value",
    "3:unknown-value",
  ]);
  assert.deepEqual(errors("table ip t {\n chain c {\n  tcp dport accept\n }\n}\n"), ["3:missing-value"]);
  assert.deepEqual(errors("table ip t {\n chain c {\n  foo bar\n }\n}\n"), ["3:unknown-statement"]);
  assert.deepEqual(errors("table ip t {\n chain c {\n  @nh,0,8 0x45 counter\n  tcp flags & (syn|ack) == syn\n  meta mark set ct mark\n }\n}\n"), []);
  assert.deepEqual(errors("table ip t {\n chain c {\n  tcp dport vmap { 22 : accept, 23 : dorp }\n }\n}\n"), ["3:unknown-value"]);
});

test("cli style commands", () => {
  assert.deepEqual(errors("add table inet f\nadd chain inet f c\nadd rule inet f c tcp dport 22 accept\nflush ruleset\n"), []);
  assert.deepEqual(errors("add rule inet f c tcp dprt 22 accept\n"), ["1:unknown-field"]);
});

test("syntax errors", () => {
  assert.deepEqual(errors("table ip t {\n chain c {\n  accept\n"), ["2:syntax", "1:syntax"]);
  assert.deepEqual(errors('table ip t {\n chain c {\n  comment "abc\n }\n}\n'), ["3:syntax"]);
});

test("completion: root, table, chain properties", () => {
  assert.ok(labels("|").includes("table"));
  assert.deepEqual(labels("table |").slice(0, 6), ["ip", "ip6", "inet", "arp", "bridge", "netdev"]);
  assert.ok(labels("table inet f {\n  |\n}").includes("chain"));
  assert.deepEqual(labels("table inet f {\n chain c {\n  type |\n }\n}"), ["filter", "nat", "route"]);
  assert.deepEqual(labels("table netdev f {\n chain c {\n  type filter hook |\n }\n}"), ["ingress", "egress"]);
  assert.deepEqual(labels("table ip f {\n chain c {\n  type nat hook |\n }\n}"), ["prerouting", "input", "output", "postrouting"]);
  assert.ok(labels("table ip f {\n chain c {\n  type nat hook prerouting priority |\n }\n}").includes("dstnat"));
  assert.deepEqual(labels("table ip f {\n chain c {\n  policy |\n }\n}"), ["accept", "drop"]);
});

test("completion inside block headers", () => {
  assert.deepEqual(labels("table i| hello {\n}\n"), ["ip", "ip6", "inet", "arp", "bridge", "netdev"]);
  assert.deepEqual(labels("table inet h| {\n}\n"), []);
  assert.deepEqual(labels("table inet hello {\n  chain i| {\n  }\n}\n"), []);
  assert.deepEqual(labels("table inet hello {\n  set s|x {\n    type ipv4_addr\n  }\n}\n"), []);
  assert.ok(!labels("table inet hello {\n  chain c| {\n  }\n}\n").includes("insert"));

  // Existing tables are still offered when re-declaring (extending) a table elsewhere.
  assert.deepEqual(labels("table inet hello {\n}\ntable inet |"), ["hello"]);
  assert.deepEqual(labels("table inet hello {\n}\ntable inet h| {\n}\n"), ["hello"]);
  assert.ok(labels("table filter {\n}\ntable |").includes("filter"));
});

test("completion: rules", () => {
  const tcp = labels("table ip f {\n chain c {\n  tcp |\n }\n}");
  assert.ok(tcp.includes("dport") && tcp.includes("flags"));
  assert.ok(labels("table ip f {\n chain c {\n  tcp dp|\n }\n}").includes("dport"));
  assert.deepEqual(labels("table ip f {\n chain c {\n  ct state |\n }\n}").slice(0, 5), ["new", "established", "related", "invalid", "untracked"]);
  assert.ok(labels("table ip f {\n chain c {\n  ct state established,|\n }\n}").includes("related"));
  assert.ok(labels("table ip f {\n chain c {\n  ct state { established, |\n }\n}").includes("related"));
  assert.ok(labels("table ip f {\n chain c {\n  meta |\n }\n}").includes("l4proto"));
  assert.ok(labels("table ip f {\n chain c {\n  |\n }\n}").includes("accept"));
  assert.ok(labels("table ip f {\n chain c {\n  tcp dport 22 |\n }\n}").includes("accept"));
  assert.ok(labels("table ip f {\n chain c {\n  log |\n }\n}").includes("prefix"));
  assert.ok(labels("table ip f {\n chain c {\n  reject with |\n }\n}").includes("icmpx"));
  assert.ok(labels("table ip f {\n chain c {\n  reject with icmpx |\n }\n}").includes("admin-prohibited"));
  assert.deepEqual(labels("table ip f {\n chain a { jump | }\n chain b { }\n chain base { type filter hook input priority 0; }\n}"), ["a", "b"]);
  assert.deepEqual(labels("define wan = eth0\ntable ip f {\n chain c {\n  iifname $|\n }\n}"), ["$wan"]);
  assert.deepEqual(labels("table ip f {\n set blocked { type ipv4_addr; }\n chain c {\n  ip saddr @|\n }\n}"), ["@blocked"]);
  assert.ok(labels("table ip f {\n chain c {\n  dnat to numgen |\n }\n}").includes("random"));
  assert.ok(labels("add rule inet f c tcp |").includes("dport"));
});

test("completion: sets", () => {
  assert.ok(labels("table ip f {\n set s {\n  |\n }\n}").includes("typeof"));
  assert.ok(labels("table ip f {\n set s {\n  type |\n }\n}").includes("ipv4_addr"));
  assert.ok(labels("table ip f {\n set s {\n  type ipv4_addr . |\n }\n}").includes("inet_service"));
  assert.ok(labels("table ip f {\n set s {\n  flags |\n }\n}").includes("interval"));
  assert.ok(labels("table ip f {\n set s {\n  typeof ip |\n }\n}").includes("saddr"));
});

test("no completion in comments and strings", () => {
  assert.deepEqual(labels("# tab|"), []);
  assert.deepEqual(labels('table ip f {\n chain c {\n  log prefix "ab|"\n }\n}'), []);
});

test("hover", () => {
  const text = "define lan = 10.0.0.0/8\ntable inet f {\n chain c {\n  type filter hook input priority filter; policy drop;\n  ip saddr $lan tcp dport 22 ct state new accept\n }\n}\n";
  const a = analyze(text, "file:///t.nft");
  const lines = text.split("\n");
  const at = (line: number, word: string) => hover(a, { line, character: lines[line].indexOf(word) + 1 })?.contents ?? "";
  assert.match(at(4, "$lan"), /define lan = 10\.0\.0\.0\/8/);
  assert.match(at(4, "dport"), /Destination port/);
  assert.match(at(4, "ip "), /IPv4 header/);
  assert.match(at(4, "accept"), /Terminate ruleset evaluation and accept/);
  assert.match(at(4, "new"), /Value of `state`/);
  assert.match(at(3, "input"), /Packets delivered to the local system/);
  assert.match(at(3, "filter;"), /Value: `0`/);
});

test("definition, references and rename", () => {
  const text = "define lan = 10.0.0.0/8\ntable inet f {\n chain c {\n  ip saddr $lan jump other\n }\n chain other {\n  ip daddr $lan accept\n }\n}\n";
  const a = analyze(text, "file:///t.nft");
  const def = definition(a, { line: 3, character: 12 });
  assert.deepEqual(def[0].range.start, { line: 0, character: 7 });
  const chainDef = definition(a, { line: 3, character: 22 });
  assert.deepEqual(chainDef[0].range.start, { line: 5, character: 7 });
  assert.equal(references(a, { line: 0, character: 8 }, true).length, 3);
  const edits = rename(a, { line: 0, character: 8 }, "internal")!.get("file:///t.nft")!;
  assert.deepEqual(edits.map((e) => e.newText).sort(), ["$internal", "$internal", "internal"]);
});

test("document symbols", () => {
  const a = analyze("define x = 1\ntable inet f {\n set s { type ipv4_addr; }\n chain c { type filter hook input priority 0; }\n}\n", "file:///t.nft");
  const syms = documentSymbols(a);
  assert.deepEqual(syms.map((s) => s.name), ["x", "inet f"]);
  assert.deepEqual(syms[1].children.map((c) => `${c.kind}:${c.name}`), ["set:s", "chain:c"]);
});

test("includes", () => {
  const files: Record<string, string> = { "/defs.nft": "define wan = eth0\n" };
  const a = analyze('include "defs.nft"\ntable ip f {\n chain c {\n  iifname $wan accept\n }\n}\n', "file:///main.nft", {
    resolveInclude: (p) => (files["/" + p] ? [{ uri: `file:///${p}`, text: files["/" + p] }] : undefined),
  });
  assert.deepEqual(a.diagnostics.filter((d) => d.severity <= 2), []);
  assert.equal(definition(a, { line: 3, character: 12 })[0].uri, "file:///defs.nft");
});

test("format", () => {
  const input = "table ip t {\nchain c {\n      type nat hook prerouting priority dstnat;   \n  dnat to numgen random mod 2 map { \\\n0 : 10.0.0.1, \\\n 1 : 10.0.0.2 \\\n}\n}\n}";
  const expected = "table ip t {\n\tchain c {\n\t\ttype nat hook prerouting priority dstnat;\n\t\tdnat to numgen random mod 2 map { \\\n\t\t\t0 : 10.0.0.1, \\\n\t\t\t1 : 10.0.0.2 \\\n\t\t}\n\t}\n}\n";
  assert.equal(format(input, { insertSpaces: false, tabSize: 4 }), expected);
  assert.equal(format(expected, { insertSpaces: false, tabSize: 4 }), expected);
  assert.equal(format("ip saddr 1.2.3.4 \\\ntcp dport 22 accept\n", { insertSpaces: true, tabSize: 2 }), "ip saddr 1.2.3.4 \\\n  tcp dport 22 accept\n");
});

test("comma lists without braces only for bitmask types (matches real nft)", () => {
  const rule = (r: string) => `table inet f {\n chain input {\n  type filter hook input priority filter; policy drop;\n  ${r}\n }\n}\n`;
  // Accepted by nft 1.1.7
  for (const ok of ["ct state established,related accept", "tcp flags syn,ack accept", "tcp dport { 20, 80, 443 } accept", "ct state new tcp dport 20-25 accept"]) {
    assert.deepEqual(errors(rule(ok)), [], ok);
  }
  // Rejected by nft 1.1.7 ("Basetype of type ... is not bitmask")
  for (const bad of ["tcp dport 20,80,443 accept", "ip saddr 1.1.1.1,2.2.2.2 accept", "meta l4proto tcp,udp accept", "icmp type echo-request,echo-reply accept", 'iifname "lo","eth0" accept']) {
    assert.deepEqual(errors(rule(bad)), ["4:braceless-list"], bad);
  }
  const d = analyze(rule("ct state new tcp dport 20,80,443 accept"), "file:///t.nft").diagnostics.find((x) => x.code === "braceless-list")!;
  assert.deepEqual(d.suggestions, ["{ 20, 80, 443 }"]);
  assert.deepEqual([d.range.start.character, d.range.end.character], [25, 34]);
});
