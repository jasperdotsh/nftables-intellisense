// End-to-end test: talks LSP over stdio to the bundled server (run `npm run build` first).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const server = fileURLToPath(new URL("../dist/server.cjs", import.meta.url));
const example = new URL("../../../examples/load-balancer.nft", import.meta.url);

class Client {
  proc = spawn(process.execPath, [server, "--stdio"], { stdio: ["pipe", "pipe", "inherit"] });
  buf = Buffer.alloc(0);
  id = 0;
  pending = new Map<number, (v: any) => void>();
  notifications: any[] = [];
  waiters: ((m: any) => boolean)[] = [];

  constructor() {
    this.proc.stdout.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      for (;;) {
        const sep = this.buf.indexOf("\r\n\r\n");
        if (sep < 0) return;
        const len = Number(/Content-Length: (\d+)/i.exec(this.buf.subarray(0, sep).toString())![1]);
        if (this.buf.length < sep + 4 + len) return;
        const msg = JSON.parse(this.buf.subarray(sep + 4, sep + 4 + len).toString());
        this.buf = this.buf.subarray(sep + 4 + len);
        if (msg.id !== undefined && !msg.method && this.pending.has(msg.id)) {
          this.pending.get(msg.id)!(msg.result);
          this.pending.delete(msg.id);
        } else if (msg.id !== undefined && msg.method) {
          this.send({ jsonrpc: "2.0", id: msg.id, result: msg.method === "workspace/configuration" ? [{}] : null });
        } else {
          this.notifications.push(msg);
          this.waiters = this.waiters.filter((w) => !w(msg));
        }
      }
    });
  }

  send(msg: object) {
    const body = JSON.stringify(msg);
    this.proc.stdin.write(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
  }

  request(method: string, params: object): Promise<any> {
    const id = ++this.id;
    this.send({ jsonrpc: "2.0", id, method, params });
    return new Promise((res) => this.pending.set(id, res));
  }

  notify(method: string, params: object) {
    this.send({ jsonrpc: "2.0", method, params });
  }

  waitFor(pred: (m: any) => boolean): Promise<any> {
    const found = this.notifications.find(pred);
    if (found) return Promise.resolve(found);
    return new Promise((res) => this.waiters.push((m) => (pred(m) ? (res(m), true) : false)));
  }
}

test("LSP over stdio", { skip: !existsSync(server) && "server not built" }, async (t) => {
  const c = new Client();
  t.after(() => c.proc.kill());
  const init = await c.request("initialize", { processId: null, rootUri: null, capabilities: { workspace: { configuration: true } } });
  assert.equal(init.serverInfo.name, "nft-language-server");
  assert.ok(init.capabilities.completionProvider);
  c.notify("initialized", {});

  const uri = "file:///tmp/lb.nft";
  const text = readFileSync(example, "utf8").replace("tcp dport 8080 masquerade", "tcp dprot 8080 masquerade");
  c.notify("textDocument/didOpen", { textDocument: { uri, languageId: "nftables", version: 1, text } });

  const diags = await c.waitFor((m) => m.method === "textDocument/publishDiagnostics" && m.params.uri === uri);
  const errs = diags.params.diagnostics.filter((d: any) => d.severity === 1);
  assert.equal(errs.length, 1);
  assert.match(errs[0].message, /Unknown tcp field 'dprot'/);

  const actions = await c.request("textDocument/codeAction", { textDocument: { uri }, range: errs[0].range, context: { diagnostics: errs } });
  assert.equal(actions[0].title, "Change to 'dport'");

  const lines = text.split("\n");
  const line = lines.findIndex((l) => l.includes("priority dstnat"));
  const completion = await c.request("textDocument/completion", {
    textDocument: { uri },
    position: { line, character: lines[line].indexOf("dstnat") },
  });
  assert.ok(completion.some((i: any) => i.label === "dstnat"));

  const h = await c.request("textDocument/hover", { textDocument: { uri }, position: { line, character: lines[line].indexOf("dstnat") + 2 } });
  assert.match(h.contents.value, /destination NAT/);

  const symbols = await c.request("textDocument/documentSymbol", { textDocument: { uri } });
  assert.equal(symbols[0].name, "ip my_lb");
  assert.deepEqual(symbols[0].children.map((s: any) => s.name), ["prerouting", "output", "postrouting"]);

  const fmt = await c.request("textDocument/formatting", { textDocument: { uri }, options: { tabSize: 4, insertSpaces: true } });
  assert.ok(Array.isArray(fmt));

  await c.request("shutdown", {});
  c.notify("exit", {});
});
