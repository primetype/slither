// Run `app.js` for real, against a stub DOM, on a real wasm run.
//
//   node demo/verify/render-smoke.mjs
//
// `check-web.mjs` proves the modules parse. That is a low bar: a typo in a
// field name, a method that does not exist on an element, a canvas call
// with the wrong arity — none of those are syntax errors, and all of them
// are blank screens. This file boots the actual page module and drives
// three hundred animation frames over a genuine timeline, so the page's
// logic executes end to end.
//
// The Worker stub is the interesting part: instead of faking a response it
// runs `runScenario` **in process, through the vendored shim**, and speaks
// exactly the message protocol `worker.js` speaks. So this also pins that
// `app.js` and `worker.js` agree about the shape of `done` and `failed` —
// which is a contract between two files nothing else checks.
//
// What it does NOT prove: that anything is legible. No pixels are
// compared, no layout is measured. Only a browser settles that.

import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { exit } from "node:process";
import { runScenario } from "../web/wasm-run.js";

const wasmPath = fileURLToPath(
  new URL("../runner/target/wasm32-wasip1/release/slither-demo.wasm", import.meta.url),
);
const wasmModule = await WebAssembly.compile(await readFile(wasmPath));

let failures = 0;
const fail = (m) => {
  console.log(`  FAIL  ${m}`);
  failures += 1;
};
const pass = (m) => console.log(`  ok    ${m}`);

// ── a DOM, to the extent app.js uses one ───────────────────────────────

let canvasOps = 0;

class El {
  constructor(tag = "div", id = "") {
    this.tagName = tag;
    this.id = id;
    this.children = [];
    this.dataset = {};
    this.style = {};
    this._text = "";
    this.value = "0";
    this.attributes = {};
    this.listeners = {};
    this.clientWidth = 960;
    this.width = 960;
    this.height = 520;
    this.classList = {
      _set: new Set(),
      add: (c) => this.classList._set.add(c),
      remove: (c) => this.classList._set.delete(c),
      toggle: (c, on) =>
        on ? this.classList._set.add(c) : this.classList._set.delete(c),
      contains: (c) => this.classList._set.has(c),
    };
  }
  get textContent() {
    return this._text;
  }
  set textContent(v) {
    this._text = String(v);
    if (v === "") this.children = [];
  }
  get childElementCount() {
    return this.children.length;
  }
  appendChild(c) {
    this.children.push(c);
    return c;
  }
  setAttribute(k, v) {
    this.attributes[k] = v;
  }
  getAttribute(k) {
    return this.attributes[k];
  }
  addEventListener(t, f) {
    (this.listeners[t] ||= []).push(f);
  }
  dispatch(t, ev = {}) {
    for (const f of this.listeners[t] || []) f({ target: this, ...ev });
  }
  scrollIntoView() {}
  querySelectorAll(sel) {
    return document.querySelectorAll(sel);
  }
  getContext() {
    // Every 2D method app.js calls, counting the calls so "it drew
    // nothing" is distinguishable from "it drew".
    const noop = () => {
      canvasOps += 1;
    };
    return new Proxy(
      {
        measureText: (t) => ({ width: String(t).length * 6 }),
        canvas: this,
      },
      {
        get(target, prop) {
          if (prop in target) return target[prop];
          return noop;
        },
        set() {
          return true;
        },
      },
    );
  }
}

const registry = new Map();
const el = (id, tag = "div") => {
  if (!registry.has(id)) registry.set(id, new El(tag, id));
  return registry.get(id);
};

// The page's controls, with the defaults index.html ships.
for (const [id, v] of [
  ["loss", "0"],
  ["duplicate", "0"],
  ["delay", "0"],
  ["jitter", "0"],
  ["seed", "6"],
  ["message", "hello from WebAssembly"],
  ["speed", "1"],
  ["scrub", "1000"],
]) {
  el(id).value = v;
}

const SCENARIOS = ["clean", "lossy", "duplicate", "partition", "crossed", "roaming"];
const scenarioButtons = SCENARIOS.map((s) => {
  const b = new El("button", "btn-" + s);
  b.dataset.scenario = s;
  return b;
});
const familyButtons = ["classical", "mlkem768"].map((f) => {
  const b = new El("button", "fam-" + f);
  b.dataset.family = f;
  return b;
});
const button = (name) => scenarioButtons[SCENARIOS.indexOf(name)];

// The ladder badges are built by app.js itself, into the two ladder
// boxes, from the scenario and family selected.
const lit = (side) =>
  el("ladder-" + side)
    .children.filter((b) => b.classList.contains("on"))
    .map((b) => b.dataset.stage);
const shown = (side) => el("ladder-" + side).children.map((b) => b.dataset.stage);

const document = {
  documentElement: new El("html"),
  getElementById: (id) => el(id, id === "canvas" ? "canvas" : "div"),
  createElement: (tag) => new El(tag),
  createTextNode: (text) => {
    const n = new El("#text");
    n.textContent = String(text);
    return n;
  },
  querySelectorAll: (sel) => {
    if (sel === "#scenarios button") return scenarioButtons;
    if (sel === "#families button") return familyButtons;
    return [];
  },
};

// ── the Worker stub, speaking worker.js's protocol ─────────────────────

class FakeWorker {
  constructor() {
    this.onmessage = null;
    this.onerror = null;
    this.module = null;
  }
  postMessage(msg) {
    queueMicrotask(() => {
      if (msg.type === "wasm") {
        this.module = wasmModule;
        this.onmessage?.({ data: { type: "ready" } });
        return;
      }
      if (msg.type === "run") {
        const lines = [];
        try {
          const r = runScenario(this.module, msg.args, (l) => lines.push(l));
          this.onmessage?.({
            data: {
              type: "done",
              id: msg.id,
              lines,
              exitCode: r.exitCode,
              wallMs: r.wallMs,
              pollOneoffCalls: r.pollOneoffCalls,
            },
          });
        } catch (e) {
          this.onmessage?.({
            data: { type: "failed", id: msg.id, error: String(e), lines },
          });
        }
      }
    });
  }
}

// ── globals ────────────────────────────────────────────────────────────

let clock = 0;
const frameQueue = [];

Object.assign(globalThis, {
  document,
  window: {
    devicePixelRatio: 2,
    matchMedia: () => ({ addEventListener() {} }),
  },
  Worker: FakeWorker,
  performance: { now: () => clock },
  requestAnimationFrame: (fn) => frameQueue.push(fn),
  getComputedStyle: () => ({ getPropertyValue: () => "" }),
  fetch: async () => ({
    ok: true,
    status: 200,
    arrayBuffer: async () => (await readFile(wasmPath)).buffer,
  }),
});
globalThis.window.matchMedia = globalThis.window.matchMedia;

// `app.js` throws inside a rAF callback rather than at top level, so an
// unhandled rejection or exception must fail the run rather than warn.
process.on("unhandledRejection", (e) => {
  fail("unhandled rejection: " + e);
});

// ── drive it ───────────────────────────────────────────────────────────

console.log("\nbooting app.js against a stub DOM");
await import("../web/app.js");

// Let boot()'s fetch + compile resolve.
for (let i = 0; i < 50; i++) await new Promise((r) => setTimeout(r, 0));

// The page deliberately does not auto-run on ready (the first run used to
// scroll the page out from under the reader), so the smoke presses Play
// exactly as a user would.
el("play").dispatch("click");
for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 0));

let frames = 0;
let thrown = null;
for (let i = 0; i < 300 && !thrown; i++) {
  const fn = frameQueue.shift();
  if (!fn) {
    await new Promise((r) => setTimeout(r, 1));
    continue;
  }
  clock += 33;
  try {
    fn(clock);
    frames += 1;
  } catch (e) {
    thrown = e;
  }
  await Promise.resolve();
}

if (thrown) fail(`a frame threw: ${thrown.stack?.split("\n").slice(0, 3).join(" | ")}`);
else pass(`${frames} animation frames, no exception`);

if (canvasOps > 500) pass(`${canvasOps} canvas operations issued`);
else fail(`only ${canvasOps} canvas operations — the diagram drew nothing`);

if (el("log").childElementCount > 10)
  pass(`${el("log").childElementCount} log rows rendered`);
else fail(`log has ${el("log").childElementCount} rows`);

const datagrams = Number(el("m-datagrams").textContent);
if (datagrams > 0) pass(`counter "datagrams sent" reached ${datagrams}`);
else fail(`counter "datagrams sent" is ${el("m-datagrams").textContent}`);

const dh = el("m-dh").textContent;
if (/^\d+ \/ \d+$/.test(dh) && dh !== "0 / 0") pass(`DH counter reads ${dh}`);
else fail(`DH counter reads "${dh}"`);

const litB = lit("b");
if (litB.join() === "intro,claimed,proven,connection")
  pass(`staged-accept badges lit: ${litB.join(", ")}`);
else fail(`responder badges lit: ${litB.join(", ")} of ${shown("b").join(", ")}`);

if (el("status").textContent.includes("never waited on a real clock"))
  pass(`status line: "${el("status").textContent}"`);
else fail(`status line is "${el("status").textContent}"`);

/** Let a click's run arrive, then pump `n` frames; returns how many ran. */
async function pump(n) {
  for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 0));
  let ran = 0;
  for (let i = 0; i < n; i++) {
    const fn = frameQueue.shift();
    if (!fn) {
      await new Promise((r) => setTimeout(r, 1));
      continue;
    }
    clock += 33;
    try {
      fn(clock);
      ran += 1;
    } catch (e) {
      fail("a frame threw: " + e.message);
      break;
    }
    await Promise.resolve();
  }
  return ran;
}

/** Jump the playhead to the end of the run, as the scrubber does. */
async function toEnd() {
  el("scrub").value = "1000";
  el("scrub").dispatch("input");
  return pump(3);
}

// Switching scenarios must re-run, not wedge. Click "lossy" and pump on.
console.log("\nswitching scenario to lossy");
button("lossy").dispatch("click");
const more = await pump(200);
// Not `pass(more)`: a wedged page yields zero frames, and a check that
// reports whatever number it finds passes on exactly the failure it exists
// to catch.
if (more > 50) pass(`${more} further frames after the scenario switch`);
else fail(`only ${more} frames after the scenario switch — the page wedged`);
await toEnd();
const retx = Number(el("m-retx").textContent);
if (retx > 0) pass(`handshake retries counter reached ${retx} on the lossy run`);
else fail(`handshake retries counter is ${el("m-retx").textContent} on a lossy run`);
const classicalBytes = parseInt(el("m-hs").textContent, 10);

// The family switch: same scenario, the other handshake.
console.log("\nswitching family to ML-KEM-768");
familyButtons[1].dispatch("click");
if ((await pump(60)) > 30) pass("frames keep coming after the family switch");
else fail("the page wedged after the family switch");
await toEnd();
if (el("k-ops").textContent === "KEM ops · a / b") pass(`counter label reads "${el("k-ops").textContent}"`);
else fail(`counter label reads "${el("k-ops").textContent}"`);
if (shown("b").join() === "intro,claimed,checked,answered,connection")
  pass(`the ML-KEM ladder is shown: ${shown("b").join(", ")}`);
else fail(`the responder ladder shown is ${shown("b").join(", ")}`);
if (lit("b").includes("answered") && lit("b").includes("connection"))
  pass(`ML-KEM badges lit: ${lit("b").join(", ")}`);
else fail(`ML-KEM badges lit: ${lit("b").join(", ")}`);
// The counter is summed from the run's datagrams, so the families can only
// differ here if the two runs did.
const kemBytes = parseInt(el("m-hs").textContent, 10);
if (kemBytes > 5 * classicalBytes)
  pass(`handshake bytes: ${kemBytes} on ML-KEM against ${classicalBytes} on classical`);
else fail(`handshake bytes: ${kemBytes} on ML-KEM against ${classicalBytes} on classical`);
const logText = el("log").children.map((c) => c.children.map((k) => k.textContent).join("")).join("\n");
if (/msg1 frag 0/.test(logText) && /confirm/.test(logText))
  pass("the event log names fragments and the confirmation");
else fail("the event log does not name fragments or the confirmation");
if (/ML-KEM|fragments/.test(el("family-blurb").textContent)) pass("the family blurb follows the switch");
else fail(`family blurb: "${el("family-blurb").textContent}"`);

// The two new scenarios, on the family now selected.
console.log("\ncrossed dial on ML-KEM-768");
button("crossed").dispatch("click");
await pump(30);
await toEnd();
if (shown("a").join() === "dial,established" && lit("a").includes("established") && lit("b").includes("established"))
  pass(`both sides lit their one connection: a ${lit("a").join(",")} · b ${lit("b").join(",")}`);
else fail(`crossed badges: a ${lit("a").join(",")} · b ${lit("b").join(",")}`);
if (/dials A/.test(el("who-b").textContent)) pass(`peer title: "${el("who-b").textContent}"`);
else fail(`peer title: "${el("who-b").textContent}"`);

console.log("\nroaming on ML-KEM-768");
button("roaming").dispatch("click");
await pump(30);
await toEnd();
if (el("addr-b").textContent === "10.0.0.3:4002") pass(`B's address panel moved to ${el("addr-b").textContent}`);
else fail(`B's address panel reads ${el("addr-b").textContent}`);

// And back to the classical family on the roaming scenario: the panel
// must not keep the moved address from a previous run when replayed from
// the start.
console.log("\nroaming on classical, replayed from the start");
familyButtons[0].dispatch("click");
await pump(3);
el("scrub").value = "0";
el("scrub").dispatch("input");
await pump(3);
if (el("addr-b").textContent === "10.0.0.2:4002") pass("B's address panel is back at 10.0.0.2:4002 at the start of the run");
else fail(`at the start of the run B's address panel reads ${el("addr-b").textContent}`);
if (el("k-ops").textContent === "DH ops · a / b") pass("counter label is back to DH ops");
else fail(`counter label reads "${el("k-ops").textContent}"`);

console.log(failures === 0 ? "\nALL CHECKS PASSED" : `\n${failures} CHECK(S) FAILED`);
exit(failures === 0 ? 0 : 1);
