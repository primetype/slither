// Run every scenario through the **vendored** browser_wasi_shim, using
// the same `wasm-run.js` the page's Worker uses.
//
//   node demo/verify/run-vendored-shim.mjs
//
// What this proves, and what it does not:
//
//   PROVES  the vendored shim executes the .wasm, that `wasm-run.js`'s
//           argv construction and stdout wiring are right, that every
//           scenario reaches `end` with `ok:true` on both handshake
//           families, that each tells the story its blurb tells, that every emitted line
//           is valid JSON, and that `poll_oneoff` is never called — the
//           one host call that would freeze a Worker, because this shim
//           implements it as a busy-wait spin.
//
//   DOES NOT PROVE anything about a real browser: no Worker, no module
//           loader, no `fetch`, no rendering. Node's ESM loader and a
//           browser's are close but not identical, and only a click-through
//           settles it.

import { readFile } from "node:fs/promises";
import { argv, exit } from "node:process";
import { runScenario, argvFor } from "../web/wasm-run.js";

const wasmPath =
  argv[2] ??
  new URL(
    "../runner/target/wasm32-wasip1/release/slither-demo.wasm",
    import.meta.url,
  );

const module = await WebAssembly.compile(await readFile(wasmPath));

// Every scenario on both handshake families, each with parameters chosen
// to actually exercise the thing it is named for, and claims that a
// degenerate run would fail: a lossy run in which nothing is lost, or a
// crossed dial that produced two connections, must not pass this file.
const FAMILIES = ["classical", "mlkem768"];

const tx = (ev, f) => ev.filter((e) => e.kind === "tx" && f(e));
const stages = (ev, side) =>
  ev.filter((e) => e.kind === "stage" && e.side === side).map((e) => e.stage);
const appOps = (ev, side, op) =>
  ev.filter((e) => e.kind === "app" && e.side === side && e.op === op);

/** What the handshake looked like on the wire, per family. */
function handshakeShape(ev, family) {
  if (family === "classical") {
    return {
      "message 1 and message 2 are one datagram each": tx(ev, (e) => e.type === "init").length >= 1 &&
        tx(ev, (e) => e.type === "resp").length >= 1 &&
        tx(ev, (e) => /frag|confirm/.test(e.type)).length === 0,
      "the responder climbed intro → claimed → proven → connection": ["intro", "claimed", "proven", "connection"].every(
        (s) => stages(ev, "b").includes(s),
      ),
    };
  }
  const sent = tx(ev, (e) => e.copy === 0);
  // The first attempt's fragments: everything up to the next fragment 0.
  const initFrags = sent.filter((e) => e.type === "init_frag");
  const next = initFrags.findIndex((e, i) => i > 0 && e.frag === 0);
  const attempt1 = next === -1 ? initFrags : initFrags.slice(0, next);
  const resp = sent.filter((e) => e.type === "resp_frag");
  const bConn = ev.findIndex((e) => e.kind === "stage" && e.side === "b" && e.stage === "connection");
  const firstConfirm = ev.findIndex((e) => e.kind === "tx" && e.type === "confirm");
  return {
    "message 1 travels as several fragments, indexed from 0": attempt1.length > 1 &&
      attempt1.every((e, i) => e.frag === i && e.len <= 1200),
    "message 2 travels as several fragments": resp.length > 1,
    "no unfragmented classical handshake packet": tx(ev, (e) => e.type === "init" || e.type === "resp").length === 0,
    "the responder's ladder has no proven rung": !stages(ev, "b").includes("proven") &&
      ["intro", "claimed", "checked", "answered", "connection"].every((s) => stages(ev, "b").includes(s)),
    "the dialler's confirmation precedes the responder's connection": firstConfirm !== -1 && firstConfirm < bConn,
  };
}

const SCENARIOS = {
  clean: {
    opts: { seed: 0xc0ffee },
    expect: (ev, fam) => ({
      ...handshakeShape(ev, fam),
      "nothing was lost": tx(ev, (e) => e.fate !== "delivered").length === 0,
    }),
  },
  lossy: {
    opts: {
      classical: { seed: 6, loss: 0.35 },
      mlkem768: { seed: 136, loss: 0.25 },
    },
    expect: (ev, fam) =>
      fam === "classical"
        ? {
            "msg1 was dropped at least once": tx(ev, (e) => e.type === "init" && e.fate === "lost").length > 0,
            "the next attempt came 5 s to 5.333 s later": (() => {
              const inits = tx(ev, (e) => e.type === "init" && e.copy === 0);
              return inits.length >= 2 && inits.slice(1).every((e, i) => {
                const gap = e.t_us - inits[i].t_us;
                return gap >= 5_000_000 && gap <= 5_333_000;
              });
            })(),
          }
        : {
            "a message 1 fragment was dropped": tx(ev, (e) => e.type === "init_frag" && e.fate === "lost").length > 0,
            "the second attempt came 1 s to 1.333 s after the first": (() => {
              const starts = tx(ev, (e) => e.type === "init_frag" && e.frag === 0 && e.copy === 0);
              const gap = starts.length >= 2 ? starts[1].t_us - starts[0].t_us : -1;
              return gap >= 1_000_000 && gap <= 1_333_000;
            })(),
            "a lost confirmation was resent 250 ms later, then 500 ms": (() => {
              const c = tx(ev, (e) => e.type === "confirm" && e.copy === 0);
              return (
                c.length >= 3 &&
                c[0].fate === "lost" &&
                c[1].t_us - c[0].t_us === 250_000 &&
                c[2].t_us - c[1].t_us === 500_000
              );
            })(),
          },
  },
  duplicate: {
    opts: { seed: 3, duplicate: 0.6 },
    expect: (ev) => ({
      "a duplicate copy was delivered": tx(ev, (e) => e.copy === 1).length > 0,
      "the replay window rejected one": ev.some(
        (e) => e.kind === "trace" && e.target === "slither::replay",
      ),
      "exactly one connection on the responder": stages(ev, "b").filter((s) => s === "connection").length === 1,
    }),
  },
  partition: {
    opts: { seed: 5 },
    expect: (ev) => ({
      "datagrams were blackholed": tx(ev, (e) => e.fate === "blackholed").length > 0,
      "both sides died on the liveness bound, 25 s after the partition": (() => {
        const lost = ev.filter((e) => e.kind === "lost");
        return (
          lost.length === 2 &&
          lost.every((e) => /dead timeout/.test(e.cause)) &&
          lost[0].silent_us === 25_000_000
        );
      })(),
    }),
  },
  crossed: {
    opts: { seed: 6 },
    expect: (ev, fam) => {
      const roles = ev.find((e) => e.kind === "roles");
      const keys = ev.find((e) => e.kind === "keys");
      return {
        "both sides dialled at t = 0": ev
          .filter((e) => e.kind === "stage" && e.stage === "dial")
          .every((e) => e.t_us === 0) && stages(ev, "a").includes("dial") && stages(ev, "b").includes("dial"),
        "the first message 1 into a closed NAT was turned away": tx(ev, (e) => e.fate === "filtered").length > 0,
        "message 1s were sent both ways": ["a", "b"].every(
          (s) => tx(ev, (e) => e.from === s && (e.type === "init" || e.type === "init_frag")).length > 0,
        ),
        "exactly one connection on each side": ["a", "b"].every(
          (s) => stages(ev, s).filter((x) => x === "established").length === 1,
        ),
        "both sides hold the same session": roles?.same_session === true,
        "both applications received the other's bytes": appOps(ev, "a", "received").length >= 1 &&
          appOps(ev, "b", "received").length >= 1,
        ...(fam === "classical"
          ? { "the smaller static key is the initiator": roles && keys && roles.initiator === keys.smaller }
          : {}),
      };
    },
  },
  roaming: {
    opts: { seed: 6 },
    expect: (ev) => {
      const moved = ev.find((e) => e.kind === "moved");
      const at = ev.indexOf(moved);
      const after = ev.slice(at + 1);
      const peer = ev.find((e) => e.kind === "peer_addr");
      return {
        "B's address changed": !!moved && moved.from !== moved.to,
        "slither re-homed A's connection to it": after.some(
          (e) => e.kind === "trace" && e.target === "slither::roam" && e.fields?.to === moved?.to,
        ),
        "the new path was validated": after.some(
          (e) => e.kind === "trace" && e.target === "slither::roam" && e.fields?.validated === "true",
        ),
        "A now sends to the new address": peer?.after === moved?.to &&
          tx(after, (e) => e.from === "a" && e.dst === moved?.to && e.fate === "delivered").length > 0,
        "traffic continued both ways after the move": appOps(after, "a", "received").length >= 2 &&
          appOps(after, "b", "received").length >= 2,
        "no second handshake": tx(after, (e) => e.type !== "data" && e.type !== "confirm").length === 0,
      };
    },
  },
};

const CASES = [];
for (const family of FAMILIES) {
  for (const [scenario, { opts, expect }] of Object.entries(SCENARIOS)) {
    const o = opts[family] ?? opts;
    CASES.push({
      name: `${scenario} / ${family}`,
      opts: { scenario, family, ...o },
      expect: (ev) => expect(ev, family),
    });
  }
}

// The fields `demo/web/app.js` reads off each event kind, in `describe`
// and `syncPanels`. Mirrored here by hand rather than inferred, so that a
// runner change which drops one fails a check instead of quietly rendering
// `undefined` into the timeline. Kept minimal on purpose: only what the
// page cannot draw without.
const REQUIRED = {
  run: ["scenario", "family", "seed", "loss", "duplicate"],
  topology: ["a", "b"],
  stage: ["side", "stage", "ops"],
  tx: ["pkt", "copy", "from", "to", "src", "dst", "len", "type", "fate"],
  trace: ["target", "level", "message", "fields"],
  app: ["side", "op"],
  lost: ["side", "cause"],
  fault: ["what", "detail"],
  note: ["text"],
  keys: ["a", "b", "smaller"],
  roles: ["same_session", "initiator", "route_a", "route_b"],
  moved: ["side", "from", "to"],
  peer_addr: ["side", "before", "after"],
  end: ["ok", "wall_us", "sent", "lost", "duplicated", "blackholed", "dropped"],
};

let failures = 0;
const fail = (msg) => {
  console.log(`  FAIL  ${msg}`);
  failures += 1;
};
const pass = (msg) => console.log(`  ok    ${msg}`);

for (const { name, opts, expect } of CASES) {
  const args = argvFor(opts);
  console.log(`\n${name}: slither-demo ${args.join(" ")}`);

  const lines = [];
  const stderr = [];
  const result = runScenario(module, args, (l) => lines.push(l), {
    onStderr: (l) => stderr.push(l),
  });

  // 1. Every line parses.
  const events = [];
  for (const [i, line] of lines.entries()) {
    try {
      events.push(JSON.parse(line));
    } catch (e) {
      fail(`line ${i} is not JSON: ${line.slice(0, 120)}`);
    }
  }
  if (events.length === lines.length) pass(`${lines.length} lines, all JSON`);

  // 2. It finished, cleanly.
  if (result.exitCode !== 0) fail(`exit code ${result.exitCode}`);
  else pass("exit code 0");
  if (stderr.length) fail(`stderr: ${stderr.join(" | ")}`);

  const end = events.at(-1);
  if (!end || end.kind !== "end") fail("the last event is not `end`");
  else if (end.ok !== true) fail(`end.ok is false: ${end.error}`);
  else
    pass(
      `end ok — ${end.sent} sent, ${end.delivered} delivered, ` +
        `${end.lost} lost, ${end.duplicated} duplicated, ` +
        `${end.blackholed} blackholed`,
    );

  // 3. `seq` is dense and monotonic — the UI sorts on it.
  const seqOk = events.every((e, i) => e.seq === i);
  seqOk ? pass("seq is dense from 0") : fail("seq is not dense from 0");

  // 4. Virtual time never goes backwards.
  const timeOk = events.every((e, i) => i === 0 || e.t_us >= events[i - 1].t_us);
  timeOk ? pass("t_us is monotonic") : fail("t_us went backwards");

  // 5. The host call that would freeze a Worker.
  if (result.pollOneoffCalls !== 0)
    fail(
      `poll_oneoff was called ${result.pollOneoffCalls}× — the runtime ` +
        `parked on a real timer, and this shim spins while waiting`,
    );
  else pass("poll_oneoff: 0 calls");

  // 6. Virtual time is not wall time, and the ratio is the whole pitch.
  const virtualMs = Math.round(end?.t_us / 1000) || 0;
  pass(`${virtualMs} ms of protocol time in ${result.wallMs} ms of wall time`);

  // 7. Every event carries what the page reads off it.
  const shapeGaps = new Set();
  for (const e of events) {
    for (const f of REQUIRED[e.kind] ?? []) {
      if (e[f] === undefined) shapeGaps.add(`${e.kind}.${f}`);
    }
    if (!(e.kind in REQUIRED) && e.kind !== "error" && e.kind !== "stderr") {
      shapeGaps.add(`unknown kind "${e.kind}" — app.js will not render it`);
    }
  }
  if (shapeGaps.size)
    fail(`fields the page needs are missing: ${[...shapeGaps].join(", ")}`);
  else
    pass(
      `every event carries the fields app.js reads ` +
        `(${new Set(events.map((e) => e.kind)).size} kinds seen)`,
    );

  // 8. Scenario-specific claims.
  for (const [what, ok] of Object.entries(expect?.(events) ?? {})) {
    ok ? pass(what) : fail(what);
  }
}

console.log(
  failures === 0
    ? "\nALL CHECKS PASSED"
    : `\n${failures} CHECK(S) FAILED`,
);
exit(failures === 0 ? 0 : 1);
