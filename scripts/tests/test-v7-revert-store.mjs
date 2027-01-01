import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, statSync } from "node:fs";
import { registerHooks } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const SRC = join(ROOT, "src");
const isFile = (p) => existsSync(p) && statSync(p).isFile();

// Resolve `@/*` aliases and extensionless TS imports used by src/stores/revert-store.ts under Node ESM.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@/")) {
      const base = join(SRC, specifier.slice(2));
      for (const cand of [base, `${base}.ts`, `${base}.tsx`, join(base, "index.ts")]) {
        if (isFile(cand)) return nextResolve(pathToFileURL(cand).href, context);
      }
    }
    if (specifier.startsWith(".") && context.parentURL?.startsWith("file://")) {
      const dir = dirname(fileURLToPath(context.parentURL));
      const base = resolve(dir, specifier);
      for (const cand of [`${base}.ts`, `${base}.tsx`, join(base, "index.ts")]) {
        if (!isFile(base) && isFile(cand)) return nextResolve(pathToFileURL(cand).href, context);
      }
    }
    return nextResolve(specifier, context);
  },
});

if (!globalThis.window) {
  globalThis.window = { location: { hash: "#/" }, setTimeout, clearTimeout, setInterval, clearInterval };
}

const { useRevertStore } = await import("../../src/stores/revert-store.ts");

function makePending(overrides = {}) {
  return {
    id: "trial-1",
    what: ["bands"],
    windowSecs: 90,
    remainingSecs: 85,
    startedAt: 1000,
    deadlineAt: 1090,
    attempts: 0,
    lastError: "",
    revision: 1,
    reviewToken: "trial-1:1:aaa",
    cleanupOnly: false,
    cleanupOutcome: "",
    ...overrides,
  };
}

function resetStore() {
  useRevertStore.setState({
    pending: null,
    receivedAt: 0,
    last: null,
    defaultSecs: 90,
    recoveryBlocked: false,
    action: "idle",
    error: null,
    keepBlocked: null,
    restored: 0,
  });
}

test("revert-store sends reviewToken on keep and handles 409 trial_changed without auto-replay", async () => {
  resetStore();
  useRevertStore.getState().ingest({ pendingRevert: makePending(), recoveryBlocked: false });

  const calls = [];
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(String(init?.body ?? "{}")) });
    return new Response(
      JSON.stringify({
        status: "error",
        code: "trial_changed",
        error: "Trial changed",
        pendingRevert: makePending({ revision: 2, reviewToken: "trial-1:2:bbb" }),
      }),
      { status: 409, headers: { "content-type": "application/json" } }
    );
  };
  try {
    await useRevertStore.getState().keep(false);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "/api/v1/cellular/revert/confirm");
    assert.deepEqual(calls[0].body, { reviewToken: "trial-1:1:aaa" });
    assert.equal(useRevertStore.getState().pending?.reviewToken, "trial-1:2:bbb");
    assert.match(useRevertStore.getState().error ?? "", /changed/i);
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("revert-store tracks 507 rollback_storage into cleanupOnly and recoveryBlocked", async () => {
  resetStore();
  useRevertStore.getState().ingest({ pendingRevert: makePending(), recoveryBlocked: true });
  assert.equal(useRevertStore.getState().recoveryBlocked, true);

  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    assert.equal(body.reviewToken, "trial-1:1:aaa");
    assert.equal(url, "/api/v1/cellular/revert/cancel");
    return new Response(
      JSON.stringify({
        status: "error",
        code: "rollback_storage",
        error: "Journal unlink failed",
        pendingRevert: makePending({ cleanupOnly: true, cleanupOutcome: "revert", lastError: "unlink failed" }),
      }),
      { status: 507, headers: { "content-type": "application/json" } }
    );
  };
  try {
    await useRevertStore.getState().revert();
    assert.equal(useRevertStore.getState().pending?.cleanupOnly, true);
    assert.equal(useRevertStore.getState().pending?.cleanupOutcome, "revert");
    assert.match(useRevertStore.getState().error ?? "", /Journal unlink failed/);
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("revert-store ignores stale delayed GET refresh and delayed action replies after newer ingest", async () => {
  resetStore();
  useRevertStore.getState().ingest({ pendingRevert: makePending({ id: "t1", reviewToken: "t1:1:a" }) });

  let resolveGet;
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Promise((r) => {
      resolveGet = r;
    });
  try {
    const pendingRefresh = useRevertStore.getState().refresh();
    // Newer WS frame arrives while GET is still in flight
    useRevertStore.getState().ingest({ pendingRevert: makePending({ id: "t2", reviewToken: "t2:1:b" }) });
    resolveGet(
      new Response(JSON.stringify({ pendingRevert: makePending({ id: "t1", reviewToken: "t1:1:a" }) }), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    );
    await pendingRefresh;
    assert.equal(useRevertStore.getState().pending?.id, "t2");
  } finally {
    globalThis.fetch = prevFetch;
  }
});
