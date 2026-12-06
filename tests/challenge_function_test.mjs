// Tests the challenge function's logic with an in-memory store.
// Run: node --test tests/challenge_function_test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { handle } from "../netlify/lib/challenge-core.mjs";

const sha = (s) => createHash("sha256").update(s).digest("hex");
// The same shape as the real flags: QLE{ and 64 hexadecimal digits }.
const flagOf = (digit) => `QLE{${digit.repeat(64)}}`;
const FLAGS = { one: flagOf("a"), two: flagOf("b"), message: flagOf("c"), image: flagOf("d") };
const levels = (flags = FLAGS) => [
  { level: 1, flag_sha256: sha(flags.one) },
  { level: 2, flag_sha256: sha(flags.two) },
  { level: 3, message_flag_sha256: sha(flags.message), image_flag_sha256: sha(flags.image) },
];

function memoryStore() {
  const data = new Map();
  return {
    data,
    get: async (key) => (data.has(key) ? JSON.parse(data.get(key)) : null),
    setJSON: async (key, value, { onlyIfNew } = {}) => {
      if (onlyIfNew && data.has(key)) return { modified: false };
      data.set(key, JSON.stringify(value));
      return { modified: true };
    },
  };
}

// The solves on record, leaving out the closure marker.
const solves = (store) => [...store.data.keys()].filter((key) => !key.startsWith("closed-"));

// Unless a test says otherwise, the caller is the site's published production deploy.
const call = async (store, method, body, { when = "2027-01-01T00:00:00.000Z", manifest = { levels: levels() }, live = true } = {}) => {
  const request = new Request("https://example.invalid/api/challenge", { method, body });
  const load = typeof manifest === "function" ? manifest : async () => manifest;
  const open = typeof store === "function" ? store : () => store;
  const response = await handle(request, open, load, { now: () => new Date(when), live });
  return { code: response.status, ...(await response.json()) };
};
const post = (store, flag, options) => call(store, "POST", JSON.stringify({ flag }), options);

test("nothing solved at first", async () => {
  const r = await call(memoryStore(), "GET");
  assert.deepEqual([r.code, r.broken, r.broken_at, r.solved, r.closed, r.recording], [200, false, null, {}, false, true]);
});

test("wrong and malformed flags record nothing", async () => {
  const store = memoryStore();
  const wrong = await post(store, "QLE{0000}");
  assert.deepEqual([wrong.correct, wrong.recorded], [false, false]);
  for (const body of ["", "not json", "{}", '{"flag":5}', '{"flag":"hello"}', '{"flag":"QLE{XYZ}"}',
    JSON.stringify({ flag: "QLE{" + "a".repeat(300) + "}" })]) {
    assert.equal((await call(store, "POST", body)).code, 400);
  }
  assert.equal((await call(store, "PUT", "x")).code, 405);
  assert.equal(store.data.size, 0);
});

test("levels 1 and 2 are recorded but do not mean QLE is broken", async () => {
  const store = memoryStore();
  const r = await post(store, FLAGS.one);
  assert.deepEqual([r.correct, r.part, r.recorded, r.broken], [true, "level1", true, false]);
  assert.equal((await post(store, FLAGS.two)).broken, false);
  assert.deepEqual(Object.keys((await call(store, "GET")).solved), ["level1", "level2"]);
});

test("a level 3 flag marks QLE as broken, for good, with the first time", async () => {
  for (const flag of [FLAGS.message, FLAGS.image]) {
    const store = memoryStore();
    const first = await post(store, flag, { when: "2027-03-04T05:06:07.891Z" });
    assert.deepEqual([first.correct, first.recorded, first.broken, first.broken_at], [true, true, true, "2027-03-04T05:06:07Z"]);
    // A later solver is told it is correct, but did not make the record.
    const again = await post(store, flag, { when: "2028-01-01T00:00:00.000Z" });
    assert.deepEqual([again.correct, again.recorded, again.broken_at], [true, false, "2027-03-04T05:06:07Z"]);
    assert.equal((await post(store, "QLE{0000}")).broken, true);
    assert.equal((await call(store, "GET")).broken_at, "2027-03-04T05:06:07Z");
  }
});

test("with both level 3 parts solved the earlier time is shown", async () => {
  const store = memoryStore();
  await post(store, FLAGS.image, { when: "2027-06-01T00:00:00.000Z" });
  await post(store, FLAGS.message, { when: "2027-05-01T00:00:00.000Z" });
  assert.equal((await call(store, "GET")).broken_at, "2027-05-01T00:00:00Z");
});

test("once the challenge is closed, a correct flag is confirmed but not recorded", async () => {
  for (const closed of [true, "2026-12-31T00:00:00Z"]) {
    const store = memoryStore();
    const r = await post(store, FLAGS.message, { manifest: { closed, levels: levels() } });
    assert.deepEqual([r.correct, r.recorded, r.broken, r.closed], [true, false, false, true]);
    assert.deepEqual(solves(store), []);
  }
  // A closing date in the future does not close it yet; an earlier solve stays on record after closing.
  for (const closed of ["2027-06-01T00:00:00Z", "2027-06-01T00:00Z", "2027-06-01", false, null]) {
    const store = memoryStore();
    const open = { closed, levels: levels() };
    assert.equal((await call(store, "GET", undefined, { manifest: open })).recording, true);
    assert.equal((await post(store, FLAGS.message, { manifest: open })).recorded, true);
    const later = await call(store, "GET", undefined, { manifest: { closed: "2027-06-01", levels: levels() }, when: "2027-07-01T00:00:00Z" });
    assert.deepEqual([later.broken, later.closed, later.recording], [true, true, false]);
    // Once closed, checking the flag again claims nothing new.
    const after = await post(store, FLAGS.message, { manifest: { closed: true, levels: levels() } });
    assert.deepEqual([after.correct, after.recorded, after.broken], [true, false, true]);
  }
});

test("a closing value that cannot be understood counts as closed", async () => {
  for (const closed of ["true", "yes", 1, 0, "", "2026-13-45", "31/12/2026", "12/31/2026", "tomorrow", {}, [],
    // Dates that do not exist, which JavaScript would move to another day.
    "2027-02-30", "2027-02-29", "2027-12-31T24:00Z", "2027-12-31T23:60Z"]) {
    const store = memoryStore();
    const r = await post(store, FLAGS.message, { manifest: { closed, levels: levels() } });
    assert.deepEqual([r.correct, r.recorded, r.broken, r.closed, r.recording], [true, false, false, true, false], JSON.stringify(closed));
    assert.deepEqual(solves(store), []);
  }
});

test("a closure is kept in the store: a deploy made before it records nothing", async () => {
  const store = memoryStore();
  const closed = { closed: true, levels: levels() };
  // A preview cannot close it, the live deploy can.
  await call(store, "GET", undefined, { manifest: closed, live: false });
  assert.equal(store.data.size, 0);
  assert.equal((await call(store, "GET", undefined, { manifest: closed })).closed, true);
  assert.equal(store.data.size, 1);
  // Production rolled back to a deploy whose challenge.json is still open.
  const rolledBack = await post(store, FLAGS.message);
  assert.deepEqual([rolledBack.correct, rolledBack.recorded, rolledBack.broken, rolledBack.closed, rolledBack.recording],
    [true, false, false, true, false]);
  assert.equal(store.data.size, 1);
  // New challenge files start open again.
  const replaced = { levels: levels({ ...FLAGS, message: flagOf("e") }) };
  assert.equal((await call(store, "GET", undefined, { manifest: replaced })).recording, true);
});

test("of two solves that race, only the one that wrote the record is told so", async () => {
  const store = memoryStore();
  // Both requests read the record before either has written it.
  const racing = { ...store, get: async () => null };
  assert.equal((await post(racing, FLAGS.message)).recorded, true);
  const second = await post(racing, FLAGS.message);
  assert.deepEqual([second.correct, second.recorded], [true, false]);
  assert.equal(store.data.size, 1);
});

test("a body that says it is too long is refused unread", async () => {
  const request = new Request("https://example.invalid/api/challenge", {
    method: "POST", body: JSON.stringify({ flag: FLAGS.one }), headers: { "content-length": "100000" },
  });
  const store = memoryStore();
  const response = await handle(request, () => store, async () => ({ levels: levels() }), { live: true });
  assert.equal(response.status, 400);
  assert.equal(store.data.size, 0);
});

test("only the live deploy writes: previews and older deploys can only read", async () => {
  const store = memoryStore();
  const r = await post(store, FLAGS.image, { live: false });
  assert.deepEqual([r.correct, r.recorded, r.broken, r.recording], [true, false, false, false]);
  assert.equal(store.data.size, 0);
  // Not saying it is live is the same as not being live.
  const request = new Request("https://example.invalid/api/challenge", { method: "POST", body: JSON.stringify({ flag: FLAGS.image }) });
  const quiet = await (await handle(request, () => store, async () => ({ levels: levels() }))).json();
  assert.deepEqual([quiet.correct, quiet.recorded, quiet.recording], [true, false, false]);
  assert.equal(store.data.size, 0);
  // They still show what the live deploy recorded.
  await post(store, FLAGS.image);
  assert.equal((await call(store, "GET", undefined, { live: false })).broken, true);
});

test("records belong to the published flags: new challenge files start clean", async () => {
  const store = memoryStore();
  assert.equal((await post(store, FLAGS.message)).broken, true);
  const replaced = { levels: levels({ ...FLAGS, message: flagOf("e") }) };
  assert.equal((await call(store, "GET", undefined, { manifest: replaced })).broken, false);
  assert.equal((await post(store, FLAGS.message, { manifest: replaced })).correct, false);
});

test("failures are reported as failures, never as 'not broken'", async () => {
  const failing = { get: async () => { throw new Error("down"); }, setJSON: async () => { throw new Error("down"); } };
  for (const [store, options] of [
    [failing, {}],
    [() => { throw new Error("no store"); }, {}],
    [memoryStore(), { manifest: async () => { throw new Error("no manifest"); } }],
    [memoryStore(), { manifest: {} }],
    [memoryStore(), { manifest: { levels: [{ level: 1, flag_sha256: "x" }] } }],
  ]) {
    for (const r of [await call(store, "GET", undefined, options), await post(store, FLAGS.message, options)]) {
      assert.deepEqual([r.code, r.broken], [503, undefined]);
    }
  }
});
