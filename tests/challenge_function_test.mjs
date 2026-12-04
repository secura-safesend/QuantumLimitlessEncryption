// Tests the challenge function's logic with an in-memory store.
// Run: node --test tests/challenge_function_test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { handle } from "../netlify/lib/challenge-core.mjs";

const sha = (s) => createHash("sha256").update(s).digest("hex");
const FLAGS = { one: "QLE{aaaaaaaaaaaaaaaaaaaaaaaa}", two: "QLE{bbbbbbbbbbbbbbbbbbbbbbbb}",
  message: "QLE{cccccccccccccccccccccccc}", image: "QLE{dddddddddddddddddddddddd}" };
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

const call = async (store, method, body, { when = "2027-01-01T00:00:00.000Z", manifest = { levels: levels() }, ...rest } = {}) => {
  const request = new Request("https://example.invalid/api/challenge", { method, body });
  const load = typeof manifest === "function" ? manifest : async () => manifest;
  const response = await handle(request, store, load, { now: () => new Date(when), ...rest });
  return { code: response.status, ...(await response.json()) };
};
const post = (store, flag, options) => call(store, "POST", JSON.stringify({ flag }), options);

test("nothing solved at first", async () => {
  const r = await call(memoryStore(), "GET");
  assert.deepEqual([r.code, r.broken, r.broken_at, r.solved, r.closed], [200, false, null, {}, false]);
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
    const again = await post(store, flag, { when: "2028-01-01T00:00:00.000Z" });
    assert.equal(again.broken_at, "2027-03-04T05:06:07Z");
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
    assert.equal(store.data.size, 0);
  }
  // A closing date in the future does not close it yet; an earlier solve stays on record after closing.
  const store = memoryStore();
  const open = { closed: "2027-06-01T00:00:00Z", levels: levels() };
  assert.equal((await post(store, FLAGS.message, { manifest: open })).recorded, true);
  const later = await call(store, "GET", undefined, { manifest: open, when: "2027-07-01T00:00:00Z" });
  assert.deepEqual([later.broken, later.closed], [true, true]);
});

test("preview deploys cannot write the record", async () => {
  const store = memoryStore();
  const r = await post(store, FLAGS.image, { production: false });
  assert.deepEqual([r.correct, r.recorded, r.broken], [true, false, false]);
  assert.equal(store.data.size, 0);
});

test("records belong to the published flags: new challenge files start clean", async () => {
  const store = memoryStore();
  assert.equal((await post(store, FLAGS.message)).broken, true);
  const replaced = { levels: levels({ ...FLAGS, message: "QLE{eeeeeeeeeeeeeeeeeeeeeeee}" }) };
  assert.equal((await call(store, "GET", undefined, { manifest: replaced })).broken, false);
  assert.equal((await post(store, FLAGS.message, { manifest: replaced })).correct, false);
});

test("failures are reported as failures, never as 'not broken'", async () => {
  const failing = { get: async () => { throw new Error("down"); }, setJSON: async () => { throw new Error("down"); } };
  for (const [store, options] of [
    [failing, {}],
    [memoryStore(), { manifest: async () => { throw new Error("no manifest"); } }],
    [memoryStore(), { manifest: {} }],
    [memoryStore(), { manifest: { levels: [{ level: 1, flag_sha256: "x" }] } }],
  ]) {
    for (const r of [await call(store, "GET", undefined, options), await post(store, FLAGS.message, options)]) {
      assert.deepEqual([r.code, r.broken], [503, undefined]);
    }
  }
});
