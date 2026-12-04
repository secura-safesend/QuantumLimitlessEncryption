// Tests the challenge function's logic with an in-memory store.
// Run: node --test tests/challenge_function_test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { handle } from "../netlify/lib/challenge-core.mjs";

const sha = (s) => createHash("sha256").update(s).digest("hex");
const FLAGS = { one: "QLE{aaaaaaaaaaaaaaaaaaaaaaaa}", two: "QLE{bbbbbbbbbbbbbbbbbbbbbbbb}",
  message: "QLE{cccccccccccccccccccccccc}", image: "QLE{dddddddddddddddddddddddd}" };
const manifest = async () => ({ levels: [
  { level: 1, flag_sha256: sha(FLAGS.one) },
  { level: 2, flag_sha256: sha(FLAGS.two) },
  { level: 3, message_flag_sha256: sha(FLAGS.message), image_flag_sha256: sha(FLAGS.image) },
] });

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

const call = async (store, method, body, when = "2027-01-01T00:00:00.000Z") => {
  const request = new Request("https://example.invalid/api/challenge", { method, body });
  const response = await handle(request, store, manifest, () => new Date(when));
  return { code: response.status, ...(await response.json()) };
};
const post = (store, flag, when) => call(store, "POST", JSON.stringify({ flag }), when);

test("nothing solved at first", async () => {
  const r = await call(memoryStore(), "GET");
  assert.deepEqual([r.code, r.broken, r.broken_at, r.solved], [200, false, null, {}]);
});

test("wrong and malformed flags record nothing", async () => {
  const store = memoryStore();
  assert.equal((await post(store, "QLE{0000}")).correct, false);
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
  assert.deepEqual([r.correct, r.part, r.broken], [true, "level1", false]);
  assert.equal((await post(store, FLAGS.two)).broken, false);
  assert.deepEqual(Object.keys((await call(store, "GET")).solved), ["level1", "level2"]);
});

test("a level 3 flag marks QLE as broken, for good, with the first time", async () => {
  for (const flag of [FLAGS.message, FLAGS.image]) {
    const store = memoryStore();
    const first = await post(store, flag, "2027-03-04T05:06:07.000Z");
    assert.deepEqual([first.correct, first.broken, first.broken_at], [true, true, "2027-03-04T05:06:07.000Z"]);
    const again = await post(store, flag, "2028-01-01T00:00:00.000Z");
    assert.equal(again.broken_at, "2027-03-04T05:06:07.000Z");
    assert.equal((await post(store, "QLE{0000}")).broken, true);
    assert.equal((await call(store, "GET")).broken_at, "2027-03-04T05:06:07.000Z");
  }
});

test("with both level 3 parts solved the earlier time is shown", async () => {
  const store = memoryStore();
  await post(store, FLAGS.image, "2027-06-01T00:00:00.000Z");
  await post(store, FLAGS.message, "2027-05-01T00:00:00.000Z");
  assert.equal((await call(store, "GET")).broken_at, "2027-05-01T00:00:00.000Z");
});
