// Records, publicly and permanently, when a challenge level is solved.
//
// The site calls GET /api/challenge to learn what has been solved, and
// POST /api/challenge with {"flag": "QLE{...}"} when a visitor's flag matches a
// published hash. Only the first solve of each part is stored: the time, to the
// second, and nothing about the solver.
//
// Rules that keep the record honest:
// - A record is tied to the flag's published hash. If the challenge files are
//   replaced, old records no longer count.
// - Nothing is recorded once challenge.json says the challenge is closed (set
//   "closed": true before the level 3 key is published). A "closed" value that
//   cannot be understood counts as closed.
// - Only the site's current published production deploy records anything.
//   Previews, branch deploys and older deploys can read the record, not write it.
//   Every reply says whether this deploy is recording ("recording").
// - Any failure is reported as a failure. "Not broken" is only ever said when
//   the record was actually read.
import { createHash } from "node:crypto";

const HEADERS = { "content-type": "application/json", "cache-control": "no-store" };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: HEADERS });

// Part name -> where its flag hash is in challenge.json.
const PARTS = {
  "level1": [1, "flag_sha256"],
  "level2": [2, "flag_sha256"],
  "level3-message": [3, "message_flag_sha256"],
  "level3-image": [3, "image_flag_sha256"],
};
const HASH = /^[0-9a-f]{64}$/;

/** part name -> published flag hash. Throws if challenge.json is not as expected. */
export function publishedHashes(manifest) {
  const hashes = {};
  for (const [part, [number, field]] of Object.entries(PARTS)) {
    const level = Array.isArray(manifest?.levels) ? manifest.levels.find((l) => l.level === number) : null;
    if (!level || !HASH.test(level[field])) throw new Error("challenge.json is missing a flag hash");
    hashes[part] = level[field];
  }
  return hashes;
}

const DATE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?Z)?$/;

/**
 * Open only while "closed" is absent, false, or a date (YYYY-MM-DD or
 * YYYY-MM-DDTHH:MM:SSZ, in UTC) that is still in the future. Anything else,
 * such as a misspelt value, counts as closed: a mistake must not leave
 * recording switched on.
 */
function isClosed(manifest, now) {
  const closed = manifest.closed;
  if (closed === undefined || closed === null || closed === false) return false;
  if (typeof closed === "string" && DATE.test(closed)) {
    const at = new Date(closed);
    if (!Number.isNaN(at.getTime())) return at <= now;
  }
  return true;
}
const blobKey = (part, hash) => `${part}-${hash.slice(0, 32)}`;

async function status(store, manifest, now, live) {
  const hashes = publishedHashes(manifest);
  const solved = {};
  for (const [part, hash] of Object.entries(hashes)) {
    const record = await store.get(blobKey(part, hash), { type: "json" });
    if (record && typeof record.solved_at === "string") solved[part] = { solved_at: record.solved_at };
  }
  // Level 3 is QLE as specified. If either part is solved, QLE lost.
  const broken = [solved["level3-message"], solved["level3-image"]]
    .filter(Boolean)
    .map((r) => r.solved_at)
    .sort()[0];
  const closed = isClosed(manifest, now);
  return { broken: Boolean(broken), broken_at: broken || null, solved, closed, recording: live && !closed };
}

/**
 * openStore: returns the store: get(key, {type}) and setJSON(key, value, {onlyIfNew}).
 * loadManifest: returns challenge.json.
 * live: true only on the site's current published production deploy. Without
 * it nothing is ever written.
 */
export async function handle(request, openStore, loadManifest, { now = () => new Date(), live = false } = {}) {
  try {
    if (request.method !== "GET" && request.method !== "POST") return reply(405, { error: "method not allowed" });
    let flag = null;
    if (request.method === "POST") {
      const text = await request.text();
      if (text.length > 200) return reply(400, { error: "bad request" });
      try {
        flag = JSON.parse(text).flag;
      } catch {
        return reply(400, { error: "bad request" });
      }
      if (typeof flag !== "string" || !/^QLE\{[0-9a-f]{1,64}\}$/.test(flag)) {
        return reply(400, { error: "bad request" });
      }
    }
    const manifest = await loadManifest();
    const hashes = publishedHashes(manifest);
    const store = openStore();
    if (flag === null) return reply(200, await status(store, manifest, now(), live));

    const digest = createHash("sha256").update(flag).digest("hex");
    const part = Object.keys(hashes).find((name) => hashes[name] === digest);
    if (!part) return reply(200, { correct: false, recorded: false, ...(await status(store, manifest, now(), live)) });
    // "recorded" is true only when this request put the solve on record.
    const key = blobKey(part, digest);
    const already = await store.get(key, { type: "json" });
    const write = !already && live && !isClosed(manifest, now());
    if (write) {
      // onlyIfNew: the first solve stands; later ones never overwrite it.
      const solved_at = now().toISOString().slice(0, 19) + "Z";
      await store.setJSON(key, { solved_at }, { onlyIfNew: true });
    }
    const state = await status(store, manifest, now(), live);
    return reply(200, { correct: true, part, recorded: write && Boolean(state.solved[part]), ...state });
  } catch {
    // Never let an error look like "nothing has been solved".
    return reply(503, { error: "challenge record unavailable" });
  }
}
