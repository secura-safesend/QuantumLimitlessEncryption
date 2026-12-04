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
//   "closed": true before the level 3 key is published), or from a deploy that
//   is not the production site.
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

const isClosed = (manifest, now) =>
  manifest.closed === true || (typeof manifest.closed === "string" && new Date(manifest.closed) <= now);
const blobKey = (part, hash) => `${part}-${hash.slice(0, 32)}`;

async function status(store, manifest, now) {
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
  return { broken: Boolean(broken), broken_at: broken || null, solved, closed: isClosed(manifest, now) };
}

/**
 * store: get(key, {type}) and setJSON(key, value, {onlyIfNew}).
 * loadManifest: returns challenge.json. production: false on a preview deploy.
 */
export async function handle(request, store, loadManifest, { now = () => new Date(), production = true } = {}) {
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
    if (flag === null) return reply(200, await status(store, manifest, now()));

    const digest = createHash("sha256").update(flag).digest("hex");
    const part = Object.keys(hashes).find((name) => hashes[name] === digest);
    if (!part) return reply(200, { correct: false, recorded: false, ...(await status(store, manifest, now())) });
    const open = production && !isClosed(manifest, now());
    if (open) {
      // onlyIfNew: the first solve stands; later ones never overwrite it.
      const solved_at = now().toISOString().slice(0, 19) + "Z";
      await store.setJSON(blobKey(part, digest), { solved_at }, { onlyIfNew: true });
    }
    const state = await status(store, manifest, now());
    return reply(200, { correct: true, part, recorded: Boolean(state.solved[part]), ...state });
  } catch {
    // Never let an error look like "nothing has been solved".
    return reply(503, { error: "challenge record unavailable" });
  }
}
