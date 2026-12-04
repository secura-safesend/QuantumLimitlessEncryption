// Records, publicly and permanently, when a challenge level is solved.
//
// The site calls GET /api/challenge to learn what has been solved, and
// POST /api/challenge with {"flag": "QLE{...}"} when a visitor's flag matches a
// published hash. Only the first solve of each part is stored: the time, and
// nothing about the solver.
import { createHash } from "node:crypto";

const HEADERS = { "content-type": "application/json", "cache-control": "no-store" };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: HEADERS });

// Blob key -> where its flag hash is in challenge.json.
const PARTS = {
  "level1": [1, "flag_sha256"],
  "level2": [2, "flag_sha256"],
  "level3-message": [3, "message_flag_sha256"],
  "level3-image": [3, "image_flag_sha256"],
};

export async function status(store) {
  const solved = {};
  for (const key of Object.keys(PARTS)) {
    const record = await store.get(key, { type: "json" });
    if (record) solved[key] = record;
  }
  // Level 3 is QLE as specified. If either part is solved, QLE lost.
  const broken = [solved["level3-message"], solved["level3-image"]]
    .filter(Boolean)
    .map((r) => r.solved_at)
    .sort()[0];
  return { broken: Boolean(broken), broken_at: broken || null, solved };
}

/** store: get(key, {type}) and setJSON(key, value, {onlyIfNew}). manifest: challenge.json. */
export async function handle(request, store, loadManifest, now = () => new Date()) {
  if (request.method === "GET") return reply(200, await status(store));
  if (request.method !== "POST") return reply(405, { error: "method not allowed" });
  const text = await request.text();
  if (text.length > 200) return reply(400, { error: "bad request" });
  let flag;
  try {
    flag = JSON.parse(text).flag;
  } catch {
    return reply(400, { error: "bad request" });
  }
  if (typeof flag !== "string" || !/^QLE\{[0-9a-f]{1,64}\}$/.test(flag)) {
    return reply(400, { error: "bad request" });
  }
  const digest = createHash("sha256").update(flag).digest("hex");
  const manifest = await loadManifest();
  for (const [key, [number, field]] of Object.entries(PARTS)) {
    const level = manifest.levels.find((l) => l.level === number);
    if (level && level[field] === digest) {
      // onlyIfNew: the first solve stands; later ones never overwrite it.
      await store.setJSON(key, { solved_at: now().toISOString() }, { onlyIfNew: true });
      return reply(200, { correct: true, part: key, ...(await status(store)) });
    }
  }
  return reply(200, { correct: false, ...(await status(store)) });
}
