// Netlify Function: public record of solved challenge levels. See ../lib/challenge-core.mjs.
import { getStore } from "@netlify/blobs";
import { handle, publishedHashes } from "../lib/challenge-core.mjs";

let manifest;

export default async (request, context) => {
  // The published hashes are read from the deployed site itself, so the
  // function can never disagree with what visitors see. A copy is kept only
  // once it has been checked.
  const load = async () => {
    if (!manifest) {
      const response = await fetch(new URL("/challenge/challenge.json", request.url));
      if (!response.ok) throw new Error("challenge.json not available");
      const loaded = await response.json();
      publishedHashes(loaded);
      manifest = loaded;
    }
    return manifest;
  };
  // The store is shared by every deploy of the site, and Netlify keeps older
  // deploys reachable at their own addresses. Only the deploy that is the
  // site's current published production deploy may write to it, and only when
  // Netlify says so in as many words; every other deploy can only read.
  const live = context?.deploy?.context === "production" && context?.deploy?.published === true;
  const openStore = () => getStore({ name: "qle-challenge", consistency: "strong" });
  return handle(request, openStore, load, { live });
};

export const config = {
  path: "/api/challenge",
  // Per visitor and site: the page needs a few requests a minute. Netlify
  // answers 429 beyond this, before the function runs.
  rateLimit: { windowLimit: 30, windowSize: 60, aggregateBy: ["ip", "domain"] },
};
