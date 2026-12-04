// Netlify Function: public record of solved challenge levels. See ../lib/challenge-core.mjs.
import { getStore } from "@netlify/blobs";
import { handle, publishedHashes } from "../lib/challenge-core.mjs";

let manifest;

export default async (request, context) => {
  const store = getStore({ name: "qle-challenge", consistency: "strong" });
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
  // The store is shared by every deploy of the site. Only the production
  // deploy may write to it; previews and branch deploys can only read.
  const deployContext = context?.deploy?.context ?? globalThis.Netlify?.env?.get("CONTEXT");
  const production = deployContext === undefined || deployContext === "production";
  return handle(request, store, load, { production });
};

export const config = { path: "/api/challenge" };
