// Netlify Function: public record of solved challenge levels. See ../lib/challenge-core.mjs.
import { getStore } from "@netlify/blobs";
import { handle } from "../lib/challenge-core.mjs";

let manifest;

export default async (request) => {
  const store = getStore({ name: "qle-challenge", consistency: "strong" });
  // The published hashes are read from the deployed site itself, so the
  // function can never disagree with what visitors see.
  const load = async () =>
    (manifest ??= await (await fetch(new URL("/challenge/challenge.json", request.url))).json());
  return handle(request, store, load);
};

export const config = { path: "/api/challenge" };
