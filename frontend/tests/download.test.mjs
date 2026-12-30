import test from "node:test";
import assert from "node:assert/strict";
import { verifiedDownload } from "../src/lib/download.ts";

const digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const response = (body, hash) => new Response(body, { headers: { "X-File-SHA256": hash } });

test("verified downloads preserve bytes", async () => {
  const { blob, sha } = await verifiedDownload(response("abc", digest));
  assert.equal(sha, digest);
  assert.equal(await blob.text(), "abc");
});

test("missing, malformed and mismatched digests block downloads", async () => {
  await assert.rejects(verifiedDownload(new Response("abc")), /Cannot verify/);
  await assert.rejects(verifiedDownload(response("abc", "123")), /Cannot verify/);
  await assert.rejects(verifiedDownload(response("ab", digest)), /blocked/);
});
