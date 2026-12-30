import test from "node:test";
import assert from "node:assert/strict";
import { restoredName, openHint } from "../src/lib/restoredName.ts";
import {encryptFileInBrowser, decryptFileInBrowser} from "../src/crypto/e2ee.ts";

test("duplicate download counters preserve the original document extension", () => {
  assert.equal(restoredName("notes.pdf (1).enc"), "notes (1).pdf");
  assert.equal(restoredName("a.b.docx (12).ENC"), "a.b (12).docx");
  assert.equal(restoredName("notes (1).txt.enc"), "notes (1).txt");
  assert.equal(restoredName("a.exe (1).enc"), "a.exe (1)");
  assert.match(openHint(restoredName("notes.txt.enc.enc")), /twice/);
});

test("encrypted multilingual text and binary data round trip byte for byte", async () => {
  for (const input of ["Hello नमस्ते 🌍", new Uint8Array([0, 255, 128, 33])]) {
    const file = new File([input], "example.bin");
    const enc = await encryptFileInBrowser(file);
    const output = await decryptFileInBrowser(enc.ciphertext, enc.keyBase64Url, enc.ivBase64Url);
    assert.deepEqual(new Uint8Array(output), new Uint8Array(await file.arrayBuffer()));
  }
});
