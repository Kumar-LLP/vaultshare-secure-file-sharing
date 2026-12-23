/**
 * Optional Browser End-to-End Encryption (E2EE) using the Web Crypto API (AES-256-GCM).
 *
 * Limits clearly communicated to the user in the UI:
 * - The server only receives ciphertext, so ClamAV CANNOT scan E2EE files for malware.
 * - The random decryption key stays in the URL `#fragment` (never sent to the server).
 * - Losing the key means permanent, unrecoverable data loss.
 */

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(b64: string): Uint8Array {
  const padded = b64.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export interface E2EEEncryptedPayload {
  ciphertext: ArrayBuffer;
  keyBase64Url: string;
  ivBase64Url: string;
  metadata: { alg: string; iv: string; origMime: string };
}

export async function encryptFileInBrowser(file: File): Promise<E2EEEncryptedPayload> {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = await file.arrayBuffer();
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));

  const ivB64 = toBase64Url(iv);
  return {
    ciphertext,
    keyBase64Url: toBase64Url(rawKey),
    ivBase64Url: ivB64,
    metadata: { alg: "AES-256-GCM", iv: ivB64, origMime: file.type || "application/octet-stream" },
  };
}

export async function decryptFileInBrowser(
  ciphertext: ArrayBuffer,
  keyBase64Url: string,
  ivBase64Url: string
): Promise<ArrayBuffer> {
  const rawKey = fromBase64Url(keyBase64Url);
  const iv = fromBase64Url(ivBase64Url);
  const key = await crypto.subtle.importKey(
    "raw",
    rawKey as unknown as BufferSource,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as unknown as BufferSource },
    key,
    ciphertext
  );
}
