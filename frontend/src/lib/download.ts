// Compare the received bytes with the server digest before creating any download URL.
export async function verifiedDownload(response: Response) {
  const expected = response.headers.get("X-File-SHA256");
  if (!expected || !/^[a-f0-9]{64}$/i.test(expected) || !globalThis.crypto?.subtle) {
    throw new Error("Cannot verify this download. Use HTTPS and check the server configuration.");
  }
  const bytes = await response.arrayBuffer();
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const sha = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
  if (sha !== expected.toLowerCase()) {
    throw new Error("Download blocked. The received file failed its integrity check.");
  }
  return { blob: new Blob([bytes], { type: "application/octet-stream" }), sha };
}
