import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { LockKeyhole } from "lucide-react";
import { restoredName, openHint } from "../lib/restoredName";
import { decryptFileInBrowser } from "../crypto/e2ee";

export function DecryptPage() {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  async function decrypt(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const file = data.get("encrypted");
    if (!(file instanceof File) || !file.name.toLowerCase().endsWith(".enc")) {
      setResult("Choose the downloaded .enc file.");
      return;
    }
    setBusy(true);
    setResult("");
    try {
      const bytes = await decryptFileInBrowser(
        await file.arrayBuffer(), String(data.get("key")).trim(), String(data.get("iv")).trim()
      );
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
      link.download = restoredName(file.name);
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 30000);
      form.reset();
      setResult(`Decryption succeeded. Look for “${link.download}” in Downloads. ${openHint(link.download)} The original encrypted copy stays unchanged.`);
    } catch {
      setResult("Could not decrypt. Check the key, IV and encrypted file. No decrypted file was saved.");
    } finally {
      setBusy(false);
    }
  }
  const field = "block w-full mt-1 rounded-xl border border-slate-300 dark:border-slate-700 p-3 bg-transparent";
  return (
    <main className="mx-auto max-w-lg px-5 py-16 text-sm">
      <LockKeyhole className="mb-4 text-emerald-500" />
      <h1 className="text-2xl font-bold">Decrypt a VaultShare file</h1>
      <p className="mt-2 leading-6">Choose a browser-encrypted download. Your browser uses the sender’s key and initialization vector (IV) locally.</p>
      <p className="my-5 rounded-xl bg-amber-500/10 p-3">These files bypass server antivirus scanning. Only open files from a trusted sender.</p>
      <form onSubmit={decrypt} className="grid gap-4" autoComplete="off">
        <label>Encrypted file<input className={field} type="file" name="encrypted" accept=".enc" required /></label>
        <label>Decryption key<input className={field} type="password" name="key" required autoComplete="off" /></label>
        <label>Initialization vector (IV)<input className={field} name="iv" required spellCheck={false} /></label>
        <button disabled={busy} className="rounded-xl bg-emerald-700 py-3 font-semibold text-white">
          {busy ? "Decrypting..." : "Decrypt and save"}
        </button>
      </form>
      <p role="status" className="my-4 break-words leading-6">{result}</p>
      <Link to="/" className="underline">Return to VaultShare</Link>
    </main>
  );
}
