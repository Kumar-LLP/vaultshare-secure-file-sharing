// Browsers add a duplicate counter immediately before the last extension.
export function restoredName(name: string): string {
  const stem = name.replace(/\.enc$/i, "");
  const numbered = stem.match(/^(.+)\.([a-z0-9]{1,12}) (\(\d+\))$/i);
  if (numbered && /^(pdf|docx?|xlsx?|pptx?|txt|csv|md|json|png|jpe?g|gif|webp|zip|mp3|mp4|enc)$/i.test(numbered[2])) {
    return numbered[1] + " " + numbered[3] + "." + numbered[2];
  }
  return stem || "decrypted";
}

export function openHint(name: string): string {
  if (/\.enc$/i.test(name)) return "This copy still has an .enc extension. If it was encrypted twice, use the first upload’s key and IV on this copy.";
  if (/\.pdf$/i.test(name)) return "Open the PDF in Edge or a PDF reader.";
  if (/\.docx?$/i.test(name)) return "Open this document in Word or LibreOffice Writer.";
  if (/\.xlsx?$/i.test(name)) return "Open this spreadsheet in Excel or LibreOffice Calc.";
  if (/\.pptx?$/i.test(name)) return "Open this presentation in PowerPoint or LibreOffice Impress.";
  if (/\.(png|jpe?g|webp|gif)$/i.test(name)) return "Open this image in Photos.";
  if (/\.(txt|md|json|csv)$/i.test(name)) return "Open the new copy in a text editor using the original text encoding.";
  return "Open the new copy using the app for the original file type.";
}
