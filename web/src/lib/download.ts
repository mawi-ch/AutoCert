/** Triggers a browser file download from an in-memory Blob and releases the object URL. */
export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** Downloads plain text / CSV / PEM content as a browser file. */
export function triggerTextDownload(
  filename: string,
  content: string,
  mime = "text/plain;charset=utf-8",
): void {
  triggerBlobDownload(new Blob([content], { type: mime }), filename);
}

/** Decodes a Base64 payload and downloads it as a file. */
export function triggerBase64Download(filename: string, mime: string, b64: string): void {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  triggerBlobDownload(new Blob([bytes], { type: mime }), filename);
}
