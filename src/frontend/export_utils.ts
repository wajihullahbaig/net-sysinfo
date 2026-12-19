function triggerDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (str.includes(",") || str.includes('"') || str.includes("\n")) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportJsonFile(prefix: string, payload: unknown): void {
  const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  triggerDownload(`${prefix}-${ts}.json`, JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
}

export function exportCsvFile(
  prefix: string,
  headers: readonly string[],
  rows: readonly (readonly (string | number)[])[]
): void {
  const lines = [
    headers.map(escapeCsvCell).join(","),
    ...rows.map((r) => r.map(escapeCsvCell).join(","))
  ];
  const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  triggerDownload(`${prefix}-${ts}.csv`, lines.join("\r\n"), "text/csv;charset=utf-8");
}
