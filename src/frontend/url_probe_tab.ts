import type { UrlProbeResult } from "./contracts.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

type ProbeSortCol = "url" | "status" | "dns" | "connect" | "tls" | "ttfb" | "total";

export class UrlProbeTabView {
  private probeBusy = false;
  private latestProbe: UrlProbeResult | null = null;
  private readonly probeHistory: UrlProbeResult[] = [];
  private probeSearch = "";
  private probeFilter: "ALL" | "OK" | "ERR" = "ALL";
  private probeSortCol: ProbeSortCol = "total";
  private probeSortAsc = false;

  public constructor() {
    this.bindEvents();
  }

  public render(): void {
    const card = document.getElementById("probe-latest-card");
    const tbody = document.getElementById("probe-history-tbody");
    if (card) {
      const p = this.latestProbe;
      if (!p) {
        card.innerHTML = `<div class="panel-hint">Enter any URL above to measure DNS, TCP handshake, TLS negotiation, and HTTP TTFB.</div>`;
      } else if (!p.ok) {
        card.innerHTML = `<div class="probe-fail">✕ <b>${escapeHtml(p.url)}</b> — ${escapeHtml(p.error)}</div>`;
      } else {
        const tot = Math.max(1, p.dnsMs + p.connectMs + p.tlsMs + p.ttfbMs);
        const pct = (v: number): string => ((v / tot) * 100).toFixed(1);
        const srv = p.serverHeader ? ` · Server: ${escapeHtml(p.serverHeader)}` : "";
        card.innerHTML =
          `<div class="probe-summary-top">` +
          `<span class="badge badge-raw">HTTP ${p.statusCode} ${escapeHtml(p.statusText)}</span>` +
          `<b>${escapeHtml(p.url)}</b>` +
          `<span class="meta-chip">IP ${escapeHtml(p.resolvedIp)}${srv}</span>` +
          `<span class="meta-chip">Total <b>${p.totalMs.toFixed(1)} ms</b></span>` +
          `</div>` +
          `<div class="probe-waterfall">` +
          `<div style="width:${pct(p.dnsMs)}%;background:#c29b61" title="DNS ${p.dnsMs.toFixed(1)} ms"></div>` +
          `<div style="width:${pct(p.connectMs)}%;background:#6a9f7b" title="TCP ${p.connectMs.toFixed(1)} ms"></div>` +
          `<div style="width:${pct(p.tlsMs)}%;background:#7f8ab8" title="TLS ${p.tlsMs.toFixed(1)} ms"></div>` +
          `<div style="width:${pct(p.ttfbMs)}%;background:#6494bf" title="TTFB ${p.ttfbMs.toFixed(1)} ms"></div>` +
          `</div>` +
          `<div class="probe-phases">` +
          `<span><i style="background:#c29b61"></i>DNS <b>${p.dnsMs.toFixed(1)} ms</b></span>` +
          `<span><i style="background:#6a9f7b"></i>TCP Connect <b>${p.connectMs.toFixed(1)} ms</b></span>` +
          `<span><i style="background:#7f8ab8"></i>TLS Handshake <b>${p.tlsMs.toFixed(1)} ms</b></span>` +
          `<span><i style="background:#6494bf"></i>HTTP TTFB <b>${p.ttfbMs.toFixed(1)} ms</b></span>` +
          `</div>`;
      }
    }

    if (!tbody) return;

    document.querySelectorAll<HTMLElement>("[data-probe-sort]").forEach((th) => {
      const col = th.dataset["probeSort"];
      const base = th.dataset["label"] ?? th.textContent ?? "";
      th.dataset["label"] = base;
      if (col === this.probeSortCol) {
        th.classList.add("sorted");
        th.textContent = `${base} ${this.probeSortAsc ? "▲" : "▼"}`;
      } else {
        th.classList.remove("sorted");
        th.textContent = base;
      }
    });

    const q = this.probeSearch;
    const rows = this.probeHistory.filter((r) => {
      if (this.probeFilter === "OK" && !r.ok) return false;
      if (this.probeFilter === "ERR" && r.ok) return false;
      if (q.length > 0) {
        const hay = `${r.url} ${r.resolvedIp} ${r.statusCode} ${r.serverHeader} ${r.error}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sign = this.probeSortAsc ? 1 : -1;
    rows.sort((a, b) => {
      let cmp = 0;
      switch (this.probeSortCol) {
        case "url": cmp = a.url.localeCompare(b.url); break;
        case "status": cmp = a.statusCode - b.statusCode; break;
        case "dns": cmp = a.dnsMs - b.dnsMs; break;
        case "connect": cmp = a.connectMs - b.connectMs; break;
        case "tls": cmp = a.tlsMs - b.tlsMs; break;
        case "ttfb": cmp = a.ttfbMs - b.ttfbMs; break;
        case "total": cmp = a.totalMs - b.totalMs; break;
      }
      return cmp * sign;
    });

    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No URL probes recorded yet</td></tr>`;
      return;
    }

    tbody.innerHTML = rows
      .map((r) => {
        const stBadge = r.ok
          ? `<span class="badge badge-raw">${r.statusCode}</span>`
          : `<span class="badge badge-fallback">ERR</span>`;
        return (
          `<tr>` +
          `<td><div class="target-host">${escapeHtml(r.url)}</div><div class="target-ip">${escapeHtml(r.resolvedIp || r.error)}</div></td>` +
          `<td>${stBadge}</td>` +
          `<td class="num">${r.dnsMs.toFixed(1)} ms</td>` +
          `<td class="num">${r.connectMs.toFixed(1)} ms</td>` +
          `<td class="num">${r.tlsMs.toFixed(1)} ms</td>` +
          `<td class="num">${r.ttfbMs.toFixed(1)} ms</td>` +
          `<td class="num"><b>${r.totalMs.toFixed(1)} ms</b></td>` +
          `</tr>`
        );
      })
      .join("");
  }

  public async runUrlProbe(rawUrl: string): Promise<void> {
    const url = rawUrl.trim();
    if (!url || this.probeBusy) return;
    this.probeBusy = true;
    const btn = document.getElementById("btn-run-probe") as HTMLButtonElement | null;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Probing...";
    }

    try {
      const resp = await fetch(`/api/probe?url=${encodeURIComponent(url)}`);
      const res = (await resp.json()) as UrlProbeResult;
      res.timestampMs = Date.now();
      this.latestProbe = res;
      this.probeHistory.unshift(res);
      if (this.probeHistory.length > 40) this.probeHistory.pop();
    } catch {
      this.latestProbe = {
        ok: false,
        statusCode: 0,
        dnsMs: 0,
        connectMs: 0,
        tlsMs: 0,
        ttfbMs: 0,
        totalMs: 0,
        url,
        resolvedIp: "",
        statusText: "",
        serverHeader: "",
        error: "Local diagnostic endpoint request failed",
        timestampMs: Date.now()
      };
    } finally {
      this.probeBusy = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Test Connectivity";
      }
      this.render();
    }
  }

  private bindEvents(): void {
    document.getElementById("btn-run-probe")?.addEventListener("click", () => {
      const inp = document.getElementById("diag-probe-input") as HTMLInputElement | null;
      if (inp) void this.runUrlProbe(inp.value);
    });
    document.getElementById("diag-probe-input")?.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (ev.key === "Enter") void this.runUrlProbe((ev.target as HTMLInputElement).value);
    });

    document.querySelectorAll<HTMLElement>("[data-preset-url]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const u = chip.dataset["presetUrl"] ?? "";
        const inp = document.getElementById("diag-probe-input") as HTMLInputElement | null;
        if (inp) inp.value = u;
        void this.runUrlProbe(u);
      });
    });

    const probeSearchEl = document.getElementById("probe-search-input") as HTMLInputElement | null;
    probeSearchEl?.addEventListener("input", () => {
      this.probeSearch = probeSearchEl.value.trim().toLowerCase();
      this.render();
    });

    const probeFilterEl = document.getElementById("probe-filter-select") as HTMLSelectElement | null;
    probeFilterEl?.addEventListener("change", () => {
      this.probeFilter = (probeFilterEl.value as "ALL" | "OK" | "ERR") || "ALL";
      this.render();
    });

    document.querySelectorAll<HTMLElement>("[data-probe-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = (th.dataset["probeSort"] ?? "total") as ProbeSortCol;
        if (this.probeSortCol === col) this.probeSortAsc = !this.probeSortAsc;
        else {
          this.probeSortCol = col;
          this.probeSortAsc = col === "url";
        }
        this.render();
      });
    });
  }
}
