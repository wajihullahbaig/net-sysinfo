import type { ResolvedTarget, TraceHopDetail, UrlProbeResult } from "./contracts.js";
import { TraceWorldMap } from "./world_map.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

type HopSortCol = "ttl" | "zone" | "host" | "geo" | "avg" | "delta" | "jitter" | "loss";
type ProbeSortCol = "url" | "status" | "dns" | "connect" | "tls" | "ttfb" | "total";

export class DiagnosticsPanelView {
  private readonly modal: HTMLElement;
  private readonly worldMap: TraceWorldMap | null;

  private traceRunId = 0;
  private traceRunning = false;
  private resolvedInfo: ResolvedTarget | null = null;
  private hops: TraceHopDetail[] = [];
  private hopSearch = "";
  private hopFilter: "ALL" | "RESPONDING" | "HIGH_DELTA" | "LOSS" = "ALL";
  private hopSortCol: HopSortCol = "ttl";
  private hopSortAsc = true;

  private probeBusy = false;
  private latestProbe: UrlProbeResult | null = null;
  private readonly probeHistory: UrlProbeResult[] = [];
  private probeSearch = "";
  private probeFilter: "ALL" | "OK" | "ERR" = "ALL";
  private probeSortCol: ProbeSortCol = "total";
  private probeSortAsc = false;

  public constructor(modal: HTMLElement) {
    this.modal = modal;
    const mapCanvas = document.getElementById("trace-map-canvas") as HTMLCanvasElement | null;
    const mapTooltip = document.getElementById("trace-map-tooltip");
    this.worldMap = mapCanvas && mapTooltip ? new TraceWorldMap(mapCanvas, mapTooltip) : null;
    this.bindEvents();
  }

  public openAndTrace(targetHostOrIp: string): void {
    this.modal.classList.add("open");
    this.switchTab("tracert");
    const input = document.getElementById("diag-trace-input") as HTMLInputElement | null;
    if (input) {
      input.value = targetHostOrIp;
    }
    requestAnimationFrame(() => this.worldMap?.render(this.hops));
    void this.startTrace(targetHostOrIp);
  }

  public toggleOpen(): void {
    this.modal.classList.toggle("open");
    if (this.modal.classList.contains("open")) {
      requestAnimationFrame(() => {
        this.renderTraceTable();
        this.renderProbeResults();
      });
    }
  }

  public refreshMapLayout(): void {
    if (this.modal.classList.contains("open")) {
      this.worldMap?.render(this.hops);
    }
  }

  private switchTab(tab: "tracert" | "probe"): void {
    document.querySelectorAll<HTMLElement>("[data-diag-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset["diagTab"] === tab);
    });
    const tracePane = document.getElementById("diag-pane-tracert");
    const probePane = document.getElementById("diag-pane-probe");
    if (tracePane) tracePane.style.display = tab === "tracert" ? "flex" : "none";
    if (probePane) probePane.style.display = tab === "probe" ? "flex" : "none";
    if (tab === "tracert") {
      requestAnimationFrame(() => this.worldMap?.render(this.hops));
    }
  }

  private async startTrace(rawTarget: string): Promise<void> {
    const target = rawTarget.trim();
    if (!target) return;

    const runId = ++this.traceRunId;
    this.traceRunning = true;
    this.hops = [];
    this.resolvedInfo = null;
    this.setTraceStatus(`Resolving ${target}...`);
    this.renderTraceTable();

    const maxHopsSelect = document.getElementById("diag-max-hops") as HTMLSelectElement | null;
    const maxHops = Math.min(30, Math.max(8, Number(maxHopsSelect?.value ?? "20")));

    try {
      const resResp = await fetch(`/api/tracert/resolve?target=${encodeURIComponent(target)}`);
      const resolved = (await resResp.json()) as ResolvedTarget;
      if (runId !== this.traceRunId) return;

      this.resolvedInfo = resolved;
      if (!resolved.ok) {
        this.traceRunning = false;
        this.setTraceStatus(resolved.error || "DNS resolution failed");
        this.renderTraceTable();
        return;
      }

      let prevAvgMs = 0;
      for (let ttl = 1; ttl <= maxHops; ttl++) {
        if (runId !== this.traceRunId || !this.traceRunning) break;
        this.setTraceStatus(
          `Tracing ${resolved.input} (${resolved.resolvedIp}) — Probing Hop ${ttl} / ${maxHops}...`
        );

        const hopResp = await fetch(
          `/api/tracert/hop?ip=${encodeURIComponent(resolved.resolvedIp)}&ttl=${ttl}`
        );
        const hop = (await hopResp.json()) as TraceHopDetail;
        if (runId !== this.traceRunId) return;

        if (!hop.timedOut) {
          hop.deltaMs = Math.max(0, hop.avgMs - prevAvgMs);
          prevAvgMs = hop.avgMs;
        } else {
          hop.deltaMs = 0;
        }
        this.hops.push(hop);
        this.renderTraceTable();

        if (hop.reached) {
          this.traceRunning = false;
          this.setTraceStatus(
            `Destination ${resolved.resolvedIp} reached in ${hop.ttl} hops (${hop.avgMs.toFixed(1)} ms)`
          );
          this.renderTraceTable();
          return;
        }
      }

      if (runId === this.traceRunId) {
        this.traceRunning = false;
        this.setTraceStatus(`Trace complete (${this.hops.length} hops probed to ${resolved.resolvedIp})`);
        this.renderTraceTable();
      }
    } catch {
      if (runId === this.traceRunId) {
        this.traceRunning = false;
        this.setTraceStatus("Traceroute request failed");
        this.renderTraceTable();
      }
    }
  }

  private stopTrace(): void {
    this.traceRunId++;
    this.traceRunning = false;
    this.setTraceStatus(`Trace stopped at ${this.hops.length} hops`);
    this.renderTraceTable();
  }

  private setTraceStatus(msg: string): void {
    const el = document.getElementById("diag-trace-status");
    if (el) el.textContent = msg;
    const runBtn = document.getElementById("btn-run-trace") as HTMLButtonElement | null;
    const stopBtn = document.getElementById("btn-stop-trace") as HTMLButtonElement | null;
    if (runBtn) runBtn.disabled = this.traceRunning;
    if (stopBtn) stopBtn.disabled = !this.traceRunning;
  }

  private renderTraceTable(): void {
    this.worldMap?.render(this.hops);

    const tbody = document.getElementById("trace-hops-tbody");
    const summaryEl = document.getElementById("trace-summary-chips");
    if (!tbody) return;

    if (summaryEl) {
      if (!this.resolvedInfo || !this.resolvedInfo.ok) {
        summaryEl.innerHTML = "";
      } else {
        const fam = this.resolvedInfo.isIpv6 ? "IPv6" : "IPv4";
        const respHops = this.hops.filter((h) => !h.timedOut);
        const geoCities = new Set(
          respHops.filter((h) => h.hasGeo && h.city).map((h) => `${h.city}, ${h.country}`)
        );
        const lastRtt = respHops[respHops.length - 1]?.avgMs ?? 0;
        let maxJumpHop: TraceHopDetail | undefined;
        for (const h of respHops) {
          if (!maxJumpHop || (h.deltaMs ?? 0) > (maxJumpHop.deltaMs ?? 0)) maxJumpHop = h;
        }
        const bottleneck =
          maxJumpHop && (maxJumpHop.deltaMs ?? 0) > 1
            ? `Peak Link: Hop #${maxJumpHop.ttl} (+${(maxJumpHop.deltaMs ?? 0).toFixed(1)} ms)`
            : "Low-Latency Path";
        summaryEl.innerHTML =
          `<span class="meta-chip">${fam} <b>${escapeHtml(this.resolvedInfo.resolvedIp)}</b></span>` +
          `<span class="meta-chip">Hops <b>${this.hops.length}</b> · Cities <b>${geoCities.size}</b></span>` +
          `<span class="meta-chip">End RTT <b>${lastRtt.toFixed(1)} ms</b></span>` +
          `<span class="meta-chip">${escapeHtml(bottleneck)}</span>`;
      }
    }

    document.querySelectorAll<HTMLElement>("[data-hop-sort]").forEach((th) => {
      const col = th.dataset["hopSort"];
      const base = th.dataset["label"] ?? th.textContent ?? "";
      th.dataset["label"] = base;
      if (col === this.hopSortCol) {
        th.classList.add("sorted");
        th.textContent = `${base} ${this.hopSortAsc ? "▲" : "▼"}`;
      } else {
        th.classList.remove("sorted");
        th.textContent = base;
      }
    });

    const maxRtt = Math.max(10, ...this.hops.map((h) => h.avgMs));
    const q = this.hopSearch;

    const visible = this.hops.filter((h) => {
      if (this.hopFilter === "RESPONDING" && h.timedOut) return false;
      if (this.hopFilter === "HIGH_DELTA" && (h.deltaMs ?? 0) < 10) return false;
      if (this.hopFilter === "LOSS" && h.lossPct === 0) return false;
      if (q.length > 0) {
        const hay =
          `${h.ttl} ${h.address} ${h.hostname} ${h.city} ${h.country} ${h.isp} ${h.zone} ${h.icmpStatus}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sign = this.hopSortAsc ? 1 : -1;
    visible.sort((a, b) => {
      let cmp = 0;
      switch (this.hopSortCol) {
        case "ttl": cmp = a.ttl - b.ttl; break;
        case "zone": cmp = a.zone.localeCompare(b.zone); break;
        case "host": cmp = (a.hostname || a.address).localeCompare(b.hostname || b.address); break;
        case "geo": cmp = `${a.country} ${a.city}`.localeCompare(`${b.country} ${b.city}`); break;
        case "avg": cmp = a.avgMs - b.avgMs; break;
        case "delta": cmp = (a.deltaMs ?? 0) - (b.deltaMs ?? 0); break;
        case "jitter": cmp = a.jitterMs - b.jitterMs; break;
        case "loss": cmp = a.lossPct - b.lossPct; break;
      }
      return cmp * sign;
    });

    if (visible.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">${
        this.hops.length === 0
          ? "Enter a host or click Trace on any flow to map global route hops"
          : "No hops match current search / filter"
      }</td></tr>`;
      return;
    }

    tbody.innerHTML = visible
      .map((h) => {
        const probesText = h.probesMs.map((p) => (p < 0 ? "*" : `${p.toFixed(1)}`)).join(" / ");
        const barPct = h.timedOut ? 0 : Math.min(100, Math.max(4, (h.avgMs / maxRtt) * 100));
        const hostPrimary = h.timedOut
          ? "* * * (No ICMP Reply)"
          : escapeHtml(h.hostname || h.address);
        const hostSecondary =
          !h.timedOut && h.hostname ? `<div class="target-ip">${escapeHtml(h.address)}</div>` : "";
        const geoPrimary = h.hasGeo
          ? escapeHtml(h.country ? `${h.city || "Transit"}, ${h.country}` : h.city)
          : "—";
        const geoSub = h.hasGeo && h.isp ? `<div class="target-ip">${escapeHtml(h.isp)}</div>` : "";
        const deltaVal = h.deltaMs ?? 0;
        const deltaClass = deltaVal >= 20 ? "hop-delta-high" : "meta-val";
        const deltaStr = h.timedOut ? "—" : `+${deltaVal.toFixed(1)} ms`;
        const statsStr = h.timedOut
          ? "—"
          : `${h.minMs.toFixed(1)} / ${h.maxMs.toFixed(1)} (±${h.jitterMs.toFixed(1)})`;
        const rttl = h.replyTtl > 0 ? ` · rTTL ${h.replyTtl}` : "";
        const statusStr = `${h.lossPct}% loss · ${escapeHtml(h.icmpStatus)}${rttl}`;

        return (
          `<tr class="${h.reached ? "hop-dest-row" : ""}">` +
          `<td class="num"><b>#${h.ttl}</b></td>` +
          `<td><span class="zone-badge zone-${h.zone.toLowerCase()}">${escapeHtml(h.zone.replace("_", " "))}</span></td>` +
          `<td><div class="target-host">${hostPrimary}</div>${hostSecondary}</td>` +
          `<td><div class="target-host">${geoPrimary}</div>${geoSub}</td>` +
          `<td class="num meta-val">${probesText} ms</td>` +
          `<td class="num">` +
          `<div>${h.timedOut ? "—" : `${h.avgMs.toFixed(1)} ms`}</div>` +
          `<div class="hop-bar-track"><div class="hop-bar-fill" style="width:${barPct.toFixed(1)}%"></div></div>` +
          `</td>` +
          `<td class="num ${deltaClass}">${deltaStr}</td>` +
          `<td class="num meta-val">${statsStr}</td>` +
          `<td class="meta-val">${statusStr}</td>` +
          `</tr>`
        );
      })
      .join("");
  }

  private async runUrlProbe(rawUrl: string): Promise<void> {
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
      this.renderProbeResults();
    }
  }

  private renderProbeResults(): void {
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

  private bindEvents(): void {
    document.getElementById("btn-open-diag")?.addEventListener("click", () => this.toggleOpen());
    document.getElementById("btn-close-diag")?.addEventListener("click", () => {
      this.modal.classList.remove("open");
    });

    document.querySelectorAll<HTMLElement>("[data-diag-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.dataset["diagTab"] === "probe" ? "probe" : "tracert";
        this.switchTab(tab);
      });
    });

    document.getElementById("btn-run-trace")?.addEventListener("click", () => {
      const inp = document.getElementById("diag-trace-input") as HTMLInputElement | null;
      if (inp) void this.startTrace(inp.value);
    });
    document.getElementById("diag-trace-input")?.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (ev.key === "Enter") void this.startTrace((ev.target as HTMLInputElement).value);
    });
    document.getElementById("btn-stop-trace")?.addEventListener("click", () => this.stopTrace());

    const hopSearchEl = document.getElementById("hop-search-input") as HTMLInputElement | null;
    hopSearchEl?.addEventListener("input", () => {
      this.hopSearch = hopSearchEl.value.trim().toLowerCase();
      this.renderTraceTable();
    });

    const hopFilterEl = document.getElementById("hop-filter-select") as HTMLSelectElement | null;
    hopFilterEl?.addEventListener("change", () => {
      this.hopFilter = (hopFilterEl.value as "ALL" | "RESPONDING" | "HIGH_DELTA" | "LOSS") || "ALL";
      this.renderTraceTable();
    });

    document.querySelectorAll<HTMLElement>("[data-hop-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = (th.dataset["hopSort"] ?? "ttl") as HopSortCol;
        if (this.hopSortCol === col) this.hopSortAsc = !this.hopSortAsc;
        else {
          this.hopSortCol = col;
          this.hopSortAsc = col === "ttl" || col === "zone" || col === "host" || col === "geo";
        }
        this.renderTraceTable();
      });
    });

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
      this.renderProbeResults();
    });

    const probeFilterEl = document.getElementById("probe-filter-select") as HTMLSelectElement | null;
    probeFilterEl?.addEventListener("change", () => {
      this.probeFilter = (probeFilterEl.value as "ALL" | "OK" | "ERR") || "ALL";
      this.renderProbeResults();
    });

    document.querySelectorAll<HTMLElement>("[data-probe-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = (th.dataset["probeSort"] ?? "total") as ProbeSortCol;
        if (this.probeSortCol === col) this.probeSortAsc = !this.probeSortAsc;
        else {
          this.probeSortCol = col;
          this.probeSortAsc = col === "url";
        }
        this.renderProbeResults();
      });
    });
  }
}
