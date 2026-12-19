import type { ResolvedTarget, TraceHopDetail } from "./contracts.js";
import { AuditTabView } from "./audit_tab.js";
import { exportCsvFile, exportJsonFile } from "./export_utils.js";
import { PingMonitorTabView } from "./ping_tab.js";
import { UrlProbeTabView } from "./url_probe_tab.js";
import { TraceWorldMap } from "./world_map.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

type HopSortCol = "ttl" | "zone" | "host" | "geo" | "avg" | "delta" | "jitter" | "loss";

export class DiagnosticsPanelView {
  private readonly modal: HTMLElement;
  private readonly worldMap: TraceWorldMap | null;
  private readonly probeTab: UrlProbeTabView;
  private readonly pingTab: PingMonitorTabView;
  private readonly auditTab: AuditTabView;

  private traceRunId = 0;
  private traceRunning = false;
  private resolvedInfo: ResolvedTarget | null = null;
  private hops: TraceHopDetail[] = [];
  private hopSearch = "";
  private hopFilter: "ALL" | "RESPONDING" | "HIGH_DELTA" | "LOSS" = "ALL";
  private hopSortCol: HopSortCol = "ttl";
  private hopSortAsc = true;

  public constructor(modal: HTMLElement) {
    this.modal = modal;
    const mapCanvas = document.getElementById("trace-map-canvas") as HTMLCanvasElement | null;
    const mapTooltip = document.getElementById("trace-map-tooltip");
    this.worldMap = mapCanvas && mapTooltip ? new TraceWorldMap(mapCanvas, mapTooltip) : null;
    this.probeTab = new UrlProbeTabView();
    this.pingTab = new PingMonitorTabView();
    this.auditTab = new AuditTabView(
      (target) => this.openAndTrace(target),
      (url) => this.openAndProbe(url)
    );
    this.bindEvents();
  }

  public openAndTrace(targetHostOrIp: string): void {
    this.modal.classList.add("open");
    this.switchTab("tracert");
    const input = document.getElementById("diag-trace-input") as HTMLInputElement | null;
    if (input) input.value = targetHostOrIp;
    requestAnimationFrame(() => this.worldMap?.render(this.hops));
    void this.startTrace(targetHostOrIp);
  }

  public openAndProbe(url: string): void {
    this.modal.classList.add("open");
    this.switchTab("probe");
    const input = document.getElementById("diag-probe-input") as HTMLInputElement | null;
    if (input) input.value = url;
    void this.probeTab.runUrlProbe(url);
  }

  public openAndPing(target: string): void {
    this.modal.classList.add("open");
    this.switchTab("ping");
    requestAnimationFrame(() => this.pingTab.startTarget(target));
  }

  public toggleOpen(): void {
    this.modal.classList.toggle("open");
    if (this.modal.classList.contains("open")) {
      requestAnimationFrame(() => {
        this.renderTraceTable();
        this.probeTab.render();
      });
    }
  }

  public refreshMapLayout(): void {
    if (this.modal.classList.contains("open")) {
      this.worldMap?.render(this.hops);
    }
  }

  private switchTab(tab: "tracert" | "probe" | "ping" | "audit"): void {
    document.querySelectorAll<HTMLElement>("[data-diag-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset["diagTab"] === tab);
    });
    const panes: Record<"tracert" | "probe" | "ping" | "audit", string> = {
      tracert: "diag-pane-tracert",
      probe: "diag-pane-probe",
      ping: "diag-pane-ping",
      audit: "diag-pane-audit"
    };
    (["tracert", "probe", "ping", "audit"] as const).forEach((k) => {
      const el = document.getElementById(panes[k]);
      if (el) el.style.display = k === tab ? "flex" : "none";
    });
    if (tab === "tracert") {
      requestAnimationFrame(() => this.worldMap?.render(this.hops));
    } else if (tab === "ping") {
      requestAnimationFrame(() => this.pingTab.render());
    } else if (tab === "audit") {
      void this.auditTab.refresh();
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

  private bindEvents(): void {
    document.getElementById("btn-open-diag")?.addEventListener("click", () => this.toggleOpen());
    document.getElementById("btn-close-diag")?.addEventListener("click", () => {
      this.modal.classList.remove("open");
    });

    document.querySelectorAll<HTMLElement>("[data-diag-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const t = btn.dataset["diagTab"];
        if (t === "tracert" || t === "probe" || t === "ping" || t === "audit") {
          this.switchTab(t);
        }
      });
    });

    document.getElementById("btn-export-hops-csv")?.addEventListener("click", () => {
      exportCsvFile(
        "net-sysinfo-tracert-hops",
        ["TTL", "Zone", "Address", "Hostname", "City", "Country", "ISP", "AvgMs", "DeltaMs", "MinMs", "MaxMs", "JitterMs", "LossPct", "Status"],
        this.hops.map((h) => [
          h.ttl, h.zone, h.address, h.hostname, h.city, h.country, h.isp,
          h.avgMs, h.deltaMs ?? 0, h.minMs, h.maxMs, h.jitterMs, h.lossPct, h.icmpStatus
        ])
      );
    });

    document.getElementById("btn-export-hops-json")?.addEventListener("click", () => {
      exportJsonFile("net-sysinfo-tracert-hops", { target: this.resolvedInfo, hops: this.hops });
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
  }
}
