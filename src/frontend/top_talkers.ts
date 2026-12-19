import {
  SEGMENT_STYLES,
  directionalRate,
  formatBytes,
  formatRate,
  type EndpointSummary
} from "./contracts.js";
import { exportCsvFile, exportJsonFile } from "./export_utils.js";
import type { ProfilerStore } from "./state.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatClock(epochMs: number): string {
  const d = new Date(epochMs);
  const p = (n: number): string => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

type SiteSortCol = "host" | "process" | "segment" | "down" | "up" | "peak" | "total" | "flows";

export class TopTalkersView {
  private readonly store: ProfilerStore;
  private readonly onTrace: (target: string) => void;
  private readonly onPing: (target: string) => void;
  private readonly onProbeUrl: (url: string) => void;

  private activeTab: "flows" | "sites" | "alerts" = "flows";
  private siteSearch = "";
  private siteSortCol: SiteSortCol = "total";
  private siteSortAsc = false;
  private alertKindFilter = "ALL";

  public constructor(
    store: ProfilerStore,
    onTrace: (target: string) => void,
    onPing: (target: string) => void,
    onProbeUrl: (url: string) => void
  ) {
    this.store = store;
    this.onTrace = onTrace;
    this.onPing = onPing;
    this.onProbeUrl = onProbeUrl;
    this.bindEvents();
  }

  public render(): void {
    const tick = this.store.getTick();
    const alertBadge = document.getElementById("alerts-count-badge");
    if (alertBadge && tick) {
      alertBadge.textContent = String(tick.alerts.length);
      alertBadge.classList.toggle("has-alerts", tick.alerts.length > 0);
    }
    if (this.activeTab === "sites") {
      this.renderSitesTable();
    } else if (this.activeTab === "alerts") {
      this.renderAlertsTable();
    }
  }

  private getFilteredSites(): EndpointSummary[] {
    const tick = this.store.getTick();
    if (!tick) return [];
    const seg = this.store.getSegmentFilter();
    const dir = this.store.getDirection();
    const q = this.siteSearch;

    const list = tick.topEndpoints.filter((e) => {
      if (seg !== "ALL" && e.dominantSegment !== seg) return false;
      if (dir === "INGRESS" && e.bytesOutPerSec > 0 && e.bytesInPerSec === 0) return false;
      if (dir === "EGRESS" && e.bytesInPerSec > 0 && e.bytesOutPerSec === 0) return false;
      if (q.length > 0) {
        const hay = `${e.host} ${e.remoteIp} ${e.url} ${e.topProcess} ${e.dominantSegment}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sign = this.siteSortAsc ? 1 : -1;
    list.sort((a, b) => {
      let cmp = 0;
      switch (this.siteSortCol) {
        case "host": cmp = a.host.localeCompare(b.host); break;
        case "process": cmp = a.topProcess.localeCompare(b.topProcess); break;
        case "segment": cmp = a.dominantSegment.localeCompare(b.dominantSegment); break;
        case "down": cmp = a.bytesInPerSec - b.bytesInPerSec; break;
        case "up": cmp = a.bytesOutPerSec - b.bytesOutPerSec; break;
        case "peak": cmp = a.peakBps - b.peakBps; break;
        case "total":
          cmp =
            a.totalBytes - b.totalBytes ||
            directionalRate(a.bytesInPerSec, a.bytesOutPerSec, dir) -
              directionalRate(b.bytesInPerSec, b.bytesOutPerSec, dir);
          break;
        case "flows": cmp = a.flowCount - b.flowCount; break;
      }
      return cmp * sign;
    });
    return list;
  }

  private renderSitesTable(): void {
    const tbody = document.getElementById("sites-tbody");
    if (!tbody) return;

    document.querySelectorAll<HTMLElement>("[data-site-sort]").forEach((th) => {
      const col = th.dataset["siteSort"];
      const base = th.dataset["label"] ?? th.textContent ?? "";
      th.dataset["label"] = base;
      if (col === this.siteSortCol) {
        th.classList.add("sorted");
        th.textContent = `${base} ${this.siteSortAsc ? "▲" : "▼"}`;
      } else {
        th.classList.remove("sorted");
        th.textContent = base;
      }
    });

    const sites = this.getFilteredSites();
    if (sites.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">No high-traffic websites or IPs recorded yet</td></tr>`;
      return;
    }

    const maxBytes = Math.max(1024, ...sites.map((s) => s.totalBytes));
    tbody.innerHTML = sites
      .map((s) => {
        const seg = SEGMENT_STYLES[s.dominantSegment];
        const barPct = Math.min(100, Math.max(3, (s.totalBytes / maxBytes) * 100));
        const urlBtn = s.url
          ? `<button type="button" class="flow-url" data-site-probe="${escapeHtml(s.url)}">${escapeHtml(s.url)}</button>`
          : "";
        const procSub = s.processCount > 1 ? `+${s.processCount - 1} other` : "";
        const targetIp = s.host.startsWith("[") ? s.host : s.remoteIp;

        return (
          `<tr>` +
          `<td><div class="target-host" title="${escapeHtml(s.host)}"><b>${escapeHtml(s.host)}</b></div>` +
          `<div class="target-ip">${escapeHtml(s.remoteIp)}</div>${urlBtn}</td>` +
          `<td><span class="proc-name">${escapeHtml(s.topProcess)}</span><span class="proc-pid">${procSub}</span></td>` +
          `<td><span class="seg-badge" style="color:${seg.color};border-color:${seg.glow};background:${seg.glow}">${seg.shortLabel}</span></td>` +
          `<td class="num down-val">${formatRate(s.bytesInPerSec)}</td>` +
          `<td class="num up-val">${formatRate(s.bytesOutPerSec)}</td>` +
          `<td class="num meta-val">${formatRate(s.peakBps)}</td>` +
          `<td class="num">` +
          `<div><b>${formatBytes(s.totalBytes)}</b></div>` +
          `<div class="hop-bar-track"><div class="hop-bar-fill" style="width:${barPct.toFixed(1)}%"></div></div>` +
          `</td>` +
          `<td class="num meta-val">${s.flowCount}</td>` +
          `<td class="num">` +
          `<button type="button" class="mini-trace-btn" data-site-trace="${escapeHtml(targetIp)}">Trace</button> ` +
          `<button type="button" class="mini-trace-btn" data-site-ping="${escapeHtml(targetIp)}">Ping</button>` +
          `</td>` +
          `</tr>`
        );
      })
      .join("");
  }

  private renderAlertsTable(): void {
    const tbody = document.getElementById("alerts-tbody");
    const tick = this.store.getTick();
    if (!tbody || !tick) return;

    const list = tick.alerts
      .filter((a) => this.alertKindFilter === "ALL" || a.kind === this.alertKindFilter)
      .slice()
      .reverse();

    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No threshold alerts triggered (Egress &gt; 512 KB/s, RTT &gt; 150 ms, or TCP RST)</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((a) => {
        const badgeCls = a.severity === "WARN" ? "badge-fallback" : "badge-raw";
        return (
          `<tr>` +
          `<td class="num meta-val">${formatClock(a.timestampMs)}</td>` +
          `<td><span class="badge ${badgeCls}">${escapeHtml(a.kind)}</span></td>` +
          `<td><b>${escapeHtml(a.processName)}</b></td>` +
          `<td><div class="target-host">${escapeHtml(a.endpoint)}</div></td>` +
          `<td class="meta-val">${escapeHtml(a.detail)}</td>` +
          `</tr>`
        );
      })
      .join("");
  }

  private switchTab(tab: "flows" | "sites" | "alerts"): void {
    this.activeTab = tab;
    document.querySelectorAll<HTMLElement>("[data-inspector-tab]").forEach((b) => {
      b.classList.toggle("active", b.dataset["inspectorTab"] === tab);
    });
    const panes: Record<"flows" | "sites" | "alerts", string> = {
      flows: "pane-live-flows",
      sites: "pane-top-sites",
      alerts: "pane-alerts"
    };
    (["flows", "sites", "alerts"] as const).forEach((k) => {
      const el = document.getElementById(panes[k]);
      if (el) el.style.display = k === tab ? "flex" : "none";
    });
    this.render();
  }

  private bindEvents(): void {
    document.querySelectorAll<HTMLElement>("[data-inspector-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const t = btn.dataset["inspectorTab"];
        if (t === "sites" || t === "alerts" || t === "flows") this.switchTab(t);
      });
    });

    const siteSearchEl = document.getElementById("sites-search") as HTMLInputElement | null;
    siteSearchEl?.addEventListener("input", () => {
      this.siteSearch = siteSearchEl.value.trim().toLowerCase();
      this.renderSitesTable();
    });

    document.querySelectorAll<HTMLElement>("[data-site-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = (th.dataset["siteSort"] ?? "total") as SiteSortCol;
        if (this.siteSortCol === col) this.siteSortAsc = !this.siteSortAsc;
        else {
          this.siteSortCol = col;
          this.siteSortAsc = col === "host" || col === "process" || col === "segment";
        }
        this.renderSitesTable();
      });
    });

    document.getElementById("sites-tbody")?.addEventListener("click", (ev: MouseEvent) => {
      const target = ev.target as HTMLElement | null;
      const probe = target?.closest<HTMLElement>("[data-site-probe]");
      if (probe?.dataset["siteProbe"]) {
        this.onProbeUrl(probe.dataset["siteProbe"]);
        return;
      }
      const trace = target?.closest<HTMLElement>("[data-site-trace]");
      if (trace?.dataset["siteTrace"]) {
        this.onTrace(trace.dataset["siteTrace"]);
        return;
      }
      const ping = target?.closest<HTMLElement>("[data-site-ping]");
      if (ping?.dataset["sitePing"]) {
        this.onPing(ping.dataset["sitePing"]);
      }
    });

    document.getElementById("btn-export-sites-csv")?.addEventListener("click", () => {
      const sites = this.getFilteredSites();
      exportCsvFile(
        "net-sysinfo-top-sites",
        ["Host", "RemoteIP", "URL", "TopProcess", "Segment", "DownBps", "UpBps", "PeakBps", "SessionBytes", "Flows"],
        sites.map((s) => [
          s.host, s.remoteIp, s.url, s.topProcess, s.dominantSegment,
          s.bytesInPerSec, s.bytesOutPerSec, s.peakBps, s.totalBytes, s.flowCount
        ])
      );
    });

    document.getElementById("btn-export-sites-json")?.addEventListener("click", () => {
      exportJsonFile("net-sysinfo-top-sites", this.getFilteredSites());
    });

    const alertSel = document.getElementById("alerts-kind-filter") as HTMLSelectElement | null;
    alertSel?.addEventListener("change", () => {
      this.alertKindFilter = alertSel.value || "ALL";
      this.renderAlertsTable();
    });
  }
}
