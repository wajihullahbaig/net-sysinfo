import {
  SEGMENT_STYLES,
  formatBytes,
  formatRate,
  formatUptime,
  type TrafficSegment
} from "./contracts.js";
import type { ProfilerStore } from "./state.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const SEGMENTS_ORDER: readonly TrafficSegment[] = [
  "STREAMING_BULK",
  "WEB_API_BURST",
  "INTERACTIVE_REALTIME",
  "CONTROL_SIGNALING"
];

export class InspectorView {
  private readonly store: ProfilerStore;
  private readonly onTraceTarget: (target: string) => void;
  private readonly onProbeUrl: (url: string) => void;

  public constructor(
    store: ProfilerStore,
    onTraceTarget: (target: string) => void,
    onProbeUrl: (url: string) => void
  ) {
    this.store = store;
    this.onTraceTarget = onTraceTarget;
    this.onProbeUrl = onProbeUrl;
    this.bindTableActions();
  }

  public render(): void {
    const tick = this.store.getTick();
    this.renderStatusHeader();
    if (!tick) return;

    this.setText("kpi-in-rate", formatRate(tick.totals.bytesInPerSec));
    this.setText("kpi-in-pps", `${tick.totals.packetsInPerSec.toLocaleString()} pkt/s inbound`);
    this.setText("kpi-out-rate", formatRate(tick.totals.bytesOutPerSec));
    this.setText("kpi-out-pps", `${tick.totals.packetsOutPerSec.toLocaleString()} pkt/s outbound`);
    this.setText("kpi-clusters", String(tick.totals.activeClusters));
    const topCluster = tick.clusters[0];
    this.setText(
      "kpi-clusters-sub",
      topCluster ? `Top: ${topCluster.processName} → ${topCluster.targetGroup}` : "No active clusters"
    );
    this.setText("kpi-flows", `${tick.totals.activeFlows} / ${tick.totals.activeProcesses}`);
    this.setText("hdr-ip", tick.localIp);
    this.setText("hdr-uptime", formatUptime(tick.uptimeSec));

    this.renderCaptureBadge(tick.captureMode);
    this.renderTogglePills();
    this.renderSegmentBar(tick.segmentBytesPerSec);
    this.renderSelectionPill();
    this.renderSortHeaders();
    this.renderFlowTable();
  }

  private renderStatusHeader(): void {
    const dot = document.getElementById("live-dot");
    const btn = document.getElementById("btn-pause");
    if (dot) {
      dot.className = this.store.isPaused()
        ? "status-dot paused"
        : this.store.isConnected()
          ? "status-dot live"
          : "status-dot offline";
    }
    if (btn) {
      btn.textContent = this.store.isPaused() ? "▶ Resume" : "⏸ Pause";
    }
  }

  private renderCaptureBadge(mode: "RAW_PACKET" | "IPHLPAPI_FALLBACK"): void {
    const badge = document.getElementById("capture-badge");
    if (!badge) return;
    if (mode === "RAW_PACKET") {
      badge.className = "badge badge-raw";
      badge.textContent = "RAW PACKET · SIO_RCVALL";
      badge.title = "Elevated raw IPv4 capture active: inspecting TCP flags, packet sizes, DNS & TLS SNI";
    } else {
      badge.className = "badge badge-fallback";
      badge.textContent = "KERNEL TABLE · IPHLPAPI";
      badge.title = "Standard user mode: reading Win32 socket tables + NIC counters (run as Administrator for raw packet & TLS SNI)";
    }
  }

  private renderTogglePills(): void {
    const activeSeg = this.store.getSegmentFilter();
    document.querySelectorAll<HTMLButtonElement>("[data-segment]").forEach((btn) => {
      btn.classList.toggle("active", (btn.dataset["segment"] ?? "ALL") === activeSeg);
    });

    const activeDir = this.store.getDirection();
    document.querySelectorAll<HTMLButtonElement>("[data-direction]").forEach((btn) => {
      btn.classList.toggle("active", (btn.dataset["direction"] ?? "BOTH") === activeDir);
    });
  }

  private renderSortHeaders(): void {
    const { column, asc } = this.store.getSortState();
    document.querySelectorAll<HTMLElement>("[data-sort]").forEach((th) => {
      const col = th.dataset["sort"] ?? "";
      const base = th.dataset["label"] ?? th.textContent ?? "";
      th.dataset["label"] = base;
      if (col === column) {
        th.classList.add("sorted");
        th.textContent = `${base} ${asc ? "▲" : "▼"}`;
      } else {
        th.classList.remove("sorted");
        th.textContent = base;
      }
    });
  }

  private renderSegmentBar(segBytes: Readonly<Record<TrafficSegment, number>>): void {
    const bar = document.getElementById("segment-bar");
    const legend = document.getElementById("segment-legend");
    if (!bar || !legend) return;

    let total = 0;
    for (const seg of SEGMENTS_ORDER) {
      total += segBytes[seg] ?? 0;
    }

    let barHtml = "";
    let legendHtml = "";
    for (const seg of SEGMENTS_ORDER) {
      const val = segBytes[seg] ?? 0;
      const pct = total > 0 ? Math.max(val > 0 ? 3 : 0, (val / total) * 100) : 25;
      const style = SEGMENT_STYLES[seg];
      barHtml += `<div class="seg-slice" style="width:${pct.toFixed(1)}%;background:${style.color}" title="${style.label}: ${formatRate(val)}"></div>`;
      const shareText = total > 0 ? `${Math.round((val / total) * 100)}%` : "0%";
      legendHtml += `<span class="seg-item"><i style="background:${style.color}"></i>${style.shortLabel} <b>${shareText}</b></span>`;
    }
    bar.innerHTML = barHtml;
    legend.innerHTML = legendHtml;
  }

  private renderSelectionPill(): void {
    const pill = document.getElementById("selection-pill");
    if (!pill) return;
    const proc = this.store.getSelectedProcess();
    const cluster = this.store.getSelectedClusterId();
    if (!proc && !cluster) {
      pill.style.display = "none";
      return;
    }
    const label = proc ? `Process: ${proc}` : `Cluster: ${cluster?.replace("|", " → ")}`;
    pill.style.display = "inline-flex";
    pill.innerHTML = `<span>${escapeHtml(label ?? "")}</span><button type="button" id="clear-sel-btn">✕</button>`;
    document.getElementById("clear-sel-btn")?.addEventListener("click", () => {
      this.store.clearSelection();
    });
  }

  private renderFlowTable(): void {
    const tbody = document.getElementById("flow-tbody");
    const countEl = document.getElementById("flow-count");
    if (!tbody) return;

    const flows = this.store.getFilteredFlows();
    const dir = this.store.getDirection();
    if (countEl) {
      countEl.textContent = `${flows.length} matching`;
    }

    if (flows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="10" class="empty-cell">No flows match current search / filter criteria</td></tr>`;
      return;
    }

    const downMuted = dir === "EGRESS" ? " muted-col" : "";
    const upMuted = dir === "INGRESS" ? " muted-col" : "";

    tbody.innerHTML = flows
      .slice(0, 75)
      .map((f) => {
        const seg = SEGMENT_STYLES[f.segment];
        const rawDomain = f.domain.startsWith("[") && f.domain.endsWith("]") ? f.domain : f.domain || f.remoteIp;
        const traceHost = f.domain.startsWith("[") ? f.domain : f.remoteIp;
        const endpointSub = `${escapeHtml(f.remoteIp)}:${f.remotePort}`;
        const flags = f.tcpFlags ? ` <span class="tcp-flags">${escapeHtml(f.tcpFlags)}</span>` : "";
        const rtt = f.rttMs > 0 ? `${f.rttMs} ms` : "—";
        const urlLine = f.url
          ? `<button type="button" class="flow-url" data-probe-url="${escapeHtml(f.url)}" title="Test connectivity: ${escapeHtml(f.url)}">${escapeHtml(f.url)}</button>`
          : "";

        return (
          `<tr>` +
          `<td><span class="proc-name">${escapeHtml(f.processName)}</span><span class="proc-pid">${f.pid || ""}</span></td>` +
          `<td><div class="target-host" title="${escapeHtml(rawDomain)}">${escapeHtml(rawDomain)}</div><div class="target-ip">${endpointSub}</div>${urlLine}</td>` +
          `<td><span class="proto-tag">${escapeHtml(f.protocol)}</span>${flags}</td>` +
          `<td><span class="seg-badge" style="color:${seg.color};border-color:${seg.glow};background:${seg.glow}">${seg.shortLabel}</span></td>` +
          `<td class="num down-val${downMuted}">${formatRate(f.bytesInPerSec)}</td>` +
          `<td class="num up-val${upMuted}">${formatRate(f.bytesOutPerSec)}</td>` +
          `<td class="num meta-val">${f.packetsPerSec}/s</td>` +
          `<td class="num meta-val">${formatBytes(f.totalBytes)}</td>` +
          `<td class="num meta-val">${rtt}</td>` +
          `<td class="num"><button type="button" class="mini-trace-btn" data-flow-trace="${escapeHtml(traceHost)}">Trace</button></td>` +
          `</tr>`
        );
      })
      .join("");
  }

  private bindTableActions(): void {
    document.getElementById("flow-tbody")?.addEventListener("click", (ev: MouseEvent) => {
      const target = ev.target as HTMLElement | null;
      const urlBtn = target?.closest<HTMLElement>("[data-probe-url]");
      if (urlBtn?.dataset["probeUrl"]) {
        this.onProbeUrl(urlBtn.dataset["probeUrl"]);
        return;
      }
      const btn = target?.closest<HTMLElement>("[data-flow-trace]");
      if (btn?.dataset["flowTrace"]) {
        this.onTraceTarget(btn.dataset["flowTrace"]);
      }
    });
  }

  private setText(id: string, value: string): void {
    const el = document.getElementById(id);
    if (el && el.textContent !== value) {
      el.textContent = value;
    }
  }
}
