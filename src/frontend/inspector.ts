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

  public constructor(store: ProfilerStore) {
    this.store = store;
  }

  public render(): void {
    const tick = this.store.getTick();
    this.renderStatusHeader();
    if (!tick) {
      return;
    }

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
    this.renderSegmentPills();
    this.renderSegmentBar(tick.segmentBytesPerSec);
    this.renderSelectionPill();
    this.renderFlowTable();
  }

  private renderSegmentPills(): void {
    const active = this.store.getSegmentFilter();
    document.querySelectorAll<HTMLButtonElement>("[data-segment]").forEach((btn) => {
      const seg = btn.dataset["segment"] ?? "ALL";
      btn.classList.toggle("active", seg === active);
    });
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
      badge.title = "Elevated raw IPv4 capture active: inspecting TCP flags, packet lengths, DNS & TLS SNI";
    } else {
      badge.className = "badge badge-fallback";
      badge.textContent = "KERNEL TABLE · IPHLPAPI";
      badge.title = "Standard user mode: reading Win32 socket tables + NIC counters (run as Administrator for raw packet & TLS SNI inspection)";
    }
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
    if (countEl) {
      countEl.textContent = `${flows.length} shown`;
    }

    if (flows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No flows match current filter</td></tr>`;
      return;
    }

    const rows = flows.slice(0, 60).map((f) => {
      const seg = SEGMENT_STYLES[f.segment];
      const host = escapeHtml(f.domain || f.remoteIp);
      const endpointSub = `${escapeHtml(f.remoteIp)}:${f.remotePort}`;
      const flags = f.tcpFlags ? ` <span class="tcp-flags">${escapeHtml(f.tcpFlags)}</span>` : "";
      const rtt = f.rttMs > 0 ? `${f.rttMs} ms` : "—";

      return (
        `<tr>` +
        `<td class="col-proc"><span class="proc-name">${escapeHtml(f.processName)}</span><span class="proc-pid">${f.pid || ""}</span></td>` +
        `<td class="col-target"><div class="target-host">${host}</div><div class="target-ip">${endpointSub}</div></td>` +
        `<td><span class="proto-tag">${escapeHtml(f.protocol)}</span>${flags}</td>` +
        `<td><span class="seg-badge" style="color:${seg.color};border-color:${seg.glow};background:${seg.glow}">${seg.shortLabel}</span></td>` +
        `<td class="num down-val">${formatRate(f.bytesInPerSec)}</td>` +
        `<td class="num up-val">${formatRate(f.bytesOutPerSec)}</td>` +
        `<td class="num meta-val">${f.packetsPerSec}/s · ${formatBytes(f.totalBytes)} · ${rtt}</td>` +
        `</tr>`
      );
    });

    tbody.innerHTML = rows.join("");
  }

  private setText(id: string, value: string): void {
    const el = document.getElementById(id);
    if (el && el.textContent !== value) {
      el.textContent = value;
    }
  }
}
