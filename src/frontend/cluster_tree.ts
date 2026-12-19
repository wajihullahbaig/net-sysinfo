import {
  SEGMENT_STYLES,
  directionalRate,
  formatBytes,
  formatRate,
  type ClusterNode,
  type FlowRecord,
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

function flowMatchesCluster(flow: FlowRecord, cluster: ClusterNode): boolean {
  if (flow.processName !== cluster.processName) {
    return false;
  }
  const target = cluster.targetGroup;
  const cleanTarget = target.startsWith("*.") ? target.slice(2) : target;
  return (
    flow.domain === target ||
    (cleanTarget.length > 0 && flow.domain.endsWith(cleanTarget)) ||
    flow.remoteIp.startsWith(target.replace(".0/24", "."))
  );
}

export class ClusterTreeView {
  private readonly container: HTMLElement;
  private readonly store: ProfilerStore;
  private readonly onTraceTarget: (target: string) => void;
  private readonly onProbeUrl: (url: string) => void;
  private readonly collapsedKeys = new Set<string>();

  public constructor(
    container: HTMLElement,
    store: ProfilerStore,
    onTraceTarget: (target: string) => void,
    onProbeUrl: (url: string) => void
  ) {
    this.container = container;
    this.store = store;
    this.onTraceTarget = onTraceTarget;
    this.onProbeUrl = onProbeUrl;
    this.bindEvents();
  }

  public render(): void {
    const procName = this.store.getSelectedProcess();
    const tick = this.store.getTick();
    if (!procName || !tick) {
      this.container.classList.remove("open");
      return;
    }

    this.container.classList.add("open");
    const segFilter = this.store.getSegmentFilter();
    const dir = this.store.getDirection();

    const procClusters = tick.clusters.filter((c) => {
      if (c.processName !== procName) return false;
      if (segFilter !== "ALL" && c.dominantSegment !== segFilter) return false;
      if (dir === "INGRESS" && c.bytesOutPerSec > 0 && c.bytesInPerSec === 0) return false;
      if (dir === "EGRESS" && c.bytesInPerSec > 0 && c.bytesOutPerSec === 0) return false;
      return true;
    });

    const procFlows = tick.flows.filter(
      (f) => f.processName === procName && (segFilter === "ALL" || f.segment === segFilter)
    );

    let totalIn = 0;
    let totalOut = 0;
    let pid = 0;
    for (const c of procClusters) {
      totalIn += c.bytesInPerSec;
      totalOut += c.bytesOutPerSec;
      if (c.pid > 0) pid = c.pid;
    }

    const bySegment = new Map<TrafficSegment, ClusterNode[]>();
    for (const c of procClusters) {
      const list = bySegment.get(c.dominantSegment) ?? [];
      list.push(c);
      bySegment.set(c.dominantSegment, list);
    }

    const activeClusterId = this.store.getSelectedClusterId();
    let treeHtml = "";

    for (const [seg, clusters] of bySegment.entries()) {
      const segKey = `seg:${procName}:${seg}`;
      const segCollapsed = this.collapsedKeys.has(segKey);
      const style = SEGMENT_STYLES[seg];
      const segBps = clusters.reduce(
        (s, c) => s + directionalRate(c.bytesInPerSec, c.bytesOutPerSec, dir),
        0
      );
      const segFlows = clusters.reduce((s, c) => s + c.flowCount, 0);

      treeHtml +=
        `<div class="tree-seg-group">` +
        `<div class="tree-branch seg-branch" data-toggle="${escapeHtml(segKey)}">` +
        `<span class="tree-caret">${segCollapsed ? "▸" : "▾"}</span>` +
        `<span class="seg-badge" style="color:${style.color};border-color:${style.glow};background:${style.glow}">${style.shortLabel}</span>` +
        `<span class="tree-title">${escapeHtml(style.label)}</span>` +
        `<span class="tree-metrics">${clusters.length} clusters · ${segFlows} flows · ${formatRate(segBps)}</span>` +
        `</div>`;

      if (!segCollapsed) {
        treeHtml += `<div class="tree-children">`;
        for (const c of clusters) {
          const cKey = `clu:${c.id}`;
          const cCollapsed = this.collapsedKeys.has(cKey);
          const isSelected = activeClusterId === c.id;
          const matchingFlows = procFlows.filter((f) => flowMatchesCluster(f, c));
          const traceEndpoint = matchingFlows[0]?.remoteIp || c.targetGroup;
          const rttText = c.avgRttMs > 0 ? ` · RTT ${c.avgRttMs} ms` : "";

          treeHtml +=
            `<div class="tree-cluster-node">` +
            `<div class="tree-branch cluster-branch ${isSelected ? "selected" : ""}" data-toggle="${escapeHtml(cKey)}" data-cluster="${escapeHtml(c.id)}">` +
            `<span class="tree-caret">${cCollapsed ? "▸" : "▾"}</span>` +
            `<span class="tree-host">${escapeHtml(c.targetGroup)}</span>` +
            `<span class="tree-metrics">` +
            `<span class="down-val">↓ ${formatRate(c.bytesInPerSec)}</span> · ` +
            `<span class="up-val">↑ ${formatRate(c.bytesOutPerSec)}</span> · ${c.flowCount}f${rttText}` +
            `</span>` +
            `<button type="button" class="mini-trace-btn" data-trace="${escapeHtml(traceEndpoint)}">Trace</button>` +
            `</div>`;

          if (!cCollapsed && matchingFlows.length > 0) {
            treeHtml += `<div class="tree-leaves">`;
            for (const f of matchingFlows.slice(0, 24)) {
              const flags = f.tcpFlags ? ` [${escapeHtml(f.tcpFlags)}]` : "";
              const fRtt = f.rttMs > 0 ? ` · ${f.rttMs} ms` : "";
              treeHtml +=
                `<div class="tree-leaf">` +
                `<span class="leaf-proto">${escapeHtml(f.protocol)}${flags}</span>` +
                `<span class="leaf-ep">:${f.localPort} ⇄ ${escapeHtml(f.remoteIp)}:${f.remotePort}</span>` +
                (f.url
                  ? `<button type="button" class="flow-url leaf-url" data-probe-url="${escapeHtml(f.url)}">${escapeHtml(f.url)}</button>`
                  : "") +
                `<span class="leaf-rate">` +
                `<span class="down-val">↓ ${formatRate(f.bytesInPerSec)}</span> ` +
                `<span class="up-val">↑ ${formatRate(f.bytesOutPerSec)}</span> · ${formatBytes(f.totalBytes)}${fRtt}` +
                `</span>` +
                `<button type="button" class="mini-trace-btn" data-trace="${escapeHtml(f.remoteIp)}">Trace</button>` +
                `</div>`;
            }
            treeHtml += `</div>`;
          }
          treeHtml += `</div>`;
        }
        treeHtml += `</div>`;
      }
      treeHtml += `</div>`;
    }

    if (treeHtml.length === 0) {
      treeHtml = `<div class="tree-empty">No active clusters for ${escapeHtml(procName)} under current direction/segment filter.</div>`;
    }

    this.container.innerHTML =
      `<div class="tree-overlay-header">` +
      `<div class="tree-root-info">` +
      `<button type="button" class="action-btn" data-close-tree="1">← Cluster Map</button>` +
      `<span class="tree-proc-title">${escapeHtml(procName)}</span>` +
      `<span class="meta-chip">${pid > 0 ? `PID ${pid}` : "Kernel"}</span>` +
      `<span class="meta-chip"><span class="down-val">↓ ${formatRate(totalIn)}</span> · <span class="up-val">↑ ${formatRate(totalOut)}</span></span>` +
      `<span class="meta-chip">${procClusters.length} clusters · ${procFlows.length} flows</span>` +
      `</div>` +
      `<div class="tree-root-actions">` +
      `<button type="button" class="action-btn" data-expand-all="1">Expand All</button>` +
      `<button type="button" class="action-btn" data-collapse-all="1">Collapse</button>` +
      `</div>` +
      `</div>` +
      `<div class="tree-scroll">${treeHtml}</div>`;
  }

  private bindEvents(): void {
    this.container.addEventListener("click", (ev: MouseEvent) => {
      const target = ev.target as HTMLElement | null;
      if (!target) return;

      const urlBtn = target.closest<HTMLElement>("[data-probe-url]");
      if (urlBtn) {
        ev.stopPropagation();
        const url = urlBtn.dataset["probeUrl"];
        if (url) this.onProbeUrl(url);
        return;
      }

      const traceBtn = target.closest<HTMLElement>("[data-trace]");
      if (traceBtn) {
        ev.stopPropagation();
        const ep = traceBtn.dataset["trace"];
        if (ep) this.onTraceTarget(ep);
        return;
      }

      if (target.closest("[data-close-tree]")) {
        this.store.clearSelection();
        return;
      }

      if (target.closest("[data-expand-all]")) {
        this.collapsedKeys.clear();
        this.render();
        return;
      }

      if (target.closest("[data-collapse-all]")) {
        const tick = this.store.getTick();
        const proc = this.store.getSelectedProcess();
        if (tick && proc) {
          for (const c of tick.clusters) {
            if (c.processName === proc) {
              this.collapsedKeys.add(`clu:${c.id}`);
            }
          }
          this.render();
        }
        return;
      }

      const branch = target.closest<HTMLElement>("[data-toggle]");
      if (branch) {
        const key = branch.dataset["toggle"];
        if (key) {
          if (this.collapsedKeys.has(key)) this.collapsedKeys.delete(key);
          else this.collapsedKeys.add(key);
        }
        const clusterId = branch.dataset["cluster"];
        if (clusterId) {
          this.store.selectCluster(clusterId);
        } else {
          this.render();
        }
      }
    });
  }
}
