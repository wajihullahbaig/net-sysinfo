import type { NetworkAdapterInfo, TrafficDirection, TrafficSegment } from "./contracts.js";
import { ClusterGraphView } from "./canvas_clusters.js";
import { TimelineChartsView } from "./canvas_timeline.js";
import { ClusterTreeView } from "./cluster_tree.js";
import { DiagnosticsPanelView } from "./diagnostics_panel.js";
import { InspectorView } from "./inspector.js";
import { LogDrawerView } from "./log_drawer.js";
import { ProfilerStore, REFRESH_PRESETS_MS, type FlowSortColumn } from "./state.js";
import { TopTalkersView } from "./top_talkers.js";
import { WorldTrafficView } from "./world_view.js";
import { ZoomController } from "./zoom.js";

function formatIntervalSec(ms: number): string {
  return ms < 1000 ? `${(ms / 1000).toFixed(2)}s` : `${(ms / 1000).toFixed(1)}s`;
}

function bootstrap(): void {
  const store = new ProfilerStore();
  const zoom = new ZoomController();

  const clusterCanvas = document.getElementById("cluster-canvas") as HTMLCanvasElement | null;
  const clusterTooltip = document.getElementById("cluster-tooltip");
  const treeOverlay = document.getElementById("cluster-tree-overlay");
  const waveCanvas = document.getElementById("wave-canvas") as HTMLCanvasElement | null;
  const histCanvas = document.getElementById("hist-canvas") as HTMLCanvasElement | null;
  const diagModal = document.getElementById("diag-modal");
  const worldCanvas = document.getElementById("live-world-canvas") as HTMLCanvasElement | null;
  const worldTooltip = document.getElementById("live-world-tooltip");

  if (!clusterCanvas || !clusterTooltip || !treeOverlay || !waveCanvas || !histCanvas || !diagModal || !worldCanvas || !worldTooltip) {
    throw new Error("Required telemetry UI elements missing");
  }

  const diagView = new DiagnosticsPanelView(diagModal);
  const onTraceTarget = (target: string): void => diagView.openAndTrace(target);
  const onProbeUrl = (url: string): void => diagView.openAndProbe(url);
  const onPingTarget = (target: string): void => diagView.openAndPing(target);

  const clusterView = new ClusterGraphView(clusterCanvas, clusterTooltip, store, zoom);
  const treeView = new ClusterTreeView(treeOverlay, store, onTraceTarget, onProbeUrl);
  const chartsView = new TimelineChartsView(waveCanvas, histCanvas, store, zoom);
  const inspectorView = new InspectorView(store, onTraceTarget, onProbeUrl);
  const topTalkersView = new TopTalkersView(store, onTraceTarget, onPingTarget, onProbeUrl);
  const worldView = new WorldTrafficView(worldCanvas, worldTooltip, store, onPingTarget, onProbeUrl);
  const logDrawerView = new LogDrawerView(store);

  const syncZoomLabels = (): void => {
    const uiLbl = document.getElementById("ui-zoom-label");
    if (uiLbl) uiLbl.textContent = `${zoom.getUiZoomPct()}%`;
    const cLbl = document.getElementById("canvas-zoom-label");
    if (cLbl) cLbl.textContent = `${Math.round(zoom.getCanvasZoom() * 100)}%`;
  };
  syncZoomLabels();

  zoom.onChange(() => {
    syncZoomLabels();
    clusterView.syncLayout();
    chartsView.render();
    diagView.refreshMapLayout();
  });

  store.subscribe(() => {
    clusterView.syncLayout();
    treeView.render();
    chartsView.render();
    inspectorView.render();
    topTalkersView.render();
    worldView.syncData();
    logDrawerView.render();
  });

  document.getElementById("btn-exit-scrub")?.addEventListener("click", () => store.exitScrub());

  const adapterSel = document.getElementById("adapter-select") as HTMLSelectElement | null;
  const loadAdapters = async (): Promise<void> => {
    if (!adapterSel) return;
    try {
      const resp = await fetch("/api/adapters");
      const data = (await resp.json()) as { adapters?: NetworkAdapterInfo[] };
      const list = data.adapters ?? [];
      if (list.length === 0) return;
      adapterSel.innerHTML = list
        .map(
          (a) =>
            `<option value="${a.ipv4}" ${a.isCurrent ? "selected" : ""}>${a.name} (${a.ipv4})</option>`
        )
        .join("");
    } catch {
      // Adapter list stays fallback until next refresh.
    }
  };
  void loadAdapters();
  adapterSel?.addEventListener("change", () => {
    const ip = adapterSel.value;
    if (ip) {
      void fetch(`/api/adapter?ip=${encodeURIComponent(ip)}`).then(() => store.commitLiveTickNow());
    }
  });

  document.getElementById("btn-elevate")?.addEventListener("click", () => {
    void fetch("/api/elevate");
  });

  document.getElementById("btn-zoom-out")?.addEventListener("click", () => zoom.stepUiZoom(-1));
  document.getElementById("btn-zoom-in")?.addEventListener("click", () => zoom.stepUiZoom(1));
  document.getElementById("ui-zoom-label")?.addEventListener("click", () => zoom.resetUiZoom());

  document.getElementById("btn-czoom-out")?.addEventListener("click", () => zoom.stepCanvasZoom(0.88));
  document.getElementById("btn-czoom-in")?.addEventListener("click", () => zoom.stepCanvasZoom(1.14));
  document.getElementById("btn-czoom-reset")?.addEventListener("click", () => zoom.resetCanvasView());

  const slider = document.getElementById("refresh-slider") as HTMLInputElement | null;
  const refreshLabel = document.getElementById("refresh-label");
  const dialCircle = document.getElementById("dial-progress") as SVGCircleElement | null;

  slider?.addEventListener("input", () => {
    const idx = Math.min(REFRESH_PRESETS_MS.length - 1, Math.max(0, Number(slider.value)));
    const ms = REFRESH_PRESETS_MS[idx] ?? 2000;
    if (refreshLabel) refreshLabel.textContent = formatIntervalSec(ms);
    store.setRefreshIntervalMs(ms);
  });

  document.getElementById("btn-refresh-now")?.addEventListener("click", () => store.commitLiveTickNow());
  document.getElementById("btn-pause")?.addEventListener("click", () => store.togglePaused());

  const searchInput = document.getElementById("flow-search") as HTMLInputElement | null;
  searchInput?.addEventListener("input", () => store.setSearchQuery(searchInput.value));

  const protoSelect = document.getElementById("flow-proto-filter") as HTMLSelectElement | null;
  protoSelect?.addEventListener("change", () => {
    const val = (protoSelect.value as "ALL" | "TCP" | "UDP" | "ICMP") || "ALL";
    store.setProtocolFilter(val);
  });

  const activeOnlyChk = document.getElementById("flow-active-only") as HTMLInputElement | null;
  activeOnlyChk?.addEventListener("change", () => store.setActiveOnly(activeOnlyChk.checked));

  const urlOnlyChk = document.getElementById("flow-url-only") as HTMLInputElement | null;
  urlOnlyChk?.addEventListener("change", () => store.setUrlOnly(urlOnlyChk.checked));

  document.querySelectorAll<HTMLButtonElement>("[data-direction]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const dir = (btn.dataset["direction"] ?? "BOTH") as TrafficDirection;
      store.setDirection(dir);
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-segment]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const seg = (btn.dataset["segment"] ?? "ALL") as TrafficSegment | "ALL";
      store.setSegmentFilter(seg);
    });
  });

  document.querySelectorAll<HTMLElement>("[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const col = (th.dataset["sort"] ?? "down") as FlowSortColumn;
      store.toggleSortColumn(col);
    });
  });

  window.addEventListener("keydown", (ev: KeyboardEvent) => {
    if (ev.key === "Escape") {
      if (diagModal.classList.contains("open")) {
        diagModal.classList.remove("open");
      } else {
        store.clearSelection();
      }
    } else if (ev.ctrlKey && (ev.key === "=" || ev.key === "+")) {
      ev.preventDefault();
      zoom.stepUiZoom(1);
    } else if (ev.ctrlKey && ev.key === "-") {
      ev.preventDefault();
      zoom.stepUiZoom(-1);
    } else if (ev.ctrlKey && ev.key === "0") {
      ev.preventDefault();
      zoom.resetUiZoom();
    }
  });

  window.addEventListener("resize", () => {
    clusterView.syncLayout();
    chartsView.render();
    diagView.refreshMapLayout();
  });

  const circumference = 2 * Math.PI * 8;
  const animate = (now: number): void => {
    clusterView.renderFrame();
    worldView.renderFrame();
    if (dialCircle) {
      const progress = store.getRefreshProgress(now);
      dialCircle.style.strokeDashoffset = `${circumference * (1 - progress)}`;
    }
    requestAnimationFrame(animate);
  };

  store.connect();
  requestAnimationFrame(animate);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootstrap);
} else {
  bootstrap();
}
