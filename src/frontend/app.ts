import type { TrafficSegment } from "./contracts.js";
import { ClusterGraphView } from "./canvas_clusters.js";
import { TimelineChartsView } from "./canvas_timeline.js";
import { ClusterTreeView } from "./cluster_tree.js";
import { InspectorView } from "./inspector.js";
import { LogDrawerView } from "./log_drawer.js";
import { ProfilerStore, REFRESH_PRESETS_MS, type SortColumn } from "./state.js";

function formatIntervalSec(ms: number): string {
  return ms < 1000 ? `${(ms / 1000).toFixed(2)}s` : `${(ms / 1000).toFixed(1)}s`;
}

function bootstrap(): void {
  const store = new ProfilerStore();

  const clusterCanvas = document.getElementById("cluster-canvas") as HTMLCanvasElement | null;
  const clusterTooltip = document.getElementById("cluster-tooltip");
  const treeOverlay = document.getElementById("cluster-tree-overlay");
  const waveCanvas = document.getElementById("wave-canvas") as HTMLCanvasElement | null;
  const histCanvas = document.getElementById("hist-canvas") as HTMLCanvasElement | null;

  if (!clusterCanvas || !clusterTooltip || !treeOverlay || !waveCanvas || !histCanvas) {
    throw new Error("Required telemetry UI elements missing");
  }

  const clusterView = new ClusterGraphView(clusterCanvas, clusterTooltip, store);
  const treeView = new ClusterTreeView(treeOverlay, store);
  const chartsView = new TimelineChartsView(waveCanvas, histCanvas, store);
  const inspectorView = new InspectorView(store);
  const logDrawerView = new LogDrawerView(store);

  store.subscribe(() => {
    clusterView.syncLayout();
    treeView.render();
    chartsView.render();
    inspectorView.render();
    logDrawerView.render();
  });

  const slider = document.getElementById("refresh-slider") as HTMLInputElement | null;
  const refreshLabel = document.getElementById("refresh-label");
  const dialCircle = document.getElementById("dial-progress") as SVGCircleElement | null;

  slider?.addEventListener("input", () => {
    const idx = Math.min(REFRESH_PRESETS_MS.length - 1, Math.max(0, Number(slider.value)));
    const ms = REFRESH_PRESETS_MS[idx] ?? 2000;
    if (refreshLabel) {
      refreshLabel.textContent = formatIntervalSec(ms);
    }
    store.setRefreshIntervalMs(ms);
  });

  document.getElementById("btn-refresh-now")?.addEventListener("click", () => {
    store.commitLiveTickNow();
  });

  document.getElementById("btn-pause")?.addEventListener("click", () => {
    store.togglePaused();
  });

  const searchInput = document.getElementById("flow-search") as HTMLInputElement | null;
  searchInput?.addEventListener("input", () => {
    store.setSearchQuery(searchInput.value);
  });

  document.querySelectorAll<HTMLButtonElement>("[data-segment]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const seg = (btn.dataset["segment"] ?? "ALL") as TrafficSegment | "ALL";
      store.setSegmentFilter(seg);
    });
  });

  document.querySelectorAll<HTMLElement>("[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const col = (th.dataset["sort"] ?? "throughput") as SortColumn;
      document.querySelectorAll("[data-sort]").forEach((el) => el.classList.remove("sorted"));
      th.classList.add("sorted");
      store.setSortColumn(col);
    });
  });

  window.addEventListener("keydown", (ev: KeyboardEvent) => {
    if (ev.key === "Escape") {
      store.clearSelection();
    }
  });

  window.addEventListener("resize", () => {
    clusterView.syncLayout();
    chartsView.render();
  });

  const circumference = 2 * Math.PI * 8;
  const animate = (now: number): void => {
    clusterView.renderFrame();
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
