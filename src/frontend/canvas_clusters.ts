import {
  SEGMENT_STYLES,
  directionalRate,
  formatRate,
  type TrafficSegment
} from "./contracts.js";
import {
  drawCanvasHeaderLegend,
  drawDirectionalEdge,
  drawHubNode,
  type HubEdge,
  type HubNode,
  type SegmentShare
} from "./canvas_conduits.js";
import type { ProfilerStore } from "./state.js";
import type { ZoomController } from "./zoom.js";

const ALL_SEGMENTS: readonly TrafficSegment[] = [
  "STREAMING_BULK",
  "WEB_API_BURST",
  "INTERACTIVE_REALTIME",
  "CONTROL_SIGNALING"
];

export class ClusterGraphView {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly tooltip: HTMLElement;
  private readonly store: ProfilerStore;
  private readonly zoom: ZoomController;

  private readonly nodeCache = new Map<string, HubNode>();
  private activeNodes: HubNode[] = [];
  private activeEdges: HubEdge[] = [];
  private hoveredNode: HubNode | null = null;
  private phase = 0;

  private dragging = false;
  private dragMoved = false;
  private lastDragX = 0;
  private lastDragY = 0;

  public constructor(
    canvas: HTMLCanvasElement,
    tooltip: HTMLElement,
    store: ProfilerStore,
    zoom: ZoomController
  ) {
    this.canvas = canvas;
    const context = canvas.getContext("2d");
    if (!context) {
      throw new Error("2D canvas unavailable");
    }
    this.ctx = context;
    this.tooltip = tooltip;
    this.store = store;
    this.zoom = zoom;
    this.bindPointerEvents();
  }

  public syncLayout(): void {
    const tick = this.store.getTick();
    const rect = this.canvas.getBoundingClientRect();
    const w = Math.max(360, rect.width);
    const h = Math.max(280, rect.height);
    if (!tick) return;

    const segFilter = this.store.getSegmentFilter();
    const dir = this.store.getDirection();

    const filteredClusters = tick.clusters.filter((c) => {
      if (segFilter !== "ALL" && c.dominantSegment !== segFilter) return false;
      if (dir === "INGRESS" && c.bytesOutPerSec > 0 && c.bytesInPerSec === 0) return false;
      if (dir === "EGRESS" && c.bytesInPerSec > 0 && c.bytesOutPerSec === 0) return false;
      return true;
    });

    const segTotals = new Map<
      TrafficSegment,
      { bpsIn: number; bpsOut: number; pps: number; clusters: number; flows: number }
    >();
    for (const seg of ALL_SEGMENTS) {
      segTotals.set(seg, { bpsIn: 0, bpsOut: 0, pps: 0, clusters: 0, flows: 0 });
    }

    interface ProcAgg {
      pid: number;
      bpsIn: number;
      bpsOut: number;
      pps: number;
      clusters: number;
      flows: number;
      bySeg: Map<TrafficSegment, { bpsIn: number; bpsOut: number; pps: number; flows: number }>;
    }
    const procMap = new Map<string, ProcAgg>();

    for (const c of filteredClusters) {
      const st = segTotals.get(c.dominantSegment);
      if (st) {
        st.bpsIn += c.bytesInPerSec;
        st.bpsOut += c.bytesOutPerSec;
        st.pps += c.packetsPerSec;
        st.clusters += 1;
        st.flows += c.flowCount;
      }

      let pa = procMap.get(c.processName);
      if (!pa) {
        pa = { pid: c.pid, bpsIn: 0, bpsOut: 0, pps: 0, clusters: 0, flows: 0, bySeg: new Map() };
        procMap.set(c.processName, pa);
      }
      pa.bpsIn += c.bytesInPerSec;
      pa.bpsOut += c.bytesOutPerSec;
      pa.pps += c.packetsPerSec;
      pa.clusters += 1;
      pa.flows += c.flowCount;

      const prevSeg = pa.bySeg.get(c.dominantSegment) ?? { bpsIn: 0, bpsOut: 0, pps: 0, flows: 0 };
      prevSeg.bpsIn += c.bytesInPerSec;
      prevSeg.bpsOut += c.bytesOutPerSec;
      prevSeg.pps += c.packetsPerSec;
      prevSeg.flows += c.flowCount;
      pa.bySeg.set(c.dominantSegment, prevSeg);
    }

    const activeSegments = ALL_SEGMENTS.filter((seg) => {
      if (segFilter !== "ALL" && seg !== segFilter) return false;
      const st = segTotals.get(seg);
      return st !== undefined && (st.flows > 0 || segFilter === seg);
    });

    const nextNodes: HubNode[] = [];
    const segNodes = new Map<TrafficSegment, HubNode>();
    const topPad = 60;
    const usableH = Math.max(200, h - topPad - 52);

    const segCount = Math.max(1, activeSegments.length);
    activeSegments.forEach((seg, idx) => {
      const st = segTotals.get(seg)!;
      const style = SEGMENT_STYLES[seg];
      const ty = topPad + (usableH * (idx + 0.5)) / segCount;
      const node = this.upsertNode(`seg:${seg}`, {
        kind: "segment",
        title: style.label,
        subtitle: `${st.clusters} clusters · ${st.flows} flows`,
        badgeText: style.shortLabel,
        targetX: Math.max(125, w * 0.19),
        targetY: ty,
        radius: 25,
        color: style.color,
        glow: style.glow,
        bytesIn: st.bpsIn,
        bytesOut: st.bpsOut,
        pps: st.pps,
        clusters: st.clusters,
        flows: st.flows,
        processName: "",
        segment: seg,
        shares: [{ segment: seg, weight: 1 }],
        boxW: 170,
        boxH: 54
      });
      segNodes.set(seg, node);
      nextNodes.push(node);
    });

    const maxProcs = Math.max(4, Math.min(8, Math.floor(usableH / 104) * 2));
    const procs = Array.from(procMap.entries())
      .sort(
        (a, b) =>
          directionalRate(b[1].bpsIn, b[1].bpsOut, dir) -
            directionalRate(a[1].bpsIn, a[1].bpsOut, dir) || b[1].flows - a[1].flows
      )
      .slice(0, maxProcs);

    const useTwoCols = procs.length > 3 && w >= 540;
    const colCount = useTwoCols ? 2 : 1;
    const rowsPerCol = Math.ceil(procs.length / colCount);
    const nextEdges: HubEdge[] = [];

    procs.forEach(([procName, pa], idx) => {
      const col = useTwoCols ? idx % 2 : 0;
      const row = useTwoCols ? Math.floor(idx / 2) : idx;
      const tx = useTwoCols ? (col === 0 ? w * 0.56 : w * 0.83) : w * 0.68;
      const stagger = useTwoCols && col === 1 && rowsPerCol > 1 ? 24 : 0;
      const ty = topPad + (usableH * (row + 0.5)) / Math.max(1, rowsPerCol) + stagger;

      let dominantSeg: TrafficSegment = "CONTROL_SIGNALING";
      let bestWeight = -1;
      const shares: SegmentShare[] = [];
      for (const [seg, sm] of pa.bySeg.entries()) {
        const weight = directionalRate(sm.bpsIn, sm.bpsOut, dir) + sm.flows * 32;
        shares.push({ segment: seg, weight: Math.max(1, weight) });
        if (weight > bestWeight) {
          bestWeight = weight;
          dominantSeg = seg;
        }
      }

      const style = SEGMENT_STYLES[dominantSeg];
      const activeBps = directionalRate(pa.bpsIn, pa.bpsOut, dir);
      const radius = Math.min(31, Math.max(21, 19 + Math.log10(activeBps + 10) * 1.9));

      const pNode = this.upsertNode(`proc:${procName}`, {
        kind: "process",
        title: procName,
        subtitle: `${pa.clusters} clusters · ${pa.flows} flows`,
        badgeText: `${pa.clusters}`,
        targetX: tx,
        targetY: Math.min(h - 58, ty),
        radius,
        color: style.color,
        glow: style.glow,
        bytesIn: pa.bpsIn,
        bytesOut: pa.bpsOut,
        pps: pa.pps,
        clusters: pa.clusters,
        flows: pa.flows,
        processName: procName,
        segment: dominantSeg,
        shares,
        boxW: 185,
        boxH: 54
      });
      nextNodes.push(pNode);

      for (const [seg, sm] of pa.bySeg.entries()) {
        const sNode = segNodes.get(seg);
        if (!sNode) continue;
        nextEdges.push({
          from: sNode,
          to: pNode,
          bytesIn: sm.bpsIn,
          bytesOut: sm.bpsOut,
          pps: sm.pps
        });
      }
    });

    this.activeNodes = nextNodes;
    this.activeEdges = nextEdges;
  }

  public renderFrame(): void {
    const dpr = window.devicePixelRatio || 1;
    const rect = this.canvas.getBoundingClientRect();
    const w = Math.max(320, Math.floor(rect.width));
    const h = Math.max(240, Math.floor(rect.height));

    if (this.canvas.width !== Math.floor(w * dpr) || this.canvas.height !== Math.floor(h * dpr)) {
      this.canvas.width = Math.floor(w * dpr);
      this.canvas.height = Math.floor(h * dpr);
      this.syncLayout();
    }

    const ctx = this.ctx;
    const uiScale = this.zoom.getUiScale();
    const cz = this.zoom.getCanvasZoom();
    const pan = this.zoom.getCanvasPan();
    const dir = this.store.getDirection();

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    ctx.fillStyle = "rgba(163, 172, 185, 0.07)";
    for (let x = 24; x < w; x += 32) {
      for (let y = 36; y < h; y += 32) {
        ctx.fillRect(x, y, 1.2, 1.2);
      }
    }
    drawCanvasHeaderLegend(ctx, w, dir, uiScale);

    this.phase = (this.phase + 0.009) % 1;
    for (const node of this.activeNodes) {
      node.x += (node.targetX - node.x) * 0.16;
      node.y += (node.targetY - node.y) * 0.16;
    }

    if (this.activeNodes.length === 0) {
      ctx.fillStyle = "#949eae";
      ctx.font = `500 ${Math.round(14 * uiScale)}px 'Segoe UI', system-ui, sans-serif`;
      ctx.textAlign = "center";
      ctx.fillText("No active flows match current direction / segment filter.", w / 2, h / 2);
      ctx.restore();
      return;
    }

    ctx.save();
    ctx.translate(pan.x, pan.y);
    ctx.scale(cz, cz);

    const selectedProc = this.store.getSelectedProcess();
    for (const edge of this.activeEdges) {
      const dimmed = selectedProc !== null && edge.to.processName !== selectedProc;
      drawDirectionalEdge(ctx, edge, dir, this.phase, dimmed);
    }

    for (const node of this.activeNodes) {
      const selected = node.kind === "process" && selectedProc === node.processName;
      const dimmed =
        selectedProc !== null && node.kind === "process" && node.processName !== selectedProc;
      drawHubNode(ctx, node, dir, uiScale, selected, dimmed, this.hoveredNode === node);
    }

    ctx.restore();
    ctx.restore();
  }

  private upsertNode(key: string, props: Omit<HubNode, "id" | "x" | "y">): HubNode {
    const existing = this.nodeCache.get(key);
    if (existing) {
      Object.assign(existing, props);
      return existing;
    }
    const created: HubNode = { id: key, x: props.targetX, y: props.targetY, ...props };
    this.nodeCache.set(key, created);
    return created;
  }

  private toWorldCoords(screenX: number, screenY: number): { x: number; y: number } {
    const cz = this.zoom.getCanvasZoom();
    const pan = this.zoom.getCanvasPan();
    return { x: (screenX - pan.x) / cz, y: (screenY - pan.y) / cz };
  }

  private bindPointerEvents(): void {
    this.canvas.addEventListener("wheel", (ev: WheelEvent) => {
      ev.preventDefault();
      const rect = this.canvas.getBoundingClientRect();
      const mx = ev.clientX - rect.left;
      const my = ev.clientY - rect.top;
      this.zoom.stepCanvasZoom(ev.deltaY < 0 ? 1.12 : 0.89, mx, my);
    }, { passive: false });

    this.canvas.addEventListener("mousedown", (ev: MouseEvent) => {
      if (ev.button !== 0) return;
      this.dragging = true;
      this.dragMoved = false;
      this.lastDragX = ev.clientX;
      this.lastDragY = ev.clientY;
    });

    window.addEventListener("mouseup", () => {
      this.dragging = false;
    });

    this.canvas.addEventListener("mousemove", (ev: MouseEvent) => {
      const rect = this.canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;

      if (this.dragging) {
        const dx = ev.clientX - this.lastDragX;
        const dy = ev.clientY - this.lastDragY;
        if (Math.abs(dx) + Math.abs(dy) > 3) {
          this.dragMoved = true;
          this.zoom.addCanvasPan(dx, dy);
          this.lastDragX = ev.clientX;
          this.lastDragY = ev.clientY;
        }
      }

      const world = this.toWorldCoords(sx, sy);
      this.hoveredNode = this.hitTest(world.x, world.y);
      this.canvas.style.cursor = this.dragging
        ? "grabbing"
        : this.hoveredNode
          ? "pointer"
          : "grab";

      if (this.hoveredNode && !this.dragging) {
        const n = this.hoveredNode;
        const hint = n.kind === "process" ? "Click to explore endpoint tree" : "Click to filter segment";
        this.tooltip.innerHTML =
          `<div class="tt-title">${n.title}</div>` +
          `<div class="tt-meta">${n.clusters} clusters · ${n.flows} flows (${n.pps} pkt/s)</div>` +
          `<div class="tt-rates">↓ In: ${formatRate(n.bytesIn)} &nbsp;|&nbsp; ↑ Out: ${formatRate(n.bytesOut)}</div>` +
          `<div class="tt-hint">${hint}</div>`;
        this.tooltip.style.display = "block";
        this.tooltip.style.left = `${Math.min(rect.width - 270, Math.max(10, sx + 16))}px`;
        this.tooltip.style.top = `${Math.max(10, sy - 24)}px`;
      } else {
        this.tooltip.style.display = "none";
      }
    });

    this.canvas.addEventListener("mouseleave", () => {
      this.hoveredNode = null;
      this.tooltip.style.display = "none";
    });

    this.canvas.addEventListener("click", (ev: MouseEvent) => {
      if (this.dragMoved) return;
      const rect = this.canvas.getBoundingClientRect();
      const world = this.toWorldCoords(ev.clientX - rect.left, ev.clientY - rect.top);
      const hit = this.hitTest(world.x, world.y);
      if (!hit) return;
      if (hit.kind === "process") {
        this.store.selectProcess(hit.processName);
      } else {
        const next = this.store.getSegmentFilter() === hit.segment ? "ALL" : hit.segment;
        this.store.setSegmentFilter(next);
      }
    });
  }

  private hitTest(wx: number, wy: number): HubNode | null {
    for (let i = this.activeNodes.length - 1; i >= 0; i--) {
      const n = this.activeNodes[i];
      if (!n) continue;
      const dx = wx - n.x;
      const dy = wy - n.y;
      const inCircle = dx * dx + dy * dy <= (n.radius + 8) * (n.radius + 8);
      const inCard =
        Math.abs(dx) <= n.boxW / 2 &&
        wy >= n.y + n.radius + 6 &&
        wy <= n.y + n.radius + 8 + n.boxH;
      if (inCircle || inCard) return n;
    }
    return null;
  }
}
