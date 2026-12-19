import {
  SEGMENT_STYLES,
  formatRate,
  type TrafficSegment
} from "./contracts.js";
import type { ProfilerStore } from "./state.js";

const ALL_SEGMENTS: readonly TrafficSegment[] = [
  "STREAMING_BULK",
  "WEB_API_BURST",
  "INTERACTIVE_REALTIME",
  "CONTROL_SIGNALING"
];

interface SegmentShare {
  readonly segment: TrafficSegment;
  readonly weight: number;
}

interface HubNode {
  id: string;
  kind: "segment" | "process";
  title: string;
  subtitle: string;
  badgeText: string;
  x: number;
  y: number;
  targetX: number;
  targetY: number;
  radius: number;
  color: string;
  glow: string;
  bytesIn: number;
  bytesOut: number;
  pps: number;
  clusters: number;
  flows: number;
  processName: string;
  segment: TrafficSegment;
  shares: SegmentShare[];
}

interface HubEdge {
  from: HubNode;
  to: HubNode;
  bytesIn: number;
  bytesOut: number;
  pps: number;
  color: string;
}

export class ClusterGraphView {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly tooltip: HTMLElement;
  private readonly store: ProfilerStore;

  private readonly nodeCache = new Map<string, HubNode>();
  private activeNodes: HubNode[] = [];
  private activeEdges: HubEdge[] = [];
  private hoveredNode: HubNode | null = null;
  private phase = 0;

  public constructor(canvas: HTMLCanvasElement, tooltip: HTMLElement, store: ProfilerStore) {
    this.canvas = canvas;
    const context = canvas.getContext("2d");
    if (!context) {
      throw new Error("2D canvas unavailable");
    }
    this.ctx = context;
    this.tooltip = tooltip;
    this.store = store;
    this.bindPointerEvents();
  }

  public syncLayout(): void {
    const tick = this.store.getTick();
    const rect = this.canvas.getBoundingClientRect();
    const w = Math.max(360, rect.width);
    const h = Math.max(280, rect.height);
    if (!tick) {
      return;
    }

    const segFilter = this.store.getSegmentFilter();
    const filteredClusters = tick.clusters.filter(
      (c) => segFilter === "ALL" || c.dominantSegment === segFilter
    );

    const segTotals = new Map<TrafficSegment, { bpsIn: number; bpsOut: number; pps: number; clusters: number; flows: number }>();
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
        pa = {
          pid: c.pid,
          bpsIn: 0,
          bpsOut: 0,
          pps: 0,
          clusters: 0,
          flows: 0,
          bySeg: new Map()
        };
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
    const topPad = 56;
    const usableH = Math.max(180, h - topPad - 36);

    const segCount = Math.max(1, activeSegments.length);
    activeSegments.forEach((seg, idx) => {
      const st = segTotals.get(seg)!;
      const style = SEGMENT_STYLES[seg];
      const ty = topPad + (usableH * (idx + 0.5)) / segCount;
      const totalBps = st.bpsIn + st.bpsOut;
      const node = this.upsertNode(`seg:${seg}`, {
        kind: "segment",
        title: style.label,
        subtitle: `${formatRate(totalBps)} · ${st.flows} flows`,
        badgeText: style.shortLabel,
        targetX: Math.max(115, w * 0.2),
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
        shares: [{ segment: seg, weight: 1 }]
      });
      segNodes.set(seg, node);
      nextNodes.push(node);
    });

    const maxProcs = Math.max(4, Math.min(10, Math.floor(usableH / 86) * 2));
    const procs = Array.from(procMap.entries())
      .sort((a, b) => b[1].bpsIn + b[1].bpsOut - (a[1].bpsIn + a[1].bpsOut) || b[1].flows - a[1].flows)
      .slice(0, maxProcs);

    const useTwoCols = procs.length > 4 && w >= 520;
    const colCount = useTwoCols ? 2 : 1;
    const rowsPerCol = Math.ceil(procs.length / colCount);
    const nextEdges: HubEdge[] = [];

    procs.forEach(([procName, pa], idx) => {
      const col = useTwoCols ? idx % 2 : 0;
      const row = useTwoCols ? Math.floor(idx / 2) : idx;
      const tx = useTwoCols ? (col === 0 ? w * 0.57 : w * 0.83) : w * 0.68;
      const stagger = useTwoCols && col === 1 && rowsPerCol > 1 ? 22 : 0;
      const ty = topPad + (usableH * (row + 0.5)) / Math.max(1, rowsPerCol) + stagger;

      let dominantSeg: TrafficSegment = "CONTROL_SIGNALING";
      let bestWeight = -1;
      const shares: SegmentShare[] = [];
      for (const [seg, sm] of pa.bySeg.entries()) {
        const weight = sm.bpsIn + sm.bpsOut + sm.flows * 32;
        shares.push({ segment: seg, weight: Math.max(1, weight) });
        if (weight > bestWeight) {
          bestWeight = weight;
          dominantSeg = seg;
        }
      }

      const style = SEGMENT_STYLES[dominantSeg];
      const totalBps = pa.bpsIn + pa.bpsOut;
      const radius = Math.min(30, Math.max(21, 19 + Math.log10(totalBps + 10) * 1.8));
      const ratePart = totalBps > 0 ? `${formatRate(totalBps)} · ` : "";

      const pNode = this.upsertNode(`proc:${procName}`, {
        kind: "process",
        title: procName,
        subtitle: `${ratePart}${pa.clusters} clusters · ${pa.flows} flows`,
        badgeText: `${pa.clusters}`,
        targetX: tx,
        targetY: Math.min(h - 44, ty),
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
        shares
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
          pps: sm.pps,
          color: SEGMENT_STYLES[seg].color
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
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    this.drawBackdrop(ctx, w, h);
    this.phase = (this.phase + 0.01) % 1;

    for (const node of this.activeNodes) {
      node.x += (node.targetX - node.x) * 0.16;
      node.y += (node.targetY - node.y) * 0.16;
    }

    if (this.activeNodes.length === 0) {
      ctx.fillStyle = "#94a3b8";
      ctx.font = "500 15px 'Segoe UI', system-ui, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("Waiting for active network activity...", w / 2, h / 2);
      ctx.restore();
      return;
    }

    const selectedProc = this.store.getSelectedProcess();
    for (const edge of this.activeEdges) {
      const dimmed = selectedProc !== null && edge.to.processName !== selectedProc;
      this.drawConduit(ctx, edge, dimmed);
    }

    for (const node of this.activeNodes) {
      const selected = node.kind === "process" && selectedProc === node.processName;
      const dimmed =
        selectedProc !== null &&
        node.kind === "process" &&
        node.processName !== selectedProc;
      this.drawNode(ctx, node, selected, dimmed, this.hoveredNode === node);
    }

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

  private drawBackdrop(ctx: CanvasRenderingContext2D, w: number, h: number): void {
    ctx.fillStyle = "rgba(163, 172, 185, 0.08)";
    for (let x = 24; x < w; x += 32) {
      for (let y = 24; y < h; y += 32) {
        ctx.fillRect(x, y, 1.2, 1.2);
      }
    }
    ctx.font = "600 12px Consolas, monospace";
    ctx.fillStyle = "#828c9c";
    ctx.textAlign = "left";
    ctx.fillText("BEHAVIORAL SEGMENTS", 20, 24);
    ctx.textAlign = "right";
    ctx.fillText("ACTIVE PROCESSES · CLICK A NODE TO OPEN TREE", w - 20, 24);
  }

  private drawConduit(ctx: CanvasRenderingContext2D, edge: HubEdge, dimmed: boolean): void {
    const { x: x1, y: y1 } = edge.from;
    const { x: x2, y: y2 } = edge.to;
    const cx1 = x1 + (x2 - x1) * 0.42;
    const cx2 = x1 + (x2 - x1) * 0.58;
    const totalBps = edge.bytesIn + edge.bytesOut;

    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.bezierCurveTo(cx1, y1, cx2, y2, x2, y2);
    ctx.strokeStyle = edge.color;
    ctx.globalAlpha = dimmed ? 0.07 : totalBps > 0 ? 0.36 : 0.18;
    ctx.lineWidth = Math.min(4.5, 1.3 + Math.log10(totalBps + 10) * 0.55);
    ctx.stroke();

    if (!dimmed && (totalBps > 32 || edge.pps > 0)) {
      const inbound = edge.bytesIn >= edge.bytesOut;
      const count = totalBps > 150000 ? 3 : 2;
      ctx.globalAlpha = 0.92;
      ctx.fillStyle = edge.color;
      for (let i = 0; i < count; i++) {
        const rawT = (this.phase + i / count) % 1;
        const t = inbound ? rawT : 1 - rawT;
        const mt = 1 - t;
        const px = mt * mt * mt * x1 + 3 * mt * mt * t * cx1 + 3 * mt * t * t * cx2 + t * t * t * x2;
        const py = mt * mt * mt * y1 + 3 * mt * mt * t * y1 + 3 * mt * t * t * y2 + t * t * t * y2;
        ctx.beginPath();
        ctx.arc(px, py, 2.8, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.globalAlpha = 1;
  }

  private drawNode(ctx: CanvasRenderingContext2D, node: HubNode, selected: boolean, dimmed: boolean, hovered: boolean): void {
    ctx.globalAlpha = dimmed ? 0.25 : 1;

    ctx.beginPath();
    ctx.arc(node.x, node.y, node.radius + (hovered || selected ? 9 : 5), 0, Math.PI * 2);
    ctx.fillStyle = node.glow;
    ctx.fill();

    ctx.beginPath();
    ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
    ctx.fillStyle = "#222730";
    ctx.fill();

    let startAngle = -Math.PI / 2;
    const totalWeight = node.shares.reduce((acc, s) => acc + s.weight, 0) || 1;
    for (const sh of node.shares) {
      const slice = (sh.weight / totalWeight) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(node.x, node.y, node.radius, startAngle, startAngle + slice);
      ctx.strokeStyle = selected ? "#e6e8ec" : SEGMENT_STYLES[sh.segment].color;
      ctx.lineWidth = selected || hovered ? 3.4 : 2.4;
      ctx.stroke();
      startAngle += slice;
    }

    ctx.font = node.kind === "process" ? "700 13.5px Consolas, monospace" : "700 10.5px Consolas, monospace";
    ctx.fillStyle = "#e6e8ec";
    ctx.textAlign = "center";
    ctx.fillText(node.badgeText, node.x, node.y + 4.5);

    this.drawLabelPill(ctx, node, hovered || selected);
    ctx.globalAlpha = 1;
  }

  private drawLabelPill(ctx: CanvasRenderingContext2D, node: HubNode, highlighted: boolean): void {
    ctx.font = "600 14px 'Segoe UI', system-ui, sans-serif";
    const title = node.title.length > 24 ? `${node.title.slice(0, 23)}…` : node.title;
    const titleW = ctx.measureText(title).width;

    ctx.font = "500 12px Consolas, monospace";
    const subW = ctx.measureText(node.subtitle).width;
    const boxW = Math.max(titleW, subW) + 22;
    const boxH = 42;
    const bx = node.x - boxW / 2;
    const by = node.y + node.radius + 8;

    ctx.fillStyle = highlighted ? "#262c36" : "rgba(26, 30, 37, 0.92)";
    ctx.strokeStyle = highlighted ? node.color : "#363e4b";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect(bx, by, boxW, boxH, 6);
    ctx.fill();
    ctx.stroke();

    ctx.textAlign = "center";
    ctx.font = "600 14px 'Segoe UI', system-ui, sans-serif";
    ctx.fillStyle = "#e6e8ec";
    ctx.fillText(title, node.x, by + 17);

    ctx.font = "500 12px Consolas, monospace";
    ctx.fillStyle = "#a3acb9";
    ctx.fillText(node.subtitle, node.x, by + 34);
  }

  private bindPointerEvents(): void {
    this.canvas.addEventListener("mousemove", (ev: MouseEvent) => {
      const rect = this.canvas.getBoundingClientRect();
      const mx = ev.clientX - rect.left;
      const my = ev.clientY - rect.top;
      this.hoveredNode = this.hitTest(mx, my);
      this.canvas.style.cursor = this.hoveredNode ? "pointer" : "default";

      if (this.hoveredNode) {
        const n = this.hoveredNode;
        const actionHint = n.kind === "process" ? "Click to open endpoint tree" : "Click to filter by segment";
        this.tooltip.innerHTML =
          `<div class="tt-title">${n.title}</div>` +
          `<div class="tt-meta">${n.clusters} clusters · ${n.flows} active flows</div>` +
          `<div class="tt-rates">↓ ${formatRate(n.bytesIn)} &nbsp; ↑ ${formatRate(n.bytesOut)} &nbsp; (${n.pps} pkt/s)</div>` +
          `<div class="tt-hint">${actionHint}</div>`;
        this.tooltip.style.display = "block";
        this.tooltip.style.left = `${Math.min(rect.width - 260, Math.max(10, mx + 16))}px`;
        this.tooltip.style.top = `${Math.max(10, my - 24)}px`;
      } else {
        this.tooltip.style.display = "none";
      }
    });

    this.canvas.addEventListener("mouseleave", () => {
      this.hoveredNode = null;
      this.tooltip.style.display = "none";
    });

    this.canvas.addEventListener("click", (ev: MouseEvent) => {
      const rect = this.canvas.getBoundingClientRect();
      const hit = this.hitTest(ev.clientX - rect.left, ev.clientY - rect.top);
      if (!hit) {
        return;
      }
      if (hit.kind === "process") {
        this.store.selectProcess(hit.processName);
      } else {
        const next = this.store.getSegmentFilter() === hit.segment ? "ALL" : hit.segment;
        this.store.setSegmentFilter(next);
      }
    });
  }

  private hitTest(mx: number, my: number): HubNode | null {
    for (let i = this.activeNodes.length - 1; i >= 0; i--) {
      const n = this.activeNodes[i];
      if (!n) continue;
      const dx = mx - n.x;
      const dy = my - n.y;
      const inCircle = dx * dx + dy * dy <= (n.radius + 8) * (n.radius + 8);
      const inLabel = Math.abs(dx) <= 95 && my >= n.y + n.radius + 5 && my <= n.y + n.radius + 46;
      if (inCircle || inLabel) {
        return n;
      }
    }
    return null;
  }
}
