import {
  DIRECTION_COLORS,
  SEGMENT_STYLES,
  formatRate,
  type TrafficDirection,
  type TrafficSegment
} from "./contracts.js";

export interface SegmentShare {
  readonly segment: TrafficSegment;
  readonly weight: number;
}

export interface HubNode {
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
  boxW: number;
  boxH: number;
}

export interface HubEdge {
  from: HubNode;
  to: HubNode;
  bytesIn: number;
  bytesOut: number;
  pps: number;
}

interface BezierPoint {
  readonly x: number;
  readonly y: number;
  readonly tx: number;
  readonly ty: number;
}

function evalCubic(
  x0: number,
  y0: number,
  cx1: number,
  cy1: number,
  cx2: number,
  cy2: number,
  x3: number,
  y3: number,
  t: number
): BezierPoint {
  const mt = 1 - t;
  const x = mt * mt * mt * x0 + 3 * mt * mt * t * cx1 + 3 * mt * t * t * cx2 + t * t * t * x3;
  const y = mt * mt * mt * y0 + 3 * mt * mt * t * cy1 + 3 * mt * t * t * cy2 + t * t * t * y3;
  const tx = 3 * mt * mt * (cx1 - x0) + 6 * mt * t * (cx2 - cx1) + 3 * t * t * (x3 - cx2);
  const ty = 3 * mt * mt * (cy1 - y0) + 6 * mt * t * (cy2 - cy1) + 3 * t * t * (y3 - cy2);
  return { x, y, tx, ty };
}

function drawArrowhead(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  angle: number,
  size: number,
  color: string
): void {
  ctx.save();
  ctx.translate(x, y);
  ctx.rotate(angle);
  ctx.beginPath();
  ctx.moveTo(size, 0);
  ctx.lineTo(-size * 0.85, -size * 0.62);
  ctx.lineTo(-size * 0.45, 0);
  ctx.lineTo(-size * 0.85, size * 0.62);
  ctx.closePath();
  ctx.fillStyle = color;
  ctx.fill();
  ctx.restore();
}

export function drawCanvasHeaderLegend(
  ctx: CanvasRenderingContext2D,
  w: number,
  direction: TrafficDirection,
  uiScale: number
): void {
  const fs = Math.round(11.5 * uiScale);
  ctx.font = `600 ${fs}px Consolas, monospace`;
  ctx.fillStyle = "#8a94a6";
  ctx.textAlign = "left";
  ctx.fillText("NETWORK SEGMENTS", 18, 22);

  ctx.textAlign = "center";
  const mid = w * 0.48;
  if (direction === "BOTH" || direction === "INGRESS") {
    ctx.fillStyle = DIRECTION_COLORS.ingress;
    const xPos = direction === "BOTH" ? mid - 95 : mid;
    ctx.fillText("──▶ INGRESS (Download)", xPos, 22);
  }
  if (direction === "BOTH" || direction === "EGRESS") {
    ctx.fillStyle = DIRECTION_COLORS.egress;
    const xPos = direction === "BOTH" ? mid + 95 : mid;
    ctx.fillText("◀── EGRESS (Upload)", xPos, 22);
  }

  ctx.fillStyle = "#8a94a6";
  ctx.textAlign = "right";
  ctx.fillText("LOCAL PROCESSES (CLICK FOR TREE)", w - 18, 22);
}

export function drawDirectionalEdge(
  ctx: CanvasRenderingContext2D,
  edge: HubEdge,
  direction: TrafficDirection,
  phase: number,
  dimmed: boolean
): void {
  const { x: x1, y: y1 } = edge.from;
  const { x: x2, y: y2 } = edge.to;

  if (direction === "BOTH" || direction === "INGRESS") {
    const laneOffset = direction === "BOTH" ? -11 : 0;
    drawSingleLane(
      ctx,
      x1,
      y1 + laneOffset * 0.4,
      x2,
      y2 + laneOffset * 0.4,
      laneOffset,
      edge.bytesIn,
      DIRECTION_COLORS.ingress,
      true,
      phase,
      dimmed
    );
  }

  if (direction === "BOTH" || direction === "EGRESS") {
    const laneOffset = direction === "BOTH" ? 11 : 0;
    drawSingleLane(
      ctx,
      x1,
      y1 + laneOffset * 0.4,
      x2,
      y2 + laneOffset * 0.4,
      laneOffset,
      edge.bytesOut,
      DIRECTION_COLORS.egress,
      false,
      phase,
      dimmed
    );
  }
}

function drawSingleLane(
  ctx: CanvasRenderingContext2D,
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  bowY: number,
  bps: number,
  color: string,
  inboundToProcess: boolean,
  phase: number,
  dimmed: boolean
): void {
  const cx1 = x1 + (x2 - x1) * 0.38;
  const cy1 = y1 + bowY;
  const cx2 = x1 + (x2 - x1) * 0.62;
  const cy2 = y2 + bowY;

  const active = bps > 0;
  const width = active ? Math.min(4.6, 1.5 + Math.log10(bps + 10) * 0.55) : 1.1;

  ctx.beginPath();
  ctx.moveTo(x1, y1);
  ctx.bezierCurveTo(cx1, cy1, cx2, cy2, x2, y2);
  ctx.strokeStyle = color;
  ctx.globalAlpha = dimmed ? 0.07 : active ? 0.48 : 0.16;
  ctx.lineWidth = width;
  ctx.stroke();

  if (!dimmed) {
    const arrowT = inboundToProcess ? 0.64 : 0.36;
    const pt = evalCubic(x1, y1, cx1, cy1, cx2, cy2, x2, y2, arrowT);
    const baseAngle = Math.atan2(pt.ty, pt.tx);
    const angle = inboundToProcess ? baseAngle : baseAngle + Math.PI;
    ctx.globalAlpha = active ? 0.92 : 0.38;
    drawArrowhead(ctx, pt.x, pt.y, angle, active ? 5.6 : 4.2, color);

    if (active) {
      const count = bps > 200000 ? 3 : 2;
      ctx.globalAlpha = 0.95;
      ctx.fillStyle = color;
      for (let i = 0; i < count; i++) {
        const rawT = (phase + i / count) % 1;
        const t = inboundToProcess ? rawT : 1 - rawT;
        const p = evalCubic(x1, y1, cx1, cy1, cx2, cy2, x2, y2, t);
        ctx.beginPath();
        ctx.arc(p.x, p.y, 2.9, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }
  ctx.globalAlpha = 1;
}

export function drawHubNode(
  ctx: CanvasRenderingContext2D,
  node: HubNode,
  direction: TrafficDirection,
  uiScale: number,
  selected: boolean,
  dimmed: boolean,
  hovered: boolean
): void {
  ctx.globalAlpha = dimmed ? 0.24 : 1;

  ctx.beginPath();
  ctx.arc(node.x, node.y, node.radius + (hovered || selected ? 8 : 4), 0, Math.PI * 2);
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
    ctx.lineWidth = selected || hovered ? 3.5 : 2.5;
    ctx.stroke();
    startAngle += slice;
  }

  const badgeFs = Math.round((node.kind === "process" ? 13 : 10.5) * uiScale);
  ctx.font = `700 ${badgeFs}px Consolas, monospace`;
  ctx.fillStyle = "#e6e8ec";
  ctx.textAlign = "center";
  ctx.fillText(node.badgeText, node.x, node.y + badgeFs * 0.34);

  drawNodeCard(ctx, node, direction, uiScale, hovered || selected);
  ctx.globalAlpha = 1;
}

function drawNodeCard(
  ctx: CanvasRenderingContext2D,
  node: HubNode,
  direction: TrafficDirection,
  uiScale: number,
  highlighted: boolean
): void {
  const titleFs = Math.round(13.5 * uiScale);
  const subFs = Math.round(11.5 * uiScale);

  ctx.font = `600 ${titleFs}px 'Segoe UI', system-ui, sans-serif`;
  const title = node.title.length > 24 ? `${node.title.slice(0, 23)}…` : node.title;
  const titleW = ctx.measureText(title).width;

  const dirText =
    direction === "INGRESS"
      ? `↓ ${formatRate(node.bytesIn)}`
      : direction === "EGRESS"
        ? `↑ ${formatRate(node.bytesOut)}`
        : `↓ ${formatRate(node.bytesIn)}  ↑ ${formatRate(node.bytesOut)}`;

  ctx.font = `500 ${subFs}px Consolas, monospace`;
  const dirW = ctx.measureText(dirText).width;
  const metaW = ctx.measureText(node.subtitle).width;

  const boxW = Math.max(titleW, dirW, metaW) + 22;
  const boxH = Math.round(54 * uiScale);
  node.boxW = boxW;
  node.boxH = boxH;

  const bx = node.x - boxW / 2;
  const by = node.y + node.radius + 8;

  ctx.fillStyle = highlighted ? "#272d38" : "rgba(26, 30, 37, 0.94)";
  ctx.strokeStyle = highlighted ? node.color : "#38404e";
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.roundRect(bx, by, boxW, boxH, 6);
  ctx.fill();
  ctx.stroke();

  ctx.textAlign = "center";
  ctx.font = `600 ${titleFs}px 'Segoe UI', system-ui, sans-serif`;
  ctx.fillStyle = "#e6e8ec";
  ctx.fillText(title, node.x, by + titleFs + 3);

  ctx.font = `600 ${subFs}px Consolas, monospace`;
  ctx.fillStyle =
    direction === "EGRESS"
      ? DIRECTION_COLORS.egress
      : direction === "INGRESS"
        ? DIRECTION_COLORS.ingress
        : "#b9c4d4";
  ctx.fillText(dirText, node.x, by + titleFs + subFs + 7);

  ctx.font = `500 ${Math.max(10, subFs - 1)}px Consolas, monospace`;
  ctx.fillStyle = "#8d97a8";
  ctx.fillText(node.subtitle, node.x, by + titleFs + subFs * 2 + 9);

  const totalDir = node.bytesIn + node.bytesOut;
  const barY = by + boxH - 4;
  const barW = boxW - 12;
  const barX = bx + 6;
  ctx.fillStyle = "#2b313d";
  ctx.fillRect(barX, barY, barW, 2.5);
  if (totalDir > 0) {
    const inRatio = direction === "EGRESS" ? 0 : direction === "INGRESS" ? 1 : node.bytesIn / totalDir;
    ctx.fillStyle = DIRECTION_COLORS.ingress;
    ctx.fillRect(barX, barY, barW * inRatio, 2.5);
    ctx.fillStyle = DIRECTION_COLORS.egress;
    ctx.fillRect(barX + barW * inRatio, barY, barW * (1 - inRatio), 2.5);
  }
}
