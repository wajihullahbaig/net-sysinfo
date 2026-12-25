import {
  DIRECTION_COLORS,
  formatRate,
  type FlowRecord,
  type OriginGeo,
  type TraceHopDetail,
  type TrafficDirection
} from "./contracts.js";
import { WORLD_LANDMASSES, haversineKm, projectLonLat } from "./world_map_data.js";

export interface GeoDestinationHub {
  readonly key: string;
  readonly lat: number;
  readonly lon: number;
  readonly city: string;
  readonly country: string;
  readonly isp: string;
  readonly distanceKm: number;
  bytesIn: number;
  bytesOut: number;
  totalBytes: number;
  readonly flows: FlowRecord[];
  readonly processes: Set<string>;
  screenX: number;
  screenY: number;
}

function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export class LiveWorldMap {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly tooltip: HTMLElement;
  private readonly onSelectHub: (hubKey: string | null) => void;

  private origin: OriginGeo = { valid: false, lat: 24.45, lon: 54.37, city: "Local Host", country: "" };
  private hubs: GeoDestinationHub[] = [];
  private deepHops: TraceHopDetail[] = [];
  private direction: TrafficDirection = "BOTH";
  private selectedHubKey: string | null = null;
  private hoveredHub: GeoDestinationHub | null = null;

  private zoom = 1.0;
  private panX = 0;
  private panY = 0;
  private phase = 0;
  private dragging = false;
  private dragMoved = false;
  private lastX = 0;
  private lastY = 0;

  public constructor(
    canvas: HTMLCanvasElement,
    tooltip: HTMLElement,
    onSelectHub: (hubKey: string | null) => void
  ) {
    this.canvas = canvas;
    const context = canvas.getContext("2d");
    if (!context) throw new Error("2D world map context unavailable");
    this.ctx = context;
    this.tooltip = tooltip;
    this.onSelectHub = onSelectHub;
    this.bindPointer();
  }

  public updateData(
    origin: OriginGeo,
    flows: readonly FlowRecord[],
    direction: TrafficDirection,
    selectedHubKey: string | null
  ): GeoDestinationHub[] {
    if (origin.valid) this.origin = origin;
    this.direction = direction;
    this.selectedHubKey = selectedHubKey;

    const map = new Map<string, GeoDestinationHub>();
    for (const f of flows) {
      if (!f.hasGeo) continue;
      if (direction === "INGRESS" && f.bytesOutPerSec > 0 && f.bytesInPerSec === 0) continue;
      if (direction === "EGRESS" && f.bytesInPerSec > 0 && f.bytesOutPerSec === 0) continue;

      const latBucket = Math.round(f.geoLat * 2) / 2;
      const lonBucket = Math.round(f.geoLon * 2) / 2;
      const key = `${latBucket},${lonBucket}`;
      let hub = map.get(key);
      if (!hub) {
        hub = {
          key,
          lat: f.geoLat,
          lon: f.geoLon,
          city: f.geoCity || "Remote Node",
          country: f.geoCountry,
          isp: f.geoIsp,
          distanceKm: haversineKm(this.origin.lat, this.origin.lon, f.geoLat, f.geoLon),
          bytesIn: 0,
          bytesOut: 0,
          totalBytes: 0,
          flows: [],
          processes: new Set(),
          screenX: 0,
          screenY: 0
        };
        map.set(key, hub);
      }
      hub.bytesIn += f.bytesInPerSec;
      hub.bytesOut += f.bytesOutPerSec;
      hub.totalBytes += f.totalBytes;
      hub.flows.push(f);
      hub.processes.add(f.processName);
    }

    this.hubs = Array.from(map.values()).sort(
      (a, b) => b.bytesIn + b.bytesOut - (a.bytesIn + a.bytesOut) || b.flows.length - a.flows.length
    );
    return this.hubs;
  }

  public setDeepTraceHops(hops: readonly TraceHopDetail[]): void {
    this.deepHops = hops.slice();
  }

  public stepZoom(factor: number, focalX?: number, focalY?: number): void {
    const next = Math.min(5.5, Math.max(0.85, this.zoom * factor));
    if (focalX !== undefined && focalY !== undefined) {
      const ratio = next / this.zoom;
      this.panX = focalX - (focalX - this.panX) * ratio;
      this.panY = focalY - (focalY - this.panY) * ratio;
    }
    this.zoom = next;
  }

  public resetView(): void {
    this.zoom = 1.0;
    this.panX = 0;
    this.panY = 0;
  }

  public getZoomPct(): number {
    return Math.round(this.zoom * 100);
  }

  public renderFrame(): void {
    const dpr = window.devicePixelRatio || 1;
    const rect = this.canvas.getBoundingClientRect();
    if (rect.width < 40 || rect.height < 40) return;
    const w = Math.floor(rect.width);
    const h = Math.floor(rect.height);
    if (this.canvas.width !== Math.floor(w * dpr) || this.canvas.height !== Math.floor(h * dpr)) {
      this.canvas.width = Math.floor(w * dpr);
      this.canvas.height = Math.floor(h * dpr);
    }

    this.phase = (this.phase + 0.008) % 1;
    const ctx = this.ctx;
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.fillStyle = "#14181f";
    ctx.fillRect(0, 0, w, h);

    ctx.save();
    ctx.translate(this.panX, this.panY);
    ctx.scale(this.zoom, this.zoom);

    this.drawContinents(ctx, w, h);

    const home = projectLonLat(this.origin.lon, this.origin.lat, w, h);
    for (const hub of this.hubs) {
      const pt = projectLonLat(hub.lon, hub.lat, w, h);
      hub.screenX = pt.x;
      hub.screenY = pt.y;
    }

    for (const hub of this.hubs) {
      const dimmed = this.selectedHubKey !== null && this.selectedHubKey !== hub.key;
      this.drawBidirectionalArc(ctx, home.x, home.y, hub, w, dimmed);
    }

    if (this.deepHops.length > 1) {
      this.drawDeepHopOverlay(ctx, w, h);
    }

    this.drawHomeBeacon(ctx, home.x, home.y);
    for (const hub of this.hubs) {
      const selected = this.selectedHubKey === hub.key;
      const dimmed = this.selectedHubKey !== null && !selected;
      this.drawDestinationPin(ctx, hub, selected, dimmed, this.hoveredHub === hub);
    }

    ctx.restore();
    this.drawOverlayLegend(ctx, w);
    ctx.restore();
  }

  private drawContinents(ctx: CanvasRenderingContext2D, w: number, h: number): void {
    ctx.strokeStyle = "rgba(163, 172, 185, 0.08)";
    ctx.lineWidth = 1 / this.zoom;
    for (let lon = -150; lon <= 150; lon += 30) {
      const { x } = projectLonLat(lon, 0, w, h);
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let lat = -30; lat <= 60; lat += 30) {
      const { y } = projectLonLat(0, lat, w, h);
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    ctx.fillStyle = "#222934";
    ctx.strokeStyle = "#384252";
    ctx.lineWidth = 1.1 / this.zoom;
    for (const poly of WORLD_LANDMASSES) {
      ctx.beginPath();
      poly.forEach(([lon, lat], idx) => {
        const pt = projectLonLat(lon, lat, w, h);
        if (idx === 0) ctx.moveTo(pt.x, pt.y);
        else ctx.lineTo(pt.x, pt.y);
      });
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }
  }

  private drawBidirectionalArc(
    ctx: CanvasRenderingContext2D,
    hx: number,
    hy: number,
    hub: GeoDestinationHub,
    w: number,
    dimmed: boolean
  ): void {
    const dx = hub.screenX - hx;
    const dy = hub.screenY - hy;
    const dist = Math.hypot(dx, dy);
    if (dist < 4 || Math.abs(dx) > w * 0.72) return;

    const lift = Math.min(95, Math.max(18, dist * 0.24));
    const drawLane = (isInbound: boolean, bps: number, color: string, bowDelta: number): void => {
      const cx = (hx + hub.screenX) / 2;
      const cy = (hy + hub.screenY) / 2 - lift + bowDelta;
      const active = bps > 0;

      ctx.beginPath();
      ctx.moveTo(hx, hy);
      ctx.quadraticCurveTo(cx, cy, hub.screenX, hub.screenY);
      ctx.strokeStyle = color;
      ctx.globalAlpha = dimmed ? 0.08 : active ? 0.65 : 0.24;
      ctx.lineWidth = (active ? Math.min(4.2, 1.5 + Math.log10(bps + 10) * 0.5) : 1.2) / this.zoom;
      ctx.stroke();

      if (!dimmed) {
        const tArrow = isInbound ? 0.38 : 0.62;
        const mt = 1 - tArrow;
        const ax = mt * mt * hx + 2 * mt * tArrow * cx + tArrow * tArrow * hub.screenX;
        const ay = mt * mt * hy + 2 * mt * tArrow * cy + tArrow * tArrow * hub.screenY;
        const tx = 2 * mt * (cx - hx) + 2 * tArrow * (hub.screenX - cx);
        const ty = 2 * mt * (cy - hy) + 2 * tArrow * (hub.screenY - cy);
        const angle = Math.atan2(ty, tx) + (isInbound ? Math.PI : 0);

        ctx.save();
        ctx.translate(ax, ay);
        ctx.rotate(angle);
        const sz = (active ? 5.2 : 3.8) / this.zoom;
        ctx.beginPath();
        ctx.moveTo(sz, 0);
        ctx.lineTo(-sz * 0.85, -sz * 0.6);
        ctx.lineTo(-sz * 0.4, 0);
        ctx.lineTo(-sz * 0.85, sz * 0.6);
        ctx.closePath();
        ctx.globalAlpha = active ? 0.95 : 0.45;
        ctx.fillStyle = color;
        ctx.fill();
        ctx.restore();

        if (active) {
          const count = bps > 120000 ? 3 : 2;
          ctx.globalAlpha = 0.95;
          ctx.fillStyle = color;
          for (let i = 0; i < count; i++) {
            const rawT = (this.phase + i / count) % 1;
            const t = isInbound ? 1 - rawT : rawT;
            const m = 1 - t;
            const px = m * m * hx + 2 * m * t * cx + t * t * hub.screenX;
            const py = m * m * hy + 2 * m * t * cy + t * t * hub.screenY;
            ctx.beginPath();
            ctx.arc(px, py, 2.7 / this.zoom, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }
      ctx.globalAlpha = 1;
    };

    if (this.direction === "BOTH" || this.direction === "INGRESS") {
      drawLane(true, hub.bytesIn, DIRECTION_COLORS.ingress, this.direction === "BOTH" ? -10 : 0);
    }
    if (this.direction === "BOTH" || this.direction === "EGRESS") {
      drawLane(false, hub.bytesOut, DIRECTION_COLORS.egress, this.direction === "BOTH" ? 10 : 0);
    }
  }

  private drawDeepHopOverlay(ctx: CanvasRenderingContext2D, w: number, h: number): void {
    const geoHops = this.deepHops.filter((hp) => hp.hasGeo && !hp.timedOut);
    if (geoHops.length < 2) return;

    ctx.save();
    ctx.strokeStyle = "#d9b16f";
    ctx.lineWidth = 2.2 / this.zoom;
    ctx.setLineDash([5 / this.zoom, 4 / this.zoom]);

    for (let i = 0; i + 1 < geoHops.length; i++) {
      const a = projectLonLat(geoHops[i]!.lon, geoHops[i]!.lat, w, h);
      const b = projectLonLat(geoHops[i + 1]!.lon, geoHops[i + 1]!.lat, w, h);
      if (Math.hypot(b.x - a.x, b.y - a.y) < 3) continue;
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
    }
    ctx.setLineDash([]);

    for (const hp of geoHops) {
      const p = projectLonLat(hp.lon, hp.lat, w, h);
      ctx.beginPath();
      ctx.arc(p.x, p.y, 4.2 / this.zoom, 0, Math.PI * 2);
      ctx.fillStyle = "#c29b61";
      ctx.fill();
      ctx.font = `700 ${Math.round(10 / this.zoom)}px Consolas, monospace`;
      ctx.fillStyle = "#f2d6a2";
      ctx.textAlign = "center";
      ctx.fillText(`#${hp.ttl}`, p.x, p.y - 7 / this.zoom);
    }
    ctx.restore();
  }

  private drawHomeBeacon(ctx: CanvasRenderingContext2D, x: number, y: number): void {
    const r = 7.5 / this.zoom;
    ctx.beginPath();
    ctx.arc(x, y, r * 2.1, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(106, 159, 123, 0.22)";
    ctx.fill();

    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fillStyle = "#1a221d";
    ctx.fill();
    ctx.lineWidth = 2.4 / this.zoom;
    ctx.strokeStyle = "#6a9f7b";
    ctx.stroke();

    const lbl = this.origin.country ? `HOME · ${this.origin.city}, ${this.origin.country}` : "HOME";
    ctx.font = `700 ${Math.round(11 / this.zoom)}px Consolas, monospace`;
    ctx.fillStyle = "#98c9a7";
    ctx.textAlign = "center";
    ctx.fillText(lbl, x, y + r + 13 / this.zoom);
  }

  private drawDestinationPin(
    ctx: CanvasRenderingContext2D,
    hub: GeoDestinationHub,
    selected: boolean,
    dimmed: boolean,
    hovered: boolean
  ): void {
    ctx.globalAlpha = dimmed ? 0.25 : 1;
    const totalBps = hub.bytesIn + hub.bytesOut;
    const r = (selected || hovered ? 8.5 : Math.min(9, 5 + Math.log10(totalBps + 10) * 0.7)) / this.zoom;

    ctx.beginPath();
    ctx.arc(hub.screenX, hub.screenY, r + 4 / this.zoom, 0, Math.PI * 2);
    ctx.fillStyle = selected ? "rgba(194, 155, 97, 0.30)" : "rgba(100, 148, 191, 0.22)";
    ctx.fill();

    ctx.beginPath();
    ctx.arc(hub.screenX, hub.screenY, r, 0, Math.PI * 2);
    ctx.fillStyle = "#1a2029";
    ctx.fill();
    ctx.lineWidth = (selected ? 2.6 : 1.8) / this.zoom;
    ctx.strokeStyle = selected ? "#e2be84" : hub.bytesOut > hub.bytesIn ? "#bf7e64" : "#6494bf";
    ctx.stroke();

    if (selected || hovered || this.hubs.length <= 12) {
      const label = hub.country ? `${hub.city}, ${hub.country}` : hub.city;
      const distTxt = hub.distanceKm > 0 ? ` · ${hub.distanceKm.toLocaleString()} km` : "";
      ctx.font = `600 ${Math.round(11 / this.zoom)}px 'Segoe UI', system-ui, sans-serif`;
      const text = `${label}${distTxt}`;
      const tw = ctx.measureText(text).width + 10 / this.zoom;
      const bh = 17 / this.zoom;
      const bx = hub.screenX - tw / 2;
      const by = hub.screenY - r - bh - 4 / this.zoom;

      ctx.fillStyle = "rgba(21, 25, 32, 0.90)";
      ctx.strokeStyle = selected ? "#c29b61" : "#384252";
      ctx.lineWidth = 1 / this.zoom;
      ctx.beginPath();
      ctx.roundRect(bx, by, tw, bh, 4 / this.zoom);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#e6e8ec";
      ctx.textAlign = "center";
      ctx.fillText(text, hub.screenX, by + 12 / this.zoom);
    }
    ctx.globalAlpha = 1;
  }

  private drawOverlayLegend(ctx: CanvasRenderingContext2D, w: number): void {
    ctx.font = "600 11px Consolas, monospace";
    ctx.textAlign = "left";
    ctx.fillStyle = "#6a9f7b";
    ctx.fillText("● HOME ORIGIN", 14, 20);
    ctx.fillStyle = DIRECTION_COLORS.egress;
    ctx.fillText("──▶ OUTGOING (Egress)", 128, 20);
    ctx.fillStyle = DIRECTION_COLORS.ingress;
    ctx.fillText("◀── RETURNING (Ingress)", 300, 20);
    if (this.deepHops.length > 1) {
      ctx.fillStyle = "#d9b16f";
      ctx.fillText("┄┄ DEEP HOP ROUTE", 488, 20);
    }
    ctx.textAlign = "right";
    ctx.fillStyle = "#8a94a6";
    ctx.fillText(`${this.hubs.length} GEOLOCATED DESTINATIONS`, w - 14, 20);
  }

  private toWorld(sx: number, sy: number): { x: number; y: number } {
    return { x: (sx - this.panX) / this.zoom, y: (sy - this.panY) / this.zoom };
  }

  private hitTest(wx: number, wy: number): GeoDestinationHub | null {
    const tol = 14 / this.zoom;
    for (let i = this.hubs.length - 1; i >= 0; i--) {
      const h = this.hubs[i]!;
      if (Math.hypot(wx - h.screenX, wy - h.screenY) <= tol) return h;
    }
    return null;
  }

  private bindPointer(): void {
    this.canvas.addEventListener("wheel", (ev: WheelEvent) => {
      ev.preventDefault();
      const rect = this.canvas.getBoundingClientRect();
      this.stepZoom(ev.deltaY < 0 ? 1.15 : 0.87, ev.clientX - rect.left, ev.clientY - rect.top);
    }, { passive: false });

    this.canvas.addEventListener("mousedown", (ev: MouseEvent) => {
      if (ev.button !== 0) return;
      this.dragging = true;
      this.dragMoved = false;
      this.lastX = ev.clientX;
      this.lastY = ev.clientY;
    });

    window.addEventListener("mouseup", () => {
      this.dragging = false;
    });

    this.canvas.addEventListener("mousemove", (ev: MouseEvent) => {
      const rect = this.canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;
      if (this.dragging) {
        const dx = ev.clientX - this.lastX;
        const dy = ev.clientY - this.lastY;
        if (Math.abs(dx) + Math.abs(dy) > 3) {
          this.dragMoved = true;
          this.panX += dx;
          this.panY += dy;
          this.lastX = ev.clientX;
          this.lastY = ev.clientY;
        }
      }

      const wpt = this.toWorld(sx, sy);
      this.hoveredHub = this.hitTest(wpt.x, wpt.y);
      this.canvas.style.cursor = this.dragging ? "grabbing" : this.hoveredHub ? "pointer" : "grab";

      if (this.hoveredHub && !this.dragging) {
        const h = this.hoveredHub;
        const loc = h.country ? `${h.city}, ${h.country}` : h.city;
        this.tooltip.innerHTML =
          `<div class="tt-title">${escapeHtml(loc)} (${h.distanceKm.toLocaleString()} km)</div>` +
          `<div class="tt-meta">${escapeHtml(h.isp || "Remote Network")} · ${h.flows.length} flows (${h.processes.size} procs)</div>` +
          `<div class="tt-rates">↓ Return: ${formatRate(h.bytesIn)} &nbsp;|&nbsp; ↑ Out: ${formatRate(h.bytesOut)}</div>` +
          `<div class="tt-hint">Click to inspect Source ↔ Destination details</div>`;
        this.tooltip.style.display = "block";
        this.tooltip.style.left = `${Math.min(rect.width - 270, Math.max(10, sx + 14))}px`;
        this.tooltip.style.top = `${Math.max(10, sy - 22)}px`;
      } else {
        this.tooltip.style.display = "none";
      }
    });

    this.canvas.addEventListener("mouseleave", () => {
      this.hoveredHub = null;
      this.tooltip.style.display = "none";
    });

    this.canvas.addEventListener("click", (ev: MouseEvent) => {
      if (this.dragMoved) return;
      const rect = this.canvas.getBoundingClientRect();
      const wpt = this.toWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      const hit = this.hitTest(wpt.x, wpt.y);
      this.onSelectHub(hit ? hit.key : null);
    });
  }
}
