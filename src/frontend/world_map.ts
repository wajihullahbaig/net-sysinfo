import type { TraceHopDetail } from "./contracts.js";
import { MAP_MAX_LAT, MAP_MIN_LAT, WORLD_LANDMASSES } from "./world_map_data.js";

interface GeoStop {
  readonly lat: number;
  readonly lon: number;
  readonly city: string;
  readonly country: string;
  readonly isp: string;
  readonly ttls: number[];
  readonly ips: string[];
  readonly minRtt: number;
  readonly maxRtt: number;
  readonly isOrigin: boolean;
  readonly isDest: boolean;
  screenX: number;
  screenY: number;
}

function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export class TraceWorldMap {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly tooltip: HTMLElement;
  private stops: GeoStop[] = [];
  private hoveredStop: GeoStop | null = null;

  public constructor(canvas: HTMLCanvasElement, tooltip: HTMLElement) {
    this.canvas = canvas;
    const context = canvas.getContext("2d");
    if (!context) {
      throw new Error("2D map context unavailable");
    }
    this.ctx = context;
    this.tooltip = tooltip;
    this.bindHover();
  }

  public render(hops: readonly TraceHopDetail[]): void {
    const dpr = window.devicePixelRatio || 1;
    const rect = this.canvas.getBoundingClientRect();
    const w = Math.max(320, Math.floor(rect.width));
    const h = Math.max(150, Math.floor(rect.height));

    if (this.canvas.width !== Math.floor(w * dpr) || this.canvas.height !== Math.floor(h * dpr)) {
      this.canvas.width = Math.floor(w * dpr);
      this.canvas.height = Math.floor(h * dpr);
    }

    const ctx = this.ctx;
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    this.drawGraticuleAndContinents(ctx, w, h);
    this.stops = this.buildGeoStops(hops, w, h);
    this.drawFlightArcs(ctx, w);
    this.drawStopBeacons(ctx);

    ctx.restore();
  }

  private project(lon: number, lat: number, w: number, h: number): { x: number; y: number } {
    const clampedLat = Math.min(MAP_MAX_LAT, Math.max(MAP_MIN_LAT, lat));
    const x = ((lon + 180) / 360) * w;
    const y = ((MAP_MAX_LAT - clampedLat) / (MAP_MAX_LAT - MAP_MIN_LAT)) * h;
    return { x, y };
  }

  private drawGraticuleAndContinents(ctx: CanvasRenderingContext2D, w: number, h: number): void {
    ctx.fillStyle = "#151920";
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = "rgba(163, 172, 185, 0.08)";
    ctx.lineWidth = 1;
    for (let lon = -150; lon <= 150; lon += 30) {
      const { x } = this.project(lon, 0, w, h);
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let lat = -30; lat <= 60; lat += 30) {
      const { y } = this.project(0, lat, w, h);
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    ctx.fillStyle = "#232a35";
    ctx.strokeStyle = "#374152";
    ctx.lineWidth = 1.1;
    for (const poly of WORLD_LANDMASSES) {
      ctx.beginPath();
      poly.forEach(([lon, lat], idx) => {
        const pt = this.project(lon, lat, w, h);
        if (idx === 0) ctx.moveTo(pt.x, pt.y);
        else ctx.lineTo(pt.x, pt.y);
      });
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }

    ctx.font = "600 10.5px Consolas, monospace";
    ctx.fillStyle = "#7a8494";
    ctx.textAlign = "left";
    ctx.fillText("GLOBAL HOP GEOLOCATION MAP", 12, 16);
  }

  private buildGeoStops(hops: readonly TraceHopDetail[], w: number, h: number): GeoStop[] {
    const out: GeoStop[] = [];
    for (const hop of hops) {
      if (!hop.hasGeo || hop.timedOut) continue;
      const prev = out[out.length - 1];
      if (
        prev &&
        Math.abs(prev.lat - hop.lat) < 1.2 &&
        Math.abs(prev.lon - hop.lon) < 1.2
      ) {
        prev.ttls.push(hop.ttl);
        if (!prev.ips.includes(hop.address)) prev.ips.push(hop.address);
        (prev as { maxRtt: number }).maxRtt = Math.max(prev.maxRtt, hop.avgMs);
        if (hop.reached) (prev as { isDest: boolean }).isDest = true;
      } else {
        const pt = this.project(hop.lon, hop.lat, w, h);
        out.push({
          lat: hop.lat,
          lon: hop.lon,
          city: hop.city || "Transit Router",
          country: hop.country,
          isp: hop.isp,
          ttls: [hop.ttl],
          ips: [hop.address],
          minRtt: hop.avgMs,
          maxRtt: hop.avgMs,
          isOrigin: out.length === 0,
          isDest: hop.reached,
          screenX: pt.x,
          screenY: pt.y
        });
      }
    }
    return out;
  }

  private drawFlightArcs(ctx: CanvasRenderingContext2D, w: number): void {
    for (let i = 0; i + 1 < this.stops.length; i++) {
      const a = this.stops[i]!;
      const b = this.stops[i + 1]!;
      const dx = b.screenX - a.screenX;
      if (Math.abs(dx) > w * 0.65) continue;

      const dist = Math.hypot(dx, b.screenY - a.screenY);
      const lift = Math.min(48, Math.max(12, dist * 0.22));
      const cx = (a.screenX + b.screenX) / 2;
      const cy = (a.screenY + b.screenY) / 2 - lift;

      ctx.beginPath();
      ctx.moveTo(a.screenX, a.screenY);
      ctx.quadraticCurveTo(cx, cy, b.screenX, b.screenY);
      ctx.strokeStyle = b.isDest ? "#c29b61" : "#6494bf";
      ctx.lineWidth = 2.1;
      ctx.globalAlpha = 0.85;
      ctx.stroke();

      const t = 0.55;
      const mt = 1 - t;
      const ax = mt * mt * a.screenX + 2 * mt * t * cx + t * t * b.screenX;
      const ay = mt * mt * a.screenY + 2 * mt * t * cy + t * t * b.screenY;
      const tx = 2 * mt * (cx - a.screenX) + 2 * t * (b.screenX - cx);
      const ty = 2 * mt * (cy - a.screenY) + 2 * t * (b.screenY - cy);

      ctx.save();
      ctx.translate(ax, ay);
      ctx.rotate(Math.atan2(ty, tx));
      ctx.beginPath();
      ctx.moveTo(5, 0);
      ctx.lineTo(-4, -3.4);
      ctx.lineTo(-2.2, 0);
      ctx.lineTo(-4, 3.4);
      ctx.closePath();
      ctx.fillStyle = b.isDest ? "#c29b61" : "#8ab4d8";
      ctx.fill();
      ctx.restore();
      ctx.globalAlpha = 1;
    }
  }

  private drawStopBeacons(ctx: CanvasRenderingContext2D): void {
    this.stops.forEach((s, idx) => {
      const color = s.isDest ? "#c29b61" : s.isOrigin ? "#6a9f7b" : "#6494bf";
      const hovered = this.hoveredStop === s;
      const r = hovered ? 8.5 : 6.5;

      ctx.beginPath();
      ctx.arc(s.screenX, s.screenY, r + 4, 0, Math.PI * 2);
      ctx.fillStyle = s.isDest
        ? "rgba(194, 155, 97, 0.25)"
        : s.isOrigin
          ? "rgba(106, 159, 123, 0.25)"
          : "rgba(100, 148, 191, 0.25)";
      ctx.fill();

      ctx.beginPath();
      ctx.arc(s.screenX, s.screenY, r, 0, Math.PI * 2);
      ctx.fillStyle = "#191e26";
      ctx.fill();
      ctx.lineWidth = 2.2;
      ctx.strokeStyle = color;
      ctx.stroke();

      const ttlLabel =
        s.ttls.length === 1
          ? `#${s.ttls[0]}`
          : `#${s.ttls[0]}-${s.ttls[s.ttls.length - 1]}`;
      const loc = s.country ? `${s.city}, ${s.country}` : s.city;
      const text = `${ttlLabel} ${loc}`;

      ctx.font = "600 11px 'Segoe UI', system-ui, sans-serif";
      const tw = ctx.measureText(text).width + 10;
      const above = idx % 2 === 0 || s.screenY > 110;
      const ly = above ? s.screenY - r - 18 : s.screenY + r + 5;
      const lx = s.screenX - tw / 2;

      ctx.fillStyle = "rgba(21, 25, 32, 0.90)";
      ctx.strokeStyle = "#353e4c";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(lx, ly, tw, 17, 4);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#e6e8ec";
      ctx.textAlign = "center";
      ctx.fillText(text, s.screenX, ly + 12);
    });
  }

  private bindHover(): void {
    this.canvas.addEventListener("mousemove", (ev: MouseEvent) => {
      const rect = this.canvas.getBoundingClientRect();
      const mx = ev.clientX - rect.left;
      const my = ev.clientY - rect.top;

      let hit: GeoStop | null = null;
      for (let i = this.stops.length - 1; i >= 0; i--) {
        const s = this.stops[i]!;
        if (Math.hypot(mx - s.screenX, my - s.screenY) <= 13) {
          hit = s;
          break;
        }
      }
      this.hoveredStop = hit;
      this.canvas.style.cursor = hit ? "pointer" : "default";

      if (hit) {
        const loc = hit.country ? `${hit.city}, ${hit.country}` : hit.city;
        const hopsStr = hit.ttls.map((t) => `#${t}`).join(", ");
        this.tooltip.innerHTML =
          `<div class="tt-title">${escapeHtml(loc)}</div>` +
          `<div class="tt-meta">${escapeHtml(hit.isp || "Network Node")} · Hops ${hopsStr}</div>` +
          `<div class="tt-rates">RTT ${hit.maxRtt.toFixed(1)} ms · ${escapeHtml(hit.ips[0] ?? "")}</div>`;
        this.tooltip.style.display = "block";
        this.tooltip.style.left = `${Math.min(rect.width - 230, Math.max(8, mx + 14))}px`;
        this.tooltip.style.top = `${Math.max(8, my - 18)}px`;
      } else {
        this.tooltip.style.display = "none";
      }
    });

    this.canvas.addEventListener("mouseleave", () => {
      this.hoveredStop = null;
      this.tooltip.style.display = "none";
    });
  }
}
