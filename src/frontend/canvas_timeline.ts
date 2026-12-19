import { DIRECTION_COLORS, formatRate } from "./contracts.js";
import type { ProfilerStore } from "./state.js";
import type { ZoomController } from "./zoom.js";

const BIN_LABELS = ["<128B", "128-511B", "512-1.2K", "1200B+"] as const;
const BIN_COLORS = ["#c29b61", "#6a9f7b", "#7f8ab8", "#5b8ab5"] as const;

export class TimelineChartsView {
  private readonly waveCanvas: HTMLCanvasElement;
  private readonly waveCtx: CanvasRenderingContext2D;
  private readonly histCanvas: HTMLCanvasElement;
  private readonly histCtx: CanvasRenderingContext2D;
  private readonly store: ProfilerStore;
  private readonly zoom: ZoomController;

  public constructor(
    waveCanvas: HTMLCanvasElement,
    histCanvas: HTMLCanvasElement,
    store: ProfilerStore,
    zoom: ZoomController
  ) {
    this.waveCanvas = waveCanvas;
    this.histCanvas = histCanvas;
    const wCtx = waveCanvas.getContext("2d");
    const hCtx = histCanvas.getContext("2d");
    if (!wCtx || !hCtx) {
      throw new Error("2D chart context unavailable");
    }
    this.waveCtx = wCtx;
    this.histCtx = hCtx;
    this.store = store;
    this.zoom = zoom;
    this.bindScrubbing();
  }

  public render(): void {
    this.renderWaveform();
    this.renderPacketSizeHistogram();
  }

  private renderWaveform(): void {
    const { ctx, w, h } = this.prepareCanvas(this.waveCanvas, this.waveCtx);
    const history = this.store.getHistory();
    if (history.length < 2) {
      ctx.restore();
      return;
    }

    const dir = this.store.getDirection();
    const showIn = dir === "BOTH" || dir === "INGRESS";
    const showOut = dir === "BOTH" || dir === "EGRESS";
    const uiScale = this.zoom.getUiScale();

    let peak = 4096;
    for (const pt of history) {
      if (showIn && pt.bytesInPerSec > peak) peak = pt.bytesInPerSec;
      if (showOut && pt.bytesOutPerSec > peak) peak = pt.bytesOutPerSec;
    }
    peak *= 1.15;

    const padTop = Math.round(22 * uiScale);
    const padBottom = 12;
    const plotH = Math.max(40, h - padTop - padBottom);

    ctx.strokeStyle = "rgba(163, 172, 185, 0.12)";
    ctx.lineWidth = 1;
    for (const frac of [0.25, 0.5, 0.75]) {
      const gy = padTop + plotH * frac;
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(w, gy);
      ctx.stroke();
    }

    const maxPoints = 240;
    const stepX = w / (maxPoints - 1);
    const startOffset = maxPoints - history.length;

    const drawSeries = (pick: (idx: number) => number, stroke: string, fill: string): void => {
      ctx.beginPath();
      history.forEach((_, idx) => {
        const x = (startOffset + idx) * stepX;
        const y = padTop + plotH * (1 - Math.min(1, pick(idx) / peak));
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2.0;
      ctx.stroke();

      const lastX = (startOffset + history.length - 1) * stepX;
      const firstX = startOffset * stepX;
      ctx.lineTo(lastX, padTop + plotH);
      ctx.lineTo(firstX, padTop + plotH);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };

    if (showIn) {
      drawSeries((i) => history[i]?.bytesInPerSec ?? 0, DIRECTION_COLORS.ingress, DIRECTION_COLORS.ingressSoft);
    }
    if (showOut) {
      drawSeries((i) => history[i]?.bytesOutPerSec ?? 0, DIRECTION_COLORS.egress, DIRECTION_COLORS.egressSoft);
    }

    const fs = Math.round(11 * uiScale);
    ctx.font = `600 ${fs}px Consolas, monospace`;
    ctx.fillStyle = "#a3acb9";
    ctx.textAlign = "left";
    ctx.fillText(`PEAK ${formatRate(peak)}`, 10, fs + 4);

    ctx.textAlign = "right";
    if (showIn && showOut) {
      ctx.fillStyle = DIRECTION_COLORS.ingress;
      ctx.fillText("↓ IN", w - 62, fs + 4);
      ctx.fillStyle = DIRECTION_COLORS.egress;
      ctx.fillText("↑ OUT", w - 10, fs + 4);
    } else if (showIn) {
      ctx.fillStyle = DIRECTION_COLORS.ingress;
      ctx.fillText("↓ INGRESS ONLY", w - 10, fs + 4);
    } else {
      ctx.fillStyle = DIRECTION_COLORS.egress;
      ctx.fillText("↑ EGRESS ONLY", w - 10, fs + 4);
    }

    const scrubFrac = this.store.getScrubFraction();
    if (scrubFrac !== null) {
      const sx = scrubFrac * w;
      ctx.strokeStyle = "#c29b61";
      ctx.lineWidth = 1.8;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.moveTo(sx, padTop);
      ctx.lineTo(sx, h - padBottom);
      ctx.stroke();
      ctx.setLineDash([]);

      const offsetSec = this.store.getScrubOffsetSec();
      ctx.font = `700 ${Math.round(10.5 * uiScale)}px Consolas, monospace`;
      ctx.fillStyle = "#e0b97a";
      ctx.textAlign = sx > w * 0.78 ? "right" : "left";
      ctx.fillText(`⏪ T-${offsetSec}s`, sx + (sx > w * 0.78 ? -6 : 6), padTop + 12);
    }

    ctx.restore();
  }

  private bindScrubbing(): void {
    let scrubbing = false;
    const applyAt = (ev: MouseEvent): void => {
      const rect = this.waveCanvas.getBoundingClientRect();
      const frac = (ev.clientX - rect.left) / Math.max(1, rect.width);
      this.store.scrubToFraction(frac);
    };
    this.waveCanvas.style.cursor = "crosshair";
    this.waveCanvas.title = "Click or drag to scrub back through the last 60 seconds";
    this.waveCanvas.addEventListener("mousedown", (ev: MouseEvent) => {
      scrubbing = true;
      applyAt(ev);
    });
    this.waveCanvas.addEventListener("mousemove", (ev: MouseEvent) => {
      if (scrubbing) applyAt(ev);
    });
    window.addEventListener("mouseup", () => {
      scrubbing = false;
    });
  }

  private renderPacketSizeHistogram(): void {
    const { ctx, w, h } = this.prepareCanvas(this.histCanvas, this.histCtx);
    const tick = this.store.getTick();
    const bins = tick ? tick.packetSizeBins : [0, 0, 0, 0];
    const maxBin = Math.max(10, ...bins);
    const uiScale = this.zoom.getUiScale();

    const fs = Math.round(10.5 * uiScale);
    const padX = 12;
    const padTop = fs + 10;
    const padBottom = fs + 12;
    const barGap = 12;
    const barW = (w - padX * 2 - barGap * 3) / 4;
    const maxBarH = Math.max(30, h - padTop - padBottom);

    for (let i = 0; i < 4; i++) {
      const val = bins[i] ?? 0;
      const bh = Math.max(2, (val / maxBin) * maxBarH);
      const bx = padX + i * (barW + barGap);
      const by = padTop + (maxBarH - bh);

      ctx.fillStyle = "rgba(44, 51, 63, 0.65)";
      ctx.fillRect(bx, padTop, barW, maxBarH);

      ctx.fillStyle = BIN_COLORS[i] ?? "#5b8ab5";
      ctx.fillRect(bx, by, barW, bh);

      ctx.font = `600 ${fs}px Consolas, monospace`;
      ctx.textAlign = "center";
      ctx.fillStyle = "#e6e8ec";
      ctx.fillText(`${val}/s`, bx + barW / 2, Math.max(fs, by - 4));

      ctx.fillStyle = "#949eae";
      ctx.fillText(BIN_LABELS[i] ?? "", bx + barW / 2, h - 5);
    }

    ctx.restore();
  }

  private prepareCanvas(
    canvas: HTMLCanvasElement,
    ctx: CanvasRenderingContext2D
  ): { ctx: CanvasRenderingContext2D; w: number; h: number } {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(160, Math.floor(rect.width));
    const h = Math.max(80, Math.floor(rect.height));
    if (canvas.width !== Math.floor(w * dpr) || canvas.height !== Math.floor(h * dpr)) {
      canvas.width = Math.floor(w * dpr);
      canvas.height = Math.floor(h * dpr);
    }
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);
    return { ctx, w, h };
  }
}
