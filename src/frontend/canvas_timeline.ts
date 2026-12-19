import { formatRate } from "./contracts.js";
import type { ProfilerStore } from "./state.js";

const BIN_LABELS = ["<128B", "128-511B", "512-1.2K", "1200B+"] as const;
const BIN_COLORS = ["#c29b61", "#6a9f7b", "#7f8ab8", "#5b8ab5"] as const;

export class TimelineChartsView {
  private readonly waveCanvas: HTMLCanvasElement;
  private readonly waveCtx: CanvasRenderingContext2D;
  private readonly histCanvas: HTMLCanvasElement;
  private readonly histCtx: CanvasRenderingContext2D;
  private readonly store: ProfilerStore;

  public constructor(
    waveCanvas: HTMLCanvasElement,
    histCanvas: HTMLCanvasElement,
    store: ProfilerStore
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

    let peak = 10240;
    for (const pt of history) {
      if (pt.bytesInPerSec > peak) peak = pt.bytesInPerSec;
      if (pt.bytesOutPerSec > peak) peak = pt.bytesOutPerSec;
    }
    peak *= 1.15;

    const padTop = 22;
    const padBottom = 14;
    const plotH = h - padTop - padBottom;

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
      ctx.lineWidth = 1.9;
      ctx.stroke();

      const lastX = (startOffset + history.length - 1) * stepX;
      const firstX = startOffset * stepX;
      ctx.lineTo(lastX, padTop + plotH);
      ctx.lineTo(firstX, padTop + plotH);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };

    drawSeries((i) => history[i]?.bytesInPerSec ?? 0, "#6494bf", "rgba(100, 148, 191, 0.18)");
    drawSeries((i) => history[i]?.bytesOutPerSec ?? 0, "#bf7e64", "rgba(191, 126, 100, 0.16)");

    ctx.font = "600 11.5px Consolas, monospace";
    ctx.fillStyle = "#a3acb9";
    ctx.textAlign = "left";
    ctx.fillText(`PEAK ${formatRate(peak)}`, 10, 15);
    ctx.textAlign = "right";
    ctx.fillStyle = "#6494bf";
    ctx.fillText("↓ IN", w - 58, 15);
    ctx.fillStyle = "#bf7e64";
    ctx.fillText("↑ OUT", w - 10, 15);

    ctx.restore();
  }

  private renderPacketSizeHistogram(): void {
    const { ctx, w, h } = this.prepareCanvas(this.histCanvas, this.histCtx);
    const tick = this.store.getTick();
    const bins = tick ? tick.packetSizeBins : [0, 0, 0, 0];
    const maxBin = Math.max(10, ...bins);

    const padX = 14;
    const padTop = 22;
    const padBottom = 22;
    const barGap = 14;
    const barW = (w - padX * 2 - barGap * 3) / 4;
    const maxBarH = h - padTop - padBottom;

    for (let i = 0; i < 4; i++) {
      const val = bins[i] ?? 0;
      const bh = Math.max(2, (val / maxBin) * maxBarH);
      const bx = padX + i * (barW + barGap);
      const by = padTop + (maxBarH - bh);

      ctx.fillStyle = "rgba(44, 51, 63, 0.65)";
      ctx.fillRect(bx, padTop, barW, maxBarH);

      ctx.fillStyle = BIN_COLORS[i] ?? "#5b8ab5";
      ctx.fillRect(bx, by, barW, bh);

      ctx.font = "600 11px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillStyle = "#e6e8ec";
      ctx.fillText(`${val}/s`, bx + barW / 2, Math.max(13, by - 5));

      ctx.fillStyle = "#949eae";
      ctx.fillText(BIN_LABELS[i] ?? "", bx + barW / 2, h - 6);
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
