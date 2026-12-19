import type { PingResult } from "./contracts.js";

interface PingSeries {
  readonly target: string;
  readonly color: string;
  resolvedIp: string;
  sent: number;
  received: number;
  samples: Array<number | null>;
}

const SERIES_COLORS = ["#6494bf", "#6a9f7b", "#c29b61"] as const;

function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export class PingMonitorTabView {
  private readonly canvas: HTMLCanvasElement | null;
  private readonly ctx: CanvasRenderingContext2D | null;
  private series: PingSeries[] = [];
  private timerId: number | null = null;
  private inFlight = false;

  public constructor() {
    this.canvas = document.getElementById("ping-chart-canvas") as HTMLCanvasElement | null;
    this.ctx = this.canvas ? this.canvas.getContext("2d") : null;
    this.addTarget("1.1.1.1");
    this.bindEvents();
  }

  public startTarget(hostOrIp: string): void {
    const clean = hostOrIp.trim();
    if (!clean) return;
    if (!this.series.some((s) => s.target === clean)) {
      this.addTarget(clean);
    }
    this.startLoop();
    this.render();
  }

  public render(): void {
    this.renderCards();
    this.renderSparkline();
  }

  private addTarget(target: string): void {
    if (this.series.length >= 3) {
      this.series.shift();
    }
    const usedColors = new Set(this.series.map((s) => s.color));
    const color = SERIES_COLORS.find((c) => !usedColors.has(c)) ?? SERIES_COLORS[0];
    this.series.push({
      target,
      color,
      resolvedIp: "",
      sent: 0,
      received: 0,
      samples: []
    });
  }

  private startLoop(): void {
    if (this.timerId !== null) return;
    this.updateButtons(true);
    void this.pollAllOnce();
    this.timerId = window.setInterval(() => {
      void this.pollAllOnce();
    }, 1000);
  }

  private stopLoop(): void {
    if (this.timerId !== null) {
      window.clearInterval(this.timerId);
      this.timerId = null;
    }
    this.updateButtons(false);
  }

  private updateButtons(running: boolean): void {
    const startBtn = document.getElementById("btn-ping-start") as HTMLButtonElement | null;
    const stopBtn = document.getElementById("btn-ping-stop") as HTMLButtonElement | null;
    if (startBtn) startBtn.disabled = running;
    if (stopBtn) stopBtn.disabled = !running;
  }

  private async pollAllOnce(): Promise<void> {
    if (this.inFlight || this.series.length === 0) return;
    this.inFlight = true;
    try {
      await Promise.all(
        this.series.map(async (s) => {
          try {
            const resp = await fetch(`/api/ping?target=${encodeURIComponent(s.target)}`);
            const res = (await resp.json()) as PingResult;
            s.sent += 1;
            if (res.resolvedIp) s.resolvedIp = res.resolvedIp;
            if (res.ok) {
              s.received += 1;
              s.samples.push(res.rttMs);
            } else {
              s.samples.push(null);
            }
            if (s.samples.length > 60) s.samples.shift();
          } catch {
            s.sent += 1;
            s.samples.push(null);
            if (s.samples.length > 60) s.samples.shift();
          }
        })
      );
    } finally {
      this.inFlight = false;
      this.render();
    }
  }

  private renderCards(): void {
    const host = document.getElementById("ping-cards-row");
    if (!host) return;
    if (this.series.length === 0) {
      host.innerHTML = `<div class="panel-hint">Add up to 3 hosts above and click Start to monitor live latency &amp; jitter.</div>`;
      return;
    }

    host.innerHTML = this.series
      .map((s) => {
        const valid = s.samples.filter((v): v is number => v !== null);
        const last = s.samples[s.samples.length - 1];
        const min = valid.length > 0 ? Math.min(...valid) : 0;
        const max = valid.length > 0 ? Math.max(...valid) : 0;
        const avg = valid.length > 0 ? valid.reduce((a, b) => a + b, 0) / valid.length : 0;
        let jitter = 0;
        if (valid.length > 1) {
          let diffSum = 0;
          for (let i = 1; i < valid.length; i++) {
            diffSum += Math.abs(valid[i]! - valid[i - 1]!);
          }
          jitter = diffSum / (valid.length - 1);
        }
        const lossPct = s.sent > 0 ? Math.round(((s.sent - s.received) / s.sent) * 100) : 0;
        const lastTxt = last === undefined ? "—" : last === null ? "TIMEOUT" : `${last.toFixed(1)} ms`;

        return (
          `<div class="ping-card" style="border-top:2px solid ${s.color}">` +
          `<div class="ping-card-top">` +
          `<b>${escapeHtml(s.target)}</b>` +
          `<button type="button" class="icon-btn" data-remove-ping="${escapeHtml(s.target)}">✕</button>` +
          `</div>` +
          `<div class="ping-card-sub">${escapeHtml(s.resolvedIp || "Resolving...")} · Loss ${lossPct}% (${s.received}/${s.sent})</div>` +
          `<div class="ping-card-rtt" style="color:${s.color}">${lastTxt}</div>` +
          `<div class="ping-card-stats">Min ${min.toFixed(1)} · Avg ${avg.toFixed(1)} · Max ${max.toFixed(1)} · Jitter ±${jitter.toFixed(1)} ms</div>` +
          `</div>`
        );
      })
      .join("");
  }

  private renderSparkline(): void {
    if (!this.canvas || !this.ctx) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = this.canvas.getBoundingClientRect();
    const w = Math.max(300, Math.floor(rect.width));
    const h = Math.max(150, Math.floor(rect.height));
    if (this.canvas.width !== Math.floor(w * dpr) || this.canvas.height !== Math.floor(h * dpr)) {
      this.canvas.width = Math.floor(w * dpr);
      this.canvas.height = Math.floor(h * dpr);
    }

    const ctx = this.ctx;
    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    let peak = 25;
    for (const s of this.series) {
      for (const v of s.samples) {
        if (v !== null && v > peak) peak = v;
      }
    }
    peak *= 1.18;

    const padTop = 24;
    const padBottom = 18;
    const plotH = Math.max(40, h - padTop - padBottom);

    ctx.strokeStyle = "rgba(163, 172, 185, 0.12)";
    ctx.lineWidth = 1;
    for (const f of [0.25, 0.5, 0.75]) {
      const y = padTop + plotH * f;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const stepX = w / 59;
    for (const s of this.series) {
      if (s.samples.length === 0) continue;
      const offset = 60 - s.samples.length;
      ctx.beginPath();
      let started = false;
      s.samples.forEach((v, idx) => {
        const x = (offset + idx) * stepX;
        if (v === null) {
          started = false;
          ctx.fillStyle = "#b86565";
          ctx.fillRect(x - 2, padTop + 4, 4, plotH - 8);
          return;
        }
        const y = padTop + plotH * (1 - Math.min(1, v / peak));
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      });
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2.1;
      ctx.stroke();
    }

    ctx.font = "600 11px Consolas, monospace";
    ctx.fillStyle = "#949eae";
    ctx.textAlign = "left";
    ctx.fillText(`60S LIVE RTT SCALE · PEAK ${peak.toFixed(0)} ms`, 10, 15);
    ctx.restore();
  }

  private bindEvents(): void {
    document.getElementById("btn-ping-add")?.addEventListener("click", () => {
      const inp = document.getElementById("ping-target-input") as HTMLInputElement | null;
      if (!inp || !inp.value.trim()) return;
      this.startTarget(inp.value.trim());
      inp.value = "";
    });
    document.getElementById("ping-target-input")?.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (ev.key === "Enter") {
        const inp = ev.target as HTMLInputElement;
        if (inp.value.trim()) {
          this.startTarget(inp.value.trim());
          inp.value = "";
        }
      }
    });
    document.getElementById("btn-ping-start")?.addEventListener("click", () => this.startLoop());
    document.getElementById("btn-ping-stop")?.addEventListener("click", () => this.stopLoop());
    document.getElementById("btn-ping-clear")?.addEventListener("click", () => {
      for (const s of this.series) {
        s.sent = 0;
        s.received = 0;
        s.samples = [];
      }
      this.render();
    });

    document.getElementById("ping-cards-row")?.addEventListener("click", (ev: MouseEvent) => {
      const btn = (ev.target as HTMLElement | null)?.closest<HTMLElement>("[data-remove-ping]");
      const t = btn?.dataset["removePing"];
      if (!t) return;
      this.series = this.series.filter((s) => s.target !== t);
      if (this.series.length === 0) this.stopLoop();
      this.render();
    });
  }
}
