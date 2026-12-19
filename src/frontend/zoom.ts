const STORAGE_KEY = "net_sysinfo_ui_zoom_pct";
const BASE_ROOT_PX = 14;
const DEFAULT_ZOOM_PCT = 115;
const MIN_ZOOM_PCT = 85;
const MAX_ZOOM_PCT = 175;
const STEP_PCT = 10;

export class ZoomController {
  private uiZoomPct = DEFAULT_ZOOM_PCT;
  private canvasZoom = 1.0;
  private panX = 0;
  private panY = 0;
  private readonly listeners: Array<() => void> = [];

  public constructor() {
    try {
      const saved = Number(window.localStorage.getItem(STORAGE_KEY));
      if (Number.isFinite(saved) && saved >= MIN_ZOOM_PCT && saved <= MAX_ZOOM_PCT) {
        this.uiZoomPct = saved;
      }
    } catch {
      this.uiZoomPct = DEFAULT_ZOOM_PCT;
    }
    this.applyRootFontSize();
  }

  public onChange(fn: () => void): void {
    this.listeners.push(fn);
  }

  public getUiZoomPct(): number {
    return this.uiZoomPct;
  }

  public getUiScale(): number {
    return this.uiZoomPct / 100;
  }

  public stepUiZoom(deltaSteps: number): void {
    this.setUiZoomPct(this.uiZoomPct + deltaSteps * STEP_PCT);
  }

  public resetUiZoom(): void {
    this.setUiZoomPct(DEFAULT_ZOOM_PCT);
  }

  public setUiZoomPct(pct: number): void {
    const clamped = Math.min(MAX_ZOOM_PCT, Math.max(MIN_ZOOM_PCT, Math.round(pct / 5) * 5));
    if (clamped === this.uiZoomPct) return;
    this.uiZoomPct = clamped;
    try {
      window.localStorage.setItem(STORAGE_KEY, String(clamped));
    } catch {
      // Ignore restricted storage contexts.
    }
    this.applyRootFontSize();
    this.emit();
  }

  public getCanvasZoom(): number {
    return this.canvasZoom;
  }

  public getCanvasPan(): { x: number; y: number } {
    return { x: this.panX, y: this.panY };
  }

  public stepCanvasZoom(factor: number, focalX?: number, focalY?: number): void {
    const next = Math.min(2.4, Math.max(0.6, this.canvasZoom * factor));
    if (focalX !== undefined && focalY !== undefined) {
      const ratio = next / this.canvasZoom;
      this.panX = focalX - (focalX - this.panX) * ratio;
      this.panY = focalY - (focalY - this.panY) * ratio;
    }
    this.canvasZoom = next;
    this.emit();
  }

  public addCanvasPan(dx: number, dy: number): void {
    this.panX += dx;
    this.panY += dy;
  }

  public resetCanvasView(): void {
    this.canvasZoom = 1.0;
    this.panX = 0;
    this.panY = 0;
    this.emit();
  }

  private applyRootFontSize(): void {
    const px = (BASE_ROOT_PX * this.uiZoomPct) / 100;
    document.documentElement.style.fontSize = `${px.toFixed(2)}px`;
  }

  private emit(): void {
    for (const fn of this.listeners) {
      fn();
    }
  }
}
