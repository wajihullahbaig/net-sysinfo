import type { ProfilerStore } from "./state.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function formatClock(epochMs: number): string {
  const d = new Date(epochMs);
  const pad = (n: number, digits = 2): string => String(n).padStart(digits, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export class LogDrawerView {
  private readonly store: ProfilerStore;
  private open = false;
  private renderedCount = -1;
  private lastTopSeq = -1;

  public constructor(store: ProfilerStore) {
    this.store = store;
    this.bindControls();
  }

  public render(): void {
    const logs = this.store.getLogs();
    const badge = document.getElementById("log-count-badge");
    if (badge) {
      badge.textContent = String(logs.length);
    }
    if (!this.open) {
      return;
    }

    const topSeq = logs[logs.length - 1]?.seq ?? 0;
    if (logs.length === this.renderedCount && topSeq === this.lastTopSeq) {
      return;
    }
    this.renderedCount = logs.length;
    this.lastTopSeq = topSeq;

    const container = document.getElementById("log-entries");
    if (!container) return;

    const lines = logs
      .slice(-80)
      .reverse()
      .map((lg) => {
        const lvlClass = `lvl-${lg.level.toLowerCase()}`;
        return (
          `<div class="log-row">` +
          `<span class="log-ts">${formatClock(lg.timestampMs)}</span>` +
          `<span class="log-lvl ${lvlClass}">${lg.level}</span>` +
          `<span class="log-tag">[${escapeHtml(lg.tag)}]</span>` +
          `<span class="log-msg">${escapeHtml(lg.message)}</span>` +
          `</div>`
        );
      });

    container.innerHTML = lines.join("");
  }

  private bindControls(): void {
    const toggleBtn = document.getElementById("btn-toggle-logs");
    const drawer = document.getElementById("log-drawer");
    toggleBtn?.addEventListener("click", () => {
      this.open = !this.open;
      if (drawer) {
        drawer.classList.toggle("open", this.open);
      }
      this.renderedCount = -1;
      this.render();
    });

    const filterSelect = document.getElementById("log-level-select") as HTMLSelectElement | null;
    filterSelect?.addEventListener("change", () => {
      const val = filterSelect.value === "WARN" ? "WARN" : "ALL";
      this.renderedCount = -1;
      this.store.setLogLevelFilter(val);
    });
  }
}
