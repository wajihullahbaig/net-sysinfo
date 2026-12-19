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
    const sortBtn = document.getElementById("btn-log-sort");
    if (sortBtn) {
      sortBtn.textContent = this.store.isLogNewestFirst() ? "Time ▼" : "Time ▲";
    }
    if (!this.open) {
      return;
    }

    const container = document.getElementById("log-entries");
    if (!container) return;

    if (logs.length === 0) {
      container.innerHTML = `<div class="empty-cell">No log entries match current filter</div>`;
      return;
    }

    container.innerHTML = logs
      .slice(0, 100)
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
      })
      .join("");
  }

  private bindControls(): void {
    const toggleBtn = document.getElementById("btn-toggle-logs");
    const drawer = document.getElementById("log-drawer");
    toggleBtn?.addEventListener("click", () => {
      this.open = !this.open;
      drawer?.classList.toggle("open", this.open);
      this.render();
    });

    const levelSelect = document.getElementById("log-level-select") as HTMLSelectElement | null;
    levelSelect?.addEventListener("change", () => {
      this.store.setLogFilters({ level: levelSelect.value === "WARN" ? "WARN" : "ALL" });
    });

    const tagSelect = document.getElementById("log-tag-select") as HTMLSelectElement | null;
    tagSelect?.addEventListener("change", () => {
      this.store.setLogFilters({ tag: tagSelect.value || "ALL" });
    });

    const searchInput = document.getElementById("log-search-input") as HTMLInputElement | null;
    searchInput?.addEventListener("input", () => {
      this.store.setLogFilters({ query: searchInput.value });
    });

    document.getElementById("btn-log-sort")?.addEventListener("click", () => {
      this.store.setLogFilters({ newestFirst: !this.store.isLogNewestFirst() });
    });
  }
}
