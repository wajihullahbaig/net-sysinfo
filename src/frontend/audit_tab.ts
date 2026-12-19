import type { DnsCacheEntry, ListeningPort } from "./contracts.js";
import { exportCsvFile, exportJsonFile } from "./export_utils.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

type PortSortCol = "port" | "protocol" | "bind" | "exposure" | "process";

export class AuditTabView {
  private readonly onTrace: (target: string) => void;
  private readonly onProbeUrl: (url: string) => void;

  private ports: ListeningPort[] = [];
  private dnsEntries: DnsCacheEntry[] = [];
  private portSearch = "";
  private portFilter: "ALL" | "LAN_EXPOSED" | "LOOPBACK" | "TCP" | "UDP" = "ALL";
  private portSortCol: PortSortCol = "port";
  private portSortAsc = true;
  private dnsSearch = "";
  private dnsTypeFilter = "ALL";

  public constructor(onTrace: (target: string) => void, onProbeUrl: (url: string) => void) {
    this.onTrace = onTrace;
    this.onProbeUrl = onProbeUrl;
    this.bindEvents();
  }

  public async refresh(): Promise<void> {
    try {
      const [pResp, dResp] = await Promise.all([
        fetch("/api/audit/ports"),
        fetch("/api/audit/dns")
      ]);
      const pJson = (await pResp.json()) as { ports?: ListeningPort[] };
      const dJson = (await dResp.json()) as { entries?: DnsCacheEntry[] };
      this.ports = pJson.ports ?? [];
      this.dnsEntries = dJson.entries ?? [];
    } catch {
      // Keep previous audit snapshot on transient error.
    }
    this.render();
  }

  public render(): void {
    this.renderPorts();
    this.renderDnsCache();
  }

  private getFilteredPorts(): ListeningPort[] {
    const q = this.portSearch;
    const rows = this.ports.filter((p) => {
      if (this.portFilter === "LAN_EXPOSED" && p.exposure !== "LAN_EXPOSED") return false;
      if (this.portFilter === "LOOPBACK" && p.exposure !== "LOOPBACK") return false;
      if (this.portFilter === "TCP" && !p.protocol.startsWith("TCP")) return false;
      if (this.portFilter === "UDP" && p.protocol !== "UDP") return false;
      if (q.length > 0) {
        const hay = `${p.port} ${p.protocol} ${p.bindAddress} ${p.processName} ${p.pid} ${p.exposure}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sign = this.portSortAsc ? 1 : -1;
    rows.sort((a, b) => {
      let cmp = 0;
      switch (this.portSortCol) {
        case "port": cmp = a.port - b.port; break;
        case "protocol": cmp = a.protocol.localeCompare(b.protocol); break;
        case "bind": cmp = a.bindAddress.localeCompare(b.bindAddress); break;
        case "exposure": cmp = a.exposure.localeCompare(b.exposure); break;
        case "process": cmp = a.processName.localeCompare(b.processName); break;
      }
      return cmp * sign;
    });
    return rows;
  }

  private renderPorts(): void {
    const tbody = document.getElementById("audit-ports-tbody");
    const countEl = document.getElementById("audit-ports-count");
    if (!tbody) return;

    document.querySelectorAll<HTMLElement>("[data-port-sort]").forEach((th) => {
      const col = th.dataset["portSort"];
      const base = th.dataset["label"] ?? th.textContent ?? "";
      th.dataset["label"] = base;
      if (col === this.portSortCol) {
        th.classList.add("sorted");
        th.textContent = `${base} ${this.portSortAsc ? "▲" : "▼"}`;
      } else {
        th.classList.remove("sorted");
        th.textContent = base;
      }
    });

    const rows = this.getFilteredPorts();
    if (countEl) countEl.textContent = `${rows.length} ports`;

    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No listening ports match current filter</td></tr>`;
      return;
    }

    tbody.innerHTML = rows
      .map((p) => {
        const cls = p.exposure === "LAN_EXPOSED" ? "badge-fallback" : "badge-raw";
        const label = p.exposure === "LAN_EXPOSED" ? "LAN EXPOSED" : "LOOPBACK";
        return (
          `<tr>` +
          `<td class="num"><b>:${p.port}</b></td>` +
          `<td><span class="proto-tag">${escapeHtml(p.protocol)}</span></td>` +
          `<td class="meta-val">${escapeHtml(p.bindAddress)}</td>` +
          `<td><span class="badge ${cls}">${label}</span></td>` +
          `<td><span class="proc-name">${escapeHtml(p.processName)}</span><span class="proc-pid">PID ${p.pid}</span></td>` +
          `</tr>`
        );
      })
      .join("");
  }

  private renderDnsCache(): void {
    const tbody = document.getElementById("audit-dns-tbody");
    const countEl = document.getElementById("audit-dns-count");
    if (!tbody) return;

    const q = this.dnsSearch;
    const rows = this.dnsEntries.filter((d) => {
      if (this.dnsTypeFilter !== "ALL" && d.type !== this.dnsTypeFilter) return false;
      if (q.length > 0 && !d.domain.toLowerCase().includes(q)) return false;
      return true;
    });

    if (countEl) countEl.textContent = `${rows.length} cached`;
    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="3" class="empty-cell">No cached DNS entries found</td></tr>`;
      return;
    }

    tbody.innerHTML = rows
      .slice(0, 150)
      .map(
        (d) =>
          `<tr>` +
          `<td><div class="target-host" title="${escapeHtml(d.domain)}">${escapeHtml(d.domain)}</div></td>` +
          `<td><span class="proto-tag">${escapeHtml(d.type)}</span></td>` +
          `<td class="num">` +
          `<button type="button" class="mini-trace-btn" data-dns-trace="${escapeHtml(d.domain)}">Trace</button> ` +
          `<button type="button" class="mini-trace-btn" data-dns-probe="https://${escapeHtml(d.domain)}">Probe</button>` +
          `</td>` +
          `</tr>`
      )
      .join("");
  }

  private bindEvents(): void {
    document.getElementById("btn-audit-refresh")?.addEventListener("click", () => {
      void this.refresh();
    });

    const pSearch = document.getElementById("audit-ports-search") as HTMLInputElement | null;
    pSearch?.addEventListener("input", () => {
      this.portSearch = pSearch.value.trim().toLowerCase();
      this.renderPorts();
    });

    const pFilter = document.getElementById("audit-ports-filter") as HTMLSelectElement | null;
    pFilter?.addEventListener("change", () => {
      this.portFilter = (pFilter.value as typeof this.portFilter) || "ALL";
      this.renderPorts();
    });

    document.querySelectorAll<HTMLElement>("[data-port-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = (th.dataset["portSort"] ?? "port") as PortSortCol;
        if (this.portSortCol === col) this.portSortAsc = !this.portSortAsc;
        else {
          this.portSortCol = col;
          this.portSortAsc = true;
        }
        this.renderPorts();
      });
    });

    const dSearch = document.getElementById("audit-dns-search") as HTMLInputElement | null;
    dSearch?.addEventListener("input", () => {
      this.dnsSearch = dSearch.value.trim().toLowerCase();
      this.renderDnsCache();
    });

    const dType = document.getElementById("audit-dns-type") as HTMLSelectElement | null;
    dType?.addEventListener("change", () => {
      this.dnsTypeFilter = dType.value || "ALL";
      this.renderDnsCache();
    });

    document.getElementById("audit-dns-tbody")?.addEventListener("click", (ev: MouseEvent) => {
      const target = ev.target as HTMLElement | null;
      const tr = target?.closest<HTMLElement>("[data-dns-trace]");
      if (tr?.dataset["dnsTrace"]) {
        this.onTrace(tr.dataset["dnsTrace"]);
        return;
      }
      const pr = target?.closest<HTMLElement>("[data-dns-probe]");
      if (pr?.dataset["dnsProbe"]) {
        this.onProbeUrl(pr.dataset["dnsProbe"]);
      }
    });

    document.getElementById("btn-export-ports-csv")?.addEventListener("click", () => {
      const rows = this.getFilteredPorts();
      exportCsvFile(
        "net-sysinfo-listening-ports",
        ["Port", "Protocol", "BindAddress", "Exposure", "Process", "PID"],
        rows.map((p) => [p.port, p.protocol, p.bindAddress, p.exposure, p.processName, p.pid])
      );
    });

    document.getElementById("btn-export-ports-json")?.addEventListener("click", () => {
      exportJsonFile("net-sysinfo-listening-ports", this.getFilteredPorts());
    });
  }
}
