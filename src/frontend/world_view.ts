import {
  formatBytes,
  formatRate,
  type FlowRecord,
  type ResolvedTarget,
  type TraceHopDetail
} from "./contracts.js";
import { LiveWorldMap, type GeoDestinationHub } from "./live_world_map.js";
import type { ProfilerStore } from "./state.js";
import { haversineKm } from "./world_map_data.js";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

type WorldSortCol = "process" | "dest" | "geo" | "dist" | "down" | "up" | "rtt";

export class WorldTrafficView {
  private readonly store: ProfilerStore;
  private readonly map: LiveWorldMap;
  private readonly onPing: (target: string) => void;
  private readonly onProbeUrl: (url: string) => void;

  private active = false;
  private selectedProc: string | null = null;
  private selectedHubKey: string | null = null;
  private treeSearch = "";
  private tableSearch = "";
  private sortCol: WorldSortCol = "down";
  private sortAsc = false;
  private hubs: GeoDestinationHub[] = [];
  private traceRunId = 0;

  public constructor(
    canvas: HTMLCanvasElement,
    tooltip: HTMLElement,
    store: ProfilerStore,
    onPing: (target: string) => void,
    onProbeUrl: (url: string) => void
  ) {
    this.store = store;
    this.onPing = onPing;
    this.onProbeUrl = onProbeUrl;
    this.map = new LiveWorldMap(canvas, tooltip, (hubKey) => {
      this.selectedHubKey = this.selectedHubKey === hubKey ? null : hubKey;
      this.syncData();
    });
    this.bindEvents();
  }

  public setActive(isActive: boolean): void {
    this.active = isActive;
    const clusterWs = document.getElementById("workspace-clusters");
    const worldWs = document.getElementById("workspace-world");
    if (clusterWs) clusterWs.style.display = isActive ? "none" : "grid";
    if (worldWs) worldWs.style.display = isActive ? "grid" : "none";
    document.querySelectorAll<HTMLElement>("[data-main-view]").forEach((b) => {
      b.classList.toggle("active", b.dataset["mainView"] === (isActive ? "world" : "clusters"));
    });
    if (isActive) {
      this.syncData();
    }
  }

  public syncData(): void {
    if (!this.active) return;
    const tick = this.store.getTick();
    if (!tick) return;

    const seg = this.store.getSegmentFilter();
    const dir = this.store.getDirection();
    const eligibleFlows = tick.flows.filter((f) => {
      if (seg !== "ALL" && f.segment !== seg) return false;
      if (this.selectedProc && f.processName !== this.selectedProc) return false;
      return true;
    });

    this.hubs = this.map.updateData(tick.originGeo, eligibleFlows, dir, this.selectedHubKey);
    const zoomLbl = document.getElementById("wmap-zoom-label");
    if (zoomLbl) zoomLbl.textContent = `${this.map.getZoomPct()}%`;

    this.renderTreeSidebar(tick.flows, tick.originGeo);
    this.renderDetailCard(tick.originGeo, tick.localIp);
    this.renderGeoFlowsTable(eligibleFlows, tick.originGeo);
  }

  public renderFrame(): void {
    if (!this.active) return;
    this.map.renderFrame();
  }

  private renderTreeSidebar(
    allFlows: readonly FlowRecord[],
    origin: { valid: boolean; lat: number; lon: number }
  ): void {
    const container = document.getElementById("world-tree-list");
    if (!container) return;

    const byProc = new Map<
      string,
      { flows: FlowRecord[]; inBps: number; outBps: number; cities: Set<string>; maxKm: number }
    >();
    const q = this.treeSearch;

    for (const f of allFlows) {
      if (q.length > 0) {
        const hay = `${f.processName} ${f.domain} ${f.geoCity} ${f.geoCountry} ${f.remoteIp}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }
      let p = byProc.get(f.processName);
      if (!p) {
        p = { flows: [], inBps: 0, outBps: 0, cities: new Set(), maxKm: 0 };
        byProc.set(f.processName, p);
      }
      p.flows.push(f);
      p.inBps += f.bytesInPerSec;
      p.outBps += f.bytesOutPerSec;
      if (f.hasGeo) {
        p.cities.add(f.geoCountry ? `${f.geoCity}, ${f.geoCountry}` : f.geoCity);
        if (origin.valid) {
          const d = haversineKm(origin.lat, origin.lon, f.geoLat, f.geoLon);
          if (d > p.maxKm) p.maxKm = d;
        }
      }
    }

    const sorted = Array.from(byProc.entries()).sort(
      (a, b) => b[1].inBps + b[1].outBps - (a[1].inBps + a[1].outBps) || b[1].flows.length - a[1].flows.length
    );

    const allSelected = this.selectedProc === null ? "selected" : "";
    let html =
      `<div class="wtree-item wtree-all ${allSelected}" data-wproc="">` +
      `<b>All Active Processes</b>` +
      `<span class="meta-val">${sorted.length} procs · ${this.hubs.length} cities</span>` +
      `</div>`;

    for (const [procName, info] of sorted) {
      const sel = this.selectedProc === procName ? "selected" : "";
      const reach = info.maxKm > 0 ? `Reach ${info.maxKm.toLocaleString()} km` : "Local / Resolving";
      const cityList = Array.from(info.cities).slice(0, 3).join(" · ");
      html +=
        `<div class="wtree-item ${sel}" data-wproc="${escapeHtml(procName)}">` +
        `<div class="wtree-top"><b>${escapeHtml(procName)}</b><span class="meta-val">${info.flows.length}f</span></div>` +
        `<div class="wtree-sub">` +
        `<span class="down-val">↓ ${formatRate(info.inBps)}</span> · ` +
        `<span class="up-val">↑ ${formatRate(info.outBps)}</span> · ${reach}` +
        `</div>` +
        (cityList ? `<div class="wtree-cities">${escapeHtml(cityList)}</div>` : "") +
        `</div>`;
    }
    container.innerHTML = html;
  }

  private renderDetailCard(
    origin: { valid: boolean; lat: number; lon: number; city: string; country: string },
    localIp: string
  ): void {
    const card = document.getElementById("world-detail-card");
    if (!card) return;

    const hub = this.hubs.find((h) => h.key === this.selectedHubKey) ?? this.hubs[0];
    if (!hub) {
      card.innerHTML = `<div class="panel-hint">Waiting for active external flows to geolocate on the Global Map...</div>`;
      return;
    }

    const srcCity = origin.valid ? `${origin.city}, ${origin.country}` : "Local Host";
    const dstCity = hub.country ? `${hub.city}, ${hub.country}` : hub.city;
    const fiberFloorMs = Math.max(1, Math.round(hub.distanceKm / 100));
    const sampleFlow = hub.flows[0];
    const traceIp = sampleFlow?.domain.startsWith("[") ? sampleFlow.domain : (sampleFlow?.remoteIp ?? "");
    const procs = Array.from(hub.processes).slice(0, 4).join(", ");

    card.innerHTML =
      `<div class="geo-card-grid">` +
      `<div class="geo-endpoint">` +
      `<span class="kpi-label">SOURCE (LOCAL)</span>` +
      `<b>${escapeHtml(srcCity)}</b>` +
      `<span class="meta-val">NIC ${escapeHtml(localIp)} · ${escapeHtml(procs)}</span>` +
      `</div>` +
      `<div class="geo-link-mid">` +
      `<span class="geo-dist">${hub.distanceKm.toLocaleString()} km</span>` +
      `<span class="meta-val">~${fiberFloorMs} ms fiber floor · ${hub.flows.length} flows</span>` +
      `<div class="meta-val"><span class="up-val">↑ Out ${formatRate(hub.bytesOut)}</span> · <span class="down-val">↓ Return ${formatRate(hub.bytesIn)}</span></div>` +
      `</div>` +
      `<div class="geo-endpoint">` +
      `<span class="kpi-label">DESTINATION (REMOTE)</span>` +
      `<b>${escapeHtml(dstCity)}</b>` +
      `<span class="meta-val">${escapeHtml(hub.isp || "Remote ASN")} · ${escapeHtml(traceIp)}</span>` +
      `</div>` +
      `<div class="geo-actions">` +
      `<button type="button" class="action-btn accent-btn" data-deep-trace="${escapeHtml(traceIp)}">Overlay Deep Hops</button>` +
      `<button type="button" class="action-btn" data-clear-hops="1">Clear Hops</button>` +
      `<button type="button" class="action-btn" data-wping="${escapeHtml(traceIp)}">Live Ping</button>` +
      `</div>` +
      `</div>`;
  }

  private renderGeoFlowsTable(
    flows: readonly FlowRecord[],
    origin: { valid: boolean; lat: number; lon: number }
  ): void {
    const tbody = document.getElementById("world-flows-tbody");
    if (!tbody) return;

    document.querySelectorAll<HTMLElement>("[data-wsort]").forEach((th) => {
      const col = th.dataset["wsort"];
      const base = th.dataset["label"] ?? th.textContent ?? "";
      th.dataset["label"] = base;
      if (col === this.sortCol) {
        th.classList.add("sorted");
        th.textContent = `${base} ${this.sortAsc ? "▲" : "▼"}`;
      } else {
        th.classList.remove("sorted");
        th.textContent = base;
      }
    });

    const selectedHub = this.hubs.find((h) => h.key === this.selectedHubKey);
    const q = this.tableSearch;
    const rows = flows
      .filter((f) => {
        if (selectedHub) {
          const latB = Math.round(f.geoLat * 2) / 2;
          const lonB = Math.round(f.geoLon * 2) / 2;
          if (!f.hasGeo || `${latB},${lonB}` !== selectedHub.key) return false;
        }
        if (q.length > 0) {
          const hay =
            `${f.processName} ${f.domain} ${f.url} ${f.remoteIp} ${f.geoCity} ${f.geoCountry} ${f.geoIsp}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .map((f) => ({
        flow: f,
        distKm: f.hasGeo && origin.valid ? haversineKm(origin.lat, origin.lon, f.geoLat, f.geoLon) : 0
      }));

    const sign = this.sortAsc ? 1 : -1;
    rows.sort((a, b) => {
      let cmp = 0;
      switch (this.sortCol) {
        case "process": cmp = a.flow.processName.localeCompare(b.flow.processName); break;
        case "dest": cmp = (a.flow.domain || a.flow.remoteIp).localeCompare(b.flow.domain || b.flow.remoteIp); break;
        case "geo": cmp = `${a.flow.geoCountry} ${a.flow.geoCity}`.localeCompare(`${b.flow.geoCountry} ${b.flow.geoCity}`); break;
        case "dist": cmp = a.distKm - b.distKm; break;
        case "down": cmp = a.flow.bytesInPerSec - b.flow.bytesInPerSec; break;
        case "up": cmp = a.flow.bytesOutPerSec - b.flow.bytesOutPerSec; break;
        case "rtt": cmp = a.flow.rttMs - b.flow.rttMs; break;
      }
      return cmp * sign;
    });

    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No flows match current selection</td></tr>`;
      return;
    }

    tbody.innerHTML = rows
      .slice(0, 60)
      .map(({ flow: f, distKm }) => {
        const geoLbl = f.hasGeo ? `${f.geoCity || "Transit"}, ${f.geoCountry}` : "Resolving...";
        const traceIp = f.domain.startsWith("[") ? f.domain : f.remoteIp;
        const urlHtml = f.url
          ? `<button type="button" class="flow-url" data-wprobe="${escapeHtml(f.url)}">${escapeHtml(f.url)}</button>`
          : "";
        return (
          `<tr>` +
          `<td><span class="proc-name">${escapeHtml(f.processName)}</span><span class="proc-pid">:${f.localPort}</span></td>` +
          `<td><div class="target-host">${escapeHtml(f.domain || f.remoteIp)}</div><div class="target-ip">${escapeHtml(f.remoteIp)}:${f.remotePort}</div>${urlHtml}</td>` +
          `<td><div class="target-host">${escapeHtml(geoLbl)}</div><div class="target-ip">${escapeHtml(f.geoIsp)}</div></td>` +
          `<td class="num meta-val">${distKm > 0 ? `${distKm.toLocaleString()} km` : "—"}</td>` +
          `<td class="num down-val">${formatRate(f.bytesInPerSec)}</td>` +
          `<td class="num up-val">${formatRate(f.bytesOutPerSec)}</td>` +
          `<td class="num meta-val">${formatBytes(f.totalBytes)} · ${f.rttMs > 0 ? `${f.rttMs}ms` : "—"}</td>` +
          `<td class="num"><button type="button" class="mini-trace-btn" data-deep-trace="${escapeHtml(traceIp)}">Hops</button></td>` +
          `</tr>`
        );
      })
      .join("");
  }

  private async runDeepHopOverlay(targetIp: string): Promise<void> {
    if (!targetIp) return;
    const runId = ++this.traceRunId;
    const statusEl = document.getElementById("wmap-trace-status");
    const setStatus = (s: string): void => {
      if (statusEl) statusEl.textContent = s;
    };

    const collected: TraceHopDetail[] = [];
    this.map.setDeepTraceHops(collected);
    setStatus(`Resolving deep route to ${targetIp}...`);

    try {
      const rResp = await fetch(`/api/tracert/resolve?target=${encodeURIComponent(targetIp)}`);
      const resolved = (await rResp.json()) as ResolvedTarget;
      if (runId !== this.traceRunId || !resolved.ok) {
        setStatus(resolved.error || "Unable to resolve deep path target");
        return;
      }

      for (let ttl = 1; ttl <= 18; ttl++) {
        if (runId !== this.traceRunId) return;
        setStatus(`Overlaying hop ${ttl}/18 → ${resolved.resolvedIp}...`);
        const hResp = await fetch(
          `/api/tracert/hop?ip=${encodeURIComponent(resolved.resolvedIp)}&ttl=${ttl}`
        );
        const hop = (await hResp.json()) as TraceHopDetail;
        if (runId !== this.traceRunId) return;
        collected.push(hop);
        this.map.setDeepTraceHops(collected);
        if (hop.reached) {
          setStatus(`Deep route mapped: ${ttl} hops to ${resolved.resolvedIp} (${hop.avgMs.toFixed(1)} ms)`);
          return;
        }
      }
      setStatus(`Deep route mapped (${collected.length} hops probed to ${resolved.resolvedIp})`);
    } catch {
      setStatus("Deep hop trace failed");
    }
  }

  private bindEvents(): void {
    document.querySelectorAll<HTMLElement>("[data-main-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.setActive(btn.dataset["mainView"] === "world");
      });
    });

    document.getElementById("world-tree-list")?.addEventListener("click", (ev: MouseEvent) => {
      const item = (ev.target as HTMLElement | null)?.closest<HTMLElement>("[data-wproc]");
      if (!item) return;
      const proc = item.dataset["wproc"] ?? "";
      this.selectedProc = proc.length > 0 ? proc : null;
      this.selectedHubKey = null;
      this.syncData();
    });

    const treeSearchEl = document.getElementById("world-tree-search") as HTMLInputElement | null;
    treeSearchEl?.addEventListener("input", () => {
      this.treeSearch = treeSearchEl.value.trim().toLowerCase();
      this.syncData();
    });

    const tblSearchEl = document.getElementById("world-table-search") as HTMLInputElement | null;
    tblSearchEl?.addEventListener("input", () => {
      this.tableSearch = tblSearchEl.value.trim().toLowerCase();
      this.syncData();
    });

    document.querySelectorAll<HTMLElement>("[data-wsort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = (th.dataset["wsort"] ?? "down") as WorldSortCol;
        if (this.sortCol === col) this.sortAsc = !this.sortAsc;
        else {
          this.sortCol = col;
          this.sortAsc = col === "process" || col === "dest" || col === "geo";
        }
        this.syncData();
      });
    });

    document.getElementById("workspace-world")?.addEventListener("click", (ev: MouseEvent) => {
      const target = ev.target as HTMLElement | null;
      const traceBtn = target?.closest<HTMLElement>("[data-deep-trace]");
      if (traceBtn?.dataset["deepTrace"]) {
        void this.runDeepHopOverlay(traceBtn.dataset["deepTrace"]);
        return;
      }
      if (target?.closest("[data-clear-hops]")) {
        this.traceRunId++;
        this.map.setDeepTraceHops([]);
        const st = document.getElementById("wmap-trace-status");
        if (st) st.textContent = "Click a destination pin or tree node to inspect deep path";
        return;
      }
      const pingBtn = target?.closest<HTMLElement>("[data-wping]");
      if (pingBtn?.dataset["wping"]) {
        this.onPing(pingBtn.dataset["wping"]);
        return;
      }
      const probeBtn = target?.closest<HTMLElement>("[data-wprobe]");
      if (probeBtn?.dataset["wprobe"]) {
        this.onProbeUrl(probeBtn.dataset["wprobe"]);
      }
    });

    document.getElementById("btn-wmap-out")?.addEventListener("click", () => {
      this.map.stepZoom(0.84);
      this.syncData();
    });
    document.getElementById("btn-wmap-in")?.addEventListener("click", () => {
      this.map.stepZoom(1.2);
      this.syncData();
    });
    document.getElementById("btn-wmap-reset")?.addEventListener("click", () => {
      this.map.resetView();
      this.syncData();
    });
  }
}
