const METRICS_WINDOW_MS = 5 * 60 * 1000;
const METRICS_STORAGE_KEY = 'uniproxy_metrics_v1';
let METRICS_HISTORY = [];
let CHART_HOVER = {active: false, clientX: 0, chartId: null};
let CHART_METAS = {};
let PREV_TRAFFIC_SAMPLE = null;
let SYS_CPU_CORES = null;
let LAST_DASHBOARD_STATUS = null;
let LAST_TRAFFIC_RATES = {upRate: 0, downRate: 0};

const MONITOR_TAB_STORAGE_KEY = 'uniproxy_monitor_tab';
const MONITOR_COLLAPSED_STORAGE_KEY = 'uniproxy_monitor_collapsed';

function loadMonitorTabPref() {
  try {
    const v = localStorage.getItem(MONITOR_TAB_STORAGE_KEY);
    if (v === 'topo' || v === 'trend') return v;
  } catch {}
  return 'topo';
}

function loadMonitorCollapsedPref() {
  try {
    return localStorage.getItem(MONITOR_COLLAPSED_STORAGE_KEY) === '1';
  } catch {}
  return false;
}

let MONITOR_TAB = loadMonitorTabPref();
let MONITOR_COLLAPSED = loadMonitorCollapsedPref();

function isTopoVisible() {
  return !MONITOR_COLLAPSED && MONITOR_TAB === 'topo';
}

function isTrendVisible() {
  return !MONITOR_COLLAPSED && MONITOR_TAB === 'trend';
}

function syncMonitorUi() {
  const card = document.getElementById('dash-monitor-card');
  const body = document.getElementById('dash-monitor-body');
  const tabTopo = document.getElementById('mon-tab-topo');
  const tabTrend = document.getElementById('mon-tab-trend');
  const paneTopo = document.getElementById('mon-pane-topo');
  const paneTrend = document.getElementById('mon-pane-trend');
  const metaTopo = document.getElementById('mon-meta-topo');
  const metaTrend = document.getElementById('mon-meta-trend');
  const animBtn = document.getElementById('topo-anim-btn');
  const collapseBtn = document.getElementById('mon-collapse-btn');

  const isTopo = MONITOR_TAB === 'topo';
  if (card) card.classList.toggle('is-collapsed', MONITOR_COLLAPSED);
  if (body) body.classList.toggle('is-hidden', MONITOR_COLLAPSED);
  if (tabTopo) {
    tabTopo.classList.toggle('active', isTopo);
    tabTopo.setAttribute('aria-selected', isTopo ? 'true' : 'false');
  }
  if (tabTrend) {
    tabTrend.classList.toggle('active', !isTopo);
    tabTrend.setAttribute('aria-selected', !isTopo ? 'true' : 'false');
  }
  if (paneTopo) paneTopo.classList.toggle('active', isTopo);
  if (paneTrend) paneTrend.classList.toggle('active', !isTopo);
  if (metaTopo) metaTopo.style.display = isTopo ? '' : 'none';
  if (metaTrend) metaTrend.style.display = isTopo ? 'none' : '';
  if (animBtn) animBtn.style.display = isTopo && !MONITOR_COLLAPSED ? '' : 'none';
  if (collapseBtn) {
    collapseBtn.textContent = MONITOR_COLLAPSED ? '展开 ▾' : '收起 ▴';
    collapseBtn.setAttribute('aria-expanded', MONITOR_COLLAPSED ? 'false' : 'true');
  }
  syncTopoAnimUi();
}

function refreshActiveMonitorView() {
  if (MONITOR_COLLAPSED) return;
  if (MONITOR_TAB === 'topo') {
    if (LAST_DASHBOARD_STATUS && LAST_DASHBOARD_STATUS.network_topology) {
      renderNetworkTopology(LAST_DASHBOARD_STATUS, LAST_TRAFFIC_RATES.upRate, LAST_TRAFFIC_RATES.downRate);
      requestAnimationFrame(() => {
        TOPO_LAST_SVG_SIG = '';
        drawTopoSvgEdges(true);
      });
    } else if (typeof refreshStatus === 'function') {
      refreshStatus();
    }
  } else {
    renderResourceChart();
  }
}

function setMonitorTab(tab) {
  if (tab !== 'topo' && tab !== 'trend') return;
  const changed = MONITOR_TAB !== tab || MONITOR_COLLAPSED;
  MONITOR_TAB = tab;
  if (MONITOR_COLLAPSED) {
    MONITOR_COLLAPSED = false;
    try { localStorage.setItem(MONITOR_COLLAPSED_STORAGE_KEY, '0'); } catch {}
  }
  try { localStorage.setItem(MONITOR_TAB_STORAGE_KEY, MONITOR_TAB); } catch {}
  syncMonitorUi();
  if (changed) refreshActiveMonitorView();
}

function toggleMonitorCollapse() {
  MONITOR_COLLAPSED = !MONITOR_COLLAPSED;
  try { localStorage.setItem(MONITOR_COLLAPSED_STORAGE_KEY, MONITOR_COLLAPSED ? '1' : '0'); } catch {}
  syncMonitorUi();
  if (!MONITOR_COLLAPSED) refreshActiveMonitorView();
}

function pruneMetrics(arr, now = Date.now()) {
  const cutoff = now - METRICS_WINDOW_MS;
  const valid = (Array.isArray(arr) ? arr : []).filter(p =>
    p && typeof p.ts === 'number' && p.ts >= cutoff && p.ts <= now + 5000 &&
    typeof p.cpu === 'number' && typeof p.mem === 'number'
  );
  return valid.length > 360 ? valid.slice(-360) : valid;
}
function loadMetricsHistory() {
  try {
    const raw = localStorage.getItem(METRICS_STORAGE_KEY);
    METRICS_HISTORY = raw ? pruneMetrics(JSON.parse(raw)) : [];
  } catch {
    METRICS_HISTORY = [];
  }
}
function saveMetricsHistory() {
  try {
    if (METRICS_HISTORY.length) {
      localStorage.setItem(METRICS_STORAGE_KEY, JSON.stringify(METRICS_HISTORY));
    } else {
      localStorage.removeItem(METRICS_STORAGE_KEY);
    }
  } catch {}
}

function fmtClock(ts) {
  const d = new Date(ts);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function niceStepMax(maxVal, steps) {
  for (const s of steps) {
    if (maxVal <= s * 0.85) return s;
  }
  const last = steps[steps.length - 1] || 100;
  return Math.ceil(maxVal / last) * last || last;
}

function recordMetrics(s) {
  const now = Date.now();
  if (s && s.sys_cpu_cores >= 1) {
    SYS_CPU_CORES = Number(s.sys_cpu_cores);
  }
  const cpu = s.sys_cpu_percent != null ? Math.max(0, Math.min(100, Number(s.sys_cpu_percent))) : 0;
  const mem = s.sys_mem_percent != null ? Math.max(0, Math.min(100, Number(s.sys_mem_percent))) : 0;
  const load = s.sys_load_1m != null && Number.isFinite(Number(s.sys_load_1m))
    ? Math.max(0, Number(s.sys_load_1m))
    : null;
  const temp = s.sys_cpu_temp_c != null && Number.isFinite(Number(s.sys_cpu_temp_c))
    ? Number(s.sys_cpu_temp_c)
    : null;
  METRICS_HISTORY.push({
    ts: now,
    cpu,
    mem,
    load,
    temp,
    rssMb: Number(((s.rss_kb || 0) / 1024).toFixed(1)),
    conns: s.active_conns || 0
  });
  METRICS_HISTORY = pruneMetrics(METRICS_HISTORY, now);
  saveMetricsHistory();
  renderResourceChart();
}

function splitChartSegments(points, gapThreshold) {
  const segments = [];
  let curSeg = [];
  for (let i = 0; i < points.length; i++) {
    const p = points[i];
    if (curSeg.length > 0 && p.ts - curSeg[curSeg.length - 1].ts > gapThreshold) {
      segments.push(curSeg);
      curSeg = [];
    }
    curSeg.push(p);
  }
  if (curSeg.length > 0) segments.push(curSeg);
  return segments;
}

function renderChartPanel(cfg) {
  const wrap = document.getElementById(cfg.wrapId);
  if (!wrap) return;
  const validPoints = METRICS_HISTORY.filter(p => cfg.series.some(sr => typeof p[sr.key] === 'number'));
  if (METRICS_HISTORY.length < 2) {
    delete CHART_METAS[cfg.id];
    wrap.className = 'chart-empty';
    wrap.textContent = '正在采集第 1 个采样点，即将生成动态曲线...';
    return;
  }
  if (validPoints.length < 2) {
    delete CHART_METAS[cfg.id];
    wrap.className = 'chart-empty';
    wrap.textContent = cfg.emptyMsg || '暂无可用采样数据';
    return;
  }
  if (wrap.clientWidth <= 0) return;

  wrap.className = '';
  wrap.style.height = '100%';
  const W = wrap.clientWidth;
  const H = Math.max(140, wrap.clientHeight || 156);
  const padL = cfg.padL || 40, padR = 10, padT = 10, padB = 20;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const tMin = METRICS_HISTORY[0].ts;
  const latestTs = METRICS_HISTORY[METRICS_HISTORY.length - 1].ts;
  const tSpan = Math.max(1000, latestTs - tMin);

  let maxVal = 0;
  for (const p of validPoints) {
    for (const sr of cfg.series) {
      const v = p[sr.key];
      if (typeof v === 'number' && v > maxVal) maxVal = v;
    }
  }
  const yMax = cfg.computeYMax(maxVal);
  const xAt = ts => padL + ((ts - tMin) / tSpan) * plotW;
  const yAt = v => padT + (1 - Math.max(0, Math.min(yMax, v)) / yMax) * plotH;

  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const val = (yMax * i) / 4;
    const y = yAt(val).toFixed(1);
    grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--border)" stroke-width="1" stroke-dasharray="${i === 0 ? '' : '3 3'}"/>`;
    grid += `<text x="${padL - 5}" y="${Number(y) + 3.5}" text-anchor="end" fill="var(--muted)" font-size="10.5">${cfg.formatY(val)}</text>`;
  }
  const midTs = tMin + tSpan / 2;
  grid += `<text x="${padL}" y="${H - 4}" text-anchor="start" fill="var(--muted)" font-size="10.5">${fmtClock(tMin)}</text>`;
  grid += `<text x="${(padL + W - padR) / 2}" y="${H - 4}" text-anchor="middle" fill="var(--muted)" font-size="10.5">${fmtClock(midTs)}</text>`;
  grid += `<text x="${W - padR}" y="${H - 4}" text-anchor="end" fill="var(--muted)" font-size="10.5">${fmtClock(latestTs)}</text>`;

  const gapThreshold = Math.max(8000, POLL_MS * 3);
  const baseY = yAt(0).toFixed(1);
  let defs = '';
  let areas = '';
  let lines = '';
  let dots = '';
  let latestDots = '';
  let hoverDots = '';

  cfg.series.forEach((sr, idx) => {
    const pts = METRICS_HISTORY.filter(p => typeof p[sr.key] === 'number');
    const segs = splitChartSegments(pts, gapThreshold);
    let pathD = '';
    let areaD = '';
    for (const seg of segs) {
      if (seg.length === 1) {
        dots += `<circle cx="${xAt(seg[0].ts).toFixed(1)}" cy="${yAt(seg[0][sr.key]).toFixed(1)}" r="2.2" fill="${sr.color}"/>`;
        continue;
      }
      pathD += seg.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(p.ts).toFixed(1)},${yAt(p[sr.key]).toFixed(1)}`).join(' ') + ' ';
      if (sr.area) {
        const xStart = xAt(seg[0].ts).toFixed(1);
        const xEnd = xAt(seg[seg.length - 1].ts).toFixed(1);
        areaD += `M${xStart},${baseY} ` + seg.map(p => `L${xAt(p.ts).toFixed(1)},${yAt(p[sr.key]).toFixed(1)}`).join(' ') + ` L${xEnd},${baseY} Z `;
      }
    }
    if (sr.area && areaD) {
      const gradId = `grad-${cfg.id}-${idx}`;
      defs += `<linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${sr.color}" stop-opacity="0.26"/><stop offset="100%" stop-color="${sr.color}" stop-opacity="0.02"/></linearGradient>`;
      areas += `<path d="${areaD}" fill="url(#${gradId})"/>`;
    }
    if (pathD) {
      lines += `<path d="${pathD}" fill="none" stroke="${sr.color}" stroke-width="${sr.width || 2}" stroke-linejoin="round" stroke-linecap="round"/>`;
    }
    if (pts.length) {
      const lp = pts[pts.length - 1];
      latestDots += `<circle cx="${xAt(lp.ts).toFixed(1)}" cy="${yAt(lp[sr.key]).toFixed(1)}" r="3.2" fill="${sr.color}"/>`;
    }
    hoverDots += `<circle id="hover-${cfg.id}-${sr.key}" cx="0" cy="0" r="4" fill="${sr.color}" stroke="var(--card)" stroke-width="1.5" visibility="hidden"/>`;
  });

  CHART_METAS[cfg.id] = {
    id: cfg.id,
    tipId: cfg.tipId,
    svgId: `svg-${cfg.id}`,
    W, H, padL, padR, padT, padB, tMin, tSpan, yMax,
    series: cfg.series,
    formatTip: cfg.formatTip
  };

  wrap.innerHTML = `
    <svg id="svg-${cfg.id}" class="chart-svg" viewBox="0 0 ${W} ${H}" style="touch-action:pan-y;" onmousemove="onChartHover(event,'${cfg.id}')" onmouseleave="hideChartTip()" ontouchstart="onChartHover(event,'${cfg.id}')" ontouchmove="onChartHover(event,'${cfg.id}')" ontouchend="hideChartTip()">
      ${defs ? `<defs>${defs}</defs>` : ''}
      ${grid}
      ${areas}
      ${lines}
      ${dots}
      <line id="crosshair-${cfg.id}" x1="0" y1="${padT}" x2="0" y2="${H - padB}" stroke="var(--muted)" stroke-width="1" stroke-dasharray="3 3" visibility="hidden"/>
      ${latestDots}
      ${hoverDots}
    </svg>`;
}

function renderResourceChart() {
  if (document.hidden || !isTrendVisible()) return;
  const n = METRICS_HISTORY.length;
  const latest = n ? METRICS_HISTORY[n - 1] : null;
  const setTxt = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };

  setTxt('ch-cpu-now', latest ? latest.cpu.toFixed(1) + '%' : '-');
  setTxt('ch-mem-now', latest ? latest.mem.toFixed(0) + '%' : '-');
  const loadTxt = latest && latest.load != null
    ? (SYS_CPU_CORES ? `${latest.load.toFixed(2)} / ${SYS_CPU_CORES}核` : latest.load.toFixed(2))
    : '-';
  setTxt('ch-load-now', loadTxt);
  setTxt('ch-temp-now', latest && latest.temp != null ? latest.temp.toFixed(1) + '°C' : '-');
  setTxt('ch-rss-now', latest ? latest.rssMb.toFixed(1) + ' MB' : '-');

  if (n > 1) {
    const spanSec = Math.max(1, Math.round((latest.ts - METRICS_HISTORY[0].ts) / 1000));
    const spanTxt = spanSec >= 60 ? `${Math.floor(spanSec / 60)}分${spanSec % 60}秒` : `${spanSec}秒`;
    setTxt('ch-samples', `${n} 点 · ${spanTxt}`);
  } else {
    setTxt('ch-samples', '浏览器本地采样');
  }

  renderChartPanel({
    id: 'cpu-mem',
    wrapId: 'chart-wrap-cpu-mem',
    tipId: 'chart-tip-cpu-mem',
    padL: 36,
    computeYMax: m => niceStepMax(m, [20, 40, 60, 80, 100]),
    formatY: v => Math.round(v) + '%',
    series: [
      {key: 'mem', color: 'var(--ok)', area: false, width: 1.9},
      {key: 'cpu', color: 'var(--accent)', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · CPU ${p.cpu.toFixed(1)}% · 内存 ${p.mem.toFixed(0)}%`
  });

  renderChartPanel({
    id: 'load',
    wrapId: 'chart-wrap-load',
    tipId: 'chart-tip-load',
    padL: 36,
    emptyMsg: '暂无 CPU 负载数据',
    computeYMax: m => {
      if (SYS_CPU_CORES && SYS_CPU_CORES >= 1) {
        return niceStepMax(m, [
          SYS_CPU_CORES,
          SYS_CPU_CORES * 2,
          SYS_CPU_CORES * 4,
          SYS_CPU_CORES * 8
        ]);
      }
      return niceStepMax(m, [0.4, 1, 2, 4, 8, 16]);
    },
    formatY: v => v >= 10 ? v.toFixed(0) : v.toFixed(2).replace(/\.?0+$/, ''),
    series: [
      {key: 'load', color: 'var(--info)', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · 负载 ${p.load != null ? p.load.toFixed(2) : '-'}${SYS_CPU_CORES ? ' / ' + SYS_CPU_CORES + '核' : ''}`
  });

  renderChartPanel({
    id: 'temp',
    wrapId: 'chart-wrap-temp',
    tipId: 'chart-tip-temp',
    padL: 36,
    emptyMsg: '当前设备暂未上报温度传感器数据',
    computeYMax: m => niceStepMax(m, [60, 80, 100, 120]),
    formatY: v => Math.round(v) + '°',
    series: [
      {key: 'temp', color: 'var(--warn)', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · 温度 ${p.temp != null ? p.temp.toFixed(1) + '°C' : '-'}`
  });

  renderChartPanel({
    id: 'rss',
    wrapId: 'chart-wrap-rss',
    tipId: 'chart-tip-rss',
    padL: 42,
    computeYMax: m => niceStepMax(m, [8, 16, 32, 64, 128, 256, 512, 1024]),
    formatY: v => (v >= 100 ? Math.round(v) : v.toFixed(1).replace(/\.0$/, '')) + 'M',
    series: [
      {key: 'rssMb', color: '#8b5cf6', area: true, width: 2.1}
    ],
    formatTip: p => `${fmtClock(p.ts)} · 进程内存 ${p.rssMb.toFixed(1)} MB`
  });

  if (CHART_HOVER.active) {
    applyChartHover();
  }
}

window.addEventListener('resize', () => {
  if (METRICS_HISTORY.length >= 2) renderResourceChart();
});
function onChartHover(e, chartId) {
  const clientX = (e.touches && e.touches.length) ? e.touches[0].clientX : e.clientX;
  if (clientX == null) return;
  CHART_HOVER.active = true;
  CHART_HOVER.clientX = clientX;
  CHART_HOVER.chartId = chartId;
  applyChartHover();
}
function applyChartHover() {
  const srcMeta = CHART_METAS[CHART_HOVER.chartId];
  const srcSvg = srcMeta ? document.getElementById(srcMeta.svgId) : null;
  if (!CHART_HOVER.active || !srcMeta || !srcSvg || METRICS_HISTORY.length < 2) return;
  const rect = srcSvg.getBoundingClientRect();
  if (rect.width <= 0) return;
  const svgX = ((CHART_HOVER.clientX - rect.left) / rect.width) * srcMeta.W;
  const srcPlotW = srcMeta.W - srcMeta.padL - srcMeta.padR;
  const ratio = Math.max(0, Math.min(1, (svgX - srcMeta.padL) / Math.max(1, srcPlotW)));
  const targetTs = srcMeta.tMin + ratio * srcMeta.tSpan;
  let bestIdx = 0;
  let bestDist = Infinity;
  for (let i = 0; i < METRICS_HISTORY.length; i++) {
    const d = Math.abs(METRICS_HISTORY[i].ts - targetTs);
    if (d < bestDist) { bestDist = d; bestIdx = i; }
  }
  const p = METRICS_HISTORY[bestIdx];

  for (const m of Object.values(CHART_METAS)) {
    const plotW = m.W - m.padL - m.padR;
    const plotH = m.H - m.padT - m.padB;
    const px = (m.padL + ((p.ts - m.tMin) / m.tSpan) * plotW).toFixed(1);
    const line = document.getElementById(`crosshair-${m.id}`);
    if (line) { line.setAttribute('x1', px); line.setAttribute('x2', px); line.setAttribute('visibility', 'visible'); }
    for (const sr of m.series) {
      const dot = document.getElementById(`hover-${m.id}-${sr.key}`);
      if (!dot) continue;
      const val = p[sr.key];
      if (typeof val === 'number') {
        const py = (m.padT + (1 - Math.max(0, Math.min(m.yMax, val)) / m.yMax) * plotH).toFixed(1);
        dot.setAttribute('cx', px);
        dot.setAttribute('cy', py);
        dot.setAttribute('visibility', 'visible');
      } else {
        dot.setAttribute('visibility', 'hidden');
      }
    }
    const tip = document.getElementById(m.tipId);
    if (tip) {
      if (m.id === CHART_HOVER.chartId) {
        tip.style.display = 'block';
        tip.textContent = m.formatTip(p);
      } else {
        tip.style.display = 'none';
      }
    }
  }
}
function hideChartTip() {
  CHART_HOVER.active = false;
  CHART_HOVER.chartId = null;
  for (const m of Object.values(CHART_METAS)) {
    const tip = document.getElementById(m.tipId);
    if (tip) tip.style.display = 'none';
    const line = document.getElementById(`crosshair-${m.id}`);
    if (line) line.setAttribute('visibility', 'hidden');
    for (const sr of m.series) {
      const dot = document.getElementById(`hover-${m.id}-${sr.key}`);
      if (dot) dot.setAttribute('visibility', 'hidden');
    }
  }
}

function calcTrafficRates(upBytes, downBytes) {
  const now = Date.now();
  let upRate = 0;
  let downRate = 0;
  if (PREV_TRAFFIC_SAMPLE && now > PREV_TRAFFIC_SAMPLE.ts &&
      upBytes >= PREV_TRAFFIC_SAMPLE.up && downBytes >= PREV_TRAFFIC_SAMPLE.down) {
    const dtSec = (now - PREV_TRAFFIC_SAMPLE.ts) / 1000;
    upRate = (upBytes - PREV_TRAFFIC_SAMPLE.up) / dtSec;
    downRate = (downBytes - PREV_TRAFFIC_SAMPLE.down) / dtSec;
  }
  PREV_TRAFFIC_SAMPLE = {ts: now, up: upBytes, down: downBytes};
  return {upRate, downRate};
}

function metricLevelClass(val, warnAt, errAt, normalCls = 'val-ok') {
  if (val == null || !Number.isFinite(Number(val))) return '';
  const n = Number(val);
  if (n >= errAt) return 'val-err';
  if (n >= warnAt) return 'val-warn';
  return normalCls;
}

function renderDashboard(s) {
  const activeNodeEl = document.getElementById('st-active-node');
  activeNodeEl.textContent = s.active_node_tag || '无可用节点';
  activeNodeEl.className = s.active_node_tag ? 'stat-val' : 'stat-val val-warn';

  const activeMetaEl = document.getElementById('st-active-meta');
  const activeAddrEl = document.getElementById('st-active-addr');
  const nodes = Array.isArray(s.nodes) ? s.nodes : [];
  const activeNode = s.active_node_tag ? (nodes.find(n => n.tag === s.active_node_tag) || null) : null;
  if (activeMetaEl) {
    if (activeNode) {
      const proto = `${(activeNode.protocol || '').toUpperCase()}${activeNode.transport && activeNode.transport !== 'tcp' ? '·' + activeNode.transport : ''}`;
      let msHtml = '<span class="muted">未测速</span>';
      if (activeNode.latency_ms != null) {
        if (activeNode.latency_ms < 0) {
          msHtml = '<span class="val-err">超时</span>';
        } else {
          const msCls = metricLevelClass(activeNode.latency_ms, 150, 350, 'val-ok');
          msHtml = `<span class="${msCls}">${activeNode.latency_ms}ms</span>`;
        }
      }
      activeMetaEl.innerHTML = `<span class="val-pri">${esc(proto)}</span> · ${msHtml}`;
    } else {
      activeMetaEl.textContent = '未选择可用节点';
    }
  }
  if (activeAddrEl) {
    if (activeNode) {
      const addr = `${activeNode.server}:${activeNode.port}`;
      activeAddrEl.textContent = addr;
      activeAddrEl.title = addr;
    } else {
      activeAddrEl.textContent = '-';
      activeAddrEl.title = '';
    }
  }

  const uptimeTxt = fmtDur(s.uptime_secs);

  const activeConnsEl = document.getElementById('st-active-conns');
  activeConnsEl.textContent = s.active_conns;
  activeConnsEl.className = s.active_conns > 0 ? 'val-pri' : '';

  document.getElementById('st-total-conns').textContent = s.total_conns;
  const failedConnsEl = document.getElementById('st-failed-conns');
  failedConnsEl.textContent = s.failed_conns;
  failedConnsEl.className = s.failed_conns > 0 ? 'val-err' : '';

  const connMetaEl = document.getElementById('st-conn-meta');
  if (connMetaEl) {
    const total = Number(s.total_conns) || 0;
    const failed = Number(s.failed_conns) || 0;
    const rateHtml = total > 0
      ? (() => {
          const pct = Math.max(0, ((total - failed) / total) * 100);
          const cls = pct >= 98 ? 'val-ok' : (pct >= 90 ? 'val-warn' : 'val-err');
          return `成功率 <span class="${cls}">${pct.toFixed(1)}%</span>`;
        })()
      : '成功率 <span class="muted">-</span>';
    const dgCnt = Array.isArray(s.groups) ? s.groups.length : 0;
    const igCnt = Array.isArray(s.ip_groups) ? s.ip_groups.length : 0;
    connMetaEl.innerHTML = `${rateHtml} · 域名组 ${dgCnt} / IP组 ${igCnt}`;
  }

  const {upRate, downRate} = calcTrafficRates(s.bytes_up || 0, s.bytes_down || 0);
  LAST_DASHBOARD_STATUS = s;
  LAST_TRAFFIC_RATES = {upRate, downRate};
  document.getElementById('st-speed').innerHTML =
    `<span class="val-ok">↓ ${fmtSpeed(downRate)}</span> <span class="muted">·</span> <span class="val-info">↑ ${fmtSpeed(upRate)}</span>`;
  document.getElementById('st-traffic').textContent = `↓ ${fmtBytes(s.bytes_down)} / ↑ ${fmtBytes(s.bytes_up)}`;
  document.getElementById('st-fakeip').textContent = s.fakeip_count;
  if (isTopoVisible()) renderNetworkTopology(s, upRate, downRate);

  const cpuEl = document.getElementById('st-cpu');
  const cpuTxt = s.sys_cpu_percent != null ? `CPU ${s.sys_cpu_percent.toFixed(1)}%` : 'CPU -';
  const cpuCls = metricLevelClass(s.sys_cpu_percent, 60, 85, 'val-pri');
  let cpuHtml = `<span class="${cpuCls}">${cpuTxt}</span>`;
  if (s.sys_cpu_temp_c != null && Number.isFinite(Number(s.sys_cpu_temp_c))) {
    const tempCls = metricLevelClass(s.sys_cpu_temp_c, 65, 80, 'val-temp');
    cpuHtml += ` <span class="muted">·</span> <span class="${tempCls}">${Number(s.sys_cpu_temp_c).toFixed(1)}°C</span>`;
  }
  cpuEl.innerHTML = cpuHtml;

  const memEl = document.getElementById('st-mem');
  const memPct = `${s.sys_mem_percent.toFixed(0)}%`;
  const memMb = s.sys_mem_total_kb > 0
    ? ` (${Math.round(s.sys_mem_used_kb / 1024)}/${Math.round(s.sys_mem_total_kb / 1024)}M)`
    : '';
  memEl.textContent = memPct + memMb;
  memEl.className = metricLevelClass(s.sys_mem_percent, 70, 88, 'val-ok');

  const rssEl = document.getElementById('st-rss');
  rssEl.textContent = `${(s.rss_kb / 1024).toFixed(1)} MB`;
  rssEl.className = 'val-rss';

  const loadEl = document.getElementById('st-load');
  const cores = SYS_CPU_CORES >= 1 ? SYS_CPU_CORES : 1;
  const loadRatio = s.sys_load_1m != null ? s.sys_load_1m / cores : null;
  loadEl.textContent = s.sys_load_1m != null ? s.sys_load_1m.toFixed(2) : '-';
  loadEl.className = metricLevelClass(loadRatio, 0.7, 1.0, 'val-info');

  const sysUptimeEl = document.getElementById('st-sys-uptime');
  sysUptimeEl.textContent = uptimeTxt;
  sysUptimeEl.className = 'val-strong';
  recordMetrics(s);
  ingestRecentConns(s && s.recent_conns);
  renderRecentConns(s);
}

const CONN_LIMIT_STORAGE_KEY = 'uniproxy_conn_limit';
const CONN_LOGS_STORAGE_KEY = 'uniproxy_conn_logs_v1';
const VALID_CONN_LIMITS = [10, 20, 50, 100];
let CONN_LOG_LIMIT = loadConnLimit();
let LOGS_PAUSED = false;
let BROWSER_LOGS = [];
let LAST_SERVER_KEYS = [];
let IS_HOVERING_LOGS = false;
let IS_SELECTING_LOGS = false;
let LOGS_RENDER_DEFERRED = false;
let USER_EDITED_CONN_FILTER = false;

function onConnFilterInput() {
  USER_EDITED_CONN_FILTER = true;
  renderRecentConns(STATE);
}

function clearAutofilledConnFilters() {
  if (USER_EDITED_CONN_FILTER) return;
  const peerEl = document.getElementById('conn-filter-peer');
  const targetEl = document.getElementById('conn-filter-target');
  let cleared = false;
  if (peerEl && peerEl.value && document.activeElement !== peerEl) {
    peerEl.value = '';
    cleared = true;
  }
  if (targetEl && targetEl.value && document.activeElement !== targetEl) {
    targetEl.value = '';
    cleared = true;
  }
  if (cleared) renderRecentConns(STATE);
}

function pruneConnLogs(arr, now = Date.now()) {
  const cutoff = now - METRICS_WINDOW_MS;
  const valid = (Array.isArray(arr) ? arr : []).filter(c =>
    c && typeof c.cached_at === 'number' && c.cached_at >= cutoff && c.cached_at <= now + 5000
  );
  return valid.slice(0, CONN_LOG_LIMIT);
}

function loadBrowserLogs() {
  try {
    const raw = localStorage.getItem(CONN_LOGS_STORAGE_KEY);
    BROWSER_LOGS = raw ? pruneConnLogs(JSON.parse(raw)) : [];
  } catch {
    BROWSER_LOGS = [];
  }
}

function saveBrowserLogs() {
  try {
    if (BROWSER_LOGS.length) {
      localStorage.setItem(CONN_LOGS_STORAGE_KEY, JSON.stringify(BROWSER_LOGS));
    } else {
      localStorage.removeItem(CONN_LOGS_STORAGE_KEY);
    }
  } catch {}
}

function connLogKey(c) {
  if (!c) return '';
  if (c.id != null) {
    return `id:${c.id}|${c.ts_secs}|${c.ts_unix}|${c.mode}|${c.peer}|${c.target}`;
  }
  return `${c.ts_secs}|${c.ts_unix}|${c.mode}|${c.peer}|${c.target}|${c.group}|${c.node}|${c.status}`;
}

function ingestRecentConns(serverLogs) {
  if (LOGS_PAUSED || !Array.isArray(serverLogs)) return;
  const now = Date.now();
  const prevLen = BROWSER_LOGS.length;
  BROWSER_LOGS = pruneConnLogs(BROWSER_LOGS, now);
  let changed = BROWSER_LOGS.length !== prevLen;

  const serverMap = new Map();
  for (const c of serverLogs) {
    serverMap.set(connLogKey(c), c);
  }
  const existingKeys = new Set();
  for (let i = 0; i < BROWSER_LOGS.length; i++) {
    const k = connLogKey(BROWSER_LOGS[i]);
    existingKeys.add(k);
    const latest = serverMap.get(k);
    if (latest && latest.status !== BROWSER_LOGS[i].status) {
      BROWSER_LOGS[i] = {...latest, cached_at: now};
      changed = true;
    }
  }
  const fresh = serverLogs
    .filter(c => !existingKeys.has(connLogKey(c)))
    .map(c => ({...c, cached_at: now}));
  if (fresh.length > 0) {
    BROWSER_LOGS = fresh.concat(BROWSER_LOGS).slice(0, CONN_LOG_LIMIT);
    changed = true;
  }
  if (changed) saveBrowserLogs();
  LAST_SERVER_KEYS = serverLogs.map(connLogKey);
}

function hasRecentConnsSelection() {
  const tb = document.getElementById('recent-conns-body');
  if (!tb) return false;
  const sel = window.getSelection ? window.getSelection() : null;
  if (!sel || sel.isCollapsed || !sel.toString()) return false;
  const anchorIn = sel.anchorNode && tb.contains(sel.anchorNode);
  const focusIn = sel.focusNode && tb.contains(sel.focusNode);
  return Boolean(anchorIn || focusIn);
}

function isRecentConnsFrozenForInteraction() {
  return !LOGS_PAUSED && (IS_HOVERING_LOGS || IS_SELECTING_LOGS || hasRecentConnsSelection());
}

function flushDeferredRecentConns() {
  if (LOGS_RENDER_DEFERRED && !isRecentConnsFrozenForInteraction()) {
    LOGS_RENDER_DEFERRED = false;
    renderRecentConns(STATE);
  } else {
    updateCaptureBadgeUi();
  }
}

function copyLogTarget(btn) {
  const val = btn && btn.dataset ? btn.dataset.copy : '';
  if (val) copyText(val, '目标');
}

function loadConnLimit() {
  try {
    const v = Number(localStorage.getItem(CONN_LIMIT_STORAGE_KEY));
    return VALID_CONN_LIMITS.includes(v) ? v : 100;
  } catch {
    return 100;
  }
}

function syncConnLimitSelect() {
  const sel = document.getElementById('conn-limit-sel');
  if (sel) sel.value = String(CONN_LOG_LIMIT);
}

function getDashboardStatusUrl() {
  const qs = [];
  if (isTopoVisible()) qs.push('topo=1');
  if (!LOGS_PAUSED) {
    qs.push('logs=1');
    qs.push(`log_limit=${CONN_LOG_LIMIT}`);
  }
  return qs.length ? `/api/status?${qs.join('&')}` : '/api/status';
}

function updateCaptureBadgeUi() {
  const badge = document.getElementById('logs-capture-badge');
  const btn = document.getElementById('conn-capture-btn');
  if (badge) {
    if (LOGS_PAUSED) {
      badge.textContent = '已暂停';
      badge.className = 'badge warn';
    } else if (IS_SELECTING_LOGS || hasRecentConnsSelection()) {
      badge.textContent = '选择中·已暂停刷新';
      badge.className = 'badge warn';
    } else if (IS_HOVERING_LOGS) {
      badge.textContent = '悬停冻结中';
      badge.className = 'badge pri';
    } else {
      badge.textContent = '实时捕获中';
      badge.className = 'badge ok';
    }
  }
  if (btn) {
    btn.textContent = LOGS_PAUSED ? '恢复捕获' : '暂停捕获';
    btn.className = LOGS_PAUSED ? 'sm pri' : 'sm sec';
  }
}

function onConnLimitChange(val) {
  const v = Number(val);
  CONN_LOG_LIMIT = VALID_CONN_LIMITS.includes(v) ? v : 100;
  try { localStorage.setItem(CONN_LIMIT_STORAGE_KEY, String(CONN_LOG_LIMIT)); } catch {}
  if (BROWSER_LOGS.length > CONN_LOG_LIMIT) {
    BROWSER_LOGS = BROWSER_LOGS.slice(0, CONN_LOG_LIMIT);
    saveBrowserLogs();
  }
  if (LOGS_PAUSED) {
    renderRecentConns(STATE, true);
  } else {
    renderRecentConns(STATE, true);
    refreshStatus();
  }
}

async function toggleConnCapture() {
  if (!LOGS_PAUSED) {
    LOGS_PAUSED = true;
    LAST_SERVER_KEYS = [];
    updateCaptureBadgeUi();
    renderRecentConns(STATE, true);
    try {
      await api('/api/logs/pause', {method: 'POST'});
    } catch (e) {
      toast(e.message, 'err');
    }
  } else {
    LOGS_PAUSED = false;
    LAST_SERVER_KEYS = [];
    updateCaptureBadgeUi();
    await refreshStatus();
  }
}

function clearRecentLogs() {
  BROWSER_LOGS = [];
  saveBrowserLogs();
  LOGS_RENDER_DEFERRED = false;
  renderRecentConns(STATE, true);
  toast('已清空浏览器连接日志');
}

function notifyPauseLogsOnLeave() {
  if (navigator.sendBeacon) {
    navigator.sendBeacon('/api/logs/pause');
  } else {
    fetch('/api/logs/pause', {method: 'POST', keepalive: true}).catch(() => {});
  }
}
window.addEventListener('pagehide', notifyPauseLogsOnLeave);

function matchesConnFilter(text, query) {
  if (!query) return true;
  const hay = String(text || '').toLowerCase();
  const tokens = query.split(/\s+/).filter(Boolean);
  return tokens.every(tok => hay.includes(tok));
}

function clearRecentConnFilters() {
  const peerEl = document.getElementById('conn-filter-peer');
  const targetEl = document.getElementById('conn-filter-target');
  if (peerEl) peerEl.value = '';
  if (targetEl) targetEl.value = '';
  renderRecentConns(STATE);
}

function renderRecentConns(s, force = false) {
  const tb = document.getElementById('recent-conns-body');
  if (!tb) return;
  if (!force && isRecentConnsFrozenForInteraction()) {
    LOGS_RENDER_DEFERRED = true;
    updateCaptureBadgeUi();
    return;
  }
  LOGS_RENDER_DEFERRED = false;
  updateCaptureBadgeUi();
  const allConns = BROWSER_LOGS.slice(0, CONN_LOG_LIMIT);
  const peerKw = (document.getElementById('conn-filter-peer')?.value || '').trim().toLowerCase();
  const targetKw = (document.getElementById('conn-filter-target')?.value || '').trim().toLowerCase();
  const hasFilter = Boolean(peerKw || targetKw);

  const clearBtn = document.getElementById('conn-filter-clear');
  if (clearBtn) clearBtn.style.display = hasFilter ? '' : 'none';

  const filtered = hasFilter
    ? allConns.filter(c => matchesConnFilter(c.peer, peerKw) && matchesConnFilter(c.target, targetKw))
    : allConns;

  const countEl = document.getElementById('recent-conns-count');
  if (countEl) {
    countEl.textContent = hasFilter ? `${filtered.length} / ${allConns.length}` : String(allConns.length);
  }

  if (!allConns.length) {
    const emptyTxt = LOGS_PAUSED ? '已暂停日志捕获（路由器未缓存连接日志）' : '暂无连接记录';
    tb.innerHTML = `<tr><td colspan="7" class="muted">${emptyTxt}</td></tr>`;
    return;
  }
  if (!filtered.length) {
    tb.innerHTML = '<tr><td colspan="7" class="muted">没有匹配的连接记录</td></tr>';
    return;
  }
  tb.innerHTML = filtered.map(c => `
    <tr>
      <td class="muted td-num">${esc(fmtUnix(c.ts_unix).slice(11))}</td>
      <td><span class="badge">${esc(c.mode)}</span></td>
      <td class="muted td-num">${esc(c.peer)}</td>
      <td>
        <div class="target-cell">
          <span class="td-ellipsis" title="${esc(c.target)}">${esc(c.target)}</span>
          <button type="button" class="copy-mini-btn" data-copy="${esc(c.target)}" onclick="copyLogTarget(this)" title="复制目标">复制</button>
        </div>
      </td>
      <td>${esc(c.group)}</td>
      <td>${esc(c.node)}</td>
      <td><span class="badge ${c.status === 'ok' ? 'ok' : (c.status === 'connecting' ? 'warn' : 'err')}">${esc(c.status)}</span></td>
    </tr>
  `).join('');
}

function bindRecentConnsInteractionHandlers() {
  const tb = document.getElementById('recent-conns-body');
  if (!tb) return;
  tb.addEventListener('mouseenter', () => {
    IS_HOVERING_LOGS = true;
    updateCaptureBadgeUi();
  });
  tb.addEventListener('mouseleave', () => {
    IS_HOVERING_LOGS = false;
    flushDeferredRecentConns();
  });
  tb.addEventListener('mousedown', () => {
    IS_SELECTING_LOGS = true;
    updateCaptureBadgeUi();
  });
  window.addEventListener('mouseup', () => {
    if (!IS_SELECTING_LOGS) return;
    IS_SELECTING_LOGS = false;
    setTimeout(flushDeferredRecentConns, 0);
  });
  document.addEventListener('selectionchange', () => {
    if (IS_SELECTING_LOGS) return;
    if (!hasRecentConnsSelection() && LOGS_RENDER_DEFERRED) {
      flushDeferredRecentConns();
    } else if (hasRecentConnsSelection()) {
      updateCaptureBadgeUi();
    }
  });
}

/* ============================================================
 * Browser-Rendered Animated Network Topology
 * Zero server-side animation or background polling; pure SVG/CSS.
 * ============================================================ */
const TOPO_ANIM_STORAGE_KEY = 'uniproxy_topo_anim';
const TOPO_DEFAULT_HINT = '说明：仅展示 UniProxy 流量接管链路（WAN / LAN），不含组网、VPN、容器等其他虚拟网卡链路；未命中规则的流量直接走内核直连 / 硬件转发。';
let TOPO_ANIM_ENABLED = loadTopoAnimPref();
let TOPO_LAST_EDGES = [];
let TOPO_LAST_SVG_SIG = '';
let TOPO_HOVER_NODE = null;
let TOPO_RESIZE_OBSERVER = null;
let TOPO_LAST_FLOW_DUR = '2.6s';
let PREV_WAN_TRAFFIC_SAMPLE = null;

function calcWanTrafficRates(rxBytes, txBytes) {
  if (rxBytes == null || txBytes == null) return null;
  const now = Date.now();
  let downRate = 0;
  let upRate = 0;
  if (PREV_WAN_TRAFFIC_SAMPLE && now > PREV_WAN_TRAFFIC_SAMPLE.ts &&
      rxBytes >= PREV_WAN_TRAFFIC_SAMPLE.rx && txBytes >= PREV_WAN_TRAFFIC_SAMPLE.tx) {
    const dtSec = (now - PREV_WAN_TRAFFIC_SAMPLE.ts) / 1000;
    downRate = (rxBytes - PREV_WAN_TRAFFIC_SAMPLE.rx) / dtSec;
    upRate = (txBytes - PREV_WAN_TRAFFIC_SAMPLE.tx) / dtSec;
  }
  PREV_WAN_TRAFFIC_SAMPLE = {ts: now, rx: rxBytes, tx: txBytes};
  return {downRate, upRate};
}

function loadTopoAnimPref() {
  try {
    const v = localStorage.getItem(TOPO_ANIM_STORAGE_KEY);
    if (v === '0') return false;
    if (v === '1') return true;
  } catch {}
  return !(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}

function syncTopoAnimUi() {
  const stage = document.getElementById('topo-stage');
  const btn = document.getElementById('topo-anim-btn');
  const svg = document.getElementById('topo-svg');
  const active = TOPO_ANIM_ENABLED && !document.hidden && isTopoVisible();
  if (stage) stage.classList.toggle('no-anim', !active);
  if (btn) {
    btn.textContent = TOPO_ANIM_ENABLED ? '动效: 开' : '动效: 关';
    btn.className = TOPO_ANIM_ENABLED ? 'sm sec' : 'sm warn';
  }
  if (svg && typeof svg.pauseAnimations === 'function') {
    try {
      if (active) svg.unpauseAnimations();
      else svg.pauseAnimations();
    } catch {}
  }
}

function toggleTopoAnim() {
  TOPO_ANIM_ENABLED = !TOPO_ANIM_ENABLED;
  try { localStorage.setItem(TOPO_ANIM_STORAGE_KEY, TOPO_ANIM_ENABLED ? '1' : '0'); } catch {}
  TOPO_LAST_SVG_SIG = '';
  syncTopoAnimUi();
  if (isTopoVisible()) drawTopoSvgEdges(true);
}

function initTopoControls() {
  syncMonitorUi();
  document.addEventListener('visibilitychange', syncTopoAnimUi);
  const canvas = document.getElementById('topo-canvas');
  if (canvas && typeof ResizeObserver !== 'undefined') {
    TOPO_RESIZE_OBSERVER = new ResizeObserver(() => {
      if (!document.hidden && isTopoVisible() && TOPO_LAST_EDGES.length) {
        TOPO_LAST_SVG_SIG = '';
        drawTopoSvgEdges(true);
      }
    });
    TOPO_RESIZE_OBSERVER.observe(canvas);
  }
  window.addEventListener('resize', () => {
    if (!document.hidden && isTopoVisible() && TOPO_LAST_EDGES.length) {
      TOPO_LAST_SVG_SIG = '';
      drawTopoSvgEdges(true);
    }
  });
}

function fmtSpeedMbps(mbps) {
  if (!mbps) return '';
  return mbps >= 1000 ? `${(mbps / 1000).toFixed(mbps % 1000 === 0 ? 0 : 1)}G` : `${mbps}M`;
}

function topoLatencyBadge(ms) {
  if (ms == null) return '<span class="badge">未测速</span>';
  if (ms < 0) return '<span class="badge err">超时</span>';
  const cls = ms <= 150 ? 'ok' : (ms <= 350 ? 'warn' : 'err');
  return `<span class="badge ${cls}">${ms} ms</span>`;
}

function topoNodeHover(el) {
  TOPO_HOVER_NODE = el ? el.id : null;
  const hintEl = document.getElementById('topo-hint');
  if (hintEl) hintEl.textContent = (el && el.dataset && el.dataset.hint) ? el.dataset.hint : TOPO_DEFAULT_HINT;
  updateTopoHighlight();
}

function topoNodeLeave() {
  TOPO_HOVER_NODE = null;
  const hintEl = document.getElementById('topo-hint');
  if (hintEl) hintEl.textContent = TOPO_DEFAULT_HINT;
  updateTopoHighlight();
}

function updateTopoHighlight() {
  const svg = document.getElementById('topo-svg');
  const labelSvg = document.getElementById('topo-svg-labels');
  if (svg) {
    svg.querySelectorAll('.topo-path-base').forEach(el => {
      const from = el.getAttribute('data-from');
      const to = el.getAttribute('data-to');
      const hi = Boolean(TOPO_HOVER_NODE && (from === TOPO_HOVER_NODE || to === TOPO_HOVER_NODE));
      el.classList.toggle('is-hi', hi);
    });
  }
  if (labelSvg) {
    labelSvg.querySelectorAll('.topo-edge-label-bg').forEach(el => {
      const from = el.getAttribute('data-from');
      const to = el.getAttribute('data-to');
      const hi = Boolean(TOPO_HOVER_NODE && (from === TOPO_HOVER_NODE || to === TOPO_HOVER_NODE));
      el.classList.toggle('is-hi', hi);
    });
  }
}

function calcFlowDuration(totalBps, activeConns) {
  if (totalBps >= 5 * 1024 * 1024) return '1.0s';
  if (totalBps >= 512 * 1024) return '1.4s';
  if (totalBps >= 32 * 1024) return '1.9s';
  if (totalBps > 0 || activeConns > 0) return '2.5s';
  return '4.2s';
}

function estimateLabelWidth(text) {
  let w = 12;
  for (const ch of String(text || '')) {
    w += ch.charCodeAt(0) > 127 ? 9.6 : 5.7;
  }
  return Math.max(40, Math.round(w));
}

function renderNetworkTopology(s, upRate, downRate) {
  const appCol = document.getElementById('topo-col-app');
  const dnsCol = document.getElementById('topo-col-dns');
  const engineCol = document.getElementById('topo-col-engine');
  const outCol = document.getElementById('topo-col-out');
  if (!appCol || !dnsCol || !engineCol || !outCol) return;

  const downEl = document.getElementById('topo-down-speed');
  const upEl = document.getElementById('topo-up-speed');
  if (downEl) downEl.textContent = fmtSpeed(downRate);
  if (upEl) upEl.textContent = fmtSpeed(upRate);

  const topo = s && s.network_topology ? s.network_topology : null;
  const deployMode = topo ? topo.deploy_mode : 'host';
  const deviceKind = topo ? (topo.device_kind || 'linux_host') : 'linux_host';
  const deviceModel = topo && topo.device_model ? topo.device_model : '';
  const isGateway = deployMode === 'gateway';
  const isRouter = deviceKind === 'router_zte' || deviceKind === 'router_openwrt';
  const fwMode = topo ? topo.fw_mode : 'OUTPUT + SO_MARK';
  const hostname = topo ? topo.hostname : 'linux';
  const wanIf = topo && topo.wan_if ? topo.wan_if : '';
  const wanIp = topo && topo.wan_ipv4 ? topo.wan_ipv4 : '';
  const defaultGw = topo && topo.default_gateway ? topo.default_gateway : '';
  const defaultGwV6 = topo && topo.default_gateway_v6 ? topo.default_gateway_v6 : '';
  const lanIf = topo && topo.lan_if ? topo.lan_if : '';
  const lanIp = topo && topo.lan_ipv4 ? topo.lan_ipv4 : (wanIp || '127.0.0.1');
  const lanClients = topo ? (topo.lan_clients_count || 0) : 0;
  const ifaces = topo && Array.isArray(topo.interfaces) ? topo.interfaces : [];
  const dnsPort = topo ? topo.dns_port : 15353;
  const tcpPort = topo ? topo.tcp_port : 12345;
  const tcpV6Port = topo ? topo.tcp_v6_port : null;
  const dnsUpstream = topo ? topo.dns_upstream : '-';
  const dnsUpstreamV6 = topo && topo.dns_upstream_v6 ? topo.dns_upstream_v6 : '';
  const dnsSourceMap = {
    user: '手动配置',
    system: '系统 DNS',
    fallback: '默认兜底'
  };
  const dnsSourceKey = topo && topo.dns_upstream_source ? topo.dns_upstream_source : 'system';
  const dnsSourceLabel = dnsSourceMap[dnsSourceKey] || '系统 DNS';
  const fakeipCidr = topo ? topo.fakeip_cidr : '198.19.240.0/20';

  const wanRates = topo ? calcWanTrafficRates(topo.wan_rx_bytes, topo.wan_tx_bytes) : null;
  const wanIfaceObj = ifaces.find(i => i.role === 'wan');
  const lanIfaceObj = ifaces.find(i => i.role === 'lan');

  const modeBadge = document.getElementById('topo-mode-badge');
  if (modeBadge) {
    const modeLabelMap = {
      router_zte: '路由器 NPU 硬件转发模式',
      router_openwrt: 'OpenWrt 网关转发模式',
      linux_gateway: 'Linux 网关转发模式',
      linux_host: '通用 Linux 本机模式'
    };
    modeBadge.textContent = modeLabelMap[deviceKind] || (isGateway ? '网关转发模式' : '通用 Linux 本机模式');
    modeBadge.className = isGateway ? 'badge ok' : 'badge pri';
  }
  const fwBadge = document.getElementById('topo-fw-badge');
  if (fwBadge) {
    fwBadge.textContent = isGateway && lanIf ? `${fwMode} · ${lanIf}` : fwMode;
  }

  const totalBps = (upRate || 0) + (downRate || 0);
  TOPO_LAST_FLOW_DUR = calcFlowDuration(totalBps, s.active_conns || 0);
  const stage = document.getElementById('topo-stage');
  if (stage) stage.style.setProperty('--flow-dur', TOPO_LAST_FLOW_DUR);

  // Build strict WAN/LAN interface chips (never includes ZeroTier/VPN/Docker virtual NICs)
  const ifaceChipsHtml = ifaces.map(iface => {
    const roleTag = iface.role === 'wan' ? 'WAN' : 'LAN';
    const spd = fmtSpeedMbps(iface.speed_mbps);
    const portsTip = iface.bridge_ports && iface.bridge_ports.length ? ` · 物理端口: ${iface.bridge_ports.join(', ')}` : '';
    const tip = `${iface.name} (${roleTag})${iface.ipv4 ? ' ' + iface.ipv4 : ''}${spd ? ' ' + spd : ''}${portsTip}`;
    return `<span class="topo-if-chip ${iface.role}" title="${esc(tip)}">${roleTag} ${esc(iface.name)}${spd ? ' ' + esc(spd) : ''}</span>`;
  }).join('');

  const appTitle = isGateway ? '局域网设备' : '本机应用';
  const appIdentity = deviceModel && deviceModel !== hostname ? `${hostname} · ${deviceModel}` : hostname;
  const appSub = isGateway
    ? `${lanIf ? esc(lanIf) + ' · ' : ''}${esc(lanIp)}${lanClients > 0 ? ` · ${lanClients} 台在线` : ''}`
    : `${esc(lanIp)}${wanIf ? ' · ' + esc(wanIf) : ''}`;
  const bridgePortsLine = isGateway && lanIfaceObj && lanIfaceObj.bridge_ports && lanIfaceObj.bridge_ports.length
    ? `<div class="topo-node-meta" title="${esc(lanIfaceObj.bridge_ports.join(', '))}">桥接口: ${esc(lanIfaceObj.bridge_ports.slice(0, 4).join(', '))}${lanIfaceObj.bridge_ports.length > 4 ? '…' : ''}</div>`
    : '';

  const appHint = isGateway
    ? `局域网设备（${lanIf || 'LAN'}）：仅 UDP 53（透明代理开启时）与目标为 Fake-IP / 代理 CIDR 的 TCP 连接会被防火墙导入 UniProxy；普通直连 IP 直接走路由器原厂转发。`
    : `本机应用（${appIdentity}）：仅 UDP 53（透明代理开启时）、目标为 Fake-IP / 代理 CIDR 的 TCP 连接及手动配置的混合代理流量进入 UniProxy；其余直连 IP 由内核直接放行。`;
  const dnsHint = `UniProxy DNS (:${dnsPort})：透明代理开启时接管 UDP 53。命中代理域名返回 ${fakeipCidr} 虚拟 IP 并导向透明代理；直连/未命中域名按“手动配置 → 系统 DNS → 默认兜底”优先级透传上游 ${dnsUpstream}（当前来源：${dnsSourceLabel}），自动过滤回环与自身监听地址避免死循环，并支持超时快速切换、健康冷却与 UDP 截断 TCP 回退。`;
  const directTitle = isRouter
    ? '路由器 NPU / 硬件转发'
    : (isGateway ? '内核直连转发' : '本机内核直连');
  const directBadge = isRouter ? '0% CPU' : '0% 代理开销';
  const directHint = isRouter
    ? `路由器 NPU / 硬件转发：直连域名解析出的真实 IP 与未命中代理 CIDR 的连接完全不经过 UniProxy 进程，保持原厂硬件加速与 0% 代理 CPU 占用。`
    : `内核直连放行：直连域名解析出的真实 IP、未命中代理 CIDR 的连接以及 UniProxy 自身带 SO_MARK (0x2334) 的出站流量均由内核直接经 ${wanIf || '默认路由'} 出网，不经过代理转发。`;
  const tproxyActive = Boolean(s.tproxy_enabled);
  const mixedActive = Boolean(s.mixed_enabled);
  const hubActive = Boolean(tproxyActive || mixedActive);
  const domainGroupCount = (s.groups || []).length;
  const ipGroupCount = (s.ip_groups || []).length;
  const hubHint = `UniProxy 代理引擎：透明代理 :${tcpPort}${tcpV6Port ? ' / v6:' + tcpV6Port : ''}（${tproxyActive ? '已开启，仅接管 Fake-IP 与代理 CIDR' : '未开启'}），混合代理 :${s.mixed_port || 2334}（${mixedActive ? '已开启' : '按需关闭'}）。按从上到下首条命中匹配 ${domainGroupCount} 个域名组、${ipGroupCount} 个 IP 组。`;

  const appHtml = `
    <div class="topo-node" id="topo-n-app" data-hint="${esc(appHint)}" onmouseenter="topoNodeHover(this)" onmouseleave="topoNodeLeave()">
      <div class="topo-node-head">
        <div class="topo-node-title"><span class="dot on"></span><span>${appTitle}</span></div>
        <span class="badge ${isGateway ? 'ok' : 'pri'}">${isGateway ? 'LAN' : 'HOST'}</span>
      </div>
      <div class="topo-node-meta" title="${esc(appIdentity)}">${esc(appIdentity)}</div>
      <div class="topo-node-sub">${appSub}</div>
      ${ifaceChipsHtml ? `<div class="topo-if-chips">${ifaceChipsHtml}</div>` : ''}
      ${bridgePortsLine}
    </div>
  `;

  const dnsHtml = `
    <div class="topo-node clickable ${tproxyActive ? '' : 'is-off'}" id="topo-n-dns" data-hint="${esc(dnsHint)}" onclick="window.location.href='/domain-groups'" onmouseenter="topoNodeHover(this)" onmouseleave="topoNodeLeave()">
      <div class="topo-node-head">
        <div class="topo-node-title"><span class="dot ${tproxyActive ? 'dns' : 'off'}"></span><span>UniProxy DNS</span></div>
        <span class="badge mono">:${dnsPort}</span>
      </div>
      <div class="topo-node-sub">
        <span>Fake-IP <b>${s.fakeip_count || 0}</b></span>
        <span>·</span>
        <span class="badge ${tproxyActive ? 'ok' : 'warn'}">${tproxyActive ? '劫持 UDP 53' : '未劫持'}</span>
      </div>
      <div class="topo-node-meta">${esc(fakeipCidr)}</div>
      <div class="topo-node-meta" title="${esc(dnsSourceLabel + ' · ' + dnsUpstream)}">上游(${esc(dnsSourceLabel)}) ${esc(dnsUpstream)}</div>
    </div>
  `;

  const wanRateHtml = wanRates
    ? `<div class="topo-node-sub"><span>${esc(wanIf || 'WAN')} 总速率</span> <span class="val-ok">↓ ${esc(fmtSpeed(wanRates.downRate))}</span> <span class="val-info">↑ ${esc(fmtSpeed(wanRates.upRate))}</span></div>`
    : `<div class="topo-node-sub"><span>未命中规则直接出网，不经过 UniProxy</span></div>`;

  const engineHtml = `
    <div class="topo-node is-bypass" id="topo-n-direct" data-hint="${esc(directHint)}" onmouseenter="topoNodeHover(this)" onmouseleave="topoNodeLeave()">
      <div class="topo-node-head">
        <div class="topo-node-title"><span class="dot on"></span><span>${directTitle}</span></div>
        <span class="badge ok">${directBadge}</span>
      </div>
      ${wanRateHtml}
      <div class="topo-node-meta">不经过 UniProxy · 直连域名 / 直连 IP</div>
    </div>

    <div class="topo-node is-hub ${hubActive ? '' : 'hub-standby'}" id="topo-n-tproxy" data-hint="${esc(hubHint)}" onmouseenter="topoNodeHover(this)" onmouseleave="topoNodeLeave()">
      <div class="topo-hub-row">
        <div class="topo-hub-icon">U</div>
        <div class="topo-hub-main">
          <div class="topo-node-head">
            <div class="topo-node-title">UniProxy 透明/混合代理</div>
          </div>
          <div class="topo-node-sub">
            <span class="badge ${tproxyActive ? 'ok' : 'warn'}">TProxy :${tcpPort}${tproxyActive ? ' 开' : ' 关'}</span>
            <span class="badge ${mixedActive ? 'pri' : ''}">Mixed :${s.mixed_port || 2334}${mixedActive ? ' 开' : ' 关'}</span>
          </div>
        </div>
      </div>
      <div class="topo-hub-pills">
        <span class="topo-mini-pill">活跃 <b>${s.active_conns || 0}</b></span>
        <span class="topo-mini-pill">域名组 <b>${domainGroupCount}</b> (${s.total_domains || 0})</span>
        <span class="topo-mini-pill">IP组 <b>${ipGroupCount}</b> (${s.total_cidrs || 0})</span>
        <span class="topo-mini-pill">代理 <b>↓${esc(fmtSpeed(downRate))} / ↑${esc(fmtSpeed(upRate))}</b></span>
      </div>
    </div>
  `;

  const nodes = Array.isArray(s.nodes) ? s.nodes : [];
  const activeNode = nodes.find(n => n.tag === s.active_node_tag) || null;
  const activeProto = activeNode
    ? `${activeNode.protocol.toUpperCase()}${activeNode.transport && activeNode.transport !== 'tcp' ? '·' + activeNode.transport : ''}`
    : '未选择';
  const defaultHint = activeNode
    ? `默认代理出站：${activeNode.tag}（${activeProto}，${activeNode.server}:${activeNode.port}），承接所有命中代理规则并指向默认出站的流量。`
    : '默认代理出站：当前尚未选择可用节点，请前往“节点管理”导入并启用节点。';

  const outGroups = Array.isArray(s.outbound_groups) ? s.outbound_groups : [];
  const groupsRowsHtml = outGroups.slice(0, 3).map(g => {
    const rawSel = g.selected || '';
    const selTag = rawSel || '未选定';
    const selNode = rawSel
      ? (nodes.find(n => n.tag === rawSel) || (Array.isArray(g.static_nodes) ? g.static_nodes.find(n => n.tag === rawSel) : null))
      : null;
    const msTxt = selNode && selNode.latency_ms != null && selNode.latency_ms >= 0 ? ` (${selNode.latency_ms}ms)` : '';
    return `
      <div class="topo-grp-row">
        <span class="topo-grp-name" title="${esc(g.name)}">${esc(g.name)}</span>
        <span class="topo-grp-target" title="${esc(selTag)}">→ ${esc(selTag)}${esc(msTxt)}</span>
      </div>
    `;
  }).join('');
  const groupsHint = `策略出站分组：共 ${outGroups.length} 个命名出站分组，可在域名分组或 IP 分组中定向指定。`;

  const wanSpd = wanIfaceObj ? fmtSpeedMbps(wanIfaceObj.speed_mbps) : '';
  const wanLabel = wanIf ? `${wanIf}${wanSpd ? ' · ' + wanSpd : ''}${wanIp ? ' · ' + wanIp : ''}` : (wanIp || '默认路由');
  const wanHint = `WAN 直连出口（${wanIf || '默认路由'}）：承接内核直连与原厂硬件转发的互联网流量，同时也是 UniProxy 代理隧道加密封装后的底层物理出口。`;

  const gwParts = [];
  if (defaultGw) gwParts.push(defaultGw);
  if (defaultGwV6) gwParts.push(defaultGwV6);
  const gwText = gwParts.length ? gwParts.join(' / ') : '';

  const dnsParts = [];
  if (dnsUpstream && dnsUpstream !== '-') dnsParts.push(dnsUpstream);
  if (dnsUpstreamV6 && !dnsUpstream.includes(dnsUpstreamV6)) dnsParts.push(dnsUpstreamV6);
  const dnsText = dnsParts.length ? dnsParts.join(' / ') : '-';

  const outHtml = `
    <div class="topo-node" id="topo-n-wan" data-hint="${esc(wanHint)}" onmouseenter="topoNodeHover(this)" onmouseleave="topoNodeLeave()">
      <div class="topo-node-head">
        <div class="topo-node-title"><span class="dot on"></span><span>WAN / 互联网直连</span></div>
        <span class="badge ok">Direct</span>
      </div>
      <div class="topo-node-sub"><span class="mono">${esc(wanLabel)}</span></div>
      ${gwText ? `<div class="topo-node-meta" title="网关 ${esc(gwText)}">网关 ${esc(gwText)}</div>` : ''}
      <div class="topo-node-meta" title="DNS ${esc(dnsText)}">DNS ${esc(dnsText)}</div>
    </div>

    <div class="topo-out-proxy">
      <div class="topo-node clickable ${activeNode ? '' : 'is-off'}" id="topo-n-default" data-hint="${esc(defaultHint)}" onclick="window.location.href='/nodes'" onmouseenter="topoNodeHover(this)" onmouseleave="topoNodeLeave()">
        <div class="topo-node-head">
          <div class="topo-node-title"><span class="dot ${activeNode ? 'proxy' : 'off'}"></span><span>默认代理出站</span></div>
          ${activeNode ? topoLatencyBadge(activeNode.latency_ms) : '<span class="badge warn">无节点</span>'}
        </div>
        <div class="topo-node-sub">
          <b style="color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:140px;" title="${esc(s.active_node_tag || '')}">${esc(s.active_node_tag || '未选择节点')}</b>
          <span class="badge">${esc(activeProto)}</span>
        </div>
        ${activeNode ? `<div class="topo-node-meta" title="${esc(activeNode.server + ':' + activeNode.port)}">${esc(activeNode.server)}:${activeNode.port}</div>` : ''}
      </div>

      ${outGroups.length > 0 ? `
      <div class="topo-node clickable" id="topo-n-groups" data-hint="${esc(groupsHint)}" onclick="window.location.href='/outbound-groups'" onmouseenter="topoNodeHover(this)" onmouseleave="topoNodeLeave()">
        <div class="topo-node-head">
          <div class="topo-node-title"><span class="dot proxy"></span><span>策略出站分组</span></div>
          <span class="badge pri">${outGroups.length} 组</span>
        </div>
        <div class="topo-grp-list">
          ${groupsRowsHtml}
          ${outGroups.length > 3 ? `<div class="topo-node-sub" style="justify-content:flex-end;">+${outGroups.length - 3} 个更多分组</div>` : ''}
        </div>
      </div>` : ''}
    </div>
  `;

  appCol.innerHTML = appHtml;
  dnsCol.innerHTML = dnsHtml;
  engineCol.innerHTML = engineHtml;
  outCol.innerHTML = outHtml;

  const appToProxyLabel = tproxyActive && mixedActive
    ? `Fake-IP / 代理 CIDR · 手动 :${s.mixed_port || 2334}`
    : (tproxyActive ? 'Fake-IP / 代理 CIDR (TCP)' : (mixedActive ? `手动代理 :${s.mixed_port || 2334}` : '透明代理未开启'));

  const edges = [
    // APP -> Direct bypass (top corridor above DNS)
    {from: 'topo-n-app', to: 'topo-n-direct', fromAnchor: 'top', toAnchor: 'top', arc: 'top', active: true, kind: 'direct', label: '直连 IP', labelDy: -13},
    // APP -> DNS (middle horizontal)
    {from: 'topo-n-app', to: 'topo-n-dns', fromAnchor: 'mid', toAnchor: 'mid', arc: null, active: tproxyActive, kind: 'dns', label: 'UDP 53', labelDy: -14},
    // APP -> UniProxy TProxy / Mixed (bottom corridor below DNS)
    {from: 'topo-n-app', to: 'topo-n-tproxy', fromAnchor: 'bottom', toAnchor: 'low', arc: 'bottom', active: hubActive, kind: 'proxy', label: appToProxyLabel, labelDy: 14},
    // DNS -> Direct (direct domains -> real IP)
    {from: 'topo-n-dns', to: 'topo-n-direct', fromAnchor: 'top', toAnchor: 'low', arc: null, active: tproxyActive, kind: 'direct', label: '直连 → 真实IP', labelDy: -17},
    // DNS -> TProxy (proxy domains -> Fake-IP)
    {from: 'topo-n-dns', to: 'topo-n-tproxy', fromAnchor: 'low', toAnchor: 'high', arc: null, active: tproxyActive, kind: 'proxy', label: '代理 → Fake-IP', labelDy: 17},
    // Direct -> WAN
    {from: 'topo-n-direct', to: 'topo-n-wan', fromAnchor: 'mid', toAnchor: 'mid', arc: null, active: true, kind: 'direct', label: '直连出网', labelDy: -14},
    // TProxy -> Default Proxy Outbound
    {from: 'topo-n-tproxy', to: 'topo-n-default', fromAnchor: 'mid', toAnchor: 'mid', arc: null, active: Boolean(activeNode && hubActive), kind: 'proxy', label: '加密转发', labelDy: -14}
  ];
  if (outGroups.length > 0) {
    edges.push({from: 'topo-n-tproxy', to: 'topo-n-groups', fromAnchor: 'low', toAnchor: 'mid', arc: null, active: hubActive, kind: 'proxy', label: '分组分流', labelDy: 15});
  }
  TOPO_LAST_EDGES = edges;
  requestAnimationFrame(() => drawTopoSvgEdges(false));
}

function anchorY(rect, anchor, topOffset) {
  if (anchor === 'high') return rect.top + Math.min(22, rect.height * 0.2) - topOffset;
  if (anchor === 'low') return rect.bottom - Math.min(20, rect.height * 0.2) - topOffset;
  if (anchor === 'top') return rect.top + rect.height * 0.26 - topOffset;
  if (anchor === 'bottom') return rect.top + rect.height * 0.74 - topOffset;
  return rect.top + rect.height * 0.5 - topOffset;
}

function drawTopoSvgEdges(force) {
  const canvas = document.getElementById('topo-canvas');
  const svg = document.getElementById('topo-svg');
  const labelSvg = document.getElementById('topo-svg-labels');
  if (!canvas || !svg || !TOPO_LAST_EDGES.length) return;

  const cRect = canvas.getBoundingClientRect();
  if (cRect.width <= 0 || cRect.height <= 0) return;

  const dnsEl = document.getElementById('topo-n-dns');
  const dnsRect = dnsEl ? dnsEl.getBoundingClientRect() : null;

  const geom = [];
  for (const e of TOPO_LAST_EDGES) {
    const a = document.getElementById(e.from);
    const b = document.getElementById(e.to);
    if (!a || !b) continue;
    const ra = a.getBoundingClientRect();
    const rb = b.getBoundingClientRect();
    const x1 = Math.round((ra.right - cRect.left) * 10) / 10;
    const y1 = Math.round(anchorY(ra, e.fromAnchor, cRect.top) * 10) / 10;
    const x2 = Math.round((rb.left - cRect.left) * 10) / 10;
    const y2 = Math.round(anchorY(rb, e.toAnchor, cRect.top) * 10) / 10;
    geom.push({...e, x1, y1, x2, y2});
  }

  const sig = `${Math.round(cRect.width)}x${Math.round(cRect.height)}|${TOPO_ANIM_ENABLED ? 1 : 0}|` +
    geom.map(g => `${g.from}-${g.to}:${g.active ? 1 : 0}:${g.label}:${g.x1},${g.y1},${g.x2},${g.y2}`).join(';');
  if (!force && sig === TOPO_LAST_SVG_SIG) {
    updateTopoHighlight();
    return;
  }
  TOPO_LAST_SVG_SIG = sig;

  const W = Math.ceil(cRect.width);
  const H = Math.ceil(cRect.height);
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  if (labelSvg) labelSvg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  let defs = `
    <filter id="topo-glow" x="-50%" y="-50%" width="200%" height="200%">
      <feGaussianBlur stdDeviation="2.2" result="blur"/>
      <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
  `;
  let paths = '';
  let particles = '';
  let labels = '';

  geom.forEach((g, idx) => {
    let d = '';
    let lx = (g.x1 + g.x2) / 2;
    let ly = (g.y1 + g.y2) / 2;

    if (g.arc === 'top') {
      const topLimit = dnsRect ? (dnsRect.top - cRect.top - 22) : (Math.min(g.y1, g.y2) - 24);
      const yCorridor = Math.max(20, Math.min(g.y2, topLimit));
      const c1x = g.x1 + (g.x2 - g.x1) * 0.28;
      const c2x = g.x1 + (g.x2 - g.x1) * 0.72;
      d = `M ${g.x1} ${g.y1} C ${c1x.toFixed(1)} ${yCorridor.toFixed(1)}, ${c2x.toFixed(1)} ${yCorridor.toFixed(1)}, ${g.x2} ${g.y2}`;
      // Cubic bezier point at t=0.5
      lx = 0.125 * g.x1 + 0.375 * c1x + 0.375 * c2x + 0.125 * g.x2;
      ly = 0.125 * g.y1 + 0.75 * yCorridor + 0.125 * g.y2;
    } else if (g.arc === 'bottom') {
      const botLimit = dnsRect ? (dnsRect.bottom - cRect.top + 30) : (Math.max(g.y1, g.y2) + 28);
      const yCorridor = Math.min(H - 22, Math.max(g.y2 + 12, botLimit));
      const c1x = g.x1 + (g.x2 - g.x1) * 0.28;
      const c2x = g.x1 + (g.x2 - g.x1) * 0.72;
      d = `M ${g.x1} ${g.y1} C ${c1x.toFixed(1)} ${yCorridor.toFixed(1)}, ${c2x.toFixed(1)} ${yCorridor.toFixed(1)}, ${g.x2} ${g.y2}`;
      lx = 0.125 * g.x1 + 0.375 * c1x + 0.375 * c2x + 0.125 * g.x2;
      ly = 0.125 * g.y1 + 0.75 * yCorridor + 0.125 * g.y2;
    } else {
      const dx = Math.max(24, (g.x2 - g.x1) * 0.5);
      d = `M ${g.x1} ${g.y1} C ${(g.x1 + dx).toFixed(1)} ${g.y1}, ${(g.x2 - dx).toFixed(1)} ${g.y2}, ${g.x2} ${g.y2}`;
    }

    const pid = `topo-p-${idx}`;
    const dotColor = g.kind === 'direct' ? 'var(--ok)' : (g.kind === 'dns' ? 'var(--info)' : 'var(--accent)');
    paths += `<path id="${pid}" class="topo-path-base ${g.kind} ${g.active ? '' : 'inactive'}" data-from="${g.from}" data-to="${g.to}" d="${d}"/>`;
    if (g.active && TOPO_ANIM_ENABLED) {
      paths += `<path class="topo-flow-dash ${g.kind}" d="${d}"/>`;
      const durNum = parseFloat(TOPO_LAST_FLOW_DUR) || 2.5;
      const dotDur = (durNum + (idx % 3) * 0.35).toFixed(2) + 's';
      const begin = ((idx * 0.38) % 2.1).toFixed(2) + 's';
      particles += `
        <circle r="3.6" fill="${dotColor}" filter="url(#topo-glow)" opacity="0.96">
          <animateMotion dur="${dotDur}" begin="${begin}" repeatCount="indefinite" rotate="auto">
            <mpath href="#${pid}"/>
          </animateMotion>
        </circle>
      `;
    }
    if (g.label) {
      const lw = estimateLabelWidth(g.label);
      const lh = 19;
      const lyAdj = ly + (g.labelDy || 0);
      const rx = (lx - lw / 2).toFixed(1);
      const ry = (lyAdj - lh / 2).toFixed(1);
      const standbyCls = g.active ? '' : 'standby';
      labels += `
        <g class="topo-edge-label">
          <rect class="topo-edge-label-bg ${g.kind} ${standbyCls}" data-from="${g.from}" data-to="${g.to}" x="${rx}" y="${ry}" width="${lw}" height="${lh}" rx="9.5"/>
          <text class="topo-edge-label-txt ${g.kind}" x="${lx.toFixed(1)}" y="${(lyAdj + 3.5).toFixed(1)}" text-anchor="middle">${esc(g.label)}</text>
        </g>
      `;
    }
  });

  svg.innerHTML = `<defs>${defs}</defs>${paths}${particles}`;
  if (labelSvg) {
    labelSvg.innerHTML = labels;
  } else {
    svg.innerHTML += labels;
  }
  updateTopoHighlight();
  syncTopoAnimUi();
}

loadMetricsHistory();
loadBrowserLogs();
initTopoControls();
renderResourceChart();
syncConnLimitSelect();
clearAutofilledConnFilters();
setTimeout(clearAutofilledConnFilters, 150);
window.addEventListener('pageshow', () => {
  clearAutofilledConnFilters();
  setTimeout(clearAutofilledConnFilters, 150);
});
updateCaptureBadgeUi();
renderRecentConns(null, true);
bindRecentConnsInteractionHandlers();
bootPage(renderDashboard, null, getDashboardStatusUrl);
