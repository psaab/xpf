'use strict';
// Read-only xpf status dashboard. Zero external fetches, zero inline scripts,
// strictly GET against /api/v1/* and /health using ambient session/Basic auth.

const $ = (id) => document.getElementById(id);
const SVG = 'http://www.w3.org/2000/svg';

let activeWindow = '10m';
let interfaces = [];
let ratesData = { total: [], interfaces: {} };
let selected = null;

// Shared authenticated API fetch gate (#20135): caps overlapping /api/v1/*
// requests across app.js (pollFast/pollSlow) and features.js (pollFeatures) to
// 2 in-flight per tab so legitimate Basic-auth dashboard bursts stay strictly
// below the server's 5-in-flight bcrypt verifier cap (even with two open tabs).
function getApiFetchGate() {
  const root = typeof globalThis === 'object' && globalThis ? globalThis : null;
  if (root && root.__xpfApiFetchGate) return root.__xpfApiFetchGate;
  const MAX_CONCURRENT = 2;
  let active = 0;
  const waiters = [];
  const drain = () => {
    while (active < MAX_CONCURRENT && waiters.length > 0) {
      waiters.shift()();
    }
  };
  const gate = {
    run(fn) {
      return new Promise((resolve, reject) => {
        const start = () => {
          active += 1;
          Promise.resolve()
            .then(fn)
            .then(
              (v) => { active -= 1; drain(); resolve(v); },
              (e) => { active -= 1; drain(); reject(e); },
            );
        };
        if (active < MAX_CONCURRENT) start();
        else waiters.push(start);
      });
    },
  };
  if (root) root.__xpfApiFetchGate = gate;
  return gate;
}

const API_FETCH_TIMEOUT_MS = 4000;

async function apiGet(path) {
  return getApiFetchGate().run(async () => {
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), API_FETCH_TIMEOUT_MS) : null;
    try {
      const opts = { cache: 'no-store', credentials: 'same-origin' };
      if (controller) opts.signal = controller.signal;
      const r = await fetch(path, opts);
      if (!r.ok) throw new Error(path + ': HTTP ' + r.status);
      const j = await r.json();
      if (j && Object.prototype.hasOwnProperty.call(j, 'data')) return j.data;
      return j;
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  });
}

// fetchHealth parses structured /health payloads even on HTTP 503 so degraded
// daemon states (compile failure, config persist failure, apply debt) reach
// the dashboard banner instead of being discarded as transport errors (#19765).
async function fetchHealth() {
  try {
    const r = await fetch('/health', { cache: 'no-store', credentials: 'same-origin' });
    if (r.ok || r.status === 503) {
      let j = null;
      try { j = await r.json(); } catch (_) { j = null; }
      if (j && typeof j === 'object') {
        const data = Object.prototype.hasOwnProperty.call(j, 'data') ? j.data : j;
        if (data && typeof data === 'object' && typeof data.status === 'string' && data.status.length > 0) {
          const status = (r.status === 503 && data.status === 'ok') ? 'degraded' : data.status;
          return {
            available: true,
            httpStatus: r.status,
            status,
            error: typeof j.error === 'string' ? j.error : '',
            data,
          };
        }
      }
      if (r.status === 503) {
        return { available: true, httpStatus: 503, status: 'degraded', error: 'HTTP 503', data: null };
      }
    }
    return { available: false, reason: 'HTTP ' + r.status };
  } catch (err) {
    return { available: false, reason: (err && err.message) ? err.message : 'request failed' };
  }
}

function human(v, unit) {
  v = Number(v) || 0;
  if (v >= 1e9) return (v / 1e9).toFixed(2) + ' G' + unit;
  if (v >= 1e6) return (v / 1e6).toFixed(2) + ' M' + unit;
  if (v >= 1e3) return (v / 1e3).toFixed(1) + ' k' + unit;
  return Math.round(v) + ' ' + unit;
}

function count(v) { return (Number(v) || 0).toLocaleString(); }

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function td(text, cls) { return el('td', cls, text); }
function tbody(id) { return $(id).querySelector('tbody'); }

function fill(body, rows, emptyText, cols) {
  body.replaceChildren();
  if (!rows.length) {
    const tr = el('tr', 'empty');
    const c = td(emptyText);
    c.colSpan = cols || 8;
    tr.appendChild(c);
    body.appendChild(tr);
    return;
  }
  for (const r of rows) body.appendChild(r);
}

function kv(container, pairs) {
  container.replaceChildren();
  for (const [k, v, cls] of pairs) {
    if (v === undefined || v === null || v === '') continue;
    const d = el('div');
    d.appendChild(el('span', 'k', k));
    d.appendChild(el('span', 'v' + (cls ? ' ' + cls : ''), String(v)));
    container.appendChild(d);
  }
}

function bar(frac, hot) {
  const outer = el('div', 'bar-outer');
  const inner = el('div', 'bar-inner' + (hot ? ' hot' : ''));
  inner.style.width = Math.max(0, Math.min(100, (Number(frac) || 0) * 100)).toFixed(1) + '%';
  outer.appendChild(inner);
  return outer;
}

function setConn(state, text) {
  const c = $('conn');
  c.className = 'conn ' + state;
  c.textContent = text;
}

function latest(ss) { return ss && ss.length ? ss[ss.length - 1] : null; }

function isRateFresh(sample, asOf, stepSec) {
  if (!sample) return false;
  if (!asOf) return true;
  const age = Number(asOf) - (Number(sample.t) || 0);
  const maxAge = Math.max(3, (Number(stepSec) || 1) * 2);
  return age >= -maxAge && age <= maxAge;
}

function spark(ss) {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('class', 'spark');
  svg.setAttribute('viewBox', '0 0 200 24');
  svg.setAttribute('preserveAspectRatio', 'none');
  if (!ss || ss.length < 2) return svg;
  let max = 1;
  for (const s of ss) max = Math.max(max, s.rx_bps || 0, s.tx_bps || 0);
  const n = ss.length;
  const x = (i) => (i / (n - 1)) * 200;
  const y = (v) => 23 - ((v || 0) / max) * 22;
  for (const [key, cls] of [['rx_bps', 'rx'], ['tx_bps', 'tx']]) {
    const p = document.createElementNS(SVG, 'polyline');
    p.setAttribute('class', cls);
    p.setAttribute('points', ss.map((s, i) => x(i).toFixed(1) + ',' + y(s[key]).toFixed(1)).join(' '));
    svg.appendChild(p);
  }
  return svg;
}

function chart(svg, ss) {
  svg.replaceChildren();
  const W = 900, H = 160, L = 68, B = 18;
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.setAttribute('preserveAspectRatio', 'none');
  if (!ss || ss.length < 2) return;
  let max = 1;
  for (const s of ss) max = Math.max(max, s.rx_bps || 0, s.tx_bps || 0);
  const n = ss.length;
  const x = (i) => L + (i / (n - 1)) * (W - L - 4);
  const y = (v) => (H - B) - ((v || 0) / max) * (H - B - 8);
  const line = (x1, y1, x2, y2) => {
    const l = document.createElementNS(SVG, 'line');
    l.setAttribute('class', 'axis');
    l.setAttribute('x1', x1); l.setAttribute('y1', y1); l.setAttribute('x2', x2); l.setAttribute('y2', y2);
    svg.appendChild(l);
  };
  const text = (tx, ty, s, anchor) => {
    const t = document.createElementNS(SVG, 'text');
    t.setAttribute('x', tx); t.setAttribute('y', ty);
    if (anchor) t.setAttribute('text-anchor', anchor);
    t.textContent = s;
    svg.appendChild(t);
  };
  for (const f of [0, 0.5, 1]) {
    line(L, y(max * f), W - 4, y(max * f));
    text(L - 4, y(max * f) + 3, human(max * f, 'bps'), 'end');
  }
  for (const [key, cls] of [['rx_bps', 'rx'], ['tx_bps', 'tx']]) {
    const p = document.createElementNS(SVG, 'polyline');
    p.setAttribute('class', cls);
    p.setAttribute('points', ss.map((s, i) => x(i).toFixed(1) + ',' + y(s[key]).toFixed(1)).join(' '));
    svg.appendChild(p);
  }
}

function renderSystem(st, health, vrrp) {
  if (st) {
    kv($('system-kv'), [
      ['uptime', st.uptime || '—'],
      ['dataplane', st.dataplane_loaded ? 'loaded' : 'not loaded', st.dataplane_loaded ? 'good' : 'bad'],
      ['config', st.config_loaded ? 'loaded' : 'none'],
      ['zones', count(st.zone_count)],
      ['active sessions', count(st.session_count)],
    ]);
  }
  const deg = $('degraded');
  if (!health || health.available === false) {
    deg.hidden = false;
    deg.className = 'notice';
    deg.textContent = 'Health status: unavailable' + (health && health.reason ? ' (' + health.reason + ')' : '');
  } else if (health.status !== 'ok') {
    deg.hidden = false;
    deg.className = 'notice bad';
    deg.textContent = 'Health status: ' + (health.status || 'unknown') + (health.error ? ' — ' + health.error : '');
  } else {
    deg.hidden = true;
    deg.className = 'notice bad';
    deg.textContent = '';
  }
  const rows = [];
  const vrrpAvailable = Boolean(vrrp && Array.isArray(vrrp.instances));
  if (vrrpAvailable) {
    for (const v of vrrp.instances) {
      const tr = el('tr');
      const state = v.state || 'unknown';
      const stateCls = state === 'MASTER' ? 'good' : ((state === 'UNBUILT' || state === 'FAULT') ? 'bad' : '');
      const details = [];
      if (Array.isArray(v.virtual_addresses) && v.virtual_addresses.length) {
        details.push(v.virtual_addresses.join(', '));
      }
      if (v.effective_priority !== undefined && v.priority !== undefined && v.effective_priority !== v.priority) {
        details.push('prio ' + v.effective_priority + '/' + v.priority);
      }
      if (v.track_down) details.push('track down');
      if (v.failure_reason) details.push(v.failure_reason);
      tr.appendChild(td('VRRP ' + (v.interface || '') + ' grp ' + (v.group_id !== undefined ? v.group_id : 0), 'mono'));
      tr.appendChild(td(state, stateCls));
      tr.appendChild(td(details.join(' · ')));
      rows.push(tr);
    }
  }
  const haEmpty = vrrpAvailable ? 'no active VRRP instances' : 'VRRP status unavailable';
  fill(tbody('ha-table'), rows, haEmpty, 3);
}

function renderInterfaces() {
  const tot = latest(ratesData.total);
  const totFresh = isRateFresh(tot, ratesData.as_of, ratesData.step_sec);
  $('totals').replaceChildren();
  if (tot) {
    const staleTag = totFresh ? '' : ' (stale)';
    const totalScope = ratesData.partial_total ? 'total, partial' : 'total';
    const totalPairs = [
      ['RX (' + totalScope + ')', human(tot.rx_bps, 'bps') + ' · ' + human(tot.rx_pps, 'pps') + staleTag],
      ['TX (' + totalScope + ')', human(tot.tx_bps, 'bps') + ' · ' + human(tot.tx_pps, 'pps') + staleTag],
      ['Drops (' + totalScope + ')', human(tot.drop_pps, 'pps') + staleTag],
      ['Active Sessions', tot.active_sessions_unavailable ? 'unavailable' : count(tot.active_sessions) + staleTag],
    ];
    if (ratesData.omitted_interfaces > 0) {
      totalPairs.push(['Omitted series', count(ratesData.omitted_interfaces)]);
    }
    for (const [k, v] of totalPairs) {
      const d = el('div');
      d.appendChild(el('span', 'k', k));
      d.appendChild(el('span', 'v' + (totFresh ? '' : ' muted'), v));
      $('totals').appendChild(d);
    }
  }

  const rows = [];
  const unavailIfs = new Set(Array.isArray(ratesData.unavailable_interfaces) ? ratesData.unavailable_interfaces : []);
  const sorted = [...interfaces].sort((a, b) => (a.name || '').localeCompare(b.name || ''));
  for (const i of sorted) {
    const tr = el('tr', 'click' + (i.name === selected ? ' selected' : ''));
    const ss = (ratesData.interfaces && ratesData.interfaces[i.name]) || [];
    const now = latest(ss);
    const rateUnavailable = unavailIfs.has(i.name);
    const rateFresh = isRateFresh(now, ratesData.as_of, ratesData.step_sec);
    const hw = i.hw_drops || null;
    const oob = hw ? hw.rx_out_of_buffer : 0;
    const otherRx = hw ? (hw.rx_discards_phy + hw.rx_missed_errors + hw.rx_crc_errors) : 0;
    const txDrop = hw ? hw.tx_dropped : 0;

    tr.appendChild(td(i.name, 'mono'));
    tr.appendChild(td(i.zone || '—'));
    if (rateUnavailable) {
      tr.appendChild(td('unavailable', 'num muted'));
      tr.appendChild(td('unavailable', 'num muted'));
    } else if (now && !rateFresh) {
      tr.appendChild(td('stale', 'num muted'));
      tr.appendChild(td('stale', 'num muted'));
    } else {
      tr.appendChild(td(now ? human(now.rx_bps, 'bps') + '  ' + human(now.rx_pps, 'pps') : '—', 'num'));
      tr.appendChild(td(now ? human(now.tx_bps, 'bps') + '  ' + human(now.tx_pps, 'pps') : '—', 'num'));
    }
    tr.appendChild(td(hw ? count(oob) : '—', 'num' + (oob > 0 ? ' bad' : '')));
    tr.appendChild(td(hw ? count(otherRx) : '—', 'num' + (otherRx > 0 ? ' bad' : '')));
    tr.appendChild(td(hw ? count(txDrop) : '—', 'num' + (txDrop > 0 ? ' bad' : '')));
    const sc = td('', 'spark');
    sc.appendChild(spark(ss));
    tr.appendChild(sc);
    tr.addEventListener('click', () => selectIface(i.name === selected ? null : i.name));
    rows.push(tr);
  }
  fill(tbody('if-table'), rows, 'no interfaces configured', 8);
  if (selected) renderDetail();
}

function selectIface(name) {
  selected = name;
  const panel = $('if-detail');
  if (!name) {
    panel.hidden = true;
    renderInterfaces();
    return;
  }
  panel.hidden = false;
  $('if-detail-name').textContent = name;
  renderInterfaces();
}

function renderDetail() {
  if (!selected) return;
  const i = interfaces.find((x) => x.name === selected);
  if (!i) { selectIface(null); return; }
  const ss = (ratesData.interfaces && ratesData.interfaces[selected]) || [];
  chart($('if-chart'), ss);
  $('if-chart-note').textContent = 'Window ' + activeWindow + ' (' + ss.length + ' samples); blue RX, amber TX';
  const unavailable = Boolean(i.unavailable);
  const pairs = [
    ['ifindex', i.ifindex],
    ['zone', i.zone || '—'],
    ['rx packets', unavailable ? 'unavailable' : count(i.rx_packets), unavailable ? 'muted' : ''],
    ['rx bytes', unavailable ? 'unavailable' : count(i.rx_bytes), unavailable ? 'muted' : ''],
    ['tx packets', unavailable ? 'unavailable' : count(i.tx_packets), unavailable ? 'muted' : ''],
    ['tx bytes', unavailable ? 'unavailable' : count(i.tx_bytes), unavailable ? 'muted' : ''],
  ];
  if (i.hw_drops && i.hw_drops.supported) {
    pairs.push(
      ['driver', i.hw_drops.driver],
      ['rx_out_of_buffer', count(i.hw_drops.rx_out_of_buffer), i.hw_drops.rx_out_of_buffer ? 'bad' : ''],
      ['rx_discards_phy', count(i.hw_drops.rx_discards_phy), i.hw_drops.rx_discards_phy ? 'bad' : ''],
      ['rx_missed_errors', count(i.hw_drops.rx_missed_errors), i.hw_drops.rx_missed_errors ? 'bad' : ''],
      ['rx_crc_errors', count(i.hw_drops.rx_crc_errors), i.hw_drops.rx_crc_errors ? 'bad' : ''],
      ['tx_dropped', count(i.hw_drops.tx_dropped), i.hw_drops.tx_dropped ? 'bad' : ''],
    );
  }
  kv($('if-detail-kv'), pairs);
}

function renderSessionsAndNAT(sess, pools, exporters) {
  if (sess) {
    const active = sess.forward_only !== undefined
      ? sess.forward_only
      : (sess.total !== undefined ? sess.total : 0);
    const pairs = [
      ['total active', count(active)],
      ['ipv4', count(sess.ipv4_sessions || sess.ipv4 || 0)],
      ['ipv6', count(sess.ipv6_sessions || sess.ipv6 || 0)],
      ['established', count(sess.established || 0)],
      ['snat', count(sess.snat_sessions || sess.snat || 0)],
      ['dnat', count(sess.dnat_sessions || sess.dnat || 0)],
    ];
    if (sess.total_entries !== undefined) {
      pairs.push(['table entries', count(sess.total_entries)]);
    }
    kv($('session-kv'), pairs);
  }
  const natRows = [];
  const poolsAvailable = Array.isArray(pools);
  for (const p of (poolsAvailable ? pools : [])) {
    const tr = el('tr');
    tr.appendChild(td(p.name || '—', 'mono'));
    if (p.not_installed) {
      tr.appendChild(td('—', 'num muted'));
      tr.appendChild(td(p.total_ports > 0 ? count(p.total_ports) : '—', 'num muted'));
      tr.appendChild(td('not installed' + (p.not_installed_reason ? ': ' + p.not_installed_reason : ''), 'bad'));
    } else if (p.utilization === 'NOT APPLICABLE') {
      tr.appendChild(td('—', 'num muted'));
      tr.appendChild(td('—', 'num muted'));
      tr.appendChild(td('not applicable', 'muted'));
    } else if (p.is_interface) {
      tr.appendChild(td(count(p.used_ports || 0), 'num'));
      tr.appendChild(td('interface', 'num muted'));
      tr.appendChild(td('interface mode', 'muted'));
    } else if (p.used_ports_known !== true || p.utilization === 'unknown') {
      tr.appendChild(td('unknown', 'num muted'));
      tr.appendChild(td(p.total_ports > 0 ? count(p.total_ports) : '—', 'num'));
      tr.appendChild(td('unknown', 'muted'));
    } else {
      const used = p.used_ports || 0;
      const total = p.total_ports || 0;
      tr.appendChild(td(count(used), 'num'));
      tr.appendChild(td(count(total), 'num'));
      if (total > 0) {
        const util = used / total;
        const b = td('', 'bar');
        b.appendChild(bar(util, util > 0.9));
        tr.appendChild(b);
      } else {
        tr.appendChild(td(p.utilization || '0.0%', 'muted'));
      }
    }
    natRows.push(tr);
  }
  fill(tbody('nat-table'), natRows, poolsAvailable ? 'no NAT pools configured' : 'NAT pool data unavailable', 4);

  const expRows = [];
  const hasCollectors = Boolean(exporters && Object.prototype.hasOwnProperty.call(exporters, 'collectors'));
  const exportersAvailable = Boolean(hasCollectors && (exporters.collectors === null || Array.isArray(exporters.collectors)));
  const collectors = (exportersAvailable && Array.isArray(exporters.collectors)) ? exporters.collectors : [];
  for (const c of collectors) {
    const tr = el('tr');
    tr.appendChild(td(c.protocol || '—'));
    tr.appendChild(td(c.address || '—', 'mono'));
    tr.appendChild(td(c.healthy ? 'healthy' : 'failing', c.healthy ? 'good' : 'bad'));
    tr.appendChild(td(count(c.write_attempts || 0), 'num'));
    tr.appendChild(td(count(c.write_failures || 0), 'num' + ((c.write_failures || 0) > 0 ? ' bad' : '')));
    expRows.push(tr);
  }
  fill(tbody('export-table'), expRows, exportersAvailable ? 'no flow exporters configured' : 'flow exporter data unavailable', 5);
}

function renderRouting(bgp, ospf, routes) {
  $('bgp-out').textContent = (bgp && bgp.output) ? bgp.output : 'BGP not configured or unavailable';
  $('ospf-out').textContent = (ospf && ospf.output) ? ospf.output : 'OSPF not configured or unavailable';
  if (Array.isArray(routes)) {
    let notInstalled = 0;
    for (const r of routes) {
      if (r && r.not_installed_reason) notInstalled++;
    }
    const suffix = notInstalled > 0 ? ' (' + count(notInstalled) + ' not installed)' : '';
    $('route-summary').textContent = 'Configured static route entries: ' + count(routes.length) + suffix + ' (dynamic BGP/OSPF routes shown above)';
  } else if (routes && routes.output) {
    $('route-summary').textContent = 'Configured static routes loaded';
  } else {
    $('route-summary').textContent = 'Configured static route summary unavailable';
  }
}

async function pollFast() {
  const [st, health, ifs, rates, vrrp] = await Promise.allSettled([
    apiGet('/api/v1/status'),
    fetchHealth(),
    apiGet('/api/v1/interfaces'),
    apiGet('/api/v1/rates?window=' + encodeURIComponent(activeWindow)),
    apiGet('/api/v1/security/vrrp'),
  ]);
  if (st.status === 'fulfilled') setConn('ok', 'live');
  else setConn('bad', 'error');

  renderSystem(
    st.status === 'fulfilled' ? st.value : null,
    health.status === 'fulfilled' ? health.value : { available: false, reason: 'request failed' },
    vrrp.status === 'fulfilled' ? vrrp.value : null,
  );
  if (ifs.status === 'fulfilled' && Array.isArray(ifs.value)) interfaces = ifs.value;
  if (rates.status === 'fulfilled' && rates.value) ratesData = rates.value;
  renderInterfaces();
}

async function pollSlow() {
  const [sess, pools, exporters, bgp, ospf, routes] = await Promise.allSettled([
    apiGet('/api/v1/security/sessions/summary'),
    apiGet('/api/v1/security/nat/pools'),
    apiGet('/api/v1/services/flow-exporters'),
    apiGet('/api/v1/routing/bgp?type=summary'),
    apiGet('/api/v1/routing/ospf'),
    apiGet('/api/v1/routes'),
  ]);
  renderSessionsAndNAT(
    sess.status === 'fulfilled' ? sess.value : null,
    pools.status === 'fulfilled' ? pools.value : null,
    exporters.status === 'fulfilled' ? exporters.value : null,
  );
  renderRouting(
    bgp.status === 'fulfilled' ? bgp.value : null,
    ospf.status === 'fulfilled' ? ospf.value : null,
    routes.status === 'fulfilled' ? routes.value : null,
  );
}

let fastPollInFlight = false;
let fastPollQueued = false;

async function runPollFast() {
  if (fastPollInFlight) {
    fastPollQueued = true;
    return;
  }
  fastPollInFlight = true;
  try {
    do {
      fastPollQueued = false;
      await pollFast();
    } while (fastPollQueued);
  } finally {
    fastPollInFlight = false;
  }
}

function setWindow(w) {
  activeWindow = w;
  $('win-10m').classList.toggle('active', w === '10m');
  $('win-24h').classList.toggle('active', w === '24h');
  runPollFast();
}

$('win-10m').addEventListener('click', () => setWindow('10m'));
$('win-24h').addEventListener('click', () => setWindow('24h'));
$('if-detail-close').addEventListener('click', () => selectIface(null));

function loop(fn, ms) {
  let busy = false;
  const tick = async () => {
    if (busy || document.hidden) return;
    busy = true;
    try { await fn(); } catch (_) { setConn('bad', 'error'); }
    busy = false;
  };
  tick();
  setInterval(tick, ms);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
}

loop(runPollFast, 2000);
loop(pollSlow, 5000);
