'use strict';
// Read-only Teraplane parity feature panels (#19812): Load Balancer, Forwarding
// Groups & BMP, and CNI / K8s Ephemeral RIB. Strictly CSP-compliant: zero
// inline handlers, zero raw HTML injection, zero external fetches, GET-only /api/v1/*.
(function () {
  const byId = (id) => document.getElementById(id);
  const FETCH_TIMEOUT_MS = 4000;
  const MAX_EPHEMERAL_ROUTE_ROWS = 500;

  // Share the per-tab authenticated API concurrency gate initialized by app.js
  // (or create it lazily if loaded standalone) so overlapping pollFast +
  // pollSlow + pollFeatures bursts stay strictly below the server's 5-in-flight
  // Basic-auth verifier cap (#20135). Timeout starts after acquiring a slot so
  // queued requests never burn FETCH_TIMEOUT_MS while waiting.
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

  async function fetchData(path) {
    return getApiFetchGate().run(async () => {
      const controller = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = controller ? setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS) : null;
      try {
        const opts = { cache: 'no-store', credentials: 'same-origin' };
        if (controller) opts.signal = controller.signal;
        const resp = await fetch(path, opts);
        if (!resp.ok) throw new Error(path + ': HTTP ' + resp.status);
        const body = await resp.json();
        if (body && Object.prototype.hasOwnProperty.call(body, 'data')) return body.data;
        return body;
      } finally {
        if (timer !== null) clearTimeout(timer);
      }
    });
  }

  function makeEl(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function cell(text, cls) {
    return makeEl('td', cls, text);
  }

  function fmtCount(v) {
    return (Number(v) || 0).toLocaleString();
  }

  function renderKV(id, pairs) {
    const box = byId(id);
    if (!box) return;
    box.replaceChildren();
    for (const [k, v, cls] of pairs) {
      if (v === undefined || v === null || v === '') continue;
      const item = makeEl('div');
      item.appendChild(makeEl('span', 'k', k));
      item.appendChild(makeEl('span', 'v' + (cls ? ' ' + cls : ''), String(v)));
      box.appendChild(item);
    }
  }

  function renderRows(tableId, rows, emptyText, colSpan) {
    const table = byId(tableId);
    if (!table) return;
    const body = table.querySelector('tbody');
    if (!body) return;
    body.replaceChildren();
    if (!rows.length) {
      const tr = makeEl('tr', 'empty');
      const td = cell(emptyText);
      td.colSpan = colSpan;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    for (const row of rows) body.appendChild(row);
  }

  function formatErrReason(err) {
    if (!err) return 'request failed';
    if (err.name === 'AbortError') return 'timeout';
    const msg = typeof err.message === 'string' ? err.message : '';
    const httpMatch = msg.match(/HTTP \d+/);
    if (httpMatch) return httpMatch[0];
    return msg || 'request failed';
  }

  function settledResult(res) {
    if (res && res.status === 'fulfilled') {
      return { ok: true, value: res.value, reason: '' };
    }
    return { ok: false, value: null, reason: formatErrReason(res ? res.reason : null) };
  }

  function renderLB(stateRes, agentsRes) {
    const stateOk = Boolean(stateRes && stateRes.ok);
    const agentsOk = Boolean(agentsRes && agentsRes.ok);
    const state = stateOk ? stateRes.value : null;
    const agents = agentsOk ? agentsRes.value : null;
    const vips = (state && Array.isArray(state.vips)) ? state.vips : [];
    const agentList = Array.isArray(agents) ? agents : [];

    const dpStatsOK = Boolean(state && state.dataplane_stats_ok);
    let anyBackendStatsUnavailable = false;
    for (const v of vips) {
      const backs = Array.isArray(v.backends) ? v.backends : [];
      for (const b of backs) {
        if (b && b.stats_unavailable) anyBackendStatsUnavailable = true;
      }
    }

    if (!stateOk) {
      renderKV('lb-kv', [
        ['status', 'unavailable (' + (stateRes ? stateRes.reason : 'request failed') + ')', 'bad'],
        ['health agents', agentsOk ? fmtCount(agentList.length) : 'unavailable', agentsOk ? '' : 'bad'],
      ]);
    } else {
      const hasAgentsActive = state && state.agents_active !== undefined && state.agents_active !== null;
      const dpStatsLabel = !dpStatsOK ? 'unavailable' : (anyBackendStatsUnavailable ? 'partial' : 'live');
      const dpStatsCls = !dpStatsOK ? 'muted' : (anyBackendStatsUnavailable ? 'muted' : 'good');
      renderKV('lb-kv', [
        ['enabled', state && state.enabled ? 'yes' : 'no', state && state.enabled ? 'good' : ''],
        ['vips', fmtCount(vips.length)],
        ['dnat sessions', dpStatsOK ? fmtCount(state.dnat_sessions_active) : 'unavailable', dpStatsOK ? '' : 'muted'],
        ['health agents', hasAgentsActive ? fmtCount(state.agents_active) : (agentsOk ? fmtCount(agentList.length) : 'unavailable'), (!hasAgentsActive && !agentsOk) ? 'bad' : ''],
        ['dp stats', dpStatsLabel, dpStatsCls],
      ]);
    }

    const vipRows = [];
    for (const v of vips) {
      const tr = makeEl('tr');
      const endpoint = (v.address || '—') + ':' + (v.port || 0) + '/' + (v.protocol || 'tcp');
      const backs = Array.isArray(v.backends) ? v.backends : [];
      const backSummary = backs.length
        ? backs.map((b) => {
            const drain = b.drained ? ' [drain]' : '';
            const statsOK = dpStatsOK && !b.stats_unavailable;
            const pktsText = statsOK ? (fmtCount(b.packets || 0) + ' pkts') : 'stats unavailable';
            return (b.address || '?') + ' w=' + (b.weight || 0) + ' (' + pktsText + ')' + drain;
          }).join(', ')
        : 'none';
      tr.appendChild(cell(v.name || '—', 'mono'));
      tr.appendChild(cell(endpoint, 'mono'));
      tr.appendChild(cell(v.mode || '—'));
      tr.appendChild(cell(v.source || '—'));
      tr.appendChild(cell(backSummary, 'mono'));
      vipRows.push(tr);
    }
    renderRows(
      'lb-vip-table',
      vipRows,
      stateOk ? 'no load-balancer VIPs configured' : ('load-balancer data unavailable (' + (stateRes ? stateRes.reason : 'request failed') + ')'),
      5,
    );

    const agentRows = [];
    for (const a of agentList) {
      const tr = makeEl('tr');
      tr.appendChild(cell(a.name || '—', 'mono'));
      tr.appendChild(cell((a.ttl_seconds || 0) + 's', 'num'));
      tr.appendChild(cell(fmtCount(a.vips || 0), 'num'));
      tr.appendChild(cell(fmtCount(a.backends || 0), 'num'));
      tr.appendChild(cell(a.expires_at || '—', 'mono'));
      agentRows.push(tr);
    }
    renderRows(
      'lb-agent-table',
      agentRows,
      agentsOk ? 'no health agents registered' : ('health agent data unavailable (' + (agentsRes ? agentsRes.reason : 'request failed') + ')'),
      5,
    );
  }

  function renderForwardingAndBMP(fwdRes, bmpRes) {
    const fwdOk = Boolean(fwdRes && fwdRes.ok);
    const bmpOk = Boolean(bmpRes && bmpRes.ok);
    const fwd = fwdOk ? fwdRes.value : null;
    const bmp = bmpOk ? bmpRes.value : null;

    const groups = (fwd && Array.isArray(fwd.groups)) ? fwd.groups : [];
    const policies = (fwd && Array.isArray(fwd.policies)) ? fwd.policies : [];
    if (!fwdOk) {
      renderKV('fwd-kv', [
        ['status', 'unavailable (' + (fwdRes ? fwdRes.reason : 'request failed') + ')', 'bad'],
      ]);
    } else {
      renderKV('fwd-kv', [
        ['enabled', fwd && fwd.enabled ? 'yes' : 'no', fwd && fwd.enabled ? 'good' : ''],
        ['groups', fmtCount(groups.length)],
        ['policies', fmtCount(policies.length)],
        ['redecided', fmtCount(fwd ? fwd.redecided : 0)],
        ['app resteered', fmtCount(fwd ? fwd.app_resteered : 0)],
        ['no member', fmtCount(fwd ? fwd.no_member : 0)],
      ]);
    }

    const memberRows = [];
    for (const g of groups) {
      const members = Array.isArray(g.members) ? g.members : [];
      for (const m of members) {
        const tr = makeEl('tr');
        const nh = [m.next_hop, m.interface].filter(Boolean).join(' via ') || '—';
        const hasV4Share = m.share_pct !== undefined && m.share_pct !== null;
        const hasV6Share = m.share_pct6 !== undefined && m.share_pct6 !== null;
        const v4Share = hasV4Share ? (m.share_pct + '%') : 'n/a';
        const v6Share = hasV6Share ? (m.share_pct6 + '%') : 'n/a';
        const weight = String(m.weight || 0) + ' (v4 ' + v4Share + ' / v6 ' + v6Share + ')';
        const status = (m.admin || 'enabled') + ' / ' + (m.health || 'healthy');
        const healthCls = m.health === 'degraded' || m.admin === 'disabled' ? 'bad' : (m.state === 'active' ? 'good' : '');
        tr.appendChild(cell(g.name || '—', 'mono'));
        tr.appendChild(cell(m.name || '—', 'mono'));
        tr.appendChild(cell(nh, 'mono'));
        tr.appendChild(cell(weight, 'num'));
        tr.appendChild(cell(status, healthCls));
        tr.appendChild(cell(fmtCount(m.packets || 0), 'num'));
        memberRows.push(tr);
      }
    }
    renderRows(
      'fwd-group-table',
      memberRows,
      fwdOk ? 'no forwarding groups configured' : ('forwarding group data unavailable (' + (fwdRes ? fwdRes.reason : 'request failed') + ')'),
      6,
    );

    const bmpStats = (bmp && bmp.stats) ? bmp.stats : {};
    if (!bmpOk) {
      renderKV('bmp-kv', [
        ['status', 'unavailable (' + (bmpRes ? bmpRes.reason : 'request failed') + ')', 'bad'],
      ]);
    } else {
      renderKV('bmp-kv', [
        ['configured', bmp && bmp.configured ? 'yes' : 'no'],
        ['state', (bmp && bmp.state) ? bmp.state : 'off', bmp && bmp.state === 'fresh' ? 'good' : ''],
        ['listen', bmp && bmp.listen ? bmp.listen : '—'],
        ['prefixes', fmtCount(bmp ? bmp.prefix_count : 0)],
        ['messages', fmtCount(bmpStats.messages || 0)],
      ]);
    }

    const peers = (bmp && Array.isArray(bmp.peers)) ? bmp.peers : [];
    const peerRows = [];
    for (const p of peers) {
      const tr = makeEl('tr');
      const stateText = p.up ? (p.stale ? 'stale' : 'up') : 'down';
      const stateCls = p.up && !p.stale ? 'good' : 'bad';
      tr.appendChild(cell(p.addr || '—', 'mono'));
      tr.appendChild(cell(String(p.as || 0), 'num'));
      tr.appendChild(cell(stateText, stateCls));
      tr.appendChild(cell(fmtCount(p.prefixes || 0), 'num'));
      tr.appendChild(cell(p.bound ? 'yes' : 'no'));
      peerRows.push(tr);
    }
    renderRows(
      'bmp-peer-table',
      peerRows,
      bmpOk ? 'no BMP peers connected' : ('BMP data unavailable (' + (bmpRes ? bmpRes.reason : 'request failed') + ')'),
      5,
    );
  }

  function renderCNI(sourcesRes, routesRes) {
    const srcOk = Boolean(sourcesRes && sourcesRes.ok);
    const routesOk = Boolean(routesRes && routesRes.ok);
    const srcList = (srcOk && Array.isArray(sourcesRes.value)) ? sourcesRes.value : [];
    const routeList = (routesOk && Array.isArray(routesRes.value)) ? routesRes.value : [];
    let activeCount = 0;
    for (const r of routeList) {
      if (r && r.active) activeCount += 1;
    }
    renderKV('cni-kv', [
      ['ephemeral sources', srcOk ? fmtCount(srcList.length) : ('unavailable (' + (sourcesRes ? sourcesRes.reason : 'request failed') + ')'), srcOk ? '' : 'bad'],
      ['ephemeral routes', routesOk ? fmtCount(routeList.length) : ('unavailable (' + (routesRes ? routesRes.reason : 'request failed') + ')'), routesOk ? '' : 'bad'],
      ['active routes', routesOk ? fmtCount(activeCount) : 'unavailable', routesOk ? (activeCount > 0 ? 'good' : '') : 'bad'],
    ]);

    const srcRows = [];
    for (const s of srcList) {
      const tr = makeEl('tr');
      tr.appendChild(cell(s.name || '—', 'mono'));
      tr.appendChild(cell(fmtCount(s.preference || 0), 'num'));
      tr.appendChild(cell((s.ttl_seconds || 0) + 's', 'num'));
      tr.appendChild(cell(fmtCount(s.route_count || 0), 'num'));
      tr.appendChild(cell(s.expires_at || '—', 'mono'));
      srcRows.push(tr);
    }
    renderRows(
      'cni-source-table',
      srcRows,
      srcOk ? 'no CNI / ephemeral route sources active' : ('ephemeral source data unavailable (' + (sourcesRes ? sourcesRes.reason : 'request failed') + ')'),
      5,
    );

    const routeRows = [];
    const shownRoutes = routeList.slice(0, MAX_EPHEMERAL_ROUTE_ROWS);
    for (const r of shownRoutes) {
      const tr = makeEl('tr');
      let nhText = r.discard ? 'discard' : '—';
      if (!r.discard && Array.isArray(r.next_hops) && r.next_hops.length) {
        nhText = r.next_hops.map((nh) => [nh.address, nh.interface].filter(Boolean).join('@')).join(', ');
      }
      tr.appendChild(cell(r.prefix || '—', 'mono'));
      tr.appendChild(cell(r.source || '—', 'mono'));
      tr.appendChild(cell(r.table || 'inet.0', 'mono'));
      tr.appendChild(cell(nhText, 'mono'));
      tr.appendChild(cell(r.active ? 'active' : 'inactive', r.active ? 'good' : ''));
      routeRows.push(tr);
    }
    if (routeList.length > MAX_EPHEMERAL_ROUTE_ROWS) {
      const tr = makeEl('tr', 'empty');
      const td = cell(
        'showing first ' + fmtCount(MAX_EPHEMERAL_ROUTE_ROWS) + ' of ' + fmtCount(routeList.length) + ' ephemeral routes',
      );
      td.colSpan = 5;
      tr.appendChild(td);
      routeRows.push(tr);
    }
    renderRows(
      'cni-route-table',
      routeRows,
      routesOk ? 'no ephemeral routes installed' : ('ephemeral route data unavailable (' + (routesRes ? routesRes.reason : 'request failed') + ')'),
      5,
    );
  }

  async function pollFeatures() {
    const [lbState, lbAgents, fwdState, bmpState, ephSources, ephRoutes] = await Promise.allSettled([
      fetchData('/api/v1/state/lb'),
      fetchData('/api/v1/state/lb/agents'),
      fetchData('/api/v1/state/forwarding'),
      fetchData('/api/v1/state/bmp'),
      fetchData('/api/v1/routing/ephemeral/sources'),
      fetchData('/api/v1/routing/ephemeral/routes'),
    ]);
    renderLB(settledResult(lbState), settledResult(lbAgents));
    renderForwardingAndBMP(settledResult(fwdState), settledResult(bmpState));
    renderCNI(settledResult(ephSources), settledResult(ephRoutes));
  }

  let busy = false;
  const tick = async () => {
    if (busy || document.hidden) return;
    busy = true;
    try { await pollFeatures(); } catch (_) { /* per-panel fallback handled by Promise.allSettled */ }
    busy = false;
  };
  tick();
  setInterval(tick, 5000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
})();
