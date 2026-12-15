'use strict';
// Read-only Teraplane parity feature panels (#19812): Load Balancer, Forwarding
// Groups & BMP, and CNI / K8s Ephemeral RIB. Strictly CSP-compliant: zero
// inline handlers, zero raw HTML injection, zero external fetches, GET-only /api/v1/*.
(function () {
  const byId = (id) => document.getElementById(id);
  const FETCH_TIMEOUT_MS = 4000;
  const MAX_EPHEMERAL_ROUTE_ROWS = 500;

  async function fetchData(path) {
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

  function renderLB(state, agents) {
    const vips = (state && Array.isArray(state.vips)) ? state.vips : [];
    const agentList = Array.isArray(agents) ? agents : [];
    renderKV('lb-kv', [
      ['enabled', state && state.enabled ? 'yes' : 'no', state && state.enabled ? 'good' : ''],
      ['vips', fmtCount(vips.length)],
      ['dnat sessions', fmtCount(state ? state.dnat_sessions_active : 0)],
      ['health agents', fmtCount(state ? state.agents_active : agentList.length)],
      ['dp stats', state && state.dataplane_stats_ok ? 'live' : 'n/a'],
    ]);

    const vipRows = [];
    for (const v of vips) {
      const tr = makeEl('tr');
      const endpoint = (v.address || '—') + ':' + (v.port || 0) + '/' + (v.protocol || 'tcp');
      const backs = Array.isArray(v.backends) ? v.backends : [];
      const backSummary = backs.length
        ? backs.map((b) => {
            const drain = b.drained ? ' [drain]' : '';
            return (b.address || '?') + ' w=' + (b.weight || 0) + ' (' + fmtCount(b.packets || 0) + ' pkts)' + drain;
          }).join(', ')
        : 'none';
      tr.appendChild(cell(v.name || '—', 'mono'));
      tr.appendChild(cell(endpoint, 'mono'));
      tr.appendChild(cell(v.mode || '—'));
      tr.appendChild(cell(v.source || '—'));
      tr.appendChild(cell(backSummary, 'mono'));
      vipRows.push(tr);
    }
    renderRows('lb-vip-table', vipRows, 'no load-balancer VIPs configured', 5);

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
    renderRows('lb-agent-table', agentRows, 'no health agents registered', 5);
  }

  function renderForwardingAndBMP(fwd, bmp) {
    const groups = (fwd && Array.isArray(fwd.groups)) ? fwd.groups : [];
    const policies = (fwd && Array.isArray(fwd.policies)) ? fwd.policies : [];
    renderKV('fwd-kv', [
      ['enabled', fwd && fwd.enabled ? 'yes' : 'no', fwd && fwd.enabled ? 'good' : ''],
      ['groups', fmtCount(groups.length)],
      ['policies', fmtCount(policies.length)],
      ['redecided', fmtCount(fwd ? fwd.redecided : 0)],
      ['app resteered', fmtCount(fwd ? fwd.app_resteered : 0)],
      ['no member', fmtCount(fwd ? fwd.no_member : 0)],
    ]);

    const memberRows = [];
    for (const g of groups) {
      const members = Array.isArray(g.members) ? g.members : [];
      for (const m of members) {
        const tr = makeEl('tr');
        const nh = [m.next_hop, m.interface].filter(Boolean).join(' via ') || '—';
        const weight = String(m.weight || 0) + ' (' + (m.share_pct || 0) + '%)';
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
    renderRows('fwd-group-table', memberRows, 'no forwarding groups configured', 6);

    const bmpStats = (bmp && bmp.stats) ? bmp.stats : {};
    renderKV('bmp-kv', [
      ['configured', bmp && bmp.configured ? 'yes' : 'no'],
      ['state', (bmp && bmp.state) ? bmp.state : 'off', bmp && bmp.state === 'fresh' ? 'good' : ''],
      ['listen', bmp && bmp.listen ? bmp.listen : '—'],
      ['prefixes', fmtCount(bmp ? bmp.prefix_count : 0)],
      ['messages', fmtCount(bmpStats.messages || 0)],
    ]);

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
    renderRows('bmp-peer-table', peerRows, 'no BMP peers connected', 5);
  }

  function renderCNI(sources, routes) {
    const srcList = Array.isArray(sources) ? sources : [];
    const routeList = Array.isArray(routes) ? routes : [];
    let activeCount = 0;
    for (const r of routeList) {
      if (r && r.active) activeCount += 1;
    }
    renderKV('cni-kv', [
      ['ephemeral sources', fmtCount(srcList.length)],
      ['ephemeral routes', fmtCount(routeList.length)],
      ['active routes', fmtCount(activeCount), activeCount > 0 ? 'good' : ''],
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
    renderRows('cni-source-table', srcRows, 'no CNI / ephemeral route sources active', 5);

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
    renderRows('cni-route-table', routeRows, 'no ephemeral routes installed', 5);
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
    renderLB(
      lbState.status === 'fulfilled' ? lbState.value : null,
      lbAgents.status === 'fulfilled' ? lbAgents.value : null,
    );
    renderForwardingAndBMP(
      fwdState.status === 'fulfilled' ? fwdState.value : null,
      bmpState.status === 'fulfilled' ? bmpState.value : null,
    );
    renderCNI(
      ephSources.status === 'fulfilled' ? ephSources.value : null,
      ephRoutes.status === 'fulfilled' ? ephRoutes.value : null,
    );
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
