import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const webuiDir = path.resolve(here, '..', 'webui');
const indexHTML = fs.readFileSync(path.join(webuiDir, 'index.html'), 'utf8');
const appJS = fs.readFileSync(path.join(webuiDir, 'app.js'), 'utf8');
const featuresJS = fs.readFileSync(path.join(webuiDir, 'features.js'), 'utf8');

// Extract every element id declared in webui/index.html so tests fail if
// app.js references a missing or renamed DOM element.
const htmlIds = [];
for (const m of indexHTML.matchAll(/\bid="([^"]+)"/g)) {
  htmlIds.push(m[1]);
}
assert.ok(htmlIds.length >= 15, 'expected >= 15 ids parsed from index.html');

class FakeClassList {
  constructor(el) { this.el = el; }
  toggle(cls, force) {
    const set = new Set((this.el.className || '').split(/\s+/).filter(Boolean));
    if (force) set.add(cls); else set.delete(cls);
    this.el.className = [...set].join(' ');
  }
}

class FakeEl {
  constructor(tag, id = '') {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.className = '';
    this.hidden = false;
    this.textContent = '';
    this.children = [];
    this.attrs = {};
    this.style = {};
    this.listeners = {};
    this.classList = new FakeClassList(this);
  }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren(...cs) { this.children = [...cs]; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(ev, fn) { this.listeners[ev] = fn; }
  querySelector(sel) {
    if (sel === 'tbody') {
      let tb = this.children.find((c) => c.tagName === 'TBODY');
      if (!tb) { tb = new FakeEl('tbody'); this.appendChild(tb); }
      return tb;
    }
    return null;
  }
  allText() {
    if (!this.children.length) return this.textContent;
    return this.children.map((c) => c.allText()).join(' | ');
  }
}

function loadApp(fetchImpl) {
  const byId = new Map(htmlIds.map((id) => [id, new FakeEl('div', id)]));
  byId.get('degraded').hidden = true;
  byId.get('if-detail').hidden = true;
  const document = {
    hidden: true, // keep initial loop() idle; tests invoke pollFast/pollSlow directly
    getElementById: (id) => {
      const e = byId.get(id);
      assert.ok(e, 'app.js referenced missing index.html id: ' + id);
      return e;
    },
    createElement: (tag) => new FakeEl(tag),
    createElementNS: (_ns, tag) => new FakeEl(tag),
    addEventListener: () => {},
  };
  const ctx = vm.createContext({
    document,
    fetch: fetchImpl,
    setInterval: () => 0,
    setTimeout,
    clearTimeout,
    AbortController,
    encodeURIComponent,
    Number, String, Boolean, Array, Object, Math, Map, Set, Promise, Error, Date,
    console,
  });
  vm.runInContext(appJS, ctx, { filename: 'app.js' });
  return { ctx, byId };
}

function okJSON(data) {
  return { ok: true, status: 200, json: async () => ({ success: true, data }) };
}

// #19765: Degraded 503 health, 503+ok coercion, empty status, transport failure, and recovery
{
  let mode = 'degraded503';
  const { ctx, byId } = loadApp(async (url) => {
    if (url === '/api/v1/status') {
      return okJSON({ uptime: '1h', dataplane_loaded: true, config_loaded: true, zone_count: 2, session_count: 5 });
    }
    if (url === '/health') {
      if (mode === 'degraded503') {
        return {
          ok: false, status: 503,
          json: async () => ({
            success: false,
            data: { status: 'degraded', config_persist_degraded: true },
            error: 'active configuration failed to persist to disk; restart would load stale config',
          }),
        };
      }
      if (mode === '503WithOk') {
        return { ok: false, status: 503, json: async () => ({ success: false, data: { status: 'ok' }, error: 'apply debt' }) };
      }
      if (mode === 'emptyStatus200') {
        return { ok: true, status: 200, json: async () => ({ success: true, data: { status: '' } }) };
      }
      if (mode === 'transportError') {
        throw new Error('network down');
      }
      return okJSON({ status: 'ok', config_persist_degraded: false });
    }
    if (url === '/api/v1/interfaces') return okJSON([]);
    if (url.startsWith('/api/v1/rates')) return okJSON({ total: [], interfaces: {} });
    if (url === '/api/v1/security/vrrp') return okJSON({ instances: [], service_status: '' });
    throw new Error('unexpected url: ' + url);
  });

  await ctx.pollFast();
  assert.equal(byId.get('conn').textContent, 'live');
  assert.equal(byId.get('degraded').hidden, false);
  assert.equal(byId.get('degraded').className, 'notice bad');
  assert.match(byId.get('degraded').textContent, /degraded/);
  assert.match(byId.get('degraded').textContent, /persist to disk/);

  mode = '503WithOk';
  await ctx.pollFast();
  assert.equal(byId.get('degraded').hidden, false);
  assert.equal(byId.get('degraded').className, 'notice bad');
  assert.match(byId.get('degraded').textContent, /degraded/);

  mode = 'emptyStatus200';
  await ctx.pollFast();
  assert.equal(byId.get('degraded').hidden, false);
  assert.equal(byId.get('degraded').className, 'notice');
  assert.match(byId.get('degraded').textContent, /unavailable/);

  mode = 'transportError';
  await ctx.pollFast();
  assert.equal(byId.get('degraded').hidden, false);
  assert.equal(byId.get('degraded').className, 'notice');
  assert.match(byId.get('degraded').textContent, /unavailable.*network down/);

  mode = 'ok';
  await ctx.pollFast();
  assert.equal(byId.get('degraded').hidden, true);
}

// #19766: VRRPStatusResponse object rendering (MASTER, BACKUP, UNBUILT, empty, unavailable)
{
  let vrrpResp = okJSON({
    instances: [
      { interface: 'ge-0/0/0.0', group_id: 1, state: 'MASTER', priority: 200, effective_priority: 200, virtual_addresses: ['10.0.0.1/24'] },
      { interface: 'reth0.0', group_id: 2, state: 'BACKUP', priority: 150, effective_priority: 100, track_down: true, virtual_addresses: ['10.0.1.1/24'] },
      { interface: 'ge-0/0/1.0', group_id: 3, state: 'UNBUILT', priority: 100, effective_priority: 0, failure_reason: 'missing link', virtual_addresses: ['10.0.2.1/24'] },
    ],
    service_status: 'VRRP: running',
  });
  const { ctx, byId } = loadApp(async (url) => {
    if (url === '/api/v1/status') return okJSON({});
    if (url === '/health') return okJSON({ status: 'ok' });
    if (url === '/api/v1/interfaces') return okJSON([]);
    if (url.startsWith('/api/v1/rates')) return okJSON({ total: [], interfaces: {} });
    if (url === '/api/v1/security/vrrp') {
      if (vrrpResp instanceof Error) throw vrrpResp;
      return vrrpResp;
    }
    throw new Error('unexpected url: ' + url);
  });

  await ctx.pollFast();
  const haRows = byId.get('ha-table').querySelector('tbody').children;
  assert.equal(haRows.length, 3);
  assert.match(haRows[0].allText(), /VRRP ge-0\/0\/0\.0 grp 1.*MASTER.*10\.0\.0\.1\/24/);
  assert.equal(haRows[0].children[1].className, 'good');
  assert.match(haRows[1].allText(), /VRRP reth0\.0 grp 2.*BACKUP.*prio 100\/150.*track down/);
  assert.match(haRows[2].allText(), /VRRP ge-0\/0\/1\.0 grp 3.*UNBUILT.*missing link/);
  assert.equal(haRows[2].children[1].className, 'bad');
  assert.doesNotMatch(byId.get('ha-table').allText(), /standalone mode/);

  vrrpResp = okJSON({ instances: [], service_status: 'VRRP: not running' });
  await ctx.pollFast();
  assert.match(byId.get('ha-table').allText(), /no active VRRP instances/);
  assert.doesNotMatch(byId.get('ha-table').allText(), /standalone mode/);

  vrrpResp = new Error('vrrp endpoint failed');
  await ctx.pollFast();
  assert.match(byId.get('ha-table').allText(), /VRRP status unavailable/);
}

// #19767: NAT pool occupancy gating (measured-idle, unknown, no-translation, interface, not-installed, unavailable)
{
  const { ctx, byId } = loadApp(async () => okJSON({}));
  ctx.renderSessionsAndNAT(null, [
    { name: 'pool-idle', used_ports: 0, total_ports: 64512, used_ports_known: true, utilization: '0.0%' },
    { name: 'pool-unknown', used_ports: 0, total_ports: 64512, used_ports_known: false, utilization: 'unknown' },
    { name: 'pool-notrans', used_ports: 0, total_ports: 0, used_ports_known: false, utilization: 'NOT APPLICABLE' },
    { name: 'pool-iface', used_ports: 7, total_ports: 0, is_interface: true },
    { name: 'pool-refused', used_ports: 0, total_ports: 0, used_ports_known: false, utilization: 'unknown', not_installed: true, not_installed_reason: 'pool address budget exceeded' },
  ], null);
  const rows = byId.get('nat-table').querySelector('tbody').children;
  assert.equal(rows.length, 5);
  assert.equal(rows[0].children[1].textContent, '0');
  assert.equal(rows[0].children[3].className, 'bar');
  assert.equal(rows[0].children[3].children[0].children[0].style.width, '0.0%');
  assert.equal(rows[1].children[1].textContent, 'unknown');
  assert.equal(rows[1].children[3].textContent, 'unknown');
  assert.equal(rows[1].children[3].children.length, 0);
  assert.equal(rows[2].children[1].textContent, '—');
  assert.equal(rows[2].children[3].textContent, 'not applicable');
  assert.equal(rows[2].children[3].children.length, 0);
  assert.equal(rows[3].children[3].textContent, 'interface mode');
  assert.equal(rows[3].children[3].children.length, 0);
  assert.match(rows[4].children[3].textContent, /not installed: pool address budget exceeded/);
  assert.equal(rows[4].children[3].className, 'bad');
  assert.equal(rows[4].children[3].children.length, 0);

  ctx.renderSessionsAndNAT(null, null, null);
  assert.match(byId.get('nat-table').allText(), /NAT pool data unavailable/);
}

// #19768: Sessions panel uses forward_only (including zero) and renders total_entries separately
{
  const { ctx, byId } = loadApp(async () => okJSON({}));
  ctx.renderSessionsAndNAT({
    total_entries: 3, forward_only: 2, ipv4_sessions: 1, ipv6_sessions: 1,
    established: 2, snat_sessions: 1, dnat_sessions: 0,
  }, [], null);
  let kvMap = Object.fromEntries(byId.get('session-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(kvMap['total active'], '2');
  assert.equal(kvMap['table entries'], '3');

  ctx.renderSessionsAndNAT({ total_entries: 5, forward_only: 0, ipv4_sessions: 0, ipv6_sessions: 0 }, [], null);
  kvMap = Object.fromEntries(byId.get('session-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(kvMap['total active'], '0', 'forward_only=0 must not fall back to total_entries');
  assert.equal(kvMap['table entries'], '5');
}

// #19769: Routing panel labels static routes accurately
{
  const { ctx, byId } = loadApp(async () => okJSON({}));
  ctx.renderRouting({ output: 'BGP peer 192.0.2.1 Establ 1200' }, { output: 'OSPF neighbor 192.0.2.2 Full' }, []);
  assert.doesNotMatch(byId.get('route-summary').textContent, /Total RIB entries/);
  assert.match(byId.get('route-summary').textContent, /Configured static route entries: 0/);

  ctx.renderRouting(null, null, [
    { destination: '0.0.0.0/0', next_hop: '192.0.2.1' },
    { destination: '10.0.0.0/8', not_installed_reason: 'table excluded' },
  ]);
  assert.match(byId.get('route-summary').textContent, /Configured static route entries: 2 \(1 not installed\)/);

  ctx.renderRouting(null, null, null);
  assert.match(byId.get('route-summary').textContent, /unavailable/);
}

// #19770: Interface detail distinguishes unavailable counters from measured zero while preserving hw_drops
{
  const { ctx, byId } = loadApp(async (url) => {
    if (url === '/api/v1/status') return okJSON({});
    if (url === '/health') return okJSON({ status: 'ok' });
    if (url === '/api/v1/interfaces') {
      return okJSON([
        { name: 'ge-0/0/0', ifindex: 2, zone: 'trust', rx_packets: 0, rx_bytes: 0, tx_packets: 0, tx_bytes: 0, unavailable: false },
        {
          name: 'ge-0/0/0.100', ifindex: 12, zone: 'trust',
          rx_packets: 0, rx_bytes: 0, tx_packets: 0, tx_bytes: 0, unavailable: true,
          hw_drops: { supported: true, driver: 'mlx5_core', rx_out_of_buffer: 7, rx_discards_phy: 0, rx_missed_errors: 0, rx_crc_errors: 0, tx_dropped: 0 },
        },
      ]);
    }
    if (url.startsWith('/api/v1/rates')) return okJSON({ total: [], interfaces: {} });
    if (url === '/api/v1/security/vrrp') return okJSON({ instances: [] });
    throw new Error('unexpected url: ' + url);
  });

  await ctx.pollFast();
  ctx.selectIface('ge-0/0/0');
  const healthyKV = Object.fromEntries(byId.get('if-detail-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(healthyKV['rx packets'], '0');
  assert.equal(healthyKV['tx bytes'], '0');

  ctx.selectIface('ge-0/0/0.100');
  const unavailKV = Object.fromEntries(byId.get('if-detail-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(unavailKV['rx packets'], 'unavailable');
  assert.equal(unavailKV['rx bytes'], 'unavailable');
  assert.equal(unavailKV['tx packets'], 'unavailable');
  assert.equal(unavailKV['tx bytes'], 'unavailable');
  assert.equal(unavailKV['driver'], 'mlx5_core');
  assert.equal(unavailKV['rx_out_of_buffer'], '7');
}

// #19772, #19773, #19775, #19776: Unavailable/stale rates, unavailable active sessions, partial totals + omitted series
{
  const { ctx, byId } = loadApp(async (url) => {
    if (url === '/api/v1/status') return okJSON({});
    if (url === '/health') return okJSON({ status: 'ok' });
    if (url === '/api/v1/interfaces') {
      return okJSON([
        { name: 'ge-0/0/0', ifindex: 2, zone: 'trust' },
        { name: 'ge-0/0/1', ifindex: 3, zone: 'trust' },
        { name: 'ge-0/0/2', ifindex: 4, zone: 'trust' },
      ]);
    }
    if (url.startsWith('/api/v1/rates')) {
      return okJSON({
        sampled: true,
        as_of: 1000,
        step_sec: 1,
        partial_total: true,
        omitted_interfaces: 3,
        unavailable_interfaces: ['ge-0/0/2'],
        total: [{ t: 990, rx_bps: 8000, tx_bps: 4000, rx_pps: 10, tx_pps: 5, drop_pps: 0, active_sessions: 0, active_sessions_unavailable: true }],
        interfaces: {
          'ge-0/0/0': [{ t: 1000, rx_bps: 8000, tx_bps: 4000, rx_pps: 10, tx_pps: 5, drop_pps: 0 }],
          'ge-0/0/1': [{ t: 990, rx_bps: 999999, tx_bps: 999999, rx_pps: 100, tx_pps: 100, drop_pps: 0 }],
          'ge-0/0/2': [],
        },
      });
    }
    if (url === '/api/v1/security/vrrp') return okJSON({ instances: [] });
    throw new Error('unexpected url: ' + url);
  });

  await ctx.pollFast();
  const rows = byId.get('if-table').querySelector('tbody').children;
  assert.equal(rows.length, 3);
  assert.match(rows[0].children[2].textContent, /8\.0 kbps/);
  assert.equal(rows[1].children[2].textContent, 'stale');
  assert.equal(rows[2].children[2].textContent, 'unavailable');

  const totalsMap = Object.fromEntries(byId.get('totals').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.ok('RX (total, partial)' in totalsMap, 'partial total must use clean "RX (total, partial)" label');
  assert.match(totalsMap['RX (total, partial)'], /\(stale\)/);
  assert.equal(totalsMap['Active Sessions'], 'unavailable');
  assert.equal(totalsMap['Omitted series'], '3');
}

// #20360: Future-skewed rate timestamps must NOT pass isRateFresh as fresh
{
  const { ctx } = loadApp(async () => okJSON({}));
  assert.equal(ctx.isRateFresh({ t: 1000 }, 1000, 1), true);
  assert.equal(ctx.isRateFresh({ t: 997 }, 1000, 1), true);
  assert.equal(ctx.isRateFresh({ t: 996 }, 1000, 1), false);
  assert.equal(ctx.isRateFresh({ t: 1030 }, 1000, 1), false, 'future-skewed sample must not be treated as fresh');
}

// #20194: Failed feature-panel and flow-exporter API reads must render unavailable, not absent/zero
{
  // 1. Flow exporters in app.js: null => unavailable; empty collectors => no flow exporters configured.
  const { ctx, byId } = loadApp(async () => okJSON({}));
  ctx.renderSessionsAndNAT(null, [], null);
  assert.match(byId.get('export-table').allText(), /flow exporter data unavailable/);
  assert.doesNotMatch(byId.get('export-table').allText(), /no flow exporters configured/);

  ctx.renderSessionsAndNAT(null, [], { collectors: [] });
  assert.match(byId.get('export-table').allText(), /no flow exporters configured/);

  // Defense in depth: older servers emitting {"collectors": null} when unconfigured.
  ctx.renderSessionsAndNAT(null, [], { collectors: null });
  assert.match(byId.get('export-table').allText(), /no flow exporters configured/);
  assert.doesNotMatch(byId.get('export-table').allText(), /flow exporter data unavailable/);

  // 2. features.js: inject 403/503/bad-JSON/timeout errors per endpoint while preserving healthy siblings.
  async function runFeaturesOnce(fetchImpl) {
    const fById = new Map(htmlIds.map((id) => [id, new FakeEl('div', id)]));
    let visHandler = null;
    const fDoc = {
      hidden: true,
      getElementById: (id) => {
        const e = fById.get(id);
        assert.ok(e, 'features.js referenced missing index.html id: ' + id);
        return e;
      },
      createElement: (tag) => new FakeEl(tag),
      addEventListener: (ev, fn) => { if (ev === 'visibilitychange') visHandler = fn; },
    };
    const fCtx = vm.createContext({
      document: fDoc,
      fetch: fetchImpl,
      setInterval: () => 0,
      setTimeout,
      clearTimeout,
      AbortController,
      Number, String, Boolean, Array, Object, Math, Map, Set, Promise, Error, Date,
      console,
    });
    vm.runInContext(featuresJS, fCtx, { filename: 'features.js' });
    fDoc.hidden = false;
    assert.ok(visHandler, 'features.js did not register visibilitychange handler');
    visHandler();
    // Drain cross-realm microtasks from fetchData / Promise.allSettled.
    await new Promise((resolve) => setTimeout(resolve, 10));
    return fById;
  }

  // 2a. 403 on /api/v1/state/lb only; sibling panels healthy.
  const f1 = await runFeaturesOnce(async (url) => {
    if (url === '/api/v1/state/lb') return { ok: false, status: 403, json: async () => ({ success: false }) };
    if (url === '/api/v1/state/lb/agents') return okJSON([{ name: 'agent-a', ttl_seconds: 30, vips: 1, backends: 2, expires_at: '2026-12-16T11:00:00Z' }]);
    if (url === '/api/v1/state/forwarding') return okJSON({ enabled: false, groups: [], policies: [] });
    if (url === '/api/v1/state/bmp') return okJSON({ configured: false, state: 'off', peers: [] });
    if (url === '/api/v1/routing/ephemeral/sources') return okJSON([]);
    if (url === '/api/v1/routing/ephemeral/routes') return okJSON([]);
    throw new Error('unexpected url: ' + url);
  });
  assert.match(f1.get('lb-kv').allText(), /unavailable.*HTTP 403/);
  assert.doesNotMatch(f1.get('lb-kv').allText(), /enabled \| no/);
  assert.match(f1.get('lb-vip-table').allText(), /load-balancer data unavailable.*HTTP 403/);
  assert.doesNotMatch(f1.get('lb-vip-table').allText(), /no load-balancer VIPs configured/);
  assert.match(f1.get('lb-agent-table').allText(), /agent-a/, 'healthy sibling agent table must survive LB failure');
  assert.match(f1.get('fwd-group-table').allText(), /no forwarding groups configured/, 'healthy empty forwarding keeps normal text');
  assert.match(f1.get('bmp-peer-table').allText(), /no BMP peers connected/, 'healthy empty BMP keeps normal text');
  assert.match(f1.get('cni-source-table').allText(), /no CNI \/ ephemeral route sources active/);
  assert.match(f1.get('cni-route-table').allText(), /no ephemeral routes installed/);

  // 2b. Remaining 5 endpoints fail via 503, malformed JSON, AbortError timeout, and 403.
  const f2 = await runFeaturesOnce(async (url) => {
    if (url === '/api/v1/state/lb') return okJSON({ enabled: false, vips: [], dnat_sessions_active: 0, dataplane_stats_ok: false });
    if (url === '/api/v1/state/lb/agents') return { ok: false, status: 503, json: async () => ({}) };
    if (url === '/api/v1/state/forwarding') return { ok: false, status: 503, json: async () => ({}) };
    if (url === '/api/v1/state/bmp') return { ok: true, status: 200, json: async () => { throw new SyntaxError('bad json'); } };
    if (url === '/api/v1/routing/ephemeral/sources') {
      const abortErr = new Error('aborted');
      abortErr.name = 'AbortError';
      throw abortErr;
    }
    if (url === '/api/v1/routing/ephemeral/routes') return { ok: false, status: 403, json: async () => ({}) };
    throw new Error('unexpected url: ' + url);
  });
  assert.match(f2.get('lb-vip-table').allText(), /no load-balancer VIPs configured/);
  assert.match(f2.get('lb-agent-table').allText(), /health agent data unavailable.*HTTP 503/);
  assert.match(f2.get('fwd-kv').allText(), /unavailable.*HTTP 503/);
  assert.match(f2.get('fwd-group-table').allText(), /forwarding group data unavailable.*HTTP 503/);
  assert.match(f2.get('bmp-kv').allText(), /unavailable.*bad json/);
  assert.match(f2.get('bmp-peer-table').allText(), /BMP data unavailable.*bad json/);
  assert.match(f2.get('cni-kv').allText(), /unavailable.*timeout/);
  assert.match(f2.get('cni-source-table').allText(), /ephemeral source data unavailable.*timeout/);
  assert.match(f2.get('cni-route-table').allText(), /ephemeral route data unavailable.*HTTP 403/);
}

// #20135: Combined pollFast + pollSlow + pollFeatures fan-out must stay bounded below the 5-in-flight auth cap
{
  const byId = new Map(htmlIds.map((id) => [id, new FakeEl('div', id)]));
  byId.get('degraded').hidden = true;
  byId.get('if-detail').hidden = true;
  const visListeners = [];
  const doc = {
    hidden: true,
    getElementById: (id) => {
      const e = byId.get(id);
      assert.ok(e, 'missing index.html id: ' + id);
      return e;
    },
    createElement: (tag) => new FakeEl(tag),
    createElementNS: (_ns, tag) => new FakeEl(tag),
    addEventListener: (ev, fn) => { if (ev === 'visibilitychange') visListeners.push(fn); },
  };
  let activeAuth = 0;
  let peakAuth = 0;
  let totalAuth = 0;
  const sharedCtx = vm.createContext({
    document: doc,
    fetch: async (url) => {
      const isAuthed = url.startsWith('/api/v1/');
      if (isAuthed) {
        totalAuth += 1;
        activeAuth += 1;
        if (activeAuth > peakAuth) peakAuth = activeAuth;
      }
      await new Promise((resolve) => setTimeout(resolve, 2));
      if (isAuthed) activeAuth -= 1;
      if (url === '/health') return okJSON({ status: 'ok' });
      if (url === '/api/v1/interfaces' || url === '/api/v1/security/nat/pools' || url === '/api/v1/routes' ||
          url === '/api/v1/state/lb/agents' || url === '/api/v1/routing/ephemeral/sources' ||
          url === '/api/v1/routing/ephemeral/routes') {
        return okJSON([]);
      }
      if (url.startsWith('/api/v1/rates')) return okJSON({ total: [], interfaces: {} });
      if (url === '/api/v1/security/vrrp') return okJSON({ instances: [] });
      if (url === '/api/v1/services/flow-exporters') return okJSON({ collectors: [] });
      return okJSON({});
    },
    setInterval: () => 0,
    setTimeout,
    clearTimeout,
    AbortController,
    encodeURIComponent,
    Number, String, Boolean, Array, Object, Math, Map, Set, Promise, Error, Date,
    console,
  });
  vm.runInContext(appJS, sharedCtx, { filename: 'app.js' });
  vm.runInContext(featuresJS, sharedCtx, { filename: 'features.js' });

  // Trigger all 3 pollers (pollFast, pollSlow, pollFeatures) at the exact same instant.
  doc.hidden = false;
  for (const fn of visListeners) fn();
  await new Promise((resolve) => setTimeout(resolve, 100));

  assert.equal(totalAuth, 16, 'expected all 16 authenticated dashboard /api/v1/* endpoints to complete');
  assert.ok(peakAuth >= 1 && peakAuth <= 2, 'peak concurrent authenticated fetches = ' + peakAuth + ', must be <= 2 (< 5 auth throttle cap)');
  assert.equal(byId.get('conn').textContent, 'live');
}

// #20135 review fold: 2 stalled apiGet calls must abort on timeout and release gate slots (no deadlock),
// and repeated rapid setWindow clicks must coalesce instead of growing waiters unboundedly.
{
  const byId = new Map(htmlIds.map((id) => [id, new FakeEl('div', id)]));
  byId.get('degraded').hidden = true;
  byId.get('if-detail').hidden = true;
  let featuresVis = null;
  const doc = {
    hidden: true,
    getElementById: (id) => {
      const e = byId.get(id);
      assert.ok(e, 'missing index.html id: ' + id);
      return e;
    },
    createElement: (tag) => new FakeEl(tag),
    createElementNS: (_ns, tag) => new FakeEl(tag),
    addEventListener: (ev, fn) => { if (ev === 'visibilitychange') featuresVis = fn; },
  };
  let stallRemaining = 2;
  let fastStatusCalls = 0;
  let lbCalls = 0;
  const fastTimeout = (fn, ms) => setTimeout(fn, ms >= 4000 ? 15 : ms);
  const ctx = vm.createContext({
    document: doc,
    fetch: (url, opts) => {
      if (url === '/api/v1/security/bgp-stall' || (url === '/api/v1/routing/bgp?type=summary' && stallRemaining > 0) || (url === '/api/v1/routing/ospf' && stallRemaining > 0)) {
        stallRemaining -= 1;
        return new Promise((_resolve, reject) => {
          assert.ok(opts && opts.signal, 'apiGet must pass AbortController signal to fetch');
          opts.signal.addEventListener('abort', () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          });
        });
      }
      if (url === '/api/v1/status') fastStatusCalls += 1;
      if (url === '/api/v1/state/lb') lbCalls += 1;
      if (url === '/health') return Promise.resolve(okJSON({ status: 'ok' }));
      if (url === '/api/v1/interfaces' || url === '/api/v1/security/nat/pools' || url === '/api/v1/routes' ||
          url === '/api/v1/state/lb/agents' || url === '/api/v1/routing/ephemeral/sources' ||
          url === '/api/v1/routing/ephemeral/routes') {
        return Promise.resolve(okJSON([]));
      }
      if (url.startsWith('/api/v1/rates')) return Promise.resolve(okJSON({ total: [], interfaces: {} }));
      if (url === '/api/v1/security/vrrp') return Promise.resolve(okJSON({ instances: [] }));
      if (url === '/api/v1/services/flow-exporters') return Promise.resolve(okJSON({ collectors: [] }));
      return Promise.resolve(okJSON({}));
    },
    setInterval: () => 0,
    setTimeout: fastTimeout,
    clearTimeout,
    AbortController,
    encodeURIComponent,
    Number, String, Boolean, Array, Object, Math, Map, Set, Promise, Error, Date,
    console,
  });
  vm.runInContext(appJS, ctx, { filename: 'app.js' });
  vm.runInContext(featuresJS, ctx, { filename: 'features.js' });

  // Launch 2 stalled apiGet calls filling both gate slots, alongside pollFast + features.
  doc.hidden = false;
  const p1 = ctx.apiGet('/api/v1/routing/bgp?type=summary').catch(() => 'timed-out');
  const p2 = ctx.apiGet('/api/v1/routing/ospf').catch(() => 'timed-out');
  const pFast = ctx.runPollFast();
  if (featuresVis) featuresVis();
  const [r1, r2] = await Promise.all([p1, p2, pFast]);
  await new Promise((resolve) => setTimeout(resolve, 60));

  assert.equal(r1, 'timed-out');
  assert.equal(r2, 'timed-out');
  assert.ok(fastStatusCalls >= 1, 'pollFast must recover after stalled apiGet slots time out');
  assert.ok(lbCalls >= 1, 'features.js must recover after stalled apiGet slots time out');

  // Rapidly spam setWindow 10 times while a poll is running; coalescing must cap extra polls to <= 2.
  const beforeSpam = fastStatusCalls;
  for (let i = 0; i < 10; i++) {
    ctx.setWindow(i % 2 === 0 ? '24h' : '10m');
  }
  await new Promise((resolve) => setTimeout(resolve, 60));
  const spamDelta = fastStatusCalls - beforeSpam;
  assert.ok(spamDelta >= 1 && spamDelta <= 2, '10 rapid setWindow clicks must coalesce to <= 2 polls, got ' + spamDelta);
}

console.log('ALL WebUI DOM behavioral tests PASSED (#19765-#19770, #19772, #19773, #19775, #19776, #20135, #20194, #20360)');
