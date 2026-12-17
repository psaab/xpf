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

// #20620: Failed dashboard refreshes age cached rates past freshness horizon and clear stale session summary
{
  let nowMs = 1_730_000_000_000;
  class FakeDate extends Date {
    static now() { return nowMs; }
  }
  const byId = new Map(htmlIds.map((id) => [id, new FakeEl('div', id)]));
  byId.get('degraded').hidden = true;
  byId.get('if-detail').hidden = true;
  let failIfs = false;
  let failRates = false;
  let failSess = false;
  let zeroRecovery = false;
  const doc = {
    hidden: true,
    getElementById: (id) => byId.get(id),
    createElement: (tag) => new FakeEl(tag),
    createElementNS: (_ns, tag) => new FakeEl(tag),
    addEventListener: () => {},
  };
  const ctx = vm.createContext({
    document: doc,
    fetch: async (url) => {
      if (url === '/api/v1/status') return okJSON({ uptime: '1h', dataplane_loaded: true, config_loaded: true, zone_count: 1, session_count: 10 });
      if (url === '/health') return okJSON({ status: 'ok' });
      if (url === '/api/v1/interfaces') {
        if (failIfs) return { ok: false, status: 503, json: async () => ({}) };
        const hw = zeroRecovery
          ? { supported: true, driver: 'mlx5_core', rx_out_of_buffer: 0, rx_discards_phy: 0, rx_missed_errors: 0, rx_crc_errors: 0, tx_dropped: 0 }
          : { supported: true, driver: 'mlx5_core', rx_out_of_buffer: 3, rx_discards_phy: 1, rx_missed_errors: 0, rx_crc_errors: 0, tx_dropped: 2 };
        return okJSON([{ name: 'ge-0/0/0', ifindex: 2, zone: 'trust', rx_packets: zeroRecovery ? 0 : 10, rx_bytes: zeroRecovery ? 0 : 1000, tx_packets: zeroRecovery ? 0 : 5, tx_bytes: zeroRecovery ? 0 : 500, hw_drops: hw }]);
      }
      if (url.startsWith('/api/v1/rates')) {
        if (failRates) return { ok: false, status: 503, json: async () => ({}) };
        const rx = zeroRecovery ? 0 : 8000;
        const asOf = Math.floor(nowMs / 1000);
        return okJSON({
          sampled: true, as_of: asOf, step_sec: 1,
          total: [{ t: asOf, rx_bps: rx, tx_bps: 0, rx_pps: zeroRecovery ? 0 : 10, tx_pps: 0, drop_pps: 0, active_sessions: zeroRecovery ? 0 : 10 }],
          interfaces: { 'ge-0/0/0': [{ t: asOf, rx_bps: rx, tx_bps: 0, rx_pps: zeroRecovery ? 0 : 10, tx_pps: 0, drop_pps: 0 }] },
        });
      }
      if (url === '/api/v1/security/vrrp') return okJSON({ instances: [{ interface: 'ge-0/0/0', group_id: 1, state: 'MASTER' }] });
      if (url === '/api/v1/security/sessions/summary') {
        if (failSess) return { ok: false, status: 503, json: async () => ({}) };
        return okJSON({ forward_only: zeroRecovery ? 0 : 42, ipv4_sessions: zeroRecovery ? 0 : 42, ipv6_sessions: 0, established: zeroRecovery ? 0 : 42, snat_sessions: 0, dnat_sessions: 0, total_entries: zeroRecovery ? 0 : 84 });
      }
      if (url === '/api/v1/security/nat/pools') return okJSON([{ name: 'pool-ok', used_ports: 1, total_ports: 100, used_ports_known: true }]);
      if (url === '/api/v1/services/flow-exporters') return okJSON({ collectors: [] });
      if (url.startsWith('/api/v1/routing/') || url === '/api/v1/routes') return okJSON([]);
      throw new Error('unexpected url: ' + url);
    },
    setInterval: () => 0, setTimeout, clearTimeout, AbortController, encodeURIComponent,
    Number, String, Boolean, Array, Object, Math, Map, Set, Promise, Error, Date: FakeDate, console,
  });
  vm.runInContext(appJS, ctx, { filename: 'app.js' });

  // Seed healthy data + open detail panel for ge-0/0/0.
  await ctx.pollFast();
  await ctx.pollSlow();
  ctx.selectIface('ge-0/0/0');
  assert.equal(byId.get('conn').textContent, 'live');
  const seededRow = byId.get('if-table').querySelector('tbody').children[0];
  assert.match(seededRow.children[2].textContent, /8\.0 kbps/);
  assert.equal(seededRow.children[4].textContent, '3');
  assert.equal(seededRow.children[5].textContent, '1');
  assert.equal(seededRow.children[6].textContent, '2');
  assert.match(byId.get('session-kv').allText(), /42/);

  // Fail interfaces, rates, and session summary and advance wall clock past freshness horizon (10s > 3s).
  failIfs = true;
  failRates = true;
  failSess = true;
  nowMs += 10_000;
  await ctx.pollFast();
  await ctx.pollSlow();
  assert.equal(byId.get('conn').textContent, 'partial', 'header must not claim live when fast polls fail');
  const failedRow = byId.get('if-table').querySelector('tbody').children[0];
  assert.equal(failedRow.children[2].textContent, 'stale', 'cached rates must age to stale on failed refresh');
  assert.equal(failedRow.children[4].textContent, 'unavailable', 'cached hw_drops oob must not look current when /interfaces fails');
  assert.equal(failedRow.children[5].textContent, 'unavailable', 'cached hw_drops phy/miss/crc must not look current when /interfaces fails');
  assert.equal(failedRow.children[6].textContent, 'unavailable', 'cached hw_drops tx_dropped must not look current when /interfaces fails');
  const failedDetailKV = Object.fromEntries(byId.get('if-detail-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(failedDetailKV['rx packets'], 'unavailable');
  assert.equal(failedDetailKV['rx_out_of_buffer'], 'unavailable');
  assert.equal(failedDetailKV['rx_discards_phy'], 'unavailable');
  assert.equal(failedDetailKV['rx_missed_errors'], 'unavailable');
  assert.equal(failedDetailKV['rx_crc_errors'], 'unavailable');
  assert.equal(failedDetailKV['tx_dropped'], 'unavailable');
  assert.match(byId.get('totals').allText(), /\(stale\)/);
  assert.match(byId.get('session-kv').allText(), /session summary unavailable/);
  assert.doesNotMatch(byId.get('session-kv').allText(), /42/);
  assert.match(byId.get('ha-table').allText(), /MASTER/, 'healthy sibling VRRP panel remains live');
  assert.match(byId.get('nat-table').allText(), /pool-ok/, 'healthy sibling NAT pool panel remains live');

  // Recover with measured zero and verify fresh zero renders numerically for rates, hw_drops, and sessions.
  failIfs = false;
  failRates = false;
  failSess = false;
  zeroRecovery = true;
  nowMs += 2_000;
  await ctx.pollFast();
  await ctx.pollSlow();
  assert.equal(byId.get('conn').textContent, 'live');
  const recoveredRow = byId.get('if-table').querySelector('tbody').children[0];
  assert.match(recoveredRow.children[2].textContent, /^0 bps/);
  assert.equal(recoveredRow.children[4].textContent, '0');
  assert.equal(recoveredRow.children[5].textContent, '0');
  assert.equal(recoveredRow.children[6].textContent, '0');
  const recoveredDetailKV = Object.fromEntries(byId.get('if-detail-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(recoveredDetailKV['rx_out_of_buffer'], '0');
  assert.equal(recoveredDetailKV['tx_dropped'], '0');
  const sessKV = Object.fromEntries(byId.get('session-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(sessKV['total active'], '0');
}

// #20627 & #20632: LB unavailable counters (never zero) and Forwarding IPv4/IPv6 share labeling
{
  async function runFeatures(fetchImpl) {
    const fById = new Map(htmlIds.map((id) => [id, new FakeEl('div', id)]));
    let visHandler = null;
    const fDoc = {
      hidden: true,
      getElementById: (id) => fById.get(id),
      createElement: (tag) => new FakeEl(tag),
      addEventListener: (ev, fn) => { if (ev === 'visibilitychange') visHandler = fn; },
    };
    const fCtx = vm.createContext({
      document: fDoc, fetch: fetchImpl, setInterval: () => 0, setTimeout, clearTimeout, AbortController,
      Number, String, Boolean, Array, Object, Math, Map, Set, Promise, Error, Date, console,
    });
    vm.runInContext(featuresJS, fCtx, { filename: 'features.js' });
    fDoc.hidden = false;
    visHandler();
    await new Promise((r) => setTimeout(r, 10));
    return fById;
  }

  // #20627 partial (one measured zero, one missing backend) + #20632 v4-only, v6-only, dual-family, legacy absent share_pct6.
  const fPartial = await runFeatures(async (url) => {
    if (url === '/api/v1/state/lb') {
      return okJSON({
        enabled: true, dataplane_stats_ok: true, dnat_sessions_active: 5, agents_active: 1,
        vips: [{
          name: 'web', address: '203.0.113.10', port: 443, protocol: 'tcp', mode: 'dnat', source: 'static-seed',
          backends: [
            { address: '10.0.1.11', weight: 100, packets: 0, stats_unavailable: false },
            { address: '10.0.1.12', weight: 50, packets: 0, stats_unavailable: true },
          ],
        }],
      });
    }
    if (url === '/api/v1/state/forwarding') {
      return okJSON({
        enabled: true, policies: [],
        groups: [{
          name: 'g1',
          members: [
            { name: 'm-v4', next_hop: '192.0.2.1', weight: 100, share_pct: 100, share_pct6: 0, admin: 'enabled', health: 'healthy', state: 'active', packets: 10 },
            { name: 'm-v6', next_hop: '2001:db8::1', weight: 100, share_pct: 0, share_pct6: 100, admin: 'enabled', health: 'healthy', state: 'active', packets: 20 },
            { name: 'm-dual', next_hop: '192.0.2.2', weight: 50, share_pct: 50, share_pct6: 50, admin: 'enabled', health: 'healthy', state: 'active', packets: 30 },
            { name: 'm-legacy', next_hop: '192.0.2.3', weight: 25, share_pct: 50, admin: 'enabled', health: 'healthy', state: 'active', packets: 0 },
          ],
        }],
      });
    }
    if (url === '/api/v1/state/bmp') return okJSON({ configured: false, state: 'off', peers: [] });
    return okJSON([]);
  });
  const lbKVPartial = Object.fromEntries(fPartial.get('lb-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(lbKVPartial['dnat sessions'], '5');
  assert.equal(lbKVPartial['dp stats'], 'partial');
  const lbBackCell = fPartial.get('lb-vip-table').querySelector('tbody').children[0].children[4].textContent;
  assert.match(lbBackCell, /10\.0\.1\.11 w=100 \(0 pkts\)/, 'measured zero backend must show 0 pkts');
  assert.match(lbBackCell, /10\.0\.1\.12 w=50 \(stats unavailable\)/, 'missing backend must show stats unavailable');

  const fwdRows = fPartial.get('fwd-group-table').querySelector('tbody').children;
  assert.equal(fwdRows[0].children[3].textContent, '100 (v4 100% / v6 0%)');
  assert.equal(fwdRows[1].children[3].textContent, '100 (v4 0% / v6 100%)');
  assert.equal(fwdRows[2].children[3].textContent, '50 (v4 50% / v6 50%)');
  assert.equal(fwdRows[3].children[3].textContent, '25 (v4 50% / v6 n/a)');

  // #20627 globally invalid snapshot renders no numeric counter readings while preserving weights.
  const fInvalid = await runFeatures(async (url) => {
    if (url === '/api/v1/state/lb') {
      return okJSON({
        enabled: true, dataplane_stats_ok: false, dnat_sessions_active: 0, agents_active: 0,
        vips: [{
          name: 'web', address: '203.0.113.10', port: 443, protocol: 'tcp', mode: 'dnat', source: 'static-seed',
          backends: [{ address: '10.0.1.11', weight: 100, packets: 0, stats_unavailable: false }],
        }],
      });
    }
    if (url === '/api/v1/state/forwarding') return okJSON({ enabled: false, groups: [], policies: [] });
    if (url === '/api/v1/state/bmp') return okJSON({ configured: false, state: 'off', peers: [] });
    return okJSON([]);
  });
  const lbKVInvalid = Object.fromEntries(fInvalid.get('lb-kv').children.map((d) => [d.children[0].textContent, d.children[1].textContent]));
  assert.equal(lbKVInvalid['dnat sessions'], 'unavailable');
  assert.equal(lbKVInvalid['dp stats'], 'unavailable');
  const lbBackInvalid = fInvalid.get('lb-vip-table').querySelector('tbody').children[0].children[4].textContent;
  assert.match(lbBackInvalid, /10\.0\.1\.11 w=100 \(stats unavailable\)/);
  assert.doesNotMatch(lbBackInvalid, /0 pkts/);
}

// #20704: Flow exporter table identifies instance/template/family and separates build_failed from failing live writer
{
  const { ctx, byId } = loadApp(async () => okJSON({}));
  const failedGroup = {
    protocol: 'ipfix', instance: 'inst-a', template: 'tmpl-bad', family: 'inet',
    address: '198.51.100.10:4739', build_failed: true, healthy: false,
    last_error: 'source address not assigned', write_attempts: 0, write_failures: 0,
  };
  const healthyGroup = {
    protocol: 'ipfix', instance: 'inst-a', template: 'tmpl-good', family: 'inet',
    address: '198.51.100.10:4739', build_failed: false, healthy: true,
    write_attempts: 42, write_failures: 0,
  };
  const liveUnhealthy = {
    protocol: 'netflow-v9', instance: 'inst-b', template: 'tmpl-live', family: 'inet6',
    address: '2001:db8::9:2055', build_failed: false, healthy: false,
    last_error: 'udp write refused', write_attempts: 0, write_failures: 0,
  };

  for (const order of [[failedGroup, healthyGroup, liveUnhealthy], [healthyGroup, failedGroup, liveUnhealthy]]) {
    ctx.renderSessionsAndNAT(null, [], { collectors: order });
    const rows = byId.get('export-table').querySelector('tbody').children;
    assert.equal(rows.length, 3);
    const byCollector = Object.fromEntries(rows.map((r) => [r.children[1].textContent, r]));
    const fKey = Object.keys(byCollector).find((k) => k.includes('tmpl-bad'));
    const hKey = Object.keys(byCollector).find((k) => k.includes('tmpl-good'));
    const uKey = Object.keys(byCollector).find((k) => k.includes('tmpl-live'));
    assert.ok(fKey && hKey && uKey, 'each exporter row must include template/instance/family identity');
    assert.match(byCollector[fKey].children[2].textContent, /build failed: source address not assigned/);
    assert.equal(byCollector[fKey].children[3].textContent, 'unavailable');
    assert.equal(byCollector[fKey].children[4].textContent, 'unavailable');
    assert.equal(byCollector[hKey].children[2].textContent, 'healthy');
    assert.equal(byCollector[hKey].children[3].textContent, '42');
    assert.equal(byCollector[hKey].children[4].textContent, '0');
    assert.match(byCollector[uKey].children[2].textContent, /^failing: udp write refused/);
    assert.equal(byCollector[uKey].children[3].textContent, '0');
    assert.equal(byCollector[uKey].children[4].textContent, '0');
  }
}

// #20716: A stalled /health response body aborts on deadline so sibling rates render and next fast tick completes
{
  const byId = new Map(htmlIds.map((id) => [id, new FakeEl('div', id)]));
  byId.get('degraded').hidden = true;
  byId.get('if-detail').hidden = true;
  const doc = {
    hidden: true,
    getElementById: (id) => byId.get(id),
    createElement: (tag) => new FakeEl(tag),
    createElementNS: (_ns, tag) => new FakeEl(tag),
    addEventListener: () => {},
  };
  let healthMode = 'stall-body';
  let fastTicks = 0;
  const fastTimeout = (fn, ms) => setTimeout(fn, ms >= 4000 ? 15 : ms);
  const ctx = vm.createContext({
    document: doc,
    fetch: async (url, opts) => {
      if (url === '/health') {
        assert.ok(opts && opts.signal, 'fetchHealth must pass AbortController signal');
        if (healthMode === 'stall-body') {
          return { ok: true, status: 200, json: () => new Promise(() => {}) }; // body never settles
        }
        return {
          ok: false, status: 503,
          json: async () => ({ success: false, data: { status: 'degraded' }, error: 'compile failed' }),
        };
      }
      if (url === '/api/v1/status') { fastTicks += 1; return okJSON({ uptime: '2h', dataplane_loaded: true, config_loaded: true, zone_count: 1, session_count: 1 }); }
      if (url === '/api/v1/interfaces') return okJSON([{ name: 'ge-0/0/0', ifindex: 2, zone: 'trust' }]);
      if (url.startsWith('/api/v1/rates')) return okJSON({ sampled: true, as_of: 1000, step_sec: 1, total: [{ t: 1000, rx_bps: 16000, tx_bps: 0, rx_pps: 20, tx_pps: 0, drop_pps: 0 }], interfaces: { 'ge-0/0/0': [{ t: 1000, rx_bps: 16000, tx_bps: 0, rx_pps: 20, tx_pps: 0, drop_pps: 0 }] } });
      if (url === '/api/v1/security/vrrp') return okJSON({ instances: [] });
      throw new Error('unexpected url: ' + url);
    },
    setInterval: () => 0, setTimeout: fastTimeout, clearTimeout, AbortController, encodeURIComponent,
    Number, String, Boolean, Array, Object, Math, Map, Set, Promise, Error, Date, console,
  });
  vm.runInContext(appJS, ctx, { filename: 'app.js' });

  await ctx.runPollFast();
  assert.equal(fastTicks, 1);
  assert.match(byId.get('degraded').textContent, /Health status: unavailable \(timeout\)/);
  assert.match(byId.get('if-table').querySelector('tbody').children[0].children[2].textContent, /16\.0 kbps/, 'completed sibling rates must render despite stalled /health');

  // Subsequent fast tick recovers and renders structured timely 503 diagnostic.
  healthMode = 'timely-503';
  await ctx.runPollFast();
  assert.equal(fastTicks, 2);
  assert.match(byId.get('degraded').textContent, /Health status: degraded — compile failed/);
}

// #20851: Sparkline and detail chart scale by timestamps and split polylines across missing intervals
{
  const { ctx } = loadApp(async () => okJSON({}));
  for (const cfg of [
    { name: '1s/10m', stepSec: 1, windowSec: 600, even: [1000, 1001, 1002, 1003], gapped: [1000, 1001, 1300, 1301] },
    { name: '60s/24h', stepSec: 60, windowSec: 86400, even: [100000, 100060, 100120, 100180], gapped: [100000, 100060, 140000, 140060] },
  ]) {
    const mk = (ts) => ts.map((t) => ({ t, rx_bps: 1000, tx_bps: 500 }));
    const evenSS = mk(cfg.even);
    const gapSS = mk(cfg.gapped);
    const evenOpts = { stepSec: cfg.stepSec, windowSec: cfg.windowSec, asOf: cfg.even[cfg.even.length - 1] };
    const gapOpts = { stepSec: cfg.stepSec, windowSec: cfg.windowSec, asOf: cfg.gapped[cfg.gapped.length - 1] };

    const spEven = ctx.spark(evenSS, evenOpts);
    const spGap = ctx.spark(gapSS, gapOpts);
    const spEvenRx = spEven.children.filter((c) => c.tagName === 'POLYLINE' && c.attrs.class === 'rx');
    const spGapRx = spGap.children.filter((c) => c.tagName === 'POLYLINE' && c.attrs.class === 'rx');
    assert.equal(spEvenRx.length, 1, cfg.name + ' spark even series should emit 1 rx polyline');
    assert.equal(spGapRx.length, 2, cfg.name + ' spark gapped series must split into 2 rx polylines');
    assert.notEqual(spEvenRx[0].attrs.points, spGapRx.map((p) => p.attrs.points).join(' '), cfg.name + ' spark x-positions must differ for gapped vs even');

    const chEven = new FakeEl('svg');
    const chGap = new FakeEl('svg');
    ctx.chart(chEven, evenSS, evenOpts);
    ctx.chart(chGap, gapSS, gapOpts);
    const chEvenRx = chEven.children.filter((c) => c.tagName === 'POLYLINE' && c.attrs.class === 'rx');
    const chGapRx = chGap.children.filter((c) => c.tagName === 'POLYLINE' && c.attrs.class === 'rx');
    assert.equal(chEvenRx.length, 1, cfg.name + ' chart even series should emit 1 rx polyline');
    assert.equal(chGapRx.length, 2, cfg.name + ' chart gapped series must split into 2 rx polylines');
  }
}

console.log('ALL WebUI DOM behavioral tests PASSED (#19765-#19770, #19772, #19773, #19775, #19776, #20135, #20194, #20360, #20620, #20627, #20632, #20704, #20716, #20851)');
