import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const webuiDir = path.resolve(here, '..', 'webui');
const indexHTML = fs.readFileSync(path.join(webuiDir, 'index.html'), 'utf8');
const appJS = fs.readFileSync(path.join(webuiDir, 'app.js'), 'utf8');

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

console.log('ALL WebUI DOM behavioral tests PASSED (#19765-#19770, #19772, #19773, #19775, #19776, #20360)');
