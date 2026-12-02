const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const app = require('../server.js');

let server;
let baseUrl;

test.before((t, done) => {
  server = http.createServer(app);
  server.listen(0, '127.0.0.1', () => {
    const port = server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;
    done();
  });
});

test.after((t, done) => {
  server.close(done);
});

test('GET /api/health returns operational telemetry', async () => {
  const res = await fetch(`${baseUrl}/api/health`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.status, 'ok');
  assert.equal(data.service, 'cyber-mesh-lab-api');
  assert.ok(typeof data.activeFirewallRules === 'number');
});

test('GET /api/topologies returns topology presets', async () => {
  const res = await fetch(`${baseUrl}/api/topologies`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.ok(data.topologies.length >= 2);
  assert.ok(data.topologies.some(t => t.id === 'enterprise_dmz'));
});

test('GET /api/topologies/:id returns full network graph', async () => {
  const res = await fetch(`${baseUrl}/api/topologies/enterprise_dmz`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.id, 'enterprise_dmz');
  assert.ok(Array.isArray(data.nodes) && data.nodes.length > 0);
  assert.ok(Array.isArray(data.links) && data.links.length > 0);
});

test('GET & POST /api/firewall/rules manages ACL policies', async () => {
  const listRes = await fetch(`${baseUrl}/api/firewall/rules`);
  assert.equal(listRes.status, 200);
  const initial = await listRes.json();

  const addRes = await fetch(`${baseUrl}/api/firewall/rules`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: 'Block Telnet Probe',
      action: 'DROP',
      protocol: 'TCP',
      sourceIp: 'ANY',
      port: '23'
    })
  });
  assert.equal(addRes.status, 201);
  const added = await addRes.json();
  assert.equal(added.rule.action, 'DROP');
  assert.equal(added.rule.port, '23');

  // Verify deletion
  const delRes = await fetch(`${baseUrl}/api/firewall/rules/${added.rule.id}`, {
    method: 'DELETE'
  });
  assert.equal(delRes.status, 200);
});

test('POST /api/simulate/traffic computes latency & throughput metrics', async () => {
  const res = await fetch(`${baseUrl}/api/simulate/traffic`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      packetCount: 200,
      packetSizeKb: 2.0,
      hops: 5,
      attackActive: false,
      firewallEnabled: true
    })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.packetCount, 200);
  assert.ok(data.deliveredPackets > 0);
  assert.ok(data.throughputMbps > 0);
  assert.ok(data.estimatedRttMs > 0);
  assert.equal(data.status, 'NOMINAL');
});

test('GET /api/threats lists cybersecurity attack scenarios', async () => {
  const res = await fetch(`${baseUrl}/api/threats`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.ok(data.threats.length >= 3);
  assert.ok(data.threats.some(t => t.id === 'syn_flood'));
});
