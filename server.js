const express = require('express');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Topology Presets
const TOPOLOGIES = {
  enterprise_dmz: {
    id: 'enterprise_dmz',
    name: 'Enterprise DMZ & Zero-Trust Core',
    description: 'Secured dual-firewall perimeter separating public-facing web tier from sensitive database core.',
    nodes: [
      { id: 'client_ext', label: 'External User', type: 'client', ip: '198.51.100.42', x: 100, y: 150 },
      { id: 'attacker', label: 'Threat Actor', type: 'attacker', ip: '203.0.113.66', x: 100, y: 350 },
      { id: 'router_edge', label: 'Edge Router', type: 'router', ip: '198.51.100.1', x: 260, y: 250 },
      { id: 'fw_perimeter', label: 'NGFW Perimeter', type: 'firewall', ip: '10.0.0.1', x: 420, y: 250 },
      { id: 'web_lb', label: 'Nginx Reverse Proxy', type: 'server', ip: '10.0.1.10', x: 580, y: 180 },
      { id: 'dns_server', label: 'Authoritative DNS', type: 'server', ip: '10.0.1.53', x: 580, y: 320 },
      { id: 'fw_internal', label: 'Internal Guard', type: 'firewall', ip: '10.0.2.1', x: 740, y: 250 },
      { id: 'db_cluster', label: 'PostgreSQL Primary', type: 'database', ip: '10.0.3.100', x: 900, y: 250 }
    ],
    links: [
      { from: 'client_ext', to: 'router_edge', latencyMs: 25, bandwidthMbps: 100 },
      { from: 'attacker', to: 'router_edge', latencyMs: 15, bandwidthMbps: 1000 },
      { from: 'router_edge', to: 'fw_perimeter', latencyMs: 2, bandwidthMbps: 10000 },
      { from: 'fw_perimeter', to: 'web_lb', latencyMs: 1, bandwidthMbps: 10000 },
      { from: 'fw_perimeter', to: 'dns_server', latencyMs: 1, bandwidthMbps: 1000 },
      { from: 'web_lb', to: 'fw_internal', latencyMs: 1, bandwidthMbps: 10000 },
      { from: 'fw_internal', to: 'db_cluster', latencyMs: 1, bandwidthMbps: 10000 }
    ]
  },
  microservices_mesh: {
    id: 'microservices_mesh',
    name: 'Cloud Microservices Mesh',
    description: 'Containerized Kubernetes service mesh with Envoy ingress gateway and distributed cache.',
    nodes: [
      { id: 'mobile_app', label: 'Mobile Client', type: 'client', ip: '172.56.21.9', x: 100, y: 250 },
      { id: 'ingress_gw', label: 'Ingress Envoy', type: 'router', ip: '10.244.0.1', x: 280, y: 250 },
      { id: 'auth_svc', label: 'Auth Service', type: 'server', ip: '10.244.1.12', x: 480, y: 150 },
      { id: 'order_svc', label: 'Order Engine', type: 'server', ip: '10.244.1.25', x: 480, y: 350 },
      { id: 'redis_cache', label: 'Redis Cluster', type: 'database', ip: '10.244.2.5', x: 680, y: 150 },
      { id: 'payment_gw', label: 'Payment API', type: 'server', ip: '10.244.2.99', x: 680, y: 350 },
      { id: 'main_db', label: 'Sharded CockroachDB', type: 'database', ip: '10.244.3.50', x: 880, y: 250 }
    ],
    links: [
      { from: 'mobile_app', to: 'ingress_gw', latencyMs: 40, bandwidthMbps: 50 },
      { from: 'ingress_gw', to: 'auth_svc', latencyMs: 1, bandwidthMbps: 10000 },
      { from: 'ingress_gw', to: 'order_svc', latencyMs: 1, bandwidthMbps: 10000 },
      { from: 'auth_svc', to: 'redis_cache', latencyMs: 0.5, bandwidthMbps: 10000 },
      { from: 'order_svc', to: 'payment_gw', latencyMs: 2, bandwidthMbps: 10000 },
      { from: 'order_svc', to: 'main_db', latencyMs: 1, bandwidthMbps: 10000 },
      { from: 'payment_gw', to: 'main_db', latencyMs: 1, bandwidthMbps: 10000 }
    ]
  }
};

// Stateful Firewall Rules Store
let firewallRules = [
  { id: 'rule_1', name: 'Drop Attacker IP', action: 'DROP', protocol: 'ANY', sourceIp: '203.0.113.66', port: 'ANY', enabled: true },
  { id: 'rule_2', name: 'Allow HTTPS to Web LB', action: 'ACCEPT', protocol: 'TCP', sourceIp: 'ANY', port: '443', enabled: true },
  { id: 'rule_3', name: 'Rate Limit DNS Queries', action: 'RATE_LIMIT', protocol: 'UDP', sourceIp: 'ANY', port: '53', enabled: true },
  { id: 'rule_4', name: 'Block Raw DB External Access', action: 'DROP', protocol: 'TCP', sourceIp: '198.51.100.0/24', port: '5432', enabled: true }
];

// Threat Scenarios
const THREATS = [
  {
    id: 'syn_flood',
    name: 'TCP SYN Flood DDoS',
    protocol: 'TCP',
    description: 'Rapid bursts of spoofed SYN packets with no ACK, exhausting connection backlog tables.',
    mitigation: 'Enable SYN cookies and NGFW rate-limiting rule.'
  },
  {
    id: 'dns_spoofing',
    name: 'DNS Cache Poisoning',
    protocol: 'UDP',
    description: 'Forged DNS response records directing web traffic to malicious command-and-control servers.',
    mitigation: 'Implement DNSSEC validation and enforce firewall UDP/53 rate limits.'
  },
  {
    id: 'sql_probe',
    name: 'Direct SQL Port Scan',
    protocol: 'TCP',
    description: 'Threat actor attempting direct TCP handshake on PostgreSQL port 5432 to bypass application layer.',
    mitigation: 'Internal micro-segmentation firewall dropping external connections.'
  }
];

// Health Telemetry
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'cyber-mesh-lab-api',
    uptime: Math.floor(process.uptime()),
    engine: 'packet-graph-simulator',
    activeFirewallRules: firewallRules.filter(r => r.enabled).length,
    timestamp: new Date().toISOString()
  });
});

// Topologies
app.get('/api/topologies', (req, res) => {
  const list = Object.values(TOPOLOGIES).map(t => ({
    id: t.id,
    name: t.name,
    description: t.description,
    nodeCount: t.nodes.length,
    linkCount: t.links.length
  }));
  res.json({ count: list.length, topologies: list });
});

app.get('/api/topologies/:id', (req, res) => {
  const topo = TOPOLOGIES[req.params.id];
  if (!topo) return res.status(404).json({ error: 'Topology not found.' });
  res.json(topo);
});

// Firewall Rules
app.get('/api/firewall/rules', (req, res) => {
  res.json({ count: firewallRules.length, rules: firewallRules });
});

app.post('/api/firewall/rules', (req, res) => {
  const { name, action = 'DROP', protocol = 'ANY', sourceIp = 'ANY', port = 'ANY' } = req.body || {};
  if (!name) return res.status(400).json({ error: 'Rule name is required.' });

  const newRule = {
    id: `rule_${Date.now()}`,
    name: name.slice(0, 40),
    action: ['ACCEPT', 'DROP', 'RATE_LIMIT'].includes(action) ? action : 'DROP',
    protocol: protocol.toUpperCase(),
    sourceIp,
    port,
    enabled: true
  };
  firewallRules.push(newRule);
  res.status(201).json({ success: true, rule: newRule });
});

app.delete('/api/firewall/rules/:id', (req, res) => {
  const initLen = firewallRules.length;
  firewallRules = firewallRules.filter(r => r.id !== req.params.id);
  if (firewallRules.length === initLen) {
    return res.status(404).json({ error: 'Rule not found.' });
  }
  res.json({ success: true, message: 'Rule removed.' });
});

// Traffic Simulation Benchmark & Latency Calculator
app.post('/api/simulate/traffic', (req, res) => {
  const {
    packetCount = 100,
    packetSizeKb = 1.5,
    hops = 4,
    baseHopLatencyMs = 5,
    attackActive = false,
    firewallEnabled = true
  } = req.body || {};

  if (packetCount <= 0 || hops <= 0) {
    return res.status(400).json({ error: 'packetCount and hops must be positive numbers.' });
  }

  // Network math calculations
  const totalDataMb = (packetCount * packetSizeKb) / 1024;
  let estimatedRttMs = hops * baseHopLatencyMs * 2;
  let dropRatePct = 0.5; // baseline loss

  if (attackActive) {
    if (firewallEnabled) {
      dropRatePct = 8.5; // firewall dropping attack packets efficiently
      estimatedRttMs += 4; // slight inspection latency overhead
    } else {
      dropRatePct = 48.0; // network buffers overflowing due to attack
      estimatedRttMs += 85; // heavy queue bufferbloat
    }
  }

  const deliveredPackets = Math.round(packetCount * (1 - dropRatePct / 100));
  const throughputMbps = +((totalDataMb * 8) / (Math.max(estimatedRttMs, 1) / 1000)).toFixed(2);

  res.json({
    packetCount,
    deliveredPackets,
    droppedPackets: packetCount - deliveredPackets,
    dropRatePct: +dropRatePct.toFixed(1),
    estimatedRttMs: +estimatedRttMs.toFixed(1),
    throughputMbps,
    jitterMs: +(Math.random() * 2 + 0.5).toFixed(2),
    status: attackActive && !firewallEnabled ? 'CRITICAL_CONGESTION' : 'NOMINAL'
  });
});

// Threats
app.get('/api/threats', (req, res) => {
  res.json({ count: THREATS.length, threats: THREATS });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`[Cyber Mesh Server] Running at http://localhost:${PORT}`);
  });
}

module.exports = app;
