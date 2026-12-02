# CYBER MESH LAB 🛡️⚡

> Interactive Network Protocol Topology, Animated Packet Flow Simulator & Cyber Defense NOC with Express REST API.

![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Node: >=20](https://img.shields.io/badge/node-%3E%3D20-blue.svg)
![Build: Passing](https://img.shields.io/badge/build-passing-brightgreen.svg)

---

## 🚀 Overview

**CYBER MESH LAB** is an operations center sandbox simulating real-time computer network topologies, hop-by-hop packet routing (via BFS/Dijkstra), TCP/IP handshakes, and cyber defense mechanisms. Users can inject HTTP/DNS packets, simulate cyber attacks (SYN Flood, DNS Poisoning, SQL Probe), enforce stateful firewall ACL rules, and inspect live packet sniffer logs.

### 🌟 Key Features

- **Dynamic Network Topologies:**
  - *Enterprise DMZ & Zero-Trust Core:* Dual-firewall perimeter separating public Nginx reverse proxies from sensitive PostgreSQL databases.
  - *Cloud Microservices Mesh:* Ingress Envoy router dispatching to Auth, Order, Redis, and CockroachDB nodes.
- **Real-Time Packet Dynamics:**
  - Animated glowing packets traveling along fiber links with particle dissipation.
  - Real-time Wireshark-style packet sniffer streaming packet protocol headers and arrival events.
- **Cyber Defense & Stateful Firewall (ACL):**
  - Next-Gen Firewall (NGFW) drops malicious packets with crimson spark explosions.
  - Configurable ACL rule table supporting `ACCEPT`, `DROP`, and `RATE_LIMIT` actions.
- **Attack Vector Sandbox:**
  - `TCP SYN Flood DDoS`
  - `DNS Cache Poisoning`
  - `Direct SQL Port Probe`
- **Network Telemetry & Benchmark Engine:**
  - Latency RTT, jitter, bandwidth throughput (Gbps/Mbps), and packet loss calculations.
- **Node Inspector:**
  - Click any node (Router, Firewall, Server, DB, Attacker) to inspect IP, live packets processed, and blocked threats.

---

## 🛠️ Technology Stack

- **Frontend:** HTML5 Canvas, Vanilla Modern JavaScript (ES6+), CSS3 Cyber NOC Theme, Fira Code & Orbitron typography.
- **Backend:** Node.js, Express REST API, CORS.
- **Testing:** Native Node.js test runner (`node:test`, `node:assert`).
- **Containerization & CI:** Dockerfile, GitHub Actions CI.

---

## ⚡ Quick Start

### 1. Local Run

```bash
git clone https://github.com/RaximjonRaximov/cyber-mesh-lab.git
cd cyber-mesh-lab

# Install dependencies
npm install

# Run automated tests
npm test

# Start the server
npm start
```

Open your browser and navigate to:
```
http://localhost:3000
```

### 2. Docker Run

```bash
docker build -t cyber-mesh-lab .
docker run -p 3000:3000 cyber-mesh-lab
```

---

## 📡 REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Network simulator health and telemetry metrics |
| `GET` | `/api/topologies` | List all network topology presets |
| `GET` | `/api/topologies/:id` | Full node & link graph for a specific topology |
| `GET` | `/api/firewall/rules` | Retrieve active ACL firewall rules |
| `POST` | `/api/firewall/rules` | Add a new stateful firewall rule |
| `DELETE` | `/api/firewall/rules/:id` | Remove a firewall rule |
| `POST` | `/api/simulate/traffic` | Simulate batch network load, latency RTT & throughput |
| `GET` | `/api/threats` | Cybersecurity threat scenarios catalogue |

---

## 🧪 Automated Tests

The test suite runs against the Express server endpoints:

```bash
npm test
```

---

## 📄 License

MIT © [Raximjon Raximov](https://github.com/RaximjonRaximov)
