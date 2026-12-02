// CYBER MESH LAB // Canvas Network Topology & Packet Flow Simulator
(function() {
  'use strict';

  const canvas = document.getElementById('mesh-canvas');
  const ctx = canvas.getContext('2d');

  let currentTopology = null;
  let nodes = [];
  let links = [];
  let packets = [];
  let particles = [];
  let selectedNode = null;
  let firewallActive = true;
  let activeAttackType = 'syn_flood';
  let isAttackLooping = false;
  let attackInterval = null;

  let totalProcessed = 0;
  let totalBlocked = 0;

  // Active firewall rules cached
  let activeRules = [];

  // --- INITIALIZATION ---
  async function loadTopology(topoId) {
    try {
      const res = await fetch(`/api/topologies/${topoId}`);
      currentTopology = await res.json();
      nodes = currentTopology.nodes.map(n => ({
        ...n,
        packetsProcessed: 0,
        threatsBlocked: 0
      }));
      links = currentTopology.links;
      packets = [];
      particles = [];
      selectedNode = nodes.find(n => n.type === 'firewall') || nodes[0];
      updateInspector();
      resizeCanvas();
    } catch (_) {}
  }

  async function loadFirewallRules() {
    try {
      const res = await fetch('/api/firewall/rules');
      const data = await res.json();
      activeRules = data.rules;
      renderRulesMiniList();
      renderRulesTable();
    } catch (_) {}
  }

  function resizeCanvas() {
    canvas.width = canvas.parentElement.clientWidth;
    canvas.height = canvas.parentElement.clientHeight;

    // Scale nodes to canvas dimensions
    if (nodes.length > 0) {
      const maxX = 1000;
      const maxY = 450;
      const scaleX = Math.max(0.6, (canvas.width - 140) / maxX);
      const scaleY = Math.max(0.6, (canvas.height - 100) / maxY);

      nodes.forEach(n => {
        n.renderX = 60 + n.x * scaleX;
        n.renderY = 50 + n.y * scaleY;
      });
    }
  }
  window.addEventListener('resize', resizeCanvas);

  // --- PACKET INJECTION ---
  function sendNormalTraffic() {
    const client = nodes.find(n => n.type === 'client');
    const web = nodes.find(n => n.id === 'web_lb' || n.type === 'server');
    if (!client || !web) return;

    // Route: client -> router -> firewall -> web
    createPacket({
      sourceNodeId: client.id,
      targetNodeId: web.id,
      protocol: 'HTTP',
      sourceIp: client.ip,
      destIp: web.ip,
      port: 443,
      isMalicious: false,
      color: '#00f3ff'
    });

    logSniffer('http', `[TCP/HTTP] GET /api/v1/dashboard from ${client.ip} -> ${web.ip}:443`);
  }

  function launchAttackBurst() {
    const attacker = nodes.find(n => n.type === 'attacker') || nodes[0];
    const target = nodes.find(n => n.type === 'database') || nodes[nodes.length - 1];
    if (!attacker || !target) return;

    for (let i = 0; i < 8; i++) {
      setTimeout(() => {
        createPacket({
          sourceNodeId: attacker.id,
          targetNodeId: target.id,
          protocol: activeAttackType === 'dns_spoofing' ? 'UDP' : 'TCP',
          sourceIp: attacker.ip,
          destIp: target.ip,
          port: activeAttackType === 'sql_probe' ? 5432 : 80,
          isMalicious: true,
          color: '#ff0055'
        });
        logSniffer('threat', `[ALERT ${activeAttackType.toUpperCase()}] Spoofed SYN probe from ${attacker.ip} -> ${target.ip}:${activeAttackType === 'sql_probe' ? 5432 : 80}`);
      }, i * 140);
    }
  }

  function createPacket(opts) {
    const path = findPath(opts.sourceNodeId, opts.targetNodeId);
    if (!path || path.length < 2) return;

    packets.push({
      id: `pkt_${Date.now()}_${Math.random().toString(36).substr(2, 4)}`,
      path,
      hopIndex: 0,
      progress: 0,
      speed: 0.018 + Math.random() * 0.006,
      protocol: opts.protocol,
      sourceIp: opts.sourceIp,
      destIp: opts.destIp,
      port: opts.port,
      isMalicious: opts.isMalicious,
      color: opts.color
    });

    totalProcessed++;
  }

  // Dijkstra / BFS Shortest Path between Nodes
  function findPath(startId, endId) {
    const queue = [[startId]];
    const visited = new Set([startId]);

    while (queue.length > 0) {
      const currentPath = queue.shift();
      const currNodeId = currentPath[currentPath.length - 1];

      if (currNodeId === endId) return currentPath;

      const neighbors = [];
      links.forEach(l => {
        if (l.from === currNodeId && !visited.has(l.to)) neighbors.push(l.to);
        if (l.to === currNodeId && !visited.has(l.from)) neighbors.push(l.from);
      });

      for (const n of neighbors) {
        visited.add(n);
        queue.push([...currentPath, n]);
      }
    }
    return null;
  }

  // --- PACKET SIMULATION STEP ---
  function updatePackets() {
    for (let i = packets.length - 1; i >= 0; i--) {
      const p = packets[i];
      p.progress += p.speed;

      const fromNodeId = p.path[p.hopIndex];
      const toNodeId = p.path[p.hopIndex + 1];
      const fromNode = nodes.find(n => n.id === fromNodeId);
      const toNode = nodes.find(n => n.id === toNodeId);

      if (!fromNode || !toNode) {
        packets.splice(i, 1);
        continue;
      }

      // Check if hop reached
      if (p.progress >= 1.0) {
        p.progress = 0;
        p.hopIndex++;
        toNode.packetsProcessed++;

        // Firewall inspection on arrival at firewall node
        if (toNode.type === 'firewall' && firewallActive) {
          const ruleMatch = activeRules.find(r => {
            if (!r.enabled) return false;
            const ipMatch = r.sourceIp === 'ANY' || r.sourceIp === p.sourceIp;
            const portMatch = r.port === 'ANY' || r.port === String(p.port);
            return ipMatch && portMatch && (r.action === 'DROP' || r.action === 'RATE_LIMIT');
          });

          if (p.isMalicious || (ruleMatch && ruleMatch.action === 'DROP')) {
            // Block packet with sparks!
            toNode.threatsBlocked++;
            totalBlocked++;
            createSparks(toNode.renderX, toNode.renderY, '#ff0055');
            logSniffer('threat', `[FIREWALL BLOCK] Dropped packet from ${p.sourceIp} on ${toNode.label}`);
            packets.splice(i, 1);
            updateInspector();
            continue;
          }
        }

        // Final destination reached
        if (p.hopIndex >= p.path.length - 1) {
          createSparks(toNode.renderX, toNode.renderY, p.color);

          // If legitimate request delivered, send reply ACK
          if (!p.isMalicious && !p.isReply) {
            setTimeout(() => {
              createPacket({
                sourceNodeId: toNode.id,
                targetNodeId: p.path[0],
                protocol: 'TCP',
                sourceIp: toNode.ip,
                destIp: p.sourceIp,
                port: p.port,
                isMalicious: false,
                color: '#00ff88',
                isReply: true
              });
              logSniffer('tcp', `[TCP ACK] 200 OK Handshake returned from ${toNode.label} to ${p.sourceIp}`);
            }, 100);
          }

          packets.splice(i, 1);
          continue;
        }
      }
    }

    // Update Particles
    for (let i = particles.length - 1; i >= 0; i--) {
      const pt = particles[i];
      pt.x += pt.vx;
      pt.y += pt.vy;
      pt.alpha -= 0.03;
      if (pt.alpha <= 0) particles.splice(i, 1);
    }

    // Update HUD counters
    document.getElementById('hud-in-flight').textContent = packets.length;
    document.getElementById('stat-intercepts').textContent = totalBlocked;
    const lossPct = totalProcessed > 0 ? ((totalBlocked / totalProcessed) * 100).toFixed(1) : '0.0';
    document.getElementById('stat-loss').textContent = `${lossPct}%`;
  }

  function createSparks(x, y, color) {
    for (let i = 0; i < 12; i++) {
      const angle = Math.random() * Math.PI * 2;
      const speed = Math.random() * 3 + 1;
      particles.push({
        x, y,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        color,
        alpha: 1.0,
        radius: Math.random() * 3 + 1
      });
    }
  }

  // --- RENDERING ---
  function render() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // 1. Draw Network Links
    links.forEach(l => {
      const n1 = nodes.find(n => n.id === l.from);
      const n2 = nodes.find(n => n.id === l.to);
      if (!n1 || !n2) return;

      ctx.strokeStyle = 'rgba(0, 243, 255, 0.2)';
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(n1.renderX, n1.renderY);
      ctx.lineTo(n2.renderX, n2.renderY);
      ctx.stroke();

      // Bandwidth micro-label
      const midX = (n1.renderX + n2.renderX) / 2;
      const midY = (n1.renderY + n2.renderY) / 2;
      ctx.fillStyle = '#637792';
      ctx.font = '8px Fira Code';
      ctx.fillText(`${l.bandwidthMbps >= 1000 ? l.bandwidthMbps / 1000 + 'G' : l.bandwidthMbps + 'M'}`, midX, midY - 4);
    });

    // 2. Draw Traveling Packets
    packets.forEach(p => {
      const fromNode = nodes.find(n => n.id === p.path[p.hopIndex]);
      const toNode = nodes.find(n => n.id === p.path[p.hopIndex + 1]);
      if (!fromNode || !toNode) return;

      const px = fromNode.renderX + (toNode.renderX - fromNode.renderX) * p.progress;
      const py = fromNode.renderY + (toNode.renderY - fromNode.renderY) * p.progress;

      ctx.fillStyle = p.color;
      ctx.shadowColor = p.color;
      ctx.shadowBlur = 10;
      ctx.beginPath();
      ctx.arc(px, py, 4.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.shadowBlur = 0;
    });

    // 3. Draw Particle Sparks
    particles.forEach(pt => {
      ctx.fillStyle = pt.color;
      ctx.globalAlpha = Math.max(0, pt.alpha);
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, pt.radius, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 1.0;
    });

    // 4. Draw Network Nodes
    nodes.forEach(n => {
      const isSel = selectedNode && selectedNode.id === n.id;

      // Glow Aura
      let nodeColor = '#00f3ff';
      if (n.type === 'attacker') nodeColor = '#ff0055';
      else if (n.type === 'firewall') nodeColor = firewallActive ? '#00ff88' : '#64748b';
      else if (n.type === 'database') nodeColor = '#bd00ff';
      else if (n.type === 'server') nodeColor = '#ffb700';

      ctx.fillStyle = 'rgba(7, 12, 22, 0.95)';
      ctx.strokeStyle = isSel ? '#ffffff' : nodeColor;
      ctx.lineWidth = isSel ? 3 : 1.5;
      ctx.shadowColor = nodeColor;
      ctx.shadowBlur = isSel ? 16 : 8;

      ctx.beginPath();
      ctx.arc(n.renderX, n.renderY, 18, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.shadowBlur = 0;

      // Node Icon / Symbol
      ctx.fillStyle = '#fff';
      ctx.font = '10px Fira Code';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      let icon = '●';
      if (n.type === 'client') icon = '💻';
      else if (n.type === 'attacker') icon = '💀';
      else if (n.type === 'router') icon = '🌐';
      else if (n.type === 'firewall') icon = '🛡️';
      else if (n.type === 'server') icon = '🖥️';
      else if (n.type === 'database') icon = '🗄️';
      ctx.fillText(icon, n.renderX, n.renderY);

      // Node Label & IP
      ctx.fillStyle = '#c9d5e4';
      ctx.font = '10px Fira Code';
      ctx.fillText(n.label, n.renderX, n.renderY + 28);
      ctx.fillStyle = '#637792';
      ctx.font = '8px Fira Code';
      ctx.fillText(n.ip, n.renderX, n.renderY + 38);
    });
  }

  // --- LOGGING & UI ---
  function logSniffer(type, text) {
    const terminal = document.getElementById('packet-sniffer-log');
    const line = document.createElement('div');
    line.className = `sniff-line ${type}`;
    line.textContent = `[${new Date().toTimeString().split(' ')[0]}] ${text}`;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;

    while (terminal.children.length > 40) {
      terminal.removeChild(terminal.firstChild);
    }
  }

  function updateInspector() {
    if (!selectedNode) return;
    document.getElementById('insp-type').textContent = selectedNode.type.toUpperCase();
    document.getElementById('insp-label').textContent = selectedNode.label;
    document.getElementById('insp-ip').textContent = selectedNode.ip;
    document.getElementById('insp-pkts').textContent = selectedNode.packetsProcessed;
    document.getElementById('insp-blocked').textContent = selectedNode.threatsBlocked;
  }

  function renderRulesMiniList() {
    const container = document.getElementById('active-rules-list');
    container.innerHTML = '';
    activeRules.slice(0, 4).forEach(r => {
      const chip = document.createElement('div');
      chip.className = 'rule-chip';
      chip.innerHTML = `
        <span>${r.name}</span>
        <span class="action-badge ${r.action}">${r.action}</span>
      `;
      container.appendChild(chip);
    });
  }

  function renderRulesTable() {
    const tbody = document.getElementById('rules-tbody');
    tbody.innerHTML = '';
    activeRules.forEach(r => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${r.id}</td>
        <td><span class="action-badge ${r.action}">${r.action}</span></td>
        <td>${r.protocol}</td>
        <td>${r.sourceIp}</td>
        <td>${r.port}</td>
        <td style="color:${r.enabled ? 'var(--neon-green)' : '#64748b'}">${r.enabled ? 'ACTIVE' : 'DISABLED'}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  // --- MOUSE CLICK NODE SELECTION ---
  canvas.addEventListener('click', e => {
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;

    const clicked = nodes.find(n => Math.hypot(n.renderX - mx, n.renderY - my) <= 22);
    if (clicked) {
      selectedNode = clicked;
      updateInspector();
    }
  });

  // --- BUTTON EVENT BINDINGS ---
  document.getElementById('btn-send-traffic').addEventListener('click', sendNormalTraffic);

  const btnAttack = document.getElementById('btn-toggle-attack');
  btnAttack.addEventListener('click', () => {
    isAttackLooping = !isAttackLooping;
    if (isAttackLooping) {
      btnAttack.textContent = '⏹️ STOP ATTACK';
      btnAttack.style.background = 'var(--neon-red)';
      btnAttack.style.color = '#fff';
      launchAttackBurst();
      attackInterval = setInterval(launchAttackBurst, 1500);
    } else {
      btnAttack.textContent = `🚨 ATTACK: ${activeAttackType.toUpperCase().replace('_', ' ')}`;
      btnAttack.style.background = '';
      btnAttack.style.color = '';
      clearInterval(attackInterval);
    }
  });

  const btnFw = document.getElementById('btn-toggle-firewall');
  btnFw.addEventListener('click', () => {
    firewallActive = !firewallActive;
    btnFw.classList.toggle('active', firewallActive);
    btnFw.textContent = firewallActive ? '🛡️ FIREWALL: ACTIVE' : '⚠️ FIREWALL: BYPASSED';
    logSniffer(firewallActive ? 'tcp' : 'threat', `[SYSTEM] Perimeter Firewall status changed to: ${firewallActive ? 'ENFORCED' : 'BYPASSED'}`);
  });

  document.querySelectorAll('.attack-option-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.attack-option-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeAttackType = btn.dataset.attack;
      if (!isAttackLooping) {
        btnAttack.textContent = `🚨 ATTACK: ${activeAttackType.toUpperCase().replace('_', ' ')}`;
      }
    });
  });

  document.getElementById('select-topo').addEventListener('change', e => {
    loadTopology(e.target.value);
  });

  // Firewall Rules Modal
  const modalRules = document.getElementById('modal-rules');
  document.getElementById('btn-rules-modal').addEventListener('click', () => modalRules.classList.add('active'));
  document.getElementById('btn-close-rules').addEventListener('click', () => modalRules.classList.remove('active'));

  document.getElementById('btn-add-rule').addEventListener('click', async () => {
    const name = document.getElementById('new-rule-name').value.trim();
    const action = document.getElementById('new-rule-action').value;
    const ip = document.getElementById('new-rule-ip').value.trim() || 'ANY';
    const port = document.getElementById('new-rule-port').value.trim() || 'ANY';

    if (!name) return;

    try {
      const res = await fetch('/api/firewall/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, action, sourceIp: ip, port })
      });
      if (res.ok) {
        document.getElementById('new-rule-name').value = '';
        await loadFirewallRules();
      }
    } catch (_) {}
  });

  // Benchmark Modal
  const modalBench = document.getElementById('modal-benchmark');
  document.getElementById('btn-benchmark-modal').addEventListener('click', () => modalBench.classList.add('active'));
  document.getElementById('btn-close-bench').addEventListener('click', () => modalBench.classList.remove('active'));

  document.getElementById('btn-run-bench').addEventListener('click', async () => {
    const count = parseInt(document.getElementById('bench-packets').value, 10) || 500;
    const size = parseFloat(document.getElementById('bench-size').value) || 1.5;

    try {
      const res = await fetch('/api/simulate/traffic', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packetCount: count,
          packetSizeKb: size,
          hops: 4,
          attackActive: isAttackLooping,
          firewallEnabled: firewallActive
        })
      });
      const data = await res.json();
      document.getElementById('res-delivered').textContent = `${data.deliveredPackets} pkts`;
      document.getElementById('res-dropped').textContent = `${data.droppedPackets} pkts (${data.dropRatePct}%)`;
      document.getElementById('res-throughput').textContent = `${data.throughputMbps} Mbps`;
      document.getElementById('res-rtt').textContent = `${data.estimatedRttMs} ms`;
    } catch (_) {}
  });

  // --- MAIN LOOP ---
  function loop() {
    updatePackets();
    render();
    requestAnimationFrame(loop);
  }

  loadTopology('enterprise_dmz');
  loadFirewallRules();
  requestAnimationFrame(loop);

})();
