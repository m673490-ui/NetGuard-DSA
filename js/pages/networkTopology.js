import { esc } from '../dom.js';
import { store } from '../state.js';

export function renderNetworkTopologyPage() {
  const { topologyGraph, devices, flows } = store;
  const nodes = topologyGraph.getNodes();

  const selectedNode = nodes.includes(store.ui.topoSelectedNode) ? store.ui.topoSelectedNode : nodes[0] ?? '';
  const sourceIp = nodes.includes(store.ui.topoSource) ? store.ui.topoSource : nodes[0] ?? '';
  const targetIp = nodes.includes(store.ui.topoTarget) ? store.ui.topoTarget : nodes[Math.min(2, nodes.length - 1)] ?? '';
  const traversal = store.ui.topoTraversal === 'DFS' ? 'DFS' : 'BFS';

  const w = 840;
  const h = 500;
  const cx = w / 2;
  const cy = h / 2;

  const devByIp = new Map(devices.map((d) => [d.ipAddress, d]));
  const innerNodes = [];
  const outerNodes = [];
  nodes.forEach((id) => {
    const dev = devByIp.get(id);
    if (dev && (dev.category === 'Gateway' || dev.category === 'Firewall' || dev.category === 'Server')) {
      innerNodes.push(id);
    } else {
      outerNodes.push(id);
    }
  });

  const nodePositions = new Map();
  const innerRx = w * 0.21;
  const innerRy = h * 0.22;
  const outerRx = w * 0.41;
  const outerRy = h * 0.40;

  innerNodes.forEach((id, idx) => {
    const angle = (idx / Math.max(1, innerNodes.length)) * Math.PI * 2 - Math.PI / 2;
    nodePositions.set(id, {
      x: cx + Math.cos(angle) * innerRx,
      y: cy + Math.sin(angle) * innerRy,
      ring: 'inner',
    });
  });

  outerNodes.forEach((id, idx) => {
    const angle = (idx / Math.max(1, outerNodes.length)) * Math.PI * 2 - Math.PI / 2 + 0.15;
    nodePositions.set(id, {
      x: cx + Math.cos(angle) * outerRx,
      y: cy + Math.sin(angle) * outerRy,
      ring: 'outer',
    });
  });

  const dijkstraResult = sourceIp && targetIp ? topologyGraph.dijkstra(sourceIp, targetIp) : null;
  const pathEdgeSet = new Set();
  if (dijkstraResult?.reachable) {
    for (let i = 0; i < dijkstraResult.path.length - 1; i++) {
      const a = dijkstraResult.path[i];
      const b = dijkstraResult.path[i + 1];
      pathEdgeSet.add(`${a}|${b}`);
      pathEdgeSet.add(`${b}|${a}`);
    }
  }

  const sp = store.spikeAlert;
  const traversalOrder = sourceIp
    ? traversal === 'BFS'
      ? topologyGraph.bfs(sourceIp)
      : topologyGraph.dfs(sourceIp)
    : [];

  const edges = [];
  const seen = new Set();
  for (const from of nodes) {
    for (const e of topologyGraph.getNeighbors(from)) {
      const k = [from, e.to].sort().join('|');
      if (seen.has(k)) continue;
      seen.add(k);
      edges.push({ from, to: e.to, packets: e.packets });
    }
  }

  const topNodes = nodes.slice(0, 6);
  const selectedDevice = devices.find((d) => d.ipAddress === selectedNode) ?? null;

  const animateFlows = Boolean(store.topoAnimateFlows);
  const edgeProtoMap = new Map();
  for (const r of store.records.slice(-260)) {
    const k = [r.sourceIp, r.destinationIp].sort().join('|');
    if (!edgeProtoMap.has(k)) edgeProtoMap.set(k, r.protocol);
  }
  const protoColor = (proto) => {
    const p = String(proto || '').toUpperCase();
    if (p === 'HTTPS' || p === 'HTTP') return '#0ea5e9';
    if (p === 'DNS' || p === 'UDP') return '#10b981';
    if (p === 'ICMPV6' || p === 'ICMP') return '#a855f7';
    if (p === 'TCP') return '#06b6d4';
    return '#94a3b8';
  };

  const edgesSvg = edges
    .map((e) => {
      const a = nodePositions.get(e.from);
      const b = nodePositions.get(e.to);
      if (!a || !b) return '';
      const isSpikeEdge = Boolean(sp && ((e.from === sp.sourceIp && e.to === sp.targetIp) || (e.to === sp.sourceIp && e.from === sp.targetIp) || e.from === sp.sourceIp || e.to === sp.sourceIp));
      const isPath = pathEdgeSet.has(`${e.from}|${e.to}`);
      const cls = isSpikeEdge ? 'spike' : isPath ? 'active' : '';
      const sw = isSpikeEdge ? 2.8 : isPath ? 2.6 : Math.min(2.4, 1 + Math.log10(Math.max(1, e.packets)) * 0.8);
      return `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" class="topo-edge ${cls}" style="stroke-width:${sw.toFixed(2)}" />`;
    })
    .join('');

  const particlesSvg = animateFlows
    ? edges
        .slice(0, 48)
        .map((e, i) => {
          const a = nodePositions.get(e.from);
          const b = nodePositions.get(e.to);
          if (!a || !b) return '';
          const isSpikeEdge = Boolean(sp && ((e.from === sp.sourceIp && e.to === sp.targetIp) || (e.to === sp.sourceIp && e.from === sp.targetIp) || e.from === sp.sourceIp || e.to === sp.sourceIp));
          const k = [e.from, e.to].sort().join('|');
          const color = isSpikeEdge ? '#f43f5e' : protoColor(edgeProtoMap.get(k));
          const dur = isSpikeEdge ? '1.1s' : `${(2.4 + (i % 5) * 0.45).toFixed(2)}s`;
          const begin = `${((i % 7) * 0.28).toFixed(2)}s`;
          const pathStr = `M${a.x.toFixed(1)},${a.y.toFixed(1)} L${b.x.toFixed(1)},${b.y.toFixed(1)}`;
          const rDot = isSpikeEdge ? 4 : 2.8;
          return `<circle r="${rDot}" fill="${color}" class="flow-particle" opacity="0.92"><animateMotion dur="${dur}" begin="${begin}" repeatCount="indefinite" path="${pathStr}" /></circle>`;
        })
        .join('')
    : '';

  const nodesSvg = nodes
    .map((id) => {
      const p = nodePositions.get(id);
      if (!p) return '';
      const dev = devByIp.get(id);
      const isSel = selectedNode === id;
      const isSpikeNode = Boolean(sp && (id === sp.sourceIp || id === sp.targetIp));
      const cls =
        dev?.status === 'Offline'
          ? 'offline'
          : isSpikeNode || dev?.status === 'Suspicious'
            ? 'suspicious'
            : dev?.category === 'Gateway'
              ? 'gateway'
              : dev?.category === 'Firewall'
                ? 'firewall'
                : dev?.category === 'IoT'
                  ? 'iot'
                  : dev?.category === 'Server'
                    ? 'server'
                    : 'default';
      const shortName = dev?.hostname && dev.hostname.length <= 13 ? dev.hostname : id.length > 13 ? `..${id.slice(-9)}` : id;
      const r = isSel ? 13 : isSpikeNode ? 12 : p.ring === 'inner' ? 10.5 : 8.5;
      const isTopHalf = p.y < cy;
      const labelY = isTopHalf ? p.y - (r + 5) : p.y + (r + 12);
      return `
        <g class="topo-node-group" data-action="topo-select-node" data-node="${esc(id)}">
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r}" class="topo-node ${cls}">
            <title>${esc(dev?.hostname || id)} (${esc(id)}) · ${esc(dev?.category || 'Unknown')} · ${(dev?.packetsSent || 0) + (dev?.packetsReceived || 0)} pkts</title>
          </circle>
          <text x="${p.x.toFixed(1)}" y="${labelY.toFixed(1)}" text-anchor="middle" class="topo-label">${esc(shortName)}</text>
        </g>`;
    })
    .join('');

  return `
    <div class="stack">
      <div class="grid-12">
        <div class="card col-lg-8">
          <div class="card-head" style="flex-wrap:wrap">
            <div>
              <h3 class="card-title">Interactive Host Communication Topology (${nodes.length} nodes · ${edges.length} links)</h3>
              <span class="font-mono text-11 text-subtle">Inner: Core/Servers · Outer: Endpoints/IoT/Ext</span>
            </div>
            <button type="button" class="btn btn-sm ${animateFlows ? 'btn-outline-sky' : ''}" data-action="topo-toggle-anim">
              ${animateFlows ? 'Animate Flows: On' : 'Animate Flows: Off'}
            </button>
          </div>
          <svg viewBox="0 0 ${w} ${h}" class="topo-svg" role="img" aria-label="Network topology graph">
            <ellipse cx="${cx}" cy="${cy}" rx="${innerRx}" ry="${innerRy}" fill="none" stroke="var(--border)" stroke-dasharray="4 4" opacity="0.55" />
            <ellipse cx="${cx}" cy="${cy}" rx="${outerRx}" ry="${outerRy}" fill="none" stroke="var(--border)" stroke-dasharray="4 4" opacity="0.35" />
            ${edgesSvg}
            ${particlesSvg}
            ${nodesSvg}
          </svg>
          <div class="topo-legend">
            <span class="topo-legend-item"><span class="topo-legend-swatch" style="background:#06b6d4"></span>Gateway / AP</span>
            <span class="topo-legend-item"><span class="topo-legend-swatch" style="background:#f97316"></span>Firewall</span>
            <span class="topo-legend-item"><span class="topo-legend-swatch" style="background:#0284c7"></span>Server</span>
            <span class="topo-legend-item"><span class="topo-legend-swatch" style="background:#10b981"></span>IoT / DNS</span>
            <span class="topo-legend-item"><span class="topo-legend-swatch" style="background:var(--sky-node)"></span>Workstation</span>
            <span class="topo-legend-item"><span class="topo-legend-swatch" style="background:#a855f7"></span>ICMPv6 Flow</span>
            <span class="topo-legend-item"><span class="topo-legend-swatch" style="background:#f43f5e"></span>Spike Flow</span>
          </div>
        </div>

        <div class="col-lg-4 stack-sm">
          <div class="card stack-sm">
            <h3 class="card-title">Graph Path &amp; Traversal (Custom DSA)</h3>
            <div class="field">
              <label class="field-label">Source Node</label>
              <select id="ng-topo-source" class="select font-mono">
                ${nodes.map((n) => `<option value="${esc(n)}" ${sourceIp === n ? 'selected' : ''}>${esc(n)}</option>`).join('')}
              </select>
            </div>
            <div class="field">
              <label class="field-label">Target Node</label>
              <select id="ng-topo-target" class="select font-mono">
                ${nodes.map((n) => `<option value="${esc(n)}" ${targetIp === n ? 'selected' : ''}>${esc(n)}</option>`).join('')}
              </select>
            </div>

            ${
              dijkstraResult
                ? `
              <div class="inset-box font-mono stack-xs">
                <div class="text-subtle">Dijkstra Shortest Path (non-negative weights):</div>
                ${
                  dijkstraResult.reachable
                    ? `<div class="text-sky break-all">${esc(dijkstraResult.path.join(' -> '))}</div>
                       <div class="text-subtle">Cost: ${dijkstraResult.totalCost.toFixed(2)} · Visited: ${dijkstraResult.visitedCount}</div>`
                    : `<div class="text-rose">Target unreachable from source.</div>`
                }
              </div>`
                : ''
            }

            <div class="inline-row-nowrap">
              <button type="button" class="btn flex-1 ${traversal === 'BFS' ? 'btn-outline-sky' : ''}" data-action="topo-trav" data-trav="BFS">BFS Reachability</button>
              <button type="button" class="btn flex-1 ${traversal === 'DFS' ? 'btn-outline-sky' : ''}" data-action="topo-trav" data-trav="DFS">DFS Reachability</button>
            </div>
            <div class="inset-box font-mono text-11 text-muted break-words">
              ${esc(traversalOrder.slice(0, 8).join(' -> '))}${traversalOrder.length > 8 ? ` (+${traversalOrder.length - 8} more)` : ''}
            </div>
          </div>

          ${
            selectedDevice
              ? `
            <div class="card stack-xs text-xs">
              <div class="font-mono text-sky">${esc(selectedDevice.ipAddress)}</div>
              <div class="font-semibold text-primary">${esc(selectedDevice.hostname)} (${esc(selectedDevice.category)})</div>
              <div class="text-subtle">Status: ${esc(selectedDevice.status)} · Importance: ${selectedDevice.importance.totalScore}</div>
              <div class="text-subtle">Partners: ${selectedDevice.partners.length} · Degree: ${topologyGraph.getDegree(selectedDevice.ipAddress)}</div>
            </div>`
              : ''
          }
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px">Five-Tuple Bidirectional Flows (${flows.length})</h3>
          <div class="table-wrap table-scroll">
            <table class="ng-table">
              <thead>
                <tr>
                  <th>Initiator <-> Responder</th>
                  <th>Proto</th>
                  <th>State</th>
                  <th class="text-right">Pkts (F/R)</th>
                </tr>
              </thead>
              <tbody>
                ${flows
                  .slice(0, 20)
                  .map(
                    (f) => `
                  <tr>
                    <td class="font-mono text-primary whitespace-nowrap">${esc(f.initiatorIp)}:${f.initiatorPort} <-> ${esc(f.responderIp)}:${f.responderPort}</td>
                    <td class="font-mono text-sky">${esc(f.protocol)}</td>
                    <td class="text-subtle">${esc(f.state)}</td>
                    <td class="text-right font-mono text-muted">${f.forwardPackets ?? 0}/${f.reversePackets ?? 0}</td>
                  </tr>`
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px">Communication Matrix Heatmap (Top 6 Hosts)</h3>
          <div class="table-wrap">
            <table class="heatmap-table">
              <thead>
                <tr>
                  <th></th>
                  ${topNodes.map((n) => `<th>${esc(n.slice(-6))}</th>`).join('')}
                </tr>
              </thead>
              <tbody>
                ${topNodes
                  .map((r) => {
                    const nbrs = new Map(topologyGraph.getNeighbors(r).map((e) => [e.to, e.packets]));
                    return `
                      <tr>
                        <th style="text-align:left;padding-right:8px">${esc(r.slice(-8))}</th>
                        ${topNodes
                          .map((c) => {
                            const count = nbrs.get(c) ?? 0;
                            const cls = count === 0 ? 'heat-zero' : count > 4 ? 'heat-high' : 'heat-low';
                            return `<td class="${cls}">${count}</td>`;
                          })
                          .join('')}
                      </tr>`;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  `;
}

export function bindNetworkTopologyPage(root) {
  root.querySelectorAll('[data-action="topo-select-node"]').forEach((g) => {
    g.addEventListener('click', () => {
      const id = g.getAttribute('data-node');
      if (id) {
        store.ui.topoSelectedNode = id;
        store.notify();
      }
    });
  });

  const srcEl = root.querySelector('#ng-topo-source');
  if (srcEl) {
    srcEl.addEventListener('change', () => {
      store.ui.topoSource = srcEl.value;
      store.notify();
    });
  }

  const tgtEl = root.querySelector('#ng-topo-target');
  if (tgtEl) {
    tgtEl.addEventListener('change', () => {
      store.ui.topoTarget = tgtEl.value;
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="topo-trav"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.topoTraversal = btn.getAttribute('data-trav') || 'BFS';
      store.notify();
    });
  });

  root.querySelector('[data-action="topo-toggle-anim"]')?.addEventListener('click', () => {
    store.toggleTopoAnimateFlows();
  });
}
