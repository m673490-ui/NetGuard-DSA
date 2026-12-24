import { esc } from '../dom.js';
import { store } from '../state.js';

export function renderNetworkTopologyPage() {
  const { topologyGraph, devices, flows } = store;
  const nodes = topologyGraph.getNodes();

  const selectedNode = nodes.includes(store.ui.topoSelectedNode) ? store.ui.topoSelectedNode : nodes[0] ?? '';
  const sourceIp = nodes.includes(store.ui.topoSource) ? store.ui.topoSource : nodes[0] ?? '';
  const targetIp = nodes.includes(store.ui.topoTarget) ? store.ui.topoTarget : nodes[Math.min(2, nodes.length - 1)] ?? '';
  const traversal = store.ui.topoTraversal === 'DFS' ? 'DFS' : 'BFS';

  const w = 780;
  const h = 440;
  const cx = w / 2;
  const cy = h / 2;
  const rx = w * 0.36;
  const ry = h * 0.37;
  const nodePositions = new Map();
  nodes.forEach((id, idx) => {
    const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2 - Math.PI / 2;
    nodePositions.set(id, {
      x: cx + Math.cos(angle) * rx,
      y: cy + Math.sin(angle) * ry,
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

  const edgesSvg = edges
    .map((e) => {
      const a = nodePositions.get(e.from);
      const b = nodePositions.get(e.to);
      if (!a || !b) return '';
      const isPath = pathEdgeSet.has(`${e.from}|${e.to}`);
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" class="topo-edge ${isPath ? 'active' : ''}" />`;
    })
    .join('');

  const nodesSvg = nodes
    .map((id) => {
      const p = nodePositions.get(id);
      if (!p) return '';
      const dev = devices.find((d) => d.ipAddress === id);
      const isSel = selectedNode === id;
      const cls =
        dev?.status === 'Offline'
          ? 'offline'
          : dev?.status === 'Suspicious'
            ? 'suspicious'
            : dev?.category === 'Gateway'
              ? 'gateway'
              : 'default';
      const label = id.length > 14 ? `${id.slice(0, 12)}..` : id;
      const isTopHalf = p.y < cy;
      const labelY = isTopHalf ? p.y - 20 : p.y + 26;
      return `
        <g class="topo-node-group" data-action="topo-select-node" data-node="${esc(id)}">
          <circle cx="${p.x}" cy="${p.y}" r="${isSel ? 17 : 13}" class="topo-node ${cls}" />
          <text x="${p.x}" y="${labelY}" text-anchor="middle" class="topo-label">${esc(label)}</text>
        </g>`;
    })
    .join('');

  return `
    <div class="stack">
      <div class="grid-12">
        <div class="card col-lg-8">
          <div class="card-head" style="flex-wrap:wrap">
            <h3 class="card-title">Interactive Host Communication Topology (${nodes.length} nodes)</h3>
            <span class="font-mono text-11 text-subtle">Click a node to inspect · Dijkstra path highlighted</span>
          </div>
          <svg viewBox="0 0 ${w} ${h}" class="topo-svg" role="img" aria-label="Network topology graph">
            ${edgesSvg}
            ${nodesSvg}
          </svg>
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
}
