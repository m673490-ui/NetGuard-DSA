import test from 'node:test';
import assert from 'node:assert/strict';

import {
  formatPortalLabel,
  getPortalMismatchError,
  getRoleMeta,
  isAdminRole,
  isOpsRole,
  isRoleAllowedOnPortal,
  normalizePortal,
  portalHashFor,
  RBAC_MATRIX_ROWS,
  requiredPortalForRole,
  resolvePortalFromUrl,
} from './roles.js';
import {
  AdjacencyListGraph,
  binarySearch,
  CircularQueue,
  CustomHashTable,
  CustomLinkedList,
  MaxHeap,
  mergeSort,
  runDsaMicroBenchmarks,
} from './dsa.js';
import { detectIpVersion, deriveSubnet, isIpInCidr, normalizeIp } from './ip.js';
import {
  autoDetectColumnMapping,
  parseCsvText,
  SAMPLE_CSV_TEMPLATE,
  validateAndTransformCsvRows,
} from './csv.js';
import { FlowEngine } from './flows.js';
import {
  computeZScore,
  createDefaultRules,
  IsolationForestEngine,
  runDetectionPipeline,
} from './detection.js';
import { DEFAULT_SIMULATION_CONFIGS, generateSimulationPacket } from './simulator.js';
import {
  assertPermission,
  authenticateAccount,
  generateSaltHex,
  hashPasswordPbkdf2,
  validatePasswordStrength,
} from './security.js';
import { buildNetworkIntelligence, createIncidentFromAlert, INITIAL_WATCHLIST } from './intelligence.js';
import { exportTrafficToPcap, parsePcapBuffer } from './pcap.js';

test('CustomHashTable inserts, resizes, retrieves, and deletes accurately', () => {
  const ht = new CustomHashTable(8);
  for (let i = 0; i < 40; i++) ht.set(`10.0.0.${i}`, i * 10);
  assert.equal(ht.size, 40);
  assert.equal(ht.get('10.0.0.17'), 170);
  assert.ok(ht.capacity >= 64);
  assert.equal(ht.delete('10.0.0.17'), true);
  assert.equal(ht.get('10.0.0.17'), undefined);
});

test('CircularQueue maintains bounded capacity and overwrites oldest cleanly', () => {
  const q = new CircularQueue(3);
  q.enqueue('p1');
  q.enqueue('p2');
  q.enqueue('p3');
  assert.equal(q.isFull, true);
  q.enqueue('p4');
  assert.deepEqual(q.toArray(), ['p2', 'p3', 'p4']);
  assert.equal(q.totalOverwritten, 1);
  assert.equal(q.dequeue(), 'p2');
  assert.deepEqual(q.toArray(), ['p3', 'p4']);
});

test('MaxHeap returns highest priority alerts and accurate Top-K', () => {
  const heap = new MaxHeap((a, b) => a.score - b.score);
  heap.insert({ id: 'low', score: 25 });
  heap.insert({ id: 'crit', score: 100 });
  heap.insert({ id: 'high', score: 75 });
  heap.insert({ id: 'med', score: 50 });
  assert.deepEqual(heap.topK(2).map((x) => x.id), ['crit', 'high']);
  assert.equal(heap.extractMax()?.id, 'crit');
  assert.equal(heap.size, 3);
});

test('CustomLinkedList bounds node count and preserves order', () => {
  const list = new CustomLinkedList(3);
  list.prepend(1);
  list.prepend(2);
  list.prepend(3);
  list.prepend(4);
  assert.deepEqual(list.toArray(), [4, 3, 2]);
});

test('AdjacencyListGraph BFS, DFS, and Dijkstra shortest path with non-negative weights', () => {
  const g = new AdjacencyListGraph();
  g.addEdge('A', 'B', 2);
  g.addEdge('B', 'C', 2);
  g.addEdge('A', 'C', 10);
  g.addEdge('C', 'D', 1);
  assert.equal(g.bfs('A')[0], 'A');
  assert.equal(g.dfs('A').length, 4);
  const path = g.dijkstra('A', 'D');
  assert.equal(path.reachable, true);
  assert.deepEqual(path.path, ['A', 'B', 'C', 'D']);
  assert.equal(path.totalCost, 5);
  assert.throws(() => g.addEdge('A', 'X', -1));
});

test('MergeSort and BinarySearch locate items deterministically', () => {
  const sorted = mergeSort([9, 3, 7, 1, 5], (a, b) => a - b);
  assert.deepEqual(sorted, [1, 3, 5, 7, 9]);
  assert.equal(binarySearch(sorted, (x) => x - 7), 3);
  assert.equal(binarySearch(sorted, (x) => x - 4), -1);
});

test('IPv4 and IPv6 dual-stack normalization, CIDR, and subnet derivation', () => {
  assert.equal(detectIpVersion('192.168.10.5'), 4);
  assert.equal(detectIpVersion('2001:0db8:0000:0000::1'), 6);
  assert.equal(normalizeIp('2001:0db8:0000:0000:0000:0000:0000:0001'), '2001:db8::1');
  assert.equal(isIpInCidr('192.168.10.25', '192.168.10.0/24'), true);
  assert.equal(isIpInCidr('2001:db8:10::42', '2001:db8:10::/48'), true);
  assert.equal(deriveSubnet('2001:db8:10::42'), '2001:db8:10::/64');
});

test('CSV import validates rows, reports errors transparently, and suppresses duplicates', () => {
  const parsed = parseCsvText(SAMPLE_CSV_TEMPLATE);
  const mapping = autoDetectColumnMapping(parsed.headers);
  const result = validateAndTransformCsvRows(parsed.rows, mapping);
  assert.equal(result.totalRows, 6);
  assert.equal(result.records.length, 5);
  assert.equal(result.invalidRows.length, 1);
  assert.match(result.invalidRows[0].error, /Invalid Source IP/);
  const existing = new Set(
    result.records.map((r) => `${r.timestamp}|${r.sourceIp}|${r.destinationIp}|${r.sourcePort}|${r.destinationPort}|${r.protocol}|${r.packetSize}`)
  );
  const dupRun = validateAndTransformCsvRows(parsed.rows, mapping, existing);
  assert.equal(dupRun.records.length, 0);
  assert.equal(dupRun.duplicateCount, 5);
});

test('FlowEngine merges bidirectional traffic without double counting', () => {
  const engine = new FlowEngine();
  const baseTs = 1_700_000_000_000;
  engine.ingest({
    id: 'p1', timestamp: baseTs, sourceIp: '192.168.1.10', destinationIp: '10.0.1.5',
    ipVersion: 4, sourcePort: 50000, destinationPort: 443, protocol: 'HTTPS',
    packetSize: 100, tcpFlags: { syn: true, ack: false, fin: false, rst: false },
    direction: 'Internal', sourceType: 'Simulator',
  });
  const flow = engine.ingest({
    id: 'p2', timestamp: baseTs + 50, sourceIp: '10.0.1.5', destinationIp: '192.168.1.10',
    ipVersion: 4, sourcePort: 443, destinationPort: 50000, protocol: 'HTTPS',
    packetSize: 250, tcpFlags: { syn: true, ack: true, fin: false, rst: false },
    direction: 'Internal', sourceType: 'Simulator',
  });
  assert.equal(engine.getFlowCount(), 1);
  assert.equal(flow.packetCount, 2);
  assert.equal(flow.byteCount, 350);
  assert.equal(flow.forwardPackets, 1);
  assert.equal(flow.reversePackets, 1);
  assert.equal(flow.tcpLifecycle, 'ESTABLISHED (SYN-ACK)');
});

test('ZScore handles insufficient samples, zero variance, and genuine anomalies', () => {
  const cfg = { enabled: true, sensitivityThreshold: 2.5, minSamples: 4, windowSize: 10 };
  assert.equal(computeZScore(10, [5, 6], cfg).status, 'InsufficientSamples');
  assert.equal(computeZScore(20, [10, 10, 10, 10], cfg).status, 'ZeroVariance');
  const anomaly = computeZScore(45, [10, 12, 11, 9, 10, 11], cfg);
  assert.equal(anomaly.status, 'Computed');
  assert.equal(anomaly.isAnomaly, true);
  assert.ok(anomaly.zScore > 2.5);
});

test('Detection pipeline catches simulated SYN Flood, Port Scan, and Isolation Forest computes real metrics', () => {
  const ifEngine = new IsolationForestEngine();
  assert.ok(ifEngine.lastEvaluation !== null);
  assert.ok(ifEngine.lastEvaluation.f1Score > 0.7);
  const rules = createDefaultRules('Balanced');
  const synPackets = Array.from({ length: 18 }, (_, i) =>
    generateSimulationPacket(DEFAULT_SIMULATION_CONFIGS['SYN Flood'], i, 1_700_000_000_000)
  );
  const scanPackets = Array.from({ length: 14 }, (_, i) =>
    generateSimulationPacket(DEFAULT_SIMULATION_CONFIGS['Port Scan'], i, 1_700_000_001_000)
  );
  const batch = [...synPackets, ...scanPackets];
  const output = runDetectionPipeline(
    batch, rules, { enabled: true, sensitivityThreshold: 2.5, minSamples: 4, windowSize: 10 },
    [6, 7, 5, 8, 6], ifEngine,
    new Set(INITIAL_WATCHLIST.filter((w) => w.classification !== 'Trusted').map((w) => w.ip)), []
  );
  assert.ok(output.alerts.some((a) => a.scenario === 'SYN Flood'));
  assert.ok(output.alerts.some((a) => a.scenario === 'Port Scan'));
  const intel = buildNetworkIntelligence(batch, [], output.alerts);
  assert.ok(intel.devices.length >= 3);
  const repMap = new Map(INITIAL_WATCHLIST.map((w) => [w.ip, w]));
  const incident = createIncidentFromAlert(output.alerts[0], 'admin', intel.devices, repMap);
  assert.ok(incident.playbookSteps.length >= 2);
  assert.ok(incident.riskScore > 0);
});

test('Security enforces RBAC, PBKDF2 hashing, approval, and lockout after 5 failures', async () => {
  assert.throws(() => assertPermission('Viewer', 'configure_rules'));
  assert.doesNotThrow(() => assertPermission('Analyst', 'manage_incidents'));
  assert.equal(validatePasswordStrength('weak').valid, false);
  assert.equal(validatePasswordStrength('NetGuard!2026').valid, true);
  const salt = generateSaltHex();
  const hash = await hashPasswordPbkdf2('NetGuard!2026', salt);
  let accounts = [
    {
      id: 'u1', username: 'analyst1', displayName: 'SOC Analyst', email: 'analyst@netguard.local',
      role: 'Analyst', approved: true, lockedUntil: null, failedAttempts: 0,
      passwordSalt: salt, passwordHash: hash, createdAt: Date.now(),
    },
    {
      id: 'u2', username: 'pending1', displayName: 'Pending User', email: 'pending@netguard.local',
      role: 'Viewer', approved: false, lockedUntil: null, failedAttempts: 0,
      passwordSalt: salt, passwordHash: hash, createdAt: Date.now(),
    },
  ];
  const pendingAttempt = await authenticateAccount(accounts, 'pending1', 'NetGuard!2026', 1000);
  assert.equal(pendingAttempt.success, false);
  assert.match(pendingAttempt.error ?? '', /pending Admin approval/i);
  for (let i = 0; i < 5; i++) {
    const fail = await authenticateAccount(accounts, 'analyst1', 'WrongPass123', 1000 + i);
    accounts = fail.updatedAccounts;
    assert.equal(fail.success, false);
  }
  const lockedAttempt = await authenticateAccount(accounts, 'analyst1', 'NetGuard!2026', 2000);
  assert.equal(lockedAttempt.success, false);
  assert.match(lockedAttempt.error ?? '', /locked/i);
  const bench = runDsaMicroBenchmarks(500);
  assert.equal(bench.length, 4);
});

test('PCAP codec round-trips IPv4 TCP/SYN, UDP/DNS, IPv6 HTTPS and rejects invalid headers', () => {
  const sample = [
    {
      id: 't1', timestamp: 1_700_000_000_100, sourceIp: '203.0.113.45', destinationIp: '10.0.1.10',
      ipVersion: 4, sourcePort: 51234, destinationPort: 443, protocol: 'HTTPS',
      packetSize: 120, tcpFlags: { syn: true, ack: false, fin: false, rst: false },
      vlanId: 10, direction: 'Inbound', sourceType: 'Simulator',
    },
    {
      id: 't2', timestamp: 1_700_000_000_250, sourceIp: '192.168.10.22', destinationIp: '10.0.1.254',
      ipVersion: 4, sourcePort: 54000, destinationPort: 53, protocol: 'DNS',
      packetSize: 92, vlanId: 20, direction: 'Internal', sourceType: 'Simulator',
    },
    {
      id: 't3', timestamp: 1_700_000_000_400, sourceIp: '2001:db8:10::42', destinationIp: '2001:db8:1::10',
      ipVersion: 6, sourcePort: 49200, destinationPort: 443, protocol: 'HTTPS',
      packetSize: 310, tcpFlags: { syn: false, ack: true, fin: false, rst: false },
      vlanId: 10, direction: 'Internal', sourceType: 'Simulator',
    },
  ];
  const bytes = exportTrafficToPcap(sample);
  assert.ok(bytes instanceof Uint8Array);
  assert.ok(bytes.byteLength > 24);
  const parsed = parsePcapBuffer(bytes);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.records.length, 3);
  assert.equal(parsed.records[0].sourceIp, '203.0.113.45');
  assert.equal(parsed.records[0].destinationPort, 443);
  assert.equal(parsed.records[0].tcpFlags?.syn, true);
  assert.equal(parsed.records[1].protocol, 'DNS');
  assert.equal(parsed.records[2].ipVersion, 6);
  assert.equal(parsed.records[2].sourceIp, '2001:db8:10::42');
  const bad = parsePcapBuffer(new Uint8Array(32));
  assert.equal(bad.ok, false);
});

test('Roles abstraction enforces strict 1:1 Admin, Analyst, and Viewer portals', () => {
  assert.equal(normalizePortal('ADMIN'), 'admin');
  assert.equal(normalizePortal('analyst'), 'analyst');
  assert.equal(normalizePortal('viewer'), 'viewer');
  assert.equal(normalizePortal('guest'), null);

  assert.equal(requiredPortalForRole('Admin'), 'admin');
  assert.equal(requiredPortalForRole('Analyst'), 'analyst');
  assert.equal(requiredPortalForRole('Viewer'), 'viewer');

  assert.equal(isRoleAllowedOnPortal('Admin', 'admin'), true);
  assert.equal(isRoleAllowedOnPortal('Admin', 'analyst'), false);
  assert.equal(isRoleAllowedOnPortal('Analyst', 'analyst'), true);
  assert.equal(isRoleAllowedOnPortal('Analyst', 'admin'), false);
  assert.equal(isRoleAllowedOnPortal('Viewer', 'viewer'), true);
  assert.equal(isRoleAllowedOnPortal('Viewer', 'analyst'), false);

  assert.equal(isAdminRole('Admin'), true);
  assert.equal(isAdminRole('Analyst'), false);
  assert.equal(isOpsRole('Admin'), true);
  assert.equal(isOpsRole('Analyst'), true);
  assert.equal(isOpsRole('Viewer'), false);

  assert.equal(resolvePortalFromUrl('#/analyst-login', '/'), 'analyst');
  assert.equal(resolvePortalFromUrl('#/admin-login', '/'), 'admin');
  assert.equal(resolvePortalFromUrl('#/viewer-login', '/'), 'viewer');
  assert.equal(resolvePortalFromUrl('#/', '/analyst-login'), 'analyst');
  assert.equal(resolvePortalFromUrl('#/', '/'), 'choose');
  assert.equal(portalHashFor('analyst'), '#/analyst-login');
  assert.equal(formatPortalLabel('analyst'), 'Analyst');
  assert.equal(formatPortalLabel('unknown'), '—');

  assert.match(getPortalMismatchError('Analyst', 'admin'), /Analyst accounts cannot sign in on the Admin Login page/i);
  assert.match(getPortalMismatchError('Admin', 'analyst'), /Analyst Login page.*Admin Login page/i);
  assert.equal(getRoleMeta('Analyst').key, 'analyst');
  assert.ok(RBAC_MATRIX_ROWS.length >= 10);
  assert.equal(RBAC_MATRIX_ROWS[0].analyst, 'Analyst');
});

