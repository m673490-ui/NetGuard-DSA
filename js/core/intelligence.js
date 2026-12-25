import { AdjacencyListGraph, CustomHashTable } from './dsa.js';
import { deriveSubnet, detectIpVersion, isPrivateOrInternalIp } from './ip.js';
import { CAMPUS_HOST_META } from './simulator.js';

export const DEFAULT_IMPORTANCE_WEIGHTS = {
  trafficVolume: 0.2,
  networkCentrality: 0.2,
  communicationFrequency: 0.15,
  deviceRole: 0.2,
  adminCriticality: 0.15,
  historicalBehavior: 0.1,
};

export const DEFAULT_SLA_POLICIES = {
  Critical: { severity: 'Critical', firstResponseMinutes: 5, resolutionMinutes: 60 },
  High: { severity: 'High', firstResponseMinutes: 15, resolutionMinutes: 240 },
  Medium: { severity: 'Medium', firstResponseMinutes: 60, resolutionMinutes: 1440 },
  Low: { severity: 'Low', firstResponseMinutes: 240, resolutionMinutes: 4320 },
};

export const BUILTIN_PLAYBOOKS = [
  {
    id: 'PB-01',
    name: 'SYN Flood Investigation',
    scenario: 'SYN Flood',
    steps: [
      { id: 's1', title: 'Verify half-open SYN ratio', guidance: 'Confirm SYN packets lack corresponding SYN-ACK/ACK completions in Flow table.', evidenceRequired: '5-tuple flow lifecycle state showing HALF-OPEN (SYN)' },
      { id: 's2', title: 'Identify source subnet & reputation', guidance: 'Check source IP against local threat intelligence and VLAN origin.', evidenceRequired: 'IP reputation classification and ingress VLAN' },
      { id: 's3', title: 'Document target impact & escalate', guidance: 'Assess target service availability and assign containment status if confirmed.', evidenceRequired: 'Target device health & analyst note' },
    ],
  },
  {
    id: 'PB-02',
    name: 'Port Scan Investigation',
    scenario: 'Port Scan',
    steps: [
      { id: 's1', title: 'Review targeted destination ports', guidance: 'Inspect distinct destination ports probed within the detection window.', evidenceRequired: 'Unique destination port count & list' },
      { id: 's2', title: 'Check authorized scanner whitelist', guidance: 'Verify whether source IP belongs to an authorized vulnerability scanner.', evidenceRequired: 'Whitelist verification record' },
      { id: 's3', title: 'Correlate exposed services', guidance: 'Determine if any probed ports returned ACK responses from internal servers.', evidenceRequired: 'Reverse-flow packet count' },
    ],
  },
  {
    id: 'PB-03',
    name: 'DDoS Spike Investigation',
    scenario: 'DDoS Spike',
    steps: [
      { id: 's1', title: 'Quantify bandwidth & Z-score deviation', guidance: 'Compare observed window byte spike against rolling baseline mean and std dev.', evidenceRequired: 'Z-score & Isolation Forest scores' },
      { id: 's2', title: 'Map distributed source origins', guidance: 'Inspect topology graph edges feeding the affected destination.', evidenceRequired: 'Top contributing source IPs' },
      { id: 's3', title: 'Record mitigation advisory', guidance: 'Document upstream rate-limiting recommendations for network ops.', evidenceRequired: 'Incident timeline note' },
    ],
  },
  {
    id: 'PB-04',
    name: 'Suspicious IP Investigation',
    scenario: 'Suspicious IP',
    steps: [
      { id: 's1', title: 'Check local IP watchlist provenance', guidance: 'Verify watchlist source, confidence level, and operator notes.', evidenceRequired: 'IP watchlist record' },
      { id: 's2', title: 'Trace internal communication partners', guidance: 'Use topology BFS/DFS to identify all internal hosts reached.', evidenceRequired: 'Reachable internal device list' },
    ],
  },
  {
    id: 'PB-05',
    name: 'Device Failure Investigation',
    scenario: 'Device Failure',
    steps: [
      { id: 's1', title: 'Inspect ICMP/RST burst patterns', guidance: 'Confirm whether host stopped responding or emitted RST/ICMP errors.', evidenceRequired: 'ICMP/RST packet evidence' },
      { id: 's2', title: 'Check device importance & blast radius', guidance: 'Review device centrality and dependent downstream hosts.', evidenceRequired: 'Device importance score' },
    ],
  },
  {
    id: 'PB-06',
    name: 'Abnormal Traffic Investigation',
    scenario: 'Abnormal Rate',
    steps: [
      { id: 's1', title: 'Compare against historical baseline', guidance: 'Inspect Z-score and Isolation Forest feature breakdown.', evidenceRequired: 'Baseline mean vs observed rate' },
      { id: 's2', title: 'Verify legitimate batch jobs', guidance: 'Check if scheduled backup or replication explains the rate burst.', evidenceRequired: 'Operator confirmation note' },
    ],
  },
  {
    id: 'PB-07',
    name: 'Protocol Anomaly Investigation',
    scenario: 'Protocol Anomaly',
    steps: [
      { id: 's1', title: 'Inspect malformed header/flag metadata', guidance: 'Review invalid TCP flag combinations or unexpected port/protocol pairings.', evidenceRequired: 'Header metadata snapshot' },
      { id: 's2', title: 'Isolate affected VLAN segment', guidance: 'Document VLAN ID and affected MAC/IP endpoints.', evidenceRequired: 'VLAN segmentation trace' },
    ],
  },
  {
    id: 'PB-08',
    name: 'False Positive Verification',
    scenario: 'False Positive',
    steps: [
      { id: 's1', title: 'Confirm benign business justification', guidance: 'Verify traffic belongs to authorized maintenance or approved test.', evidenceRequired: 'Justification summary' },
      { id: 's2', title: 'Update rule whitelist or threshold', guidance: 'Document whether rule tuning or IP whitelisting is warranted.', evidenceRequired: 'Rule version reference' },
    ],
  },
  {
    id: 'PB-09',
    name: 'General Incident Investigation',
    scenario: 'General',
    steps: [
      { id: 's1', title: 'Triage evidence & timeline', guidance: 'Review correlated alerts, flows, and device profiles.', evidenceRequired: 'Evidence summary' },
      { id: 's2', title: 'Contain & resolve documentation', guidance: 'Record remediation steps and close incident with lessons learned.', evidenceRequired: 'Closure note' },
    ],
  },
  {
    id: 'PB-10',
    name: 'Custom Admin Playbook',
    scenario: 'Custom',
    steps: [
      { id: 's1', title: 'Execute custom policy check', guidance: 'Follow organization-specific verification procedure.', evidenceRequired: 'Custom audit note' },
    ],
  },
];

function inferDeviceRole(ip, portsUsed) {
  const known = CAMPUS_HOST_META.get(ip);
  if (known) return known.role;
  if (ip.endsWith('.1') || ip.endsWith('::1')) return 'Gateway';
  if (ip.endsWith('.254')) return 'Firewall';
  if (ip.startsWith('192.168.40.')) return 'IoT';
  if (portsUsed.has(443) || portsUsed.has(53) || portsUsed.has(5432) || portsUsed.has(80)) {
    return isPrivateOrInternalIp(ip) ? 'Server' : 'Unknown';
  }
  if (isPrivateOrInternalIp(ip)) return 'Workstation';
  return 'Unknown';
}

function inferVendorFromMac(mac) {
  if (!mac) return 'Unobserved (L3 only)';
  const prefix = mac.slice(0, 8).toUpperCase();
  if (prefix === '00:50:56' || prefix === '00:0C:29') return 'VMware Virtual NIC';
  if (prefix === '3C:22:FB') return 'Apple Silicon NIC';
  if (prefix === 'AC:DE:48') return 'Intel Corporate';
  if (prefix === '54:E1:AD') return 'Lenovo Enterprise';
  if (prefix === 'B8:27:EB') return 'Raspberry Pi Foundation';
  return 'IEEE 802 Vendor Observed';
}

export function buildNetworkIntelligence(
  records,
  flows,
  alerts,
  weights = DEFAULT_IMPORTANCE_WEIGHTS,
  manualOverrides = new Map()
) {
  const deviceTable = new CustomHashTable(128);
  const graph = new AdjacencyListGraph();
  const portsByIp = new Map();
  const partnersByIp = new Map();

  const ensureDevice = (ip, ts, mac, vlan) => {
    const existing = deviceTable.get(ip);
    if (existing) {
      existing.firstSeen = Math.min(existing.firstSeen, ts);
      existing.lastSeen = Math.max(existing.lastSeen, ts);
      if (mac && existing.macAddress === 'Unobserved') {
        existing.macAddress = mac;
        existing.manufacturer = inferVendorFromMac(mac);
        existing.provenance.mac = 'Observed';
      }
      return existing;
    }
    const ver = detectIpVersion(ip) ?? 4;
    const isInternal = isPrivateOrInternalIp(ip);
    const known = CAMPUS_HOST_META.get(ip);
    const created = {
      id: `dev-${ip.replace(/[:.]/g, '-')}`,
      ipAddress: ip,
      ipVersion: ver,
      macAddress: mac || known?.mac || 'Unobserved',
      hostname: known?.hostname || (isInternal ? `host-${ip.split(/[.:]/).pop()}` : `ext-${ip}`),
      manufacturer: inferVendorFromMac(mac || known?.mac),
      vlanId: vlan ?? known?.vlan ?? (isInternal ? 10 : 0),
      subnet: deriveSubnet(ip),
      category: known?.role || 'Unknown',
      status: 'Online',
      provenance: {
        ip: 'Observed',
        mac: mac || known?.mac ? 'Observed' : 'Inferred',
        hostname: known ? 'Observed' : 'Inferred',
        category: known ? 'Observed' : 'Inferred',
      },
      packetsSent: 0,
      packetsReceived: 0,
      bytesTransferred: 0,
      firstSeen: ts,
      lastSeen: ts,
      partners: [],
      adminCriticality: known?.crit ?? (ip.endsWith('.1') || ip.endsWith('::1') ? 9 : isInternal ? 6 : 3),
      importance: {
        totalScore: 0,
        components: {
          trafficVolume: 0,
          networkCentrality: 0,
          communicationFrequency: 0,
          deviceRole: 0,
          adminCriticality: 0,
          historicalBehavior: 0,
        },
        explanation: '',
      },
      riskIndicators: [],
    };
    deviceTable.set(ip, created);
    graph.addNode(ip);
    return created;
  };

  for (const r of records) {
    const srcDev = ensureDevice(r.sourceIp, r.timestamp, r.sourceMac, r.vlanId);
    const dstDev = ensureDevice(r.destinationIp, r.timestamp, r.destinationMac, r.vlanId);

    srcDev.packetsSent += 1;
    srcDev.bytesTransferred += r.packetSize;
    dstDev.packetsReceived += 1;
    dstDev.bytesTransferred += r.packetSize;

    const srcPorts = portsByIp.get(r.sourceIp) ?? new Set();
    srcPorts.add(r.sourcePort);
    portsByIp.set(r.sourceIp, srcPorts);

    const dstPorts = portsByIp.get(r.destinationIp) ?? new Set();
    dstPorts.add(r.destinationPort);
    portsByIp.set(r.destinationIp, dstPorts);

    const sp = partnersByIp.get(r.sourceIp) ?? new Set();
    sp.add(r.destinationIp);
    partnersByIp.set(r.sourceIp, sp);

    const dp = partnersByIp.get(r.destinationIp) ?? new Set();
    dp.add(r.sourceIp);
    partnersByIp.set(r.destinationIp, dp);

    const edgeCost = Number((1 + 1000 / Math.max(100, r.packetSize)).toFixed(3));
    graph.addEdge(r.sourceIp, r.destinationIp, edgeCost, 1, r.packetSize, r.protocol, true);
  }

  const allDevices = deviceTable.values();
  const maxBytes = Math.max(1, ...allDevices.map((d) => d.bytesTransferred));
  const maxPackets = Math.max(1, ...allDevices.map((d) => d.packetsSent + d.packetsReceived));
  const maxDegree = Math.max(1, ...allDevices.map((d) => graph.getDegree(d.ipAddress)));

  const activeAlertsByIp = new Map();
  for (const a of alerts) {
    if (a.status === 'Resolved' || a.status === 'False Positive') continue;
    for (const ip of [a.sourceIp, a.destinationIp]) {
      const list = activeAlertsByIp.get(ip) ?? [];
      list.push(a);
      activeAlertsByIp.set(ip, list);
    }
  }

  const weightSum =
    weights.trafficVolume +
    weights.networkCentrality +
    weights.communicationFrequency +
    weights.deviceRole +
    weights.adminCriticality +
    weights.historicalBehavior || 1;

  for (const dev of allDevices) {
    const manual = manualOverrides.get(dev.ipAddress);
    const ports = portsByIp.get(dev.ipAddress) ?? new Set();
    dev.category = manual?.category ?? inferDeviceRole(dev.ipAddress, ports);
    if (manual?.category) dev.provenance.category = 'Manual';
    if (manual?.hostname) {
      dev.hostname = manual.hostname;
      dev.provenance.hostname = 'Manual';
    }
    if (manual?.adminCriticality !== undefined) dev.adminCriticality = manual.adminCriticality;

    dev.partners = Array.from(partnersByIp.get(dev.ipAddress) ?? []);
    const devAlerts = activeAlertsByIp.get(dev.ipAddress) ?? [];
    dev.riskIndicators = Array.from(new Set(devAlerts.map((a) => `${a.severity}: ${a.scenario}`)));

    if (devAlerts.some((a) => a.scenario === 'Device Failure')) dev.status = 'Offline';
    else if (devAlerts.length > 0) dev.status = 'Suspicious';
    else dev.status = 'Online';

    const volScore = (dev.bytesTransferred / maxBytes) * 100;
    const centralityScore = (graph.getDegree(dev.ipAddress) / maxDegree) * 100;
    const freqScore = ((dev.packetsSent + dev.packetsReceived) / maxPackets) * 100;
    const roleScore =
      dev.category === 'Gateway' || dev.category === 'Firewall'
        ? 95
        : dev.category === 'Server'
        ? 80
        : dev.category === 'Workstation'
        ? 50
        : 30;
    const adminScore = (dev.adminCriticality / 10) * 100;
    const historyScore = Math.max(10, 100 - devAlerts.length * 18);

    const total =
      (volScore * weights.trafficVolume +
        centralityScore * weights.networkCentrality +
        freqScore * weights.communicationFrequency +
        roleScore * weights.deviceRole +
        adminScore * weights.adminCriticality +
        historyScore * weights.historicalBehavior) /
      weightSum;

    dev.importance = {
      totalScore: Number(total.toFixed(1)),
      components: {
        trafficVolume: Number(volScore.toFixed(1)),
        networkCentrality: Number(centralityScore.toFixed(1)),
        communicationFrequency: Number(freqScore.toFixed(1)),
        deviceRole: roleScore,
        adminCriticality: Number(adminScore.toFixed(1)),
        historicalBehavior: historyScore,
      },
      explanation: `Weighted sum across traffic (${volScore.toFixed(0)}), centrality (${centralityScore.toFixed(0)}), role (${dev.category}), and criticality (${dev.adminCriticality}/10).`,
    };
  }

  const totalDevices = Math.max(1, allDevices.length);
  const onlineCount = allDevices.filter((d) => d.status === 'Online').length;
  const offlineCount = allDevices.filter((d) => d.status === 'Offline').length;
  const openCritical = alerts.filter(
    (a) => a.severity === 'Critical' && a.status !== 'Resolved' && a.status !== 'False Positive'
  ).length;
  const openHigh = alerts.filter(
    (a) => a.severity === 'High' && a.status !== 'Resolved' && a.status !== 'False Positive'
  ).length;

  const deviceAvailability = (onlineCount / totalDevices) * 100;
  const failureRate = Math.max(0, 100 - (offlineCount / totalDevices) * 180);
  const expiredRstFlows = flows.filter((f) => f.hasRst).length;
  const trafficStability = Math.max(20, 100 - (expiredRstFlows / Math.max(1, flows.length)) * 80);
  const anomalyLevel = Math.max(10, 100 - openCritical * 22 - openHigh * 10);
  const connectivity = allDevices.length > 0 ? Math.min(100, (graph.edgeCount / allDevices.length) * 35) : 100;
  const topologyHealth = Math.min(100, (deviceAvailability + connectivity) / 2);

  const healthScore = Number(
    (
      deviceAvailability * 0.25 +
      failureRate * 0.15 +
      trafficStability * 0.2 +
      anomalyLevel * 0.25 +
      topologyHealth * 0.15
    ).toFixed(1)
  );

  const category =
    healthScore >= 90 ? 'Excellent'
      : healthScore >= 75 ? 'Good'
      : healthScore >= 55 ? 'Fair'
      : healthScore >= 35 ? 'Poor'
      : 'Critical';

  return {
    devices: allDevices.sort((a, b) => b.importance.totalScore - a.importance.totalScore),
    deviceTable,
    graph,
    health: {
      score: healthScore,
      category,
      factors: {
        deviceAvailability: Number(deviceAvailability.toFixed(1)),
        failureRate: Number(failureRate.toFixed(1)),
        trafficStability: Number(trafficStability.toFixed(1)),
        anomalyLevel: Number(anomalyLevel.toFixed(1)),
        connectivity: Number(connectivity.toFixed(1)),
        topologyHealth: Number(topologyHealth.toFixed(1)),
      },
      explanation: `${onlineCount}/${totalDevices} devices online; ${openCritical} critical & ${openHigh} high active alerts; ${flows.length} tracked flows.`,
      timestamp: Date.now(),
    },
  };
}

export function createIncidentFromAlert(
  alert,
  assignedAnalyst,
  devices,
  reputationMap,
  slaPolicies = DEFAULT_SLA_POLICIES,
  existingCount = 0
) {
  const now = Date.now();
  const sla = slaPolicies[alert.severity];
  const srcDevice = devices.find((d) => d.ipAddress === alert.sourceIp);
  const dstDevice = devices.find((d) => d.ipAddress === alert.destinationIp);
  const maxImportance = Math.max(srcDevice?.importance.totalScore ?? 40, dstDevice?.importance.totalScore ?? 40);
  const rep = reputationMap.get(alert.sourceIp);
  const repFactor = rep?.classification === 'Malicious' ? 95 : rep?.classification === 'Suspicious' ? 75 : 35;
  const sevFactor = alert.severity === 'Critical' ? 95 : alert.severity === 'High' ? 75 : alert.severity === 'Medium' ? 50 : 25;
  const confidenceFactor = Math.min(100, alert.engines.length * 32);

  const riskScore = Number(
    (sevFactor * 0.35 + maxImportance * 0.25 + repFactor * 0.25 + confidenceFactor * 0.15).toFixed(1)
  );

  const template =
    BUILTIN_PLAYBOOKS.find((p) => p.scenario === alert.scenario) ??
    BUILTIN_PLAYBOOKS.find((p) => p.id === 'PB-09');

  const steps = template.steps.map((s) => ({ ...s, completed: false }));

  return {
    id: `INC-${String(existingCount + 1).padStart(4, '0')}`,
    title: `${alert.scenario}: ${alert.sourceIp} -> ${alert.destinationIp}`,
    scenario: alert.scenario,
    severity: alert.severity,
    status: 'Open',
    assignedAnalyst,
    createdAt: now,
    slaFirstResponseDue: now + sla.firstResponseMinutes * 60_000,
    slaResolutionDue: now + sla.resolutionMinutes * 60_000,
    slaPaused: false,
    riskScore,
    riskExplanation: `Composite index from severity (${sevFactor}), target importance (${maxImportance.toFixed(0)}), IP reputation (${repFactor}), and multi-engine agreement (${alert.engines.length}/3). Not an attack probability.`,
    linkedAlertIds: [alert.id],
    linkedDeviceIps: Array.from(new Set([alert.sourceIp, alert.destinationIp])),
    linkedFlowKeys: [...alert.relatedFlowKeys],
    playbookName: template.name,
    playbookSteps: steps,
    notes: [],
    timeline: [
      {
        action: `Incident created from ${alert.id} (${alert.engines.join(', ')})`,
        actor: assignedAnalyst,
        timestamp: now,
      },
    ],
  };
}

export const INITIAL_WATCHLIST = [
  {
    ip: '185.220.101.4',
    classification: 'Suspicious',
    source: 'LocalWatchlist',
    confidence: 'High',
    notes: 'Known external exit-node test IP in local watchlist.',
    updatedAt: Date.now() - 86400_000,
  },
  {
    ip: '203.0.113.45',
    classification: 'Malicious',
    source: 'LocalWatchlist',
    confidence: 'High',
    notes: 'TEST-NET-3 address flagged for SYN flood simulation tests.',
    updatedAt: Date.now() - 3600_000,
  },
  {
    ip: '198.51.100.88',
    classification: 'Suspicious',
    source: 'LocalWatchlist',
    confidence: 'Medium',
    notes: 'TEST-NET-2 reconnaissance probe address.',
    updatedAt: Date.now() - 3600_000,
  },
  {
    ip: '10.0.1.10',
    classification: 'Trusted',
    source: 'OperatorMarked',
    confidence: 'High',
    notes: 'Core Application Server (VLAN 10).',
    updatedAt: Date.now() - 86400_000,
  },
];
