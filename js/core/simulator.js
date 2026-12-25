import { classifyDirection, classifyProtocolByPorts, detectIpVersion, normalizeIp } from './ip.js';

export const DEFAULT_SIMULATION_CONFIGS = {
  Normal: {
    scenario: 'Normal', sourceIp: '192.168.10.25', destinationIp: '10.0.1.10',
    sourcePort: 51200, destinationPort: 443, protocol: 'HTTPS', packetSize: 640,
    speedProfile: 'Low', packetsPerSecond: 4, packetCount: 24, vlanId: 10,
  },
  'SYN Flood': {
    scenario: 'SYN Flood', sourceIp: '203.0.113.45', destinationIp: '10.0.1.10',
    sourcePort: 40000, destinationPort: 443, protocol: 'TCP', packetSize: 64,
    speedProfile: 'High', packetsPerSecond: 30, packetCount: 45, vlanId: 30,
  },
  'Port Scan': {
    scenario: 'Port Scan', sourceIp: '198.51.100.88', destinationIp: '10.0.1.15',
    sourcePort: 54321, destinationPort: 20, protocol: 'TCP', packetSize: 60,
    speedProfile: 'Medium', packetsPerSecond: 18, packetCount: 30, vlanId: 30,
  },
  'DDoS Spike': {
    scenario: 'DDoS Spike', sourceIp: '203.0.113.100', destinationIp: '10.0.1.10',
    sourcePort: 32000, destinationPort: 80, protocol: 'HTTP', packetSize: 1380,
    speedProfile: 'High', packetsPerSecond: 45, packetCount: 60, vlanId: 30,
  },
  'Suspicious IP': {
    scenario: 'Suspicious IP', sourceIp: '185.220.101.4', destinationIp: '10.0.2.40',
    sourcePort: 4444, destinationPort: 22, protocol: 'TCP', packetSize: 210,
    speedProfile: 'Medium', packetsPerSecond: 10, packetCount: 16, vlanId: 20,
  },
  'Device Failure': {
    scenario: 'Device Failure', sourceIp: '10.0.1.20', destinationIp: '10.0.1.1',
    sourcePort: 0, destinationPort: 0, protocol: 'ICMP', packetSize: 74,
    speedProfile: 'Low', packetsPerSecond: 6, packetCount: 14, vlanId: 10,
  },
  'Abnormal Rate': {
    scenario: 'Abnormal Rate', sourceIp: '192.168.10.99', destinationIp: '10.0.2.55',
    sourcePort: 60012, destinationPort: 9000, protocol: 'UDP', packetSize: 1450,
    speedProfile: 'High', packetsPerSecond: 36, packetCount: 48, vlanId: 20,
  },
  'Protocol Anomaly': {
    scenario: 'Protocol Anomaly', sourceIp: '2001:db8:30::91', destinationIp: '2001:db8:10::5',
    sourcePort: 1337, destinationPort: 53, protocol: 'OTHER', packetSize: 1492,
    speedProfile: 'Medium', packetsPerSecond: 14, packetCount: 20, vlanId: 40,
  },
};

export function generateSimulationPacket(config, index, baseTimestamp = Date.now()) {
  let srcIp = String(config.sourceIp || '').trim();
  let dstIp = String(config.destinationIp || '').trim();
  let srcPort = Number(config.sourcePort) || 0;
  let dstPort = Number(config.destinationPort) || 0;
  let packetSize = Number(config.packetSize) || 64;
  let protocol = classifyProtocolByPorts(config.protocol, srcPort, dstPort);
  let tcpFlags =
    protocol === 'TCP' || protocol === 'HTTP' || protocol === 'HTTPS'
      ? { syn: false, ack: true, fin: false, rst: false, psh: true }
      : undefined;

  if (config.scenario === 'Normal') {
    const hosts = ['192.168.10.25', '192.168.10.32', '192.168.10.44', '2001:db8:10::25'];
    srcIp = hosts[index % hosts.length];
    dstIp = srcIp.includes(':') ? '2001:db8:20::10' : index % 3 === 0 ? '10.0.1.15' : '10.0.1.10';
    srcPort = 50000 + ((index * 17) % 10000);
    dstPort = index % 4 === 0 ? 53 : 443;
    protocol = dstPort === 53 ? 'DNS' : 'HTTPS';
    packetSize = Math.max(64, Math.min(1480, packetSize + ((index % 5) - 2) * 85));
    tcpFlags = protocol === 'HTTPS'
      ? { syn: index % 8 === 0, ack: index % 8 !== 0, fin: index % 8 === 7, rst: false }
      : undefined;
  } else if (config.scenario === 'SYN Flood') {
    srcPort = 30000 + index;
    packetSize = 64;
    protocol = 'TCP';
    tcpFlags = { syn: true, ack: false, fin: false, rst: false };
  } else if (config.scenario === 'Port Scan') {
    const commonPorts = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 8080, 8443];
    dstPort = commonPorts[index % commonPorts.length] + Math.floor(index / commonPorts.length) * 100;
    protocol = 'TCP';
    packetSize = 60;
    tcpFlags = { syn: true, ack: false, fin: false, rst: false };
  } else if (config.scenario === 'DDoS Spike') {
    srcIp = `203.0.113.${100 + (index % 12)}`;
    srcPort = 20000 + index * 3;
    packetSize = 1350 + (index % 120);
  } else if (config.scenario === 'Device Failure') {
    protocol = srcIp.includes(':') ? 'ICMPv6' : 'ICMP';
    tcpFlags = { syn: false, ack: false, fin: false, rst: true };
  } else if (config.scenario === 'Protocol Anomaly') {
    protocol = 'OTHER';
    tcpFlags = { syn: true, ack: false, fin: true, rst: true };
  }

  const normalizedSrc = normalizeIp(srcIp);
  const normalizedDst = normalizeIp(dstIp);
  const ipVersion = detectIpVersion(normalizedSrc) ?? 4;

  return {
    id: `sim-${baseTimestamp}-${index}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: baseTimestamp + index * Math.max(10, Math.round(1000 / Math.max(1, config.packetsPerSecond))),
    sourceIp: normalizedSrc,
    destinationIp: normalizedDst,
    ipVersion,
    sourcePort: Math.max(0, Math.min(65535, srcPort)),
    destinationPort: Math.max(0, Math.min(65535, dstPort)),
    protocol,
    packetSize: Math.max(40, Math.min(65535, packetSize)),
    tcpFlags,
    vlanId: Number(config.vlanId) || 10,
    sourceMac: `00:1B:44:11:3A:${(10 + (index % 80)).toString(16).padStart(2, '0').toUpperCase()}`,
    destinationMac: '00:0C:29:4F:8E:01',
    direction: classifyDirection(normalizedSrc, normalizedDst),
    sourceType: 'Simulator',
    label: config.scenario === 'Normal' ? 'Normal' : 'Anomalous',
  };
}

export const CAMPUS_DEVICE_POOL = [
  // Gateways & Firewall (inner core)
  { ip: '10.0.1.1', hostname: 'core-gw-01', role: 'Gateway', mac: '00:50:56:C0:00:01', vlan: 10, crit: 10 },
  { ip: '10.0.1.254', hostname: 'edge-fw-01', role: 'Firewall', mac: '00:0C:29:AA:00:FE', vlan: 10, crit: 10 },
  { ip: '2001:db8:10::1', hostname: 'core-gw6-01', role: 'Gateway', mac: '00:50:56:C0:00:06', vlan: 10, crit: 10 },
  // Core Servers & Infrastructure
  { ip: '10.0.1.2', hostname: 'dns-core-01', role: 'Server', mac: '00:50:56:C0:00:02', vlan: 10, crit: 9 },
  { ip: '10.0.1.3', hostname: 'ntp-sync-01', role: 'Server', mac: '00:50:56:C0:00:03', vlan: 10, crit: 8 },
  { ip: '10.0.1.10', hostname: 'web-app-01', role: 'Server', mac: '00:50:56:C0:00:10', vlan: 10, crit: 9 },
  { ip: '10.0.1.15', hostname: 'api-svc-01', role: 'Server', mac: '00:50:56:C0:00:15', vlan: 10, crit: 9 },
  { ip: '10.0.1.20', hostname: 'auth-sso-01', role: 'Server', mac: '00:50:56:C0:00:20', vlan: 10, crit: 9 },
  { ip: '10.0.1.25', hostname: 'proxy-dmz-01', role: 'Firewall', mac: '00:0C:29:DM:00:25', vlan: 30, crit: 8 },
  { ip: '10.0.2.20', hostname: 'sql-db-01', role: 'Server', mac: '00:50:56:C0:02:20', vlan: 20, crit: 10 },
  { ip: '10.0.2.21', hostname: 'sql-rep-02', role: 'Server', mac: '00:50:56:C0:02:21', vlan: 20, crit: 9 },
  { ip: '10.0.2.40', hostname: 'mail-smtp-01', role: 'Server', mac: '00:50:56:C0:02:40', vlan: 20, crit: 8 },
  { ip: '10.0.2.55', hostname: 'backup-nas-01', role: 'Server', mac: '00:50:56:C0:02:55', vlan: 20, crit: 8 },
  { ip: '2001:db8:20::10', hostname: 'app-v6-01', role: 'Server', mac: '00:50:56:C0:20:10', vlan: 20, crit: 9 },
  // Access Switches & Wi-Fi APs
  { ip: '192.168.20.1', hostname: 'ap-campus-a1', role: 'Gateway', mac: 'AC:DE:48:AP:01:01', vlan: 20, crit: 7 },
  { ip: '192.168.20.2', hostname: 'ap-campus-b2', role: 'Gateway', mac: 'AC:DE:48:AP:01:02', vlan: 20, crit: 7 },
  // Workstations & Faculty/Lab PCs
  { ip: '192.168.10.12', hostname: 'lab-pc-01', role: 'Workstation', mac: '3C:22:FB:1A:02:12', vlan: 10, crit: 5 },
  { ip: '192.168.10.18', hostname: 'lab-pc-02', role: 'Workstation', mac: '3C:22:FB:1A:02:18', vlan: 10, crit: 5 },
  { ip: '192.168.10.24', hostname: 'lab-pc-03', role: 'Workstation', mac: 'AC:DE:48:00:11:24', vlan: 10, crit: 5 },
  { ip: '192.168.10.25', hostname: 'faculty-mac-04', role: 'Workstation', mac: '3C:22:FB:1A:02:25', vlan: 10, crit: 6 },
  { ip: '192.168.10.32', hostname: 'admin-desk-05', role: 'Workstation', mac: '54:E1:AD:44:10:32', vlan: 10, crit: 7 },
  { ip: '192.168.10.40', hostname: 'student-pc-06', role: 'Workstation', mac: 'B8:27:EB:99:10:40', vlan: 10, crit: 4 },
  { ip: '192.168.10.48', hostname: 'soc-console-07', role: 'Workstation', mac: '54:E1:AD:44:10:48', vlan: 10, crit: 8 },
  { ip: '2001:db8:10::14', hostname: 'ws-v6-08', role: 'Workstation', mac: '54:E1:AD:44:10:14', vlan: 10, crit: 5 },
  // IoT / CCTV / Printers
  { ip: '192.168.40.11', hostname: 'cctv-gate-01', role: 'IoT', mac: 'B8:27:EB:40:00:11', vlan: 40, crit: 6 },
  { ip: '192.168.40.12', hostname: 'cctv-hall-02', role: 'IoT', mac: 'B8:27:EB:40:00:12', vlan: 40, crit: 5 },
  { ip: '192.168.40.25', hostname: 'printer-flr-2', role: 'IoT', mac: 'AC:DE:48:40:00:25', vlan: 40, crit: 4 },
  // External Partner / CDN Peer
  { ip: '198.51.100.14', hostname: 'cdn-peer-ext', role: 'Unknown', mac: '00:1B:44:EX:00:14', vlan: 0, crit: 3 },
];

export const CAMPUS_HOST_META = new Map(CAMPUS_DEVICE_POOL.map((d) => [d.ip, d]));

const AMBIENT_PAIRS = [
  { src: '192.168.10.12', dst: '10.0.1.10', sport: 52310, dport: 443, proto: 'HTTPS', size: 780, vlan: 10 },
  { src: '192.168.10.18', dst: '10.0.1.15', sport: 53420, dport: 443, proto: 'HTTPS', size: 920, vlan: 10 },
  { src: '192.168.10.24', dst: '10.0.1.2', sport: 61004, dport: 53, proto: 'DNS', size: 94, vlan: 10 },
  { src: '192.168.10.25', dst: '10.0.1.20', sport: 54110, dport: 443, proto: 'HTTPS', size: 610, vlan: 10 },
  { src: '192.168.10.32', dst: '10.0.1.10', sport: 50820, dport: 443, proto: 'HTTPS', size: 840, vlan: 10 },
  { src: '192.168.10.40', dst: '10.0.1.15', sport: 49812, dport: 443, proto: 'HTTPS', size: 640, vlan: 10 },
  { src: '192.168.10.48', dst: '10.0.2.40', sport: 58320, dport: 443, proto: 'HTTPS', size: 520, vlan: 10 },
  { src: '10.0.1.10', dst: '10.0.2.20', sport: 443, dport: 5432, proto: 'TCP', size: 512, vlan: 20 },
  { src: '10.0.2.20', dst: '10.0.2.21', sport: 5432, dport: 5432, proto: 'TCP', size: 890, vlan: 20 },
  { src: '10.0.2.21', dst: '10.0.2.55', sport: 49200, dport: 443, proto: 'HTTPS', size: 1120, vlan: 20 },
  { src: '10.0.1.15', dst: '10.0.1.3', sport: 51900, dport: 123, proto: 'UDP', size: 76, vlan: 10 },
  { src: '10.0.1.1', dst: '10.0.1.254', sport: 51400, dport: 443, proto: 'HTTPS', size: 420, vlan: 10 },
  { src: '10.0.1.254', dst: '10.0.1.25', sport: 443, dport: 443, proto: 'HTTPS', size: 690, vlan: 30 },
  { src: '10.0.1.25', dst: '198.51.100.14', sport: 48120, dport: 443, proto: 'HTTPS', size: 1080, vlan: 30 },
  { src: '192.168.20.1', dst: '10.0.1.1', sport: 55120, dport: 53, proto: 'DNS', size: 88, vlan: 20 },
  { src: '192.168.20.2', dst: '10.0.1.1', sport: 56240, dport: 123, proto: 'UDP', size: 78, vlan: 20 },
  { src: '192.168.40.11', dst: '10.0.2.55', sport: 45100, dport: 554, proto: 'HTTPS', size: 540, vlan: 40 },
  { src: '192.168.40.12', dst: '10.0.2.55', sport: 45104, dport: 554, proto: 'HTTPS', size: 510, vlan: 40 },
  { src: '192.168.40.25', dst: '10.0.1.2', sport: 44210, dport: 53, proto: 'DNS', size: 82, vlan: 40 },
  { src: '2001:db8:10::14', dst: '2001:db8:20::10', sport: 55100, dport: 443, proto: 'HTTPS', size: 620, vlan: 20 },
  { src: '2001:db8:10::14', dst: '2001:db8:10::1', sport: 0, dport: 0, proto: 'ICMPv6', size: 86, vlan: 10 },
];

export function createSeededBaselineRecords(now = Date.now()) {
  const records = [];
  const total = 42;
  for (let i = 0; i < total; i++) {
    const p = AMBIENT_PAIRS[i % AMBIENT_PAIRS.length];
    const ts = now - (total - i) * 1200;
    const ver = detectIpVersion(p.src) ?? 4;
    const isForward = i % 3 !== 2;
    const srcIp = isForward ? p.src : p.dst;
    const dstIp = isForward ? p.dst : p.src;
    const srcMeta = CAMPUS_HOST_META.get(srcIp);
    const dstMeta = CAMPUS_HOST_META.get(dstIp);
    records.push({
      id: `seed-${i}`,
      timestamp: ts,
      sourceIp: normalizeIp(srcIp),
      destinationIp: normalizeIp(dstIp),
      ipVersion: ver,
      sourcePort: isForward ? p.sport : p.dport,
      destinationPort: isForward ? p.dport : p.sport,
      protocol: p.proto,
      packetSize: Math.min(820, p.size + (i % 4) * 18),
      tcpFlags: p.proto === 'HTTPS' || p.proto === 'TCP'
        ? { syn: false, ack: true, fin: false, rst: false, psh: i % 3 === 0 }
        : undefined,
      vlanId: p.vlan,
      sourceMac: srcMeta?.mac || '00:50:56:C0:00:99',
      destinationMac: dstMeta?.mac || '00:50:56:C0:00:01',
      direction: classifyDirection(srcIp, dstIp),
      sourceType: 'SeededBaseline',
      label: 'Normal',
    });
  }
  return records;
}

export function generateAmbientPacketBatch(seqStart = 0, now = Date.now(), count = 3) {
  const batch = [];
  for (let i = 0; i < count; i++) {
    const idx = seqStart + i;
    const pick = Math.floor((idx * 7 + Math.random() * AMBIENT_PAIRS.length)) % AMBIENT_PAIRS.length;
    const p = AMBIENT_PAIRS[pick];
    const isForward = Math.random() > 0.35;
    const srcIp = isForward ? p.src : p.dst;
    const dstIp = isForward ? p.dst : p.src;
    const srcMeta = CAMPUS_HOST_META.get(srcIp);
    const dstMeta = CAMPUS_HOST_META.get(dstIp);
    const ver = detectIpVersion(srcIp) ?? 4;
    const jitter = Math.round((Math.random() - 0.5) * 110);
    const size = Math.max(68, Math.min(780, p.size + jitter));
    const ephemeralOffset = Math.floor(Math.random() * 80);
    batch.push({
      id: `live-${now}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: now + i * 18,
      sourceIp: normalizeIp(srcIp),
      destinationIp: normalizeIp(dstIp),
      ipVersion: ver,
      sourcePort: isForward ? Math.max(0, p.sport === 0 ? 0 : p.sport + ephemeralOffset) : p.dport,
      destinationPort: isForward ? p.dport : Math.max(0, p.sport === 0 ? 0 : p.sport + ephemeralOffset),
      protocol: p.proto,
      packetSize: size,
      tcpFlags: p.proto === 'HTTPS' || p.proto === 'TCP'
        ? { syn: false, ack: true, fin: false, rst: false, psh: idx % 4 === 0 }
        : undefined,
      vlanId: p.vlan,
      sourceMac: srcMeta?.mac || '00:50:56:C0:00:99',
      destinationMac: dstMeta?.mac || '00:50:56:C0:00:01',
      direction: classifyDirection(srcIp, dstIp),
      sourceType: 'AmbientLive',
      label: 'Normal',
    });
  }
  return batch;
}

