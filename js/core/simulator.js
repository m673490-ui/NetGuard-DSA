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

export function createSeededBaselineRecords(now = Date.now()) {
  const basePairs = [
    { src: '192.168.10.12', dst: '10.0.1.10', sport: 52310, dport: 443, proto: 'HTTPS', size: 780, vlan: 10, srcMac: '3C:22:FB:1A:02:11', dstMac: '00:50:56:C0:00:01' },
    { src: '192.168.10.18', dst: '10.0.1.15', sport: 53420, dport: 443, proto: 'HTTPS', size: 920, vlan: 10, srcMac: '3C:22:FB:1A:02:18', dstMac: '00:50:56:C0:00:02' },
    { src: '192.168.10.24', dst: '10.0.1.2', sport: 61004, dport: 53, proto: 'DNS', size: 94, vlan: 10, srcMac: 'AC:DE:48:00:11:22', dstMac: '00:50:56:C0:00:05' },
    { src: '10.0.1.10', dst: '10.0.2.20', sport: 443, dport: 5432, proto: 'TCP', size: 512, vlan: 20, srcMac: '00:50:56:C0:00:01', dstMac: '00:50:56:C0:00:20' },
    { src: '2001:db8:10::14', dst: '2001:db8:20::10', sport: 55100, dport: 443, proto: 'HTTPS', size: 680, vlan: 20, srcMac: '54:E1:AD:44:10:14', dstMac: '00:50:56:C0:00:30' },
    { src: '2001:db8:10::14', dst: '2001:db8:10::1', sport: 0, dport: 0, proto: 'ICMPv6', size: 86, vlan: 10, srcMac: '54:E1:AD:44:10:14', dstMac: '00:50:56:C0:00:01' },
    { src: '192.168.10.40', dst: '10.0.1.10', sport: 49812, dport: 443, proto: 'HTTPS', size: 610, vlan: 10, srcMac: 'B8:27:EB:99:10:40', dstMac: '00:50:56:C0:00:01' },
    { src: '10.0.2.20', dst: '10.0.1.1', sport: 51900, dport: 123, proto: 'UDP', size: 76, vlan: 20, srcMac: '00:50:56:C0:00:20', dstMac: '00:50:56:C0:00:01' },
  ];

  const records = [];
  for (let i = 0; i < 36; i++) {
    const p = basePairs[i % basePairs.length];
    const ts = now - (36 - i) * 1500;
    const ver = detectIpVersion(p.src) ?? 4;
    const isForward = i % 3 !== 2;
    const srcIp = isForward ? p.src : p.dst;
    const dstIp = isForward ? p.dst : p.src;
    records.push({
      id: `seed-${i}`,
      timestamp: ts,
      sourceIp: normalizeIp(srcIp),
      destinationIp: normalizeIp(dstIp),
      ipVersion: ver,
      sourcePort: isForward ? p.sport : p.dport,
      destinationPort: isForward ? p.dport : p.sport,
      protocol: p.proto,
      packetSize: p.size + (i % 5) * 24,
      tcpFlags: p.proto === 'HTTPS' || p.proto === 'TCP'
        ? { syn: i % 9 === 0, ack: i % 9 !== 0, fin: i % 9 === 8, rst: false }
        : undefined,
      vlanId: p.vlan,
      sourceMac: isForward ? p.srcMac : p.dstMac,
      destinationMac: isForward ? p.dstMac : p.srcMac,
      direction: classifyDirection(srcIp, dstIp),
      sourceType: 'SeededBaseline',
      label: 'Normal',
    });
  }
  return records;
}
