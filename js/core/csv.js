import { classifyDirection, classifyProtocolByPorts, detectIpVersion, normalizeIp } from './ip.js';

const COLUMN_ALIASES = {
  timestamp: ['timestamp', 'time', 'ts', 'date', 'datetime', 'captured_at', 'frame.time'],
  sourceIp: ['sourceip', 'source_ip', 'srcip', 'src_ip', 'src', 'ip.src', 'source'],
  destinationIp: ['destinationip', 'destination_ip', 'dstip', 'dst_ip', 'dst', 'ip.dst', 'dest', 'destination'],
  sourcePort: ['sourceport', 'source_port', 'srcport', 'src_port', 'sport', 'tcp.srcport'],
  destinationPort: ['destinationport', 'destination_port', 'dstport', 'dst_port', 'dport', 'tcp.dstport'],
  protocol: ['protocol', 'proto', 'l4_proto', 'ip.proto'],
  packetSize: ['packetsize', 'packet_size', 'size', 'bytes', 'length', 'len', 'frame.len'],
  tcpFlags: ['tcpflags', 'tcp_flags', 'flags', 'tcp.flags'],
  vlanId: ['vlanid', 'vlan_id', 'vlan'],
  sourceMac: ['sourcemac', 'source_mac', 'srcmac', 'src_mac', 'eth.src'],
  destinationMac: ['destinationmac', 'destination_mac', 'dstmac', 'dst_mac', 'eth.dst'],
  label: ['label', 'class', 'attack_cat', 'category'],
};

function splitCsvLine(line) {
  const result = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

export function parseCsvText(csvText) {
  const lines = String(csvText || '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .filter((l) => l.trim().length > 0);
  if (lines.length === 0) return { headers: [], rows: [] };
  const headers = splitCsvLine(lines[0]);
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = splitCsvLine(lines[i]);
    const row = {};
    headers.forEach((h, idx) => {
      row[h] = cols[idx] ?? '';
    });
    rows.push(row);
  }
  return { headers, rows };
}

export function autoDetectColumnMapping(headers) {
  const mapping = {};
  const normalizedMap = new Map();
  for (const h of headers) {
    normalizedMap.set(h.toLowerCase().replace(/[\s-]/g, ''), h);
  }
  Object.keys(COLUMN_ALIASES).forEach((field) => {
    for (const alias of COLUMN_ALIASES[field]) {
      const cleanAlias = alias.toLowerCase().replace(/[\s-]/g, '');
      const match = normalizedMap.get(cleanAlias);
      if (match) {
        mapping[field] = match;
        break;
      }
    }
  });
  return mapping;
}

function parseTcpFlags(raw) {
  if (!raw || !raw.trim()) return undefined;
  const upper = raw.toUpperCase();
  return {
    syn: upper.includes('SYN') || upper.includes('S'),
    ack: upper.includes('ACK') || upper.includes('A'),
    fin: upper.includes('FIN') || upper.includes('F'),
    rst: upper.includes('RST') || upper.includes('R'),
    psh: upper.includes('PSH') || upper.includes('P'),
  };
}

export function validateAndTransformCsvRows(rows, mapping, existingSignatures = new Set()) {
  const records = [];
  const invalidRows = [];
  let duplicateCount = 0;
  const seenInBatch = new Set(existingSignatures);

  rows.forEach((raw, idx) => {
    const rowNumber = idx + 2;
    const srcIpRaw = mapping.sourceIp ? raw[mapping.sourceIp] : '';
    const dstIpRaw = mapping.destinationIp ? raw[mapping.destinationIp] : '';
    const protoRaw = mapping.protocol ? raw[mapping.protocol] : '';
    const sizeRaw = mapping.packetSize ? raw[mapping.packetSize] : '';
    const tsRaw = mapping.timestamp ? raw[mapping.timestamp] : '';
    const srcPortRaw = mapping.sourcePort ? raw[mapping.sourcePort] : '0';
    const dstPortRaw = mapping.destinationPort ? raw[mapping.destinationPort] : '0';

    const errors = [];
    const srcVer = detectIpVersion(srcIpRaw || '');
    const dstVer = detectIpVersion(dstIpRaw || '');
    if (!srcVer) errors.push(`Invalid Source IP "${srcIpRaw}"`);
    if (!dstVer) errors.push(`Invalid Destination IP "${dstIpRaw}"`);

    const srcPort = srcPortRaw === '' ? 0 : Number(srcPortRaw);
    const dstPort = dstPortRaw === '' ? 0 : Number(dstPortRaw);
    if (!Number.isInteger(srcPort) || srcPort < 0 || srcPort > 65535) {
      errors.push(`Invalid Source Port "${srcPortRaw}"`);
    }
    if (!Number.isInteger(dstPort) || dstPort < 0 || dstPort > 65535) {
      errors.push(`Invalid Destination Port "${dstPortRaw}"`);
    }

    const packetSize = Number(sizeRaw);
    if (!Number.isFinite(packetSize) || packetSize <= 0 || packetSize > 65535) {
      errors.push(`Invalid Packet Size "${sizeRaw}"`);
    }

    if (!protoRaw || !protoRaw.trim()) {
      errors.push('Missing Protocol');
    }

    let timestamp = Date.now();
    if (tsRaw && tsRaw.trim()) {
      const numericTs = Number(tsRaw);
      const parsedDate = Number.isFinite(numericTs)
        ? numericTs > 1e12 ? numericTs : numericTs * 1000
        : Date.parse(tsRaw);
      if (Number.isNaN(parsedDate)) {
        errors.push(`Unparseable Timestamp "${tsRaw}"`);
      } else {
        timestamp = parsedDate;
      }
    }

    const vlanRaw = mapping.vlanId ? raw[mapping.vlanId] : '';
    let vlanId;
    if (vlanRaw && vlanRaw.trim()) {
      const v = Number(vlanRaw);
      if (!Number.isInteger(v) || v < 1 || v > 4094) {
        errors.push(`Invalid VLAN ID "${vlanRaw}"`);
      } else {
        vlanId = v;
      }
    }

    if (errors.length > 0) {
      invalidRows.push({ rowNumber, raw, error: errors.join('; ') });
      return;
    }

    const sourceIp = normalizeIp(srcIpRaw);
    const destinationIp = normalizeIp(dstIpRaw);
    const protocol = classifyProtocolByPorts(protoRaw, srcPort, dstPort);
    const signature = `${timestamp}|${sourceIp}|${destinationIp}|${srcPort}|${dstPort}|${protocol}|${packetSize}`;

    if (seenInBatch.has(signature)) {
      duplicateCount++;
      return;
    }
    seenInBatch.add(signature);

    const labelRaw = mapping.label ? (raw[mapping.label] || '').trim().toLowerCase() : '';
    const label =
      labelRaw === 'anomalous' || labelRaw === 'attack' || labelRaw === '1'
        ? 'Anomalous'
        : labelRaw === 'normal' || labelRaw === 'benign' || labelRaw === '0'
        ? 'Normal'
        : undefined;

    records.push({
      id: `csv-${rowNumber}-${Math.random().toString(36).slice(2, 8)}`,
      timestamp,
      sourceIp,
      destinationIp,
      ipVersion: srcVer,
      sourcePort: srcPort,
      destinationPort: dstPort,
      protocol,
      packetSize: Math.round(packetSize),
      tcpFlags: parseTcpFlags(mapping.tcpFlags ? raw[mapping.tcpFlags] : undefined),
      vlanId,
      sourceMac: mapping.sourceMac ? raw[mapping.sourceMac] || undefined : undefined,
      destinationMac: mapping.destinationMac ? raw[mapping.destinationMac] || undefined : undefined,
      direction: classifyDirection(sourceIp, destinationIp),
      sourceType: 'CSV',
      label,
    });
  });

  return { records, invalidRows, duplicateCount, totalRows: rows.length };
}

export function exportTrafficToCsv(records) {
  const header =
    'timestamp,source_ip,destination_ip,ip_version,source_port,destination_port,protocol,packet_size,tcp_flags,vlan_id,direction,source_type';
  const lines = records.map((r) => {
    const flags = r.tcpFlags
      ? [
          r.tcpFlags.syn ? 'SYN' : '',
          r.tcpFlags.ack ? 'ACK' : '',
          r.tcpFlags.fin ? 'FIN' : '',
          r.tcpFlags.rst ? 'RST' : '',
        ]
          .filter(Boolean)
          .join('|')
      : '';
    return [
      new Date(r.timestamp).toISOString(),
      r.sourceIp,
      r.destinationIp,
      r.ipVersion,
      r.sourcePort,
      r.destinationPort,
      r.protocol,
      r.packetSize,
      flags,
      r.vlanId ?? '',
      r.direction,
      r.sourceType,
    ].join(',');
  });
  return [header, ...lines].join('\n');
}

export const SAMPLE_CSV_TEMPLATE = `timestamp,source_ip,destination_ip,source_port,destination_port,protocol,packet_size,tcp_flags,vlan_id,label
2026-12-04T04:55:01Z,192.168.10.24,10.0.1.15,51422,443,HTTPS,840,ACK|PSH,10,Normal
2026-12-04T04:55:02Z,192.168.10.31,10.0.1.15,52110,443,HTTPS,1120,ACK,10,Normal
2026-12-04T04:55:03Z,2001:db8:10::42,2001:db8:20::10,60120,53,DNS,98,,20,Normal
2026-12-04T04:55:04Z,203.0.113.77,10.0.1.15,44101,80,TCP,64,SYN,30,Anomalous
2026-12-04T04:55:05Z,203.0.113.77,10.0.1.15,44102,80,TCP,64,SYN,30,Anomalous
2026-12-04T04:55:06Z,bad-ip-row,10.0.1.15,80,80,TCP,999999,SYN,10,Normal`;
