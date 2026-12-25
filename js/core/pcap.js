/**
 * Pure-JavaScript libpcap (.pcap) binary codec compatible with Wireshark.
 * Format: global header (24 bytes, magic 0xa1b2c3d4, linktype 1 = Ethernet)
 * followed by per-packet header (16 bytes) + Ethernet + IPv4/IPv6 + L4 header.
 */
import { classifyDirection, classifyProtocolByPorts, detectIpVersion, normalizeIp } from './ip.js';

const PCAP_MAGIC_LE = 0xa1b2c3d4;
const PCAP_MAGIC_BE = 0xd4c3b2a1;
const LINKTYPE_ETHERNET = 1;

function parseMac(macStr, fallbackByte = 0x01) {
  const parts = String(macStr || '').split(/[:-]/).filter(Boolean);
  if (parts.length === 6) {
    const out = parts.map((h) => parseInt(h, 16));
    if (out.every((b) => Number.isFinite(b) && b >= 0 && b <= 255)) return out;
  }
  return [0x00, 0x50, 0x56, 0xc0, 0x00, fallbackByte & 0xff];
}

function parseIpv4Bytes(ipStr) {
  const parts = String(ipStr || '').split('.');
  if (parts.length !== 4) return [127, 0, 0, 1];
  const nums = parts.map((n) => Number(n));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return [127, 0, 0, 1];
  return nums;
}

function expandIpv6Bytes(ipStr) {
  const clean = normalizeIp(ipStr);
  const sides = clean.split('::');
  const left = sides[0] ? sides[0].split(':').filter(Boolean) : [];
  const right = sides.length > 1 && sides[1] ? sides[1].split(':').filter(Boolean) : [];
  const missing = Math.max(0, 8 - left.length - right.length);
  const groups = [...left, ...Array(missing).fill('0'), ...right].slice(0, 8);
  const bytes = [];
  for (const g of groups) {
    const val = parseInt(g || '0', 16) || 0;
    bytes.push((val >> 8) & 0xff, val & 0xff);
  }
  while (bytes.length < 16) bytes.push(0);
  return bytes;
}

function formatIpv6(bytes, offset) {
  const parts = [];
  for (let i = 0; i < 16; i += 2) {
    const v = (bytes[offset + i] << 8) | bytes[offset + i + 1];
    parts.push(v.toString(16));
  }
  return normalizeIp(parts.join(':'));
}

function formatMac(bytes, offset) {
  const out = [];
  for (let i = 0; i < 6; i++) {
    out.push(bytes[offset + i].toString(16).padStart(2, '0').toUpperCase());
  }
  return out.join(':');
}

function ipProtoNumber(protocol) {
  const p = String(protocol || '').toUpperCase();
  if (p === 'UDP' || p === 'DNS' || p === 'NTP') return 17;
  if (p === 'ICMP') return 1;
  if (p === 'ICMPV6') return 58;
  return 6; // TCP / HTTP / HTTPS / OTHER default
}

function encodeTcpFlags(flags) {
  if (!flags) return 0x10; // ACK
  if (Array.isArray(flags)) {
    let b = 0;
    const set = new Set(flags.map((f) => String(f).toUpperCase()));
    if (set.has('FIN')) b |= 0x01;
    if (set.has('SYN')) b |= 0x02;
    if (set.has('RST')) b |= 0x04;
    if (set.has('PSH')) b |= 0x08;
    if (set.has('ACK')) b |= 0x10;
    if (set.has('URG')) b |= 0x20;
    return b || 0x10;
  }
  let b = 0;
  if (flags.fin) b |= 0x01;
  if (flags.syn) b |= 0x02;
  if (flags.rst) b |= 0x04;
  if (flags.psh) b |= 0x08;
  if (flags.ack) b |= 0x10;
  return b;
}

function decodeTcpFlags(byteVal) {
  return {
    fin: Boolean(byteVal & 0x01),
    syn: Boolean(byteVal & 0x02),
    rst: Boolean(byteVal & 0x04),
    psh: Boolean(byteVal & 0x08),
    ack: Boolean(byteVal & 0x10),
  };
}

function buildEthernetFrame(rec) {
  const srcMac = parseMac(rec.sourceMac, 0x12);
  const dstMac = parseMac(rec.destinationMac, 0x01);
  const isV6 = (detectIpVersion(rec.sourceIp) ?? rec.ipVersion) === 6;
  const protoNum = ipProtoNumber(rec.protocol);
  const srcPort = Math.max(0, Math.min(65535, Number(rec.sourcePort) || 0));
  const dstPort = Math.max(0, Math.min(65535, Number(rec.destinationPort) || 0));
  const l4Len = protoNum === 6 ? 20 : 8;
  const ipHdrLen = isV6 ? 40 : 20;
  const origLen = Math.max(14 + ipHdrLen + l4Len, Math.min(1514, Number(rec.packetSize) || 64));

  const buf = new Uint8Array(14 + ipHdrLen + l4Len);
  const dv = new DataView(buf.buffer);

  // Ethernet header (14 bytes)
  buf.set(dstMac, 0);
  buf.set(srcMac, 6);
  dv.setUint16(12, isV6 ? 0x86dd : 0x0800, false);

  if (!isV6) {
    // IPv4 header (20 bytes)
    const srcIp = parseIpv4Bytes(rec.sourceIp);
    const dstIp = parseIpv4Bytes(rec.destinationIp);
    buf[14] = 0x45; // v4, IHL=5
    buf[15] = 0;
    dv.setUint16(16, Math.min(65535, Math.max(ipHdrLen + l4Len, origLen - 14)), false);
    dv.setUint16(18, 0x1234, false);
    dv.setUint16(20, 0x4000, false); // DF
    buf[22] = 64; // TTL
    buf[23] = protoNum;
    dv.setUint16(24, 0, false); // header checksum (metadata export)
    buf.set(srcIp, 26);
    buf.set(dstIp, 30);
  } else {
    // IPv6 header (40 bytes)
    const srcIp = expandIpv6Bytes(rec.sourceIp);
    const dstIp = expandIpv6Bytes(rec.destinationIp);
    dv.setUint32(14, 0x60000000, false);
    dv.setUint16(18, l4Len, false);
    buf[20] = protoNum;
    buf[21] = 64; // Hop limit
    buf.set(srcIp, 22);
    buf.set(dstIp, 38);
  }

  const l4 = 14 + ipHdrLen;
  if (protoNum === 6) {
    dv.setUint16(l4, srcPort, false);
    dv.setUint16(l4 + 2, dstPort, false);
    dv.setUint32(l4 + 4, 1, false);
    dv.setUint32(l4 + 8, 0, false);
    buf[l4 + 12] = 0x50; // data offset = 5 (20 bytes)
    buf[l4 + 13] = encodeTcpFlags(rec.tcpFlags);
    dv.setUint16(l4 + 14, 65535, false);
  } else if (protoNum === 17) {
    dv.setUint16(l4, srcPort, false);
    dv.setUint16(l4 + 2, dstPort, false);
    dv.setUint16(l4 + 4, 8, false);
    dv.setUint16(l4 + 6, 0, false);
  } else {
    // ICMP / ICMPv6 echo request placeholder
    buf[l4] = protoNum === 58 ? 128 : 8;
    buf[l4 + 1] = 0;
  }

  return { frame: buf, origLen };
}

export function exportTrafficToPcap(records) {
  const list = Array.isArray(records) ? records : [];
  const packets = list.map((r) => ({
    tsMs: Number(r.timestamp) || Date.now(),
    ...buildEthernetFrame(r),
  }));

  const totalBytes = 24 + packets.reduce((s, p) => s + 16 + p.frame.byteLength, 0);
  const out = new Uint8Array(totalBytes);
  const dv = new DataView(out.buffer);

  // Global Header (24 bytes, little-endian)
  dv.setUint32(0, PCAP_MAGIC_LE, true);
  dv.setUint16(4, 2, true); // major version
  dv.setUint16(6, 4, true); // minor version
  dv.setInt32(8, 0, true); // GMT offset
  dv.setUint32(12, 0, true); // sigfigs
  dv.setUint32(16, 65535, true); // snaplen
  dv.setUint32(20, LINKTYPE_ETHERNET, true);

  let offset = 24;
  for (const p of packets) {
    const sec = Math.floor(p.tsMs / 1000);
    const usec = Math.max(0, Math.round((p.tsMs % 1000) * 1000));
    dv.setUint32(offset, sec >>> 0, true);
    dv.setUint32(offset + 4, usec >>> 0, true);
    dv.setUint32(offset + 8, p.frame.byteLength, true);
    dv.setUint32(offset + 12, p.origLen, true);
    out.set(p.frame, offset + 16);
    offset += 16 + p.frame.byteLength;
  }

  return out;
}

export function parsePcapBuffer(arrayBuffer, maxPackets = 2000) {
  const bytes = arrayBuffer instanceof Uint8Array ? arrayBuffer : new Uint8Array(arrayBuffer);
  if (bytes.byteLength < 24) {
    return { ok: false, error: 'File is too small to be a valid libpcap (.pcap) file.', records: [], skipped: 0 };
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magicLE = dv.getUint32(0, true);
  let littleEndian = true;
  if (magicLE === PCAP_MAGIC_LE) {
    littleEndian = true;
  } else if (magicLE === PCAP_MAGIC_BE || dv.getUint32(0, false) === PCAP_MAGIC_LE) {
    littleEndian = false;
  } else {
    return {
      ok: false,
      error: 'Unsupported capture header. Export as classic libpcap (.pcap) from Wireshark (not pcapng).',
      records: [],
      skipped: 0,
    };
  }

  const linkType = dv.getUint32(20, littleEndian);
  if (linkType !== LINKTYPE_ETHERNET) {
    return {
      ok: false,
      error: `Unsupported PCAP linktype (${linkType}). Only Ethernet (linktype 1) captures are supported.`,
      records: [],
      skipped: 0,
    };
  }

  const records = [];
  let skipped = 0;
  let offset = 24;
  let idx = 0;

  while (offset + 16 <= bytes.byteLength && records.length < maxPackets) {
    const tsSec = dv.getUint32(offset, littleEndian);
    const tsUsec = dv.getUint32(offset + 4, littleEndian);
    const inclLen = dv.getUint32(offset + 8, littleEndian);
    const origLen = dv.getUint32(offset + 12, littleEndian);
    offset += 16;

    if (inclLen === 0 || offset + inclLen > bytes.byteLength) {
      skipped++;
      break;
    }

    const pktStart = offset;
    offset += inclLen;

    if (inclLen < 34) {
      skipped++;
      continue;
    }

    const dstMac = formatMac(bytes, pktStart);
    const srcMac = formatMac(bytes, pktStart + 6);
    let etherType = dv.getUint16(pktStart + 12, false);
    let l3 = pktStart + 14;
    let vlanId = 0;

    // Optional 802.1Q VLAN tag
    if (etherType === 0x8100 && inclLen >= 38) {
      vlanId = dv.getUint16(l3, false) & 0x0fff;
      etherType = dv.getUint16(l3 + 2, false);
      l3 += 4;
    }

    let ipVersion = 4;
    let sourceIp = '';
    let destinationIp = '';
    let ipProto = 0;
    let l4 = 0;

    if (etherType === 0x0800 && l3 + 20 <= pktStart + inclLen) {
      ipVersion = 4;
      const ihl = (bytes[l3] & 0x0f) * 4;
      ipProto = bytes[l3 + 9];
      sourceIp = `${bytes[l3 + 12]}.${bytes[l3 + 13]}.${bytes[l3 + 14]}.${bytes[l3 + 15]}`;
      destinationIp = `${bytes[l3 + 16]}.${bytes[l3 + 17]}.${bytes[l3 + 18]}.${bytes[l3 + 19]}`;
      l4 = l3 + Math.max(20, ihl);
    } else if (etherType === 0x86dd && l3 + 40 <= pktStart + inclLen) {
      ipVersion = 6;
      ipProto = bytes[l3 + 6];
      sourceIp = formatIpv6(bytes, l3 + 8);
      destinationIp = formatIpv6(bytes, l3 + 24);
      l4 = l3 + 40;
    } else {
      skipped++;
      continue;
    }

    let sourcePort = 0;
    let destinationPort = 0;
    let rawProto = 'OTHER';
    let tcpFlags = undefined;

    if (ipProto === 6 && l4 + 14 <= pktStart + inclLen) {
      sourcePort = dv.getUint16(l4, false);
      destinationPort = dv.getUint16(l4 + 2, false);
      rawProto = 'TCP';
      tcpFlags = decodeTcpFlags(bytes[l4 + 13]);
    } else if (ipProto === 17 && l4 + 4 <= pktStart + inclLen) {
      sourcePort = dv.getUint16(l4, false);
      destinationPort = dv.getUint16(l4 + 2, false);
      rawProto = 'UDP';
    } else if (ipProto === 1) {
      rawProto = 'ICMP';
    } else if (ipProto === 58) {
      rawProto = 'ICMPv6';
    }

    const protocol = classifyProtocolByPorts(rawProto, sourcePort, destinationPort);
    const tsMs = tsSec * 1000 + Math.floor(tsUsec / 1000);

    records.push({
      id: `pcap-${tsMs}-${idx++}`,
      timestamp: tsMs,
      sourceIp: normalizeIp(sourceIp),
      destinationIp: normalizeIp(destinationIp),
      ipVersion,
      sourcePort,
      destinationPort,
      protocol,
      packetSize: Math.max(origLen, inclLen),
      tcpFlags,
      vlanId: vlanId || 10,
      sourceMac: srcMac,
      destinationMac: dstMac,
      direction: classifyDirection(sourceIp, destinationIp),
      sourceType: 'PcapImport',
      label: 'Normal',
    });
  }

  return { ok: true, records, skipped, totalParsed: records.length };
}

export function downloadBinaryFile(uint8Bytes, filename, mime = 'application/vnd.tcpdump.pcap') {
  const blob = new Blob([uint8Bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
