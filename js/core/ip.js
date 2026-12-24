// Dual-stack IPv4 / IPv6 RFC 5952 normalization, CIDR containment, subnet derivation.

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isValidIPv4(ip) {
  return IPV4_REGEX.test(String(ip || '').trim());
}

export function expandIPv6(ip) {
  const cleaned = String(ip || '').trim().toLowerCase().split('%')[0];
  if (!cleaned || !cleaned.includes(':')) return null;

  const partsByColon = cleaned.split(':');
  const lastPart = partsByColon[partsByColon.length - 1];
  let working = cleaned;
  if (lastPart && lastPart.includes('.')) {
    if (!isValidIPv4(lastPart)) return null;
    const octets = lastPart.split('.').map(Number);
    const hex1 = ((octets[0] << 8) | octets[1]).toString(16).padStart(4, '0');
    const hex2 = ((octets[2] << 8) | octets[3]).toString(16).padStart(4, '0');
    working = [...partsByColon.slice(0, -1), hex1, hex2].join(':');
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return null;

  let groups = [];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0000'), ...right];
  } else {
    groups = working.split(':');
    if (groups.length !== 8) return null;
  }

  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
  }

  return groups.map((g) => g.padStart(4, '0')).join(':');
}

export function isValidIPv6(ip) {
  return expandIPv6(ip) !== null;
}

export function detectIpVersion(ip) {
  if (isValidIPv4(ip)) return 4;
  if (isValidIPv6(ip)) return 6;
  return null;
}

export function normalizeIp(ip) {
  const trimmed = String(ip || '').trim();
  if (isValidIPv4(trimmed)) return trimmed;
  const expanded = expandIPv6(trimmed);
  if (!expanded) return trimmed;
  const groups = expanded.split(':').map((g) => g.replace(/^0+/, '') || '0');
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.join(':');
  const left = groups.slice(0, bestStart).join(':');
  const right = groups.slice(bestStart + bestLen).join(':');
  return `${left}::${right}`;
}

export function ipToBigInt(ip) {
  const trimmed = String(ip || '').trim();
  if (isValidIPv4(trimmed)) {
    const octets = trimmed.split('.').map(Number);
    const val =
      (BigInt(octets[0]) << 24n) |
      (BigInt(octets[1]) << 16n) |
      (BigInt(octets[2]) << 8n) |
      BigInt(octets[3]);
    return { version: 4, value: val };
  }
  const expanded = expandIPv6(trimmed);
  if (!expanded) return null;
  const hex = expanded.replace(/:/g, '');
  return { version: 6, value: BigInt(`0x${hex}`) };
}

export function isIpInCidr(ip, cidr) {
  const [netIp, prefixStr] = String(cidr || '').split('/');
  if (!netIp || prefixStr === undefined) return false;
  const prefix = Number(prefixStr);
  const parsedIp = ipToBigInt(ip);
  const parsedNet = ipToBigInt(netIp);
  if (!parsedIp || !parsedNet || parsedIp.version !== parsedNet.version) return false;
  const bits = parsedIp.version === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) return false;
  if (prefix === 0) return true;
  const shift = BigInt(bits - prefix);
  return (parsedIp.value >> shift) === (parsedNet.value >> shift);
}

export function deriveSubnet(ip) {
  const ver = detectIpVersion(ip);
  if (ver === 4) {
    const parts = String(ip).trim().split('.');
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  if (ver === 6) {
    const expanded = expandIPv6(ip);
    if (!expanded) return 'unknown/64';
    const groups = expanded.split(':').slice(0, 4);
    return `${normalizeIp(`${groups.join(':')}::`)}/64`;
  }
  return 'Invalid';
}

export function isPrivateOrInternalIp(ip) {
  const ver = detectIpVersion(ip);
  if (ver === 4) {
    return (
      isIpInCidr(ip, '10.0.0.0/8') ||
      isIpInCidr(ip, '172.16.0.0/12') ||
      isIpInCidr(ip, '192.168.0.0/16') ||
      isIpInCidr(ip, '127.0.0.0/8')
    );
  }
  if (ver === 6) {
    return (
      isIpInCidr(ip, 'fc00::/7') ||
      isIpInCidr(ip, 'fe80::/10') ||
      normalizeIp(ip) === '::1'
    );
  }
  return false;
}

export function classifyDirection(srcIp, dstIp) {
  const srcInternal = isPrivateOrInternalIp(srcIp);
  const dstInternal = isPrivateOrInternalIp(dstIp);
  if (srcInternal && dstInternal) return 'Internal';
  if (!srcInternal && dstInternal) return 'Inbound';
  if (srcInternal && !dstInternal) return 'Outbound';
  return 'Inbound';
}

export function classifyProtocolByPorts(rawProtocol, srcPort, dstPort) {
  const upper = String(rawProtocol || '').trim().toUpperCase();
  if (upper === 'ICMPV6' || upper === 'ICMP6') return 'ICMPv6';
  if (upper === 'ICMP') return 'ICMP';
  if (upper === 'ARP') return 'ARP';
  if (upper === 'DNS') return 'DNS';
  if (upper === 'HTTPS') return 'HTTPS';
  if (upper === 'HTTP') return 'HTTP';

  if (srcPort === 53 || dstPort === 53) return 'DNS';
  if (srcPort === 443 || dstPort === 443) return 'HTTPS';
  if (srcPort === 80 || dstPort === 80 || dstPort === 8080) return 'HTTP';
  if (upper === 'TCP') return 'TCP';
  if (upper === 'UDP') return 'UDP';
  return 'OTHER';
}
