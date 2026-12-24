import { CustomHashTable } from './dsa.js';

export const DEFAULT_FLOW_TIMEOUTS = {
  tcpTimeoutMs: 120_000,
  udpTimeoutMs: 60_000,
  icmpTimeoutMs: 30_000,
  maxFlowDurationMs: 600_000,
  idleThresholdMs: 15_000,
};

export function buildBidirectionalFlowKey(record) {
  const forwardEp = `${record.sourceIp}:${record.sourcePort}`;
  const reverseEp = `${record.destinationIp}:${record.destinationPort}`;
  if (forwardEp <= reverseEp) {
    return {
      key: `${forwardEp}<->${reverseEp}|${record.protocol}`,
      isForward: true,
    };
  }
  return {
    key: `${reverseEp}<->${forwardEp}|${record.protocol}`,
    isForward: false,
  };
}

function computeTcpLifecycle(flow) {
  if (flow.protocol !== 'TCP' && flow.protocol !== 'HTTP' && flow.protocol !== 'HTTPS') {
    return flow.protocol;
  }
  if (flow.hasRst) return 'RESET (RST)';
  if (flow.hasFin && flow.hasAck) return 'CLOSED (FIN-ACK)';
  if (flow.hasSyn && flow.hasAck) return 'ESTABLISHED (SYN-ACK)';
  if (flow.hasSyn && !flow.hasAck) return 'HALF-OPEN (SYN)';
  return 'ACTIVE';
}

export class FlowEngine {
  constructor(timeouts = DEFAULT_FLOW_TIMEOUTS) {
    this.flows = new CustomHashTable(128);
    this.timeouts = timeouts;
  }

  ingest(record) {
    const { key } = buildBidirectionalFlowKey(record);
    const existing = this.flows.get(key);

    if (!existing) {
      const hasSyn = Boolean(record.tcpFlags?.syn);
      const hasAck = Boolean(record.tcpFlags?.ack);
      const hasFin = Boolean(record.tcpFlags?.fin);
      const hasRst = Boolean(record.tcpFlags?.rst);

      const flow = {
        flowId: `flow-${this.flows.size + 1}-${record.timestamp}`,
        key,
        initiatorIp: record.sourceIp,
        responderIp: record.destinationIp,
        initiatorPort: record.sourcePort,
        responderPort: record.destinationPort,
        protocol: record.protocol,
        ipVersion: record.ipVersion,
        vlanId: record.vlanId,
        firstSeen: record.timestamp,
        lastSeen: record.timestamp,
        packetCount: 1,
        byteCount: record.packetSize,
        forwardPackets: 1,
        reversePackets: 0,
        forwardBytes: record.packetSize,
        reverseBytes: 0,
        state: hasFin || hasRst ? 'Expired' : 'Active',
        tcpLifecycle: '',
        hasSyn,
        hasAck,
        hasFin,
        hasRst,
      };
      flow.tcpLifecycle = computeTcpLifecycle(flow);
      this.flows.set(key, flow);
      return flow;
    }

    existing.firstSeen = Math.min(existing.firstSeen, record.timestamp);
    existing.lastSeen = Math.max(existing.lastSeen, record.timestamp);
    existing.packetCount += 1;
    existing.byteCount += record.packetSize;

    const matchesInitiator =
      record.sourceIp === existing.initiatorIp && record.sourcePort === existing.initiatorPort;
    if (matchesInitiator) {
      existing.forwardPackets += 1;
      existing.forwardBytes += record.packetSize;
    } else {
      existing.reversePackets += 1;
      existing.reverseBytes += record.packetSize;
    }

    if (record.tcpFlags) {
      existing.hasSyn = existing.hasSyn || Boolean(record.tcpFlags.syn);
      existing.hasAck = existing.hasAck || Boolean(record.tcpFlags.ack);
      existing.hasFin = existing.hasFin || Boolean(record.tcpFlags.fin);
      existing.hasRst = existing.hasRst || Boolean(record.tcpFlags.rst);
    }

    existing.tcpLifecycle = computeTcpLifecycle(existing);
    existing.state = existing.hasFin || existing.hasRst ? 'Expired' : 'Active';
    return existing;
  }

  refreshStates(now = Date.now()) {
    for (const flow of this.flows.values()) {
      if (flow.hasFin || flow.hasRst) {
        flow.state = 'Expired';
        continue;
      }
      const idleAge = now - flow.lastSeen;
      const duration = flow.lastSeen - flow.firstSeen;
      const timeout =
        flow.protocol === 'ICMP' || flow.protocol === 'ICMPv6'
          ? this.timeouts.icmpTimeoutMs
          : flow.protocol === 'UDP' || flow.protocol === 'DNS'
          ? this.timeouts.udpTimeoutMs
          : this.timeouts.tcpTimeoutMs;

      let state = 'Active';
      if (idleAge >= timeout || duration >= this.timeouts.maxFlowDurationMs) {
        state = 'Expired';
      } else if (idleAge >= this.timeouts.idleThresholdMs) {
        state = 'Idle';
      }
      flow.state = state;
    }
  }

  getAllFlows() {
    return this.flows.values().sort((a, b) => b.lastSeen - a.lastSeen);
  }

  getFlowCount() {
    return this.flows.size;
  }

  clear() {
    this.flows = new CustomHashTable(128);
  }
}
