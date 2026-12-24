import { MaxHeap } from './dsa.js';

const SEVERITY_WEIGHT = {
  Critical: 100,
  High: 75,
  Medium: 50,
  Low: 25,
};

export function createDefaultRules(profile = 'Balanced') {
  const factor = profile === 'Strict' ? 0.65 : profile === 'Conservative' ? 1.5 : 1.0;
  const now = Date.now();
  return [
    {
      id: 'RULE-01',
      name: 'SYN Flood Detection',
      scenario: 'SYN Flood',
      description: 'Triggers when half-open SYN packets without ACK from a source exceed threshold in window.',
      enabled: true,
      severity: 'Critical',
      windowSeconds: 10,
      threshold: Math.max(4, Math.round(12 * factor)),
      metric: 'syn_count',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
    {
      id: 'RULE-02',
      name: 'Horizontal / Vertical Port Scan',
      scenario: 'Port Scan',
      description: 'Triggers when a source IP probes distinct destination ports beyond threshold.',
      enabled: true,
      severity: 'High',
      windowSeconds: 10,
      threshold: Math.max(3, Math.round(8 * factor)),
      metric: 'unique_dst_ports',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
    {
      id: 'RULE-03',
      name: 'DDoS Traffic Volume Spike',
      scenario: 'DDoS Spike',
      description: 'Detects inbound byte bursts targeting a single destination host.',
      enabled: true,
      severity: 'Critical',
      windowSeconds: 10,
      threshold: Math.round(28000 * factor),
      metric: 'bytes_per_window',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
    {
      id: 'RULE-04',
      name: 'Suspicious IP Watchlist Activity',
      scenario: 'Suspicious IP',
      description: 'Flags packets involving IPs classified as Suspicious or Malicious in local threat intelligence.',
      enabled: true,
      severity: 'High',
      windowSeconds: 30,
      threshold: Math.max(1, Math.round(2 * factor)),
      metric: 'suspicious_ip_hits',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
    {
      id: 'RULE-05',
      name: 'Device Failure / Reset Burst',
      scenario: 'Device Failure',
      description: 'Identifies elevated ICMP unreachable or TCP RST sequences from internal hosts.',
      enabled: true,
      severity: 'Medium',
      windowSeconds: 30,
      threshold: Math.max(3, Math.round(6 * factor)),
      metric: 'offline_spike',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
    {
      id: 'RULE-06',
      name: 'Abnormal Packet Rate',
      scenario: 'Abnormal Rate',
      description: 'Detects packet rate per source exceeding expected window baseline.',
      enabled: true,
      severity: 'High',
      windowSeconds: 10,
      threshold: Math.max(8, Math.round(24 * factor)),
      metric: 'packets_per_window',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
    {
      id: 'RULE-07',
      name: 'Protocol / Flag Anomaly',
      scenario: 'Protocol Anomaly',
      description: 'Detects malformed TCP flag combinations (e.g. SYN+FIN+RST) or unclassified protocol traffic.',
      enabled: true,
      severity: 'Medium',
      windowSeconds: 30,
      threshold: Math.max(2, Math.round(4 * factor)),
      metric: 'protocol_anomaly_count',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
    {
      id: 'RULE-08',
      name: 'Normal Baseline Health Check',
      scenario: 'Normal',
      description: 'Monitors normal baseline traffic continuity without raising false-positive alerts.',
      enabled: true,
      severity: 'Low',
      windowSeconds: 60,
      threshold: 999999,
      metric: 'packets_per_window',
      whitelistIps: [],
      version: 1,
      updatedAt: now,
    },
  ];
}

export function createRuleSnapshot(rule) {
  return {
    ruleId: rule.id,
    version: rule.version,
    threshold: rule.threshold,
    windowSeconds: rule.windowSeconds,
    severity: rule.severity,
    enabled: rule.enabled,
    savedAt: Date.now(),
  };
}

export function computeZScore(observed, baselineSamples, config) {
  if (!config.enabled) {
    return {
      observed, mean: 0, stdDev: 0, zScore: 0,
      sampleCount: baselineSamples.length,
      isAnomaly: false,
      status: 'InsufficientSamples',
      explanation: 'Z-score detection is disabled.',
    };
  }
  if (baselineSamples.length < config.minSamples) {
    return {
      observed, mean: 0, stdDev: 0, zScore: 0,
      sampleCount: baselineSamples.length,
      isAnomaly: false,
      status: 'InsufficientSamples',
      explanation: `Need at least ${config.minSamples} baseline windows (currently ${baselineSamples.length}).`,
    };
  }
  const n = baselineSamples.length;
  const mean = baselineSamples.reduce((acc, v) => acc + v, 0) / n;
  const variance = baselineSamples.reduce((acc, v) => acc + (v - mean) * (v - mean), 0) / n;
  const stdDev = Math.sqrt(variance);

  if (stdDev < 1e-9) {
    const isStepChange = Math.abs(observed - mean) > Math.max(5, mean * 0.5);
    return {
      observed,
      mean: Number(mean.toFixed(2)),
      stdDev: 0,
      zScore: 0,
      sampleCount: n,
      isAnomaly: false,
      status: 'ZeroVariance',
      explanation: isStepChange
        ? `Baseline variance is 0 (mean=${mean.toFixed(2)}); observed ${observed} differs from constant baseline, z-score undefined.`
        : `Baseline variance is 0 (constant mean=${mean.toFixed(2)}); no statistical deviation computed.`,
    };
  }

  const zScore = (observed - mean) / stdDev;
  const isAnomaly = Math.abs(zScore) >= config.sensitivityThreshold;
  return {
    observed,
    mean: Number(mean.toFixed(2)),
    stdDev: Number(stdDev.toFixed(2)),
    zScore: Number(zScore.toFixed(3)),
    sampleCount: n,
    isAnomaly,
    status: 'Computed',
    explanation: `z = (${observed.toFixed(1)} - ${mean.toFixed(2)}) / ${stdDev.toFixed(2)} = ${zScore.toFixed(2)} (threshold ±${config.sensitivityThreshold}).`,
  };
}

function harmonicC(n) {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

function buildIsolationTree(data, currentDepth, maxDepth, rng) {
  if (currentDepth >= maxDepth || data.length <= 1) {
    return { splitFeature: -1, splitValue: 0, left: null, right: null, size: data.length };
  }
  const numFeatures = data[0].length;
  const candidates = Array.from({ length: numFeatures }, (_, i) => i);
  for (let i = candidates.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [candidates[i], candidates[j]] = [candidates[j], candidates[i]];
  }
  for (const feat of candidates) {
    let minVal = Infinity;
    let maxVal = -Infinity;
    for (const row of data) {
      if (row[feat] < minVal) minVal = row[feat];
      if (row[feat] > maxVal) maxVal = row[feat];
    }
    if (maxVal - minVal > 1e-9) {
      const splitValue = minVal + rng() * (maxVal - minVal);
      const leftData = [];
      const rightData = [];
      for (const row of data) {
        if (row[feat] < splitValue) leftData.push(row);
        else rightData.push(row);
      }
      return {
        splitFeature: feat,
        splitValue,
        left: buildIsolationTree(leftData, currentDepth + 1, maxDepth, rng),
        right: buildIsolationTree(rightData, currentDepth + 1, maxDepth, rng),
        size: data.length,
      };
    }
  }
  return { splitFeature: -1, splitValue: 0, left: null, right: null, size: data.length };
}

function pathLength(point, node, currentDepth) {
  if (node.left === null || node.right === null || node.splitFeature === -1) {
    return currentDepth + harmonicC(node.size);
  }
  if (point[node.splitFeature] < node.splitValue) {
    return pathLength(point, node.left, currentDepth + 1);
  }
  return pathLength(point, node.right, currentDepth + 1);
}

function seededRandom(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

export function extractTrafficFeatureVector(record, srcPacketCountInWindow, srcUniquePortsInWindow) {
  const synOnly = record.tcpFlags?.syn && !record.tcpFlags?.ack ? 1 : 0;
  const malformedFlags =
    record.tcpFlags?.syn && record.tcpFlags?.fin && record.tcpFlags?.rst ? 1 : 0;
  return [
    Math.min(1, record.packetSize / 1500),
    Math.min(1, record.sourcePort / 65535),
    Math.min(1, record.destinationPort / 65535),
    synOnly,
    Math.min(1, srcPacketCountInWindow / 40),
    Math.min(1, (srcUniquePortsInWindow + malformedFlags * 10) / 20),
  ];
}

export class IsolationForestEngine {
  constructor(config = {
    numTrees: 45,
    subSampleSize: 64,
    contamination: 0.08,
    anomalyThreshold: 0.58,
  }) {
    this.trees = [];
    this.subSampleSize = 64;
    this.config = { ...config };
    this.lastEvaluation = null;
    this.trainOnSyntheticLabeledDataset();
  }

  updateConfig(config) { this.config = { ...config }; }
  getConfig() { return { ...this.config }; }

  fit(vectors) {
    if (vectors.length < 4) return;
    const rng = seededRandom(42019);
    const subSize = Math.min(this.config.subSampleSize, vectors.length);
    this.subSampleSize = subSize;
    const maxDepth = Math.ceil(Math.log2(Math.max(2, subSize)));
    this.trees = [];
    for (let t = 0; t < this.config.numTrees; t++) {
      const sample = [];
      for (let i = 0; i < subSize; i++) {
        sample.push(vectors[Math.floor(rng() * vectors.length)]);
      }
      this.trees.push(buildIsolationTree(sample, 0, maxDepth, rng));
    }
  }

  score(vector) {
    if (this.trees.length === 0) return 0.5;
    let totalPath = 0;
    for (const tree of this.trees) {
      totalPath += pathLength(vector, tree, 0);
    }
    const avgPath = totalPath / this.trees.length;
    const c = harmonicC(this.subSampleSize);
    if (c <= 0) return 0.5;
    return Number(Math.pow(2, -avgPath / c).toFixed(4));
  }

  trainOnSyntheticLabeledDataset() {
    const rng = seededRandom(1337);
    const trainPool = [];
    const evalSamples = [];

    for (let i = 0; i < 180; i++) {
      const vec = [
        0.35 + rng() * 0.25,
        0.75 + rng() * 0.15,
        rng() > 0.2 ? 443 / 65535 : 53 / 65535,
        i % 15 === 0 ? 1 : 0,
        0.08 + rng() * 0.1,
        0.05 + rng() * 0.05,
      ];
      if (i < 130) trainPool.push(vec);
      else evalSamples.push({ vec, label: 0 });
    }
    for (let i = 0; i < 8; i++) {
      trainPool.push([
        i % 2 === 0 ? 0.04 : 0.96,
        0.2 + rng() * 0.5,
        rng(),
        1,
        0.75 + rng() * 0.25,
        0.65 + rng() * 0.35,
      ]);
    }
    for (let i = 0; i < 25; i++) {
      const isScan = i % 2 === 0;
      const vec = isScan
        ? [0.04 + rng() * 0.01, 0.2 + rng() * 0.2, 0.2 + rng() * 0.7, 1, 0.65 + rng() * 0.35, 0.7 + rng() * 0.3]
        : [0.92 + rng() * 0.07, 0.1 + rng() * 0.2, 80 / 65535, 1, 0.85 + rng() * 0.15, 0.25];
      evalSamples.push({ vec, label: 1 });
    }

    this.fit(trainPool);
    let tp = 0, fp = 0, fn = 0, tn = 0, scoreSum = 0;
    for (const item of evalSamples) {
      const s = this.score(item.vec);
      scoreSum += s;
      const pred = s >= this.config.anomalyThreshold ? 1 : 0;
      if (pred === 1 && item.label === 1) tp++;
      else if (pred === 1 && item.label === 0) fp++;
      else if (pred === 0 && item.label === 1) fn++;
      else tn++;
    }
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

    this.lastEvaluation = {
      trainedAt: Date.now(),
      sampleCount: trainPool.length + evalSamples.length,
      datasetSource: 'SyntheticLabeled',
      precision: Number(precision.toFixed(3)),
      recall: Number(recall.toFixed(3)),
      f1Score: Number(f1.toFixed(3)),
      falsePositiveRate: Number(fpr.toFixed(3)),
      meanAnomalyScore: Number((scoreSum / evalSamples.length).toFixed(3)),
      disclaimer:
        'Trained & evaluated on built-in labeled synthetic baseline data; anomaly score measures path isolation, not attack probability.',
    };
    return this.lastEvaluation;
  }
}

export function runDetectionPipeline(
  recentWindowRecords,
  rules,
  zScoreConfig,
  historicalWindowCounts,
  isolationForest,
  suspiciousIpSet,
  existingAlerts
) {
  const evidences = [];
  const now = recentWindowRecords[recentWindowRecords.length - 1]?.timestamp ?? Date.now();
  const bySource = new Map();
  const byDest = new Map();

  for (const rec of recentWindowRecords) {
    const sArr = bySource.get(rec.sourceIp) ?? [];
    sArr.push(rec);
    bySource.set(rec.sourceIp, sArr);

    const dArr = byDest.get(rec.destinationIp) ?? [];
    dArr.push(rec);
    byDest.set(rec.destinationIp, dArr);
  }

  // 1. Rule-Based Engine
  for (const rule of rules) {
    if (!rule.enabled || rule.scenario === 'Normal') continue;
    const windowCutoff = now - rule.windowSeconds * 1000;

    if (rule.metric === 'bytes_per_window') {
      for (const [dstIp, recs] of byDest.entries()) {
        if (rule.whitelistIps.includes(dstIp)) continue;
        const inWin = recs.filter((r) => r.timestamp >= windowCutoff);
        const totalBytes = inWin.reduce((acc, r) => acc + r.packetSize, 0);
        if (totalBytes >= rule.threshold) {
          evidences.push({
            id: `ev-${rule.id}-${dstIp}-${now}`,
            engine: 'RuleEngine',
            ruleId: rule.id,
            ruleName: rule.name,
            scenario: rule.scenario,
            severity: rule.severity,
            score: Number((totalBytes / rule.threshold).toFixed(2)),
            threshold: rule.threshold,
            sourceIp: inWin[0]?.sourceIp ?? 'Multiple',
            destinationIp: dstIp,
            timestamp: now,
            summary: `${rule.name}: ${totalBytes} bytes to ${dstIp} within ${rule.windowSeconds}s (threshold ${rule.threshold}).`,
            packetIds: inWin.slice(-10).map((r) => r.id),
            metrics: { bytes: totalBytes, packets: inWin.length, windowSeconds: rule.windowSeconds },
          });
        }
      }
      continue;
    }

    for (const [srcIp, recs] of bySource.entries()) {
      if (rule.whitelistIps.includes(srcIp)) continue;
      const inWin = recs.filter((r) => r.timestamp >= windowCutoff);
      if (inWin.length === 0) continue;

      let observedMetric = 0;
      if (rule.metric === 'syn_count') {
        observedMetric = inWin.filter((r) => r.tcpFlags?.syn && !r.tcpFlags?.ack).length;
      } else if (rule.metric === 'unique_dst_ports') {
        observedMetric = new Set(inWin.map((r) => r.destinationPort)).size;
      } else if (rule.metric === 'packets_per_window') {
        observedMetric = inWin.length;
      } else if (rule.metric === 'suspicious_ip_hits') {
        observedMetric = inWin.filter(
          (r) => suspiciousIpSet.has(r.sourceIp) || suspiciousIpSet.has(r.destinationIp)
        ).length;
      } else if (rule.metric === 'offline_spike') {
        observedMetric = inWin.filter(
          (r) => r.protocol === 'ICMP' || r.protocol === 'ICMPv6' || r.tcpFlags?.rst
        ).length;
      } else if (rule.metric === 'protocol_anomaly_count') {
        observedMetric = inWin.filter(
          (r) => r.protocol === 'OTHER' || (r.tcpFlags?.syn && r.tcpFlags?.fin && r.tcpFlags?.rst)
        ).length;
      }

      if (observedMetric >= rule.threshold) {
        const dstIp = inWin[inWin.length - 1].destinationIp;
        evidences.push({
          id: `ev-${rule.id}-${srcIp}-${now}`,
          engine: 'RuleEngine',
          ruleId: rule.id,
          ruleName: rule.name,
          scenario: rule.scenario,
          severity: rule.severity,
          score: Number((observedMetric / rule.threshold).toFixed(2)),
          threshold: rule.threshold,
          sourceIp: srcIp,
          destinationIp: dstIp,
          timestamp: now,
          summary: `${rule.name}: observed ${observedMetric} >= threshold ${rule.threshold} from ${srcIp} in ${rule.windowSeconds}s.`,
          packetIds: inWin.slice(-10).map((r) => r.id),
          metrics: { observed: observedMetric, threshold: rule.threshold, windowSeconds: rule.windowSeconds },
        });
      }
    }
  }

  // 2. Z-Score Engine
  const latestTenSecCount = recentWindowRecords.filter((r) => r.timestamp >= now - 10_000).length;
  const zScoreResult = computeZScore(latestTenSecCount, historicalWindowCounts, zScoreConfig);
  if (zScoreResult.isAnomaly && recentWindowRecords.length > 0) {
    let topSrc = recentWindowRecords[recentWindowRecords.length - 1].sourceIp;
    let topDst = recentWindowRecords[recentWindowRecords.length - 1].destinationIp;
    let maxPkts = 0;
    for (const [src, recs] of bySource.entries()) {
      const cnt = recs.filter((r) => r.timestamp >= now - 10_000).length;
      if (cnt > maxPkts) {
        maxPkts = cnt;
        topSrc = src;
        topDst = recs[recs.length - 1].destinationIp;
      }
    }
    evidences.push({
      id: `ev-zscore-${topSrc}-${now}`,
      engine: 'ZScoreEngine',
      scenario: 'Abnormal Rate',
      severity: Math.abs(zScoreResult.zScore) >= zScoreConfig.sensitivityThreshold + 1.5 ? 'Critical' : 'High',
      score: zScoreResult.zScore,
      threshold: zScoreConfig.sensitivityThreshold,
      sourceIp: topSrc,
      destinationIp: topDst,
      timestamp: now,
      summary: `Z-Score traffic rate spike: ${zScoreResult.explanation}`,
      packetIds: recentWindowRecords.slice(-8).map((r) => r.id),
      metrics: {
        zScore: zScoreResult.zScore,
        mean: zScoreResult.mean,
        stdDev: zScoreResult.stdDev,
        observed: zScoreResult.observed,
      },
    });
  }

  // 3. Isolation Forest ML Engine
  const ifThreshold = isolationForest.getConfig().anomalyThreshold;
  for (const [srcIp, recs] of bySource.entries()) {
    const recentSrc = recs.filter((r) => r.timestamp >= now - 10_000);
    if (recentSrc.length === 0) continue;
    const uniquePorts = new Set(recentSrc.map((r) => r.destinationPort)).size;
    const sampleRec = recentSrc[recentSrc.length - 1];
    const vec = extractTrafficFeatureVector(sampleRec, recentSrc.length, uniquePorts);
    const anomalyScore = isolationForest.score(vec);

    if (anomalyScore >= ifThreshold && (recentSrc.length >= 4 || uniquePorts >= 4 || sampleRec.tcpFlags?.rst)) {
      evidences.push({
        id: `ev-if-${srcIp}-${now}`,
        engine: 'IsolationForest',
        scenario: uniquePorts >= 5 ? 'Port Scan' : sampleRec.tcpFlags?.syn && !sampleRec.tcpFlags?.ack ? 'SYN Flood' : 'Abnormal Rate',
        severity: anomalyScore >= 0.72 ? 'High' : 'Medium',
        score: anomalyScore,
        threshold: ifThreshold,
        sourceIp: srcIp,
        destinationIp: sampleRec.destinationIp,
        timestamp: now,
        summary: `Isolation Forest anomaly score ${anomalyScore.toFixed(3)} >= ${ifThreshold} for ${srcIp} (path-isolation outlier, not probability).`,
        packetIds: recentSrc.slice(-8).map((r) => r.id),
        metrics: {
          anomalyScore,
          threshold: ifThreshold,
          packetsInWindow: recentSrc.length,
          uniqueDstPorts: uniquePorts,
        },
      });
    }
  }

  // 4. Correlation & Deduplication into MaxHeap
  const alertMap = new Map();
  for (const existing of existingAlerts) {
    alertMap.set(`${existing.scenario}|${existing.sourceIp}`, {
      ...existing,
      engines: [...existing.engines],
      evidences: [...existing.evidences],
      relatedFlowKeys: [...existing.relatedFlowKeys],
      analystNotes: [...existing.analystNotes],
    });
  }

  for (const ev of evidences) {
    const key = `${ev.scenario}|${ev.sourceIp}`;
    const existing = alertMap.get(key);
    const weight = SEVERITY_WEIGHT[ev.severity];
    if (existing && existing.status !== 'Resolved' && existing.status !== 'False Positive') {
      const alreadyHasSameEngineRecent = existing.evidences.some(
        (e) => e.engine === ev.engine && Math.abs(e.timestamp - ev.timestamp) < 3000
      );
      if (!alreadyHasSameEngineRecent) {
        existing.evidences.unshift(ev);
        if (!existing.engines.includes(ev.engine)) existing.engines.push(ev.engine);
        existing.occurrenceCount += 1;
        existing.lastSeen = Math.max(existing.lastSeen, ev.timestamp);
        if (SEVERITY_WEIGHT[ev.severity] > SEVERITY_WEIGHT[existing.severity]) {
          existing.severity = ev.severity;
        }
        existing.priorityScore = SEVERITY_WEIGHT[existing.severity] + Math.min(20, existing.occurrenceCount * 2);
      }
    } else {
      const id = `ALT-${String(alertMap.size + 1).padStart(4, '0')}`;
      alertMap.set(key, {
        id,
        title: `${ev.scenario} detected from ${ev.sourceIp}`,
        scenario: ev.scenario,
        severity: ev.severity,
        priorityScore: weight + 2,
        status: 'New',
        sourceIp: ev.sourceIp,
        destinationIp: ev.destinationIp,
        firstSeen: ev.timestamp,
        lastSeen: ev.timestamp,
        occurrenceCount: 1,
        engines: [ev.engine],
        evidences: [ev],
        relatedFlowKeys: [],
        analystNotes: [],
      });
    }
  }

  const heap = new MaxHeap((a, b) => {
    if (a.priorityScore !== b.priorityScore) return a.priorityScore - b.priorityScore;
    return a.lastSeen - b.lastSeen;
  });
  const alerts = Array.from(alertMap.values());
  for (const alert of alerts) heap.insert(alert);

  return { evidences, alerts: heap.topK(alerts.length), zScoreResult, priorityHeap: heap };
}
