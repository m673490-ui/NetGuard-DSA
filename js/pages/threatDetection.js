import { runDsaMicroBenchmarks } from '../core/dsa.js';
import { esc, icon } from '../dom.js';
import { store } from '../state.js';

export function renderThreatDetectionPage() {
  const tab = store.ui.threatTab || 'rules';
  const canEdit = store.can('configure_rules');
  const { ruleProfile, rules, ruleHistory, zScoreConfig, lastZScoreResult, ifConfig, ifEvaluation, packetQueueStats, flows, devices, alerts, auditLogs } = store;
  const benchmarks = store.ui.dsaBenchmarks;

  const tabsHtml = `
    <div class="seg-tabs">
      ${[
        ['rules', 'Rule Engine'],
        ['zscore', 'Statistical Z-Score'],
        ['ml', 'Isolation Forest ML'],
        ['dsa', 'Custom DSA & Benchmarks'],
      ]
        .map(
          ([id, lbl]) => `
        <button type="button" class="seg-tab ${tab === id ? 'active' : ''}" data-action="threat-tab" data-tab="${id}">${lbl}</button>`
        )
        .join('')}
    </div>`;

  let bodyHtml = '';

  if (tab === 'rules') {
    bodyHtml = `
      <div class="card stack-sm">
        <div class="flex-between">
          <div>
            <h3 class="section-title">Configurable Detection Rule Engine</h3>
            <p class="text-xs text-subtle">Tune thresholds, windows, severities, and whitelisted IPs with instant versioning and rollback.</p>
          </div>
          <div class="inline-row">
            ${['Conservative', 'Balanced', 'Strict']
              .map(
                (p) => `
              <button
                type="button"
                class="btn ${ruleProfile === p ? 'btn-outline-sky' : ''}"
                data-action="rule-profile"
                data-profile="${p}"
                ${canEdit ? '' : 'disabled'}
              >${p}</button>`
              )
              .join('')}
          </div>
        </div>

        <div class="table-wrap">
          <table class="ng-table">
            <thead>
              <tr>
                <th>Enabled</th>
                <th>Rule</th>
                <th>Threshold</th>
                <th>Window (s)</th>
                <th>Severity</th>
                <th>Whitelist IP</th>
                <th>Version</th>
              </tr>
            </thead>
            <tbody>
              ${rules
                .map(
                  (r) => `
                <tr>
                  <td>
                    <input type="checkbox" ${r.enabled ? 'checked' : ''} data-action="rule-toggle" data-rule-id="${esc(r.id)}" ${canEdit ? '' : 'disabled'} />
                  </td>
                  <td>
                    <div class="font-semibold text-primary">${esc(r.name)}</div>
                    <div class="text-subtle">${esc(r.description)}</div>
                  </td>
                  <td>
                    <input type="number" class="input font-mono" style="width:84px" value="${r.threshold}" data-action="rule-threshold" data-rule-id="${esc(r.id)}" ${canEdit ? '' : 'disabled'} />
                  </td>
                  <td>
                    <input type="number" class="input font-mono" style="width:74px" value="${r.windowSeconds}" data-action="rule-window" data-rule-id="${esc(r.id)}" ${canEdit ? '' : 'disabled'} />
                  </td>
                  <td>
                    <select class="select" style="width:auto" data-action="rule-severity" data-rule-id="${esc(r.id)}" ${canEdit ? '' : 'disabled'}>
                      ${['Critical', 'High', 'Medium', 'Low'].map((s) => `<option value="${s}" ${r.severity === s ? 'selected' : ''}>${s}</option>`).join('')}
                    </select>
                  </td>
                  <td>
                    <input type="text" class="input font-mono" style="width:140px" placeholder="Add IP + Enter" data-action="rule-whitelist" data-rule-id="${esc(r.id)}" ${canEdit ? '' : 'disabled'} />
                  </td>
                  <td class="font-mono text-subtle">v${r.version}</td>
                </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>

        ${
          ruleHistory.length > 0
            ? `
          <div class="divider-top">
            <h4 class="sub-title" style="margin-bottom:8px">Version History &amp; Restore</h4>
            <div class="stack-xs table-scroll-sm">
              ${ruleHistory
                .slice(0, 6)
                .map(
                  (snap, i) => `
                <div class="widget-cust-item">
                  <span class="font-mono text-subtle">${esc(snap.name)} v${snap.version} (thr=${snap.threshold}, win=${snap.windowSeconds}s, ${esc(snap.severity)})</span>
                  <button type="button" class="btn btn-sm" data-action="rule-restore" data-snap-idx="${i}" ${canEdit ? '' : 'disabled'}>
                    ${icon('rotateCcw', 'ng-icon ng-icon-xs')}
                    <span>Restore</span>
                  </button>
                </div>`
                )
                .join('')}
            </div>
          </div>`
            : ''
        }
      </div>`;
  } else if (tab === 'zscore') {
    bodyHtml = `
      <div class="grid-2">
        <div class="card card-lg stack-sm">
          <h3 class="section-title">Z-Score Statistical Anomaly Configuration</h3>
          <p class="text-xs text-subtle">
            Flags traffic surges when z = (observed - mean) / stdDev exceeds the sensitivity threshold. Handles zero variance and insufficient sample counts explicitly.
          </p>
          <div class="field">
            <label class="field-label">Sensitivity Threshold (Z): ${zScoreConfig.sensitivityThreshold}</label>
            <input id="ng-z-thr" type="number" step="0.1" min="1" max="6" class="input font-mono" value="${zScoreConfig.sensitivityThreshold}" />
          </div>
          <div class="field">
            <label class="field-label">Minimum Baseline Samples</label>
            <input id="ng-z-min" type="number" min="2" max="20" class="input font-mono" value="${zScoreConfig.minSamples}" />
          </div>
          <label class="checkbox-row">
            <input id="ng-z-enabled" type="checkbox" ${zScoreConfig.enabled ? 'checked' : ''} />
            <span>Enable Statistical Z-Score Engine</span>
          </label>
        </div>

        <div class="card card-lg stack-sm">
          <h3 class="section-title">Latest Evaluation</h3>
          <div class="kv-row"><span class="text-subtle">Status</span><span class="text-sky">${esc(lastZScoreResult.status)}</span></div>
          <div class="kv-row"><span class="text-subtle">Z-Score</span><span class="text-primary">${lastZScoreResult.zScore}</span></div>
          <div class="kv-row"><span class="text-subtle">Observed / Mean</span><span class="text-primary">${lastZScoreResult.observed} / ${lastZScoreResult.mean}</span></div>
          <div class="kv-row"><span class="text-subtle">Std Dev / Samples</span><span class="text-primary">${lastZScoreResult.stdDev} / ${lastZScoreResult.sampleCount}</span></div>
          <div class="inset-box text-muted">${esc(lastZScoreResult.explanation)}</div>
        </div>
      </div>`;
  } else if (tab === 'ml') {
    bodyHtml = `
      <div class="grid-2">
        <div class="card card-lg stack-sm">
          <h3 class="section-title">Deterministic Isolation Forest Parameters</h3>
          <p class="text-xs text-subtle">
            Pure JS/C# seeded ensemble trained on synthetic labeled baseline + anomaly feature vectors. Metrics below reflect synthetic evaluation only.
          </p>
          <div class="grid-3" style="gap:10px">
            <div class="field">
              <label class="field-label">Trees</label>
              <input id="ng-if-trees" type="number" min="8" max="64" class="input font-mono" value="${ifConfig.numTrees}" />
            </div>
            <div class="field">
              <label class="field-label">Subsample</label>
              <input id="ng-if-sub" type="number" min="16" max="128" class="input font-mono" value="${ifConfig.subSampleSize}" />
            </div>
            <div class="field">
              <label class="field-label">Threshold</label>
              <input id="ng-if-thr" type="number" step="0.02" min="0.4" max="0.9" class="input font-mono" value="${ifConfig.anomalyThreshold}" />
            </div>
          </div>
          <div>
            <button type="button" class="btn btn-primary" data-action="if-retrain">Retrain Model on Synthetic Dataset</button>
          </div>
        </div>

        <div class="card card-lg stack-sm">
          <h3 class="section-title">Synthetic Benchmark Metrics (Model v${esc(ifEvaluation.modelVersion)})</h3>
          <div class="grid-2-tight">
            <div class="inset-box"><div class="text-subtle">Precision</div><div class="font-mono text-lg font-bold text-primary">${ifEvaluation.precision}</div></div>
            <div class="inset-box"><div class="text-subtle">Recall</div><div class="font-mono text-lg font-bold text-primary">${ifEvaluation.recall}</div></div>
            <div class="inset-box"><div class="text-subtle">F1 Score</div><div class="font-mono text-lg font-bold text-sky">${ifEvaluation.f1Score}</div></div>
            <div class="inset-box"><div class="text-subtle">FPR</div><div class="font-mono text-lg font-bold text-amber">${ifEvaluation.falsePositiveRate}</div></div>
          </div>
          <p class="text-11 text-subtle">
            Matrix: TP=${ifEvaluation.truePositives}, FP=${ifEvaluation.falsePositives}, TN=${ifEvaluation.trueNegatives}, FN=${ifEvaluation.falseNegatives} · ${ifEvaluation.trainingSamples} samples · Trained ${esc(new Date(ifEvaluation.lastTrainedAt).toLocaleTimeString())}
          </p>
        </div>
      </div>`;
  } else {
    bodyHtml = `
      <div class="stack">
        <div class="grid-5">
          <div class="card"><div class="text-xs text-subtle">CircularQueue</div><div class="font-mono text-lg font-bold text-primary" style="margin-top:4px">${packetQueueStats.size} / ${packetQueueStats.capacity}</div></div>
          <div class="card"><div class="text-xs text-subtle">Flow Hash Table</div><div class="font-mono text-lg font-bold text-primary" style="margin-top:4px">${flows.length} flows</div></div>
          <div class="card"><div class="text-xs text-subtle">Alert MaxHeap</div><div class="font-mono text-lg font-bold text-primary" style="margin-top:4px">${alerts.length} alerts</div></div>
          <div class="card"><div class="text-xs text-subtle">Topology Graph</div><div class="font-mono text-lg font-bold text-primary" style="margin-top:4px">${devices.length} nodes</div></div>
          <div class="card"><div class="text-xs text-subtle">Audit LinkedList</div><div class="font-mono text-lg font-bold text-primary" style="margin-top:4px">${auditLogs.length} entries</div></div>
        </div>

        <div class="card card-lg stack-sm">
          <div class="flex-between">
            <div>
              <h3 class="section-title">Custom DSA vs Built-in Micro-Benchmarks</h3>
              <p class="text-xs text-subtle">Executes live 5,000-item benchmarks directly in this browser engine (no fabricated static numbers).</p>
            </div>
            <button type="button" class="btn btn-primary" data-action="dsa-run">
              ${icon('play', 'ng-icon ng-icon-sm')}
              <span>Run Live Benchmarks</span>
            </button>
          </div>
          ${
            benchmarks
              ? `
            <div class="table-wrap">
              <table class="ng-table">
                <thead>
                  <tr>
                    <th>Benchmark</th>
                    <th>Items</th>
                    <th>Custom (ms)</th>
                    <th>Built-in (ms)</th>
                    <th>Complexity</th>
                    <th>Notes</th>
                  </tr>
                </thead>
                <tbody>
                  ${benchmarks
                    .map(
                      (b) => `
                    <tr>
                      <td class="font-semibold text-primary">${esc(b.name)}</td>
                      <td class="font-mono text-muted">${b.itemCount.toLocaleString()}</td>
                      <td class="font-mono text-sky">${b.customMs}</td>
                      <td class="font-mono text-subtle">${b.builtinMs}</td>
                      <td class="font-mono text-subtle">${esc(b.complexity)}</td>
                      <td class="text-subtle">${esc(b.notes)}</td>
                    </tr>`
                    )
                    .join('')}
                </tbody>
              </table>
            </div>`
              : ''
          }
        </div>
      </div>`;
  }

  return `<div class="stack">${tabsHtml}${bodyHtml}</div>`;
}

export function bindThreatDetectionPage(root) {
  root.querySelectorAll('[data-action="threat-tab"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.threatTab = btn.getAttribute('data-tab') || 'rules';
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="rule-profile"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const p = btn.getAttribute('data-profile');
      if (p) store.applyRuleProfile(p);
    });
  });

  root.querySelectorAll('[data-action="rule-toggle"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-rule-id');
      if (id) store.updateRule(id, { enabled: el.checked });
    });
  });

  root.querySelectorAll('[data-action="rule-threshold"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-rule-id');
      if (id) store.updateRule(id, { threshold: Number(el.value) });
    });
  });

  root.querySelectorAll('[data-action="rule-window"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-rule-id');
      if (id) store.updateRule(id, { windowSeconds: Number(el.value) });
    });
  });

  root.querySelectorAll('[data-action="rule-severity"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-rule-id');
      if (id) store.updateRule(id, { severity: el.value });
    });
  });

  root.querySelectorAll('[data-action="rule-whitelist"]').forEach((el) => {
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && el.value.trim()) {
        const id = el.getAttribute('data-rule-id');
        const rule = store.rules.find((r) => r.id === id);
        if (rule) {
          store.updateRule(id, { whitelistIps: [...rule.whitelistIps, el.value.trim()] });
        }
      }
    });
  });

  root.querySelectorAll('[data-action="rule-restore"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-snap-idx'));
      const snap = store.ruleHistory[idx];
      if (snap) store.restoreRuleSnapshot(snap);
    });
  });

  const zThr = root.querySelector('#ng-z-thr');
  if (zThr) zThr.addEventListener('change', () => store.setZScoreConfig({ ...store.zScoreConfig, sensitivityThreshold: Number(zThr.value) }));
  const zMin = root.querySelector('#ng-z-min');
  if (zMin) zMin.addEventListener('change', () => store.setZScoreConfig({ ...store.zScoreConfig, minSamples: Number(zMin.value) }));
  const zEn = root.querySelector('#ng-z-enabled');
  if (zEn) zEn.addEventListener('change', () => store.setZScoreConfig({ ...store.zScoreConfig, enabled: zEn.checked }));

  const ifTrees = root.querySelector('#ng-if-trees');
  if (ifTrees) ifTrees.addEventListener('change', () => store.updateIfConfig({ ...store.ifConfig, numTrees: Number(ifTrees.value) }));
  const ifSub = root.querySelector('#ng-if-sub');
  if (ifSub) ifSub.addEventListener('change', () => store.updateIfConfig({ ...store.ifConfig, subSampleSize: Number(ifSub.value) }));
  const ifThr = root.querySelector('#ng-if-thr');
  if (ifThr) ifThr.addEventListener('change', () => store.updateIfConfig({ ...store.ifConfig, anomalyThreshold: Number(ifThr.value) }));

  const retrainBtn = root.querySelector('[data-action="if-retrain"]');
  if (retrainBtn) retrainBtn.addEventListener('click', () => store.retrainIsolationForest());

  const dsaBtn = root.querySelector('[data-action="dsa-run"]');
  if (dsaBtn) {
    dsaBtn.addEventListener('click', () => {
      store.ui.dsaBenchmarks = runDsaMicroBenchmarks(5000);
      store.notify();
    });
  }
}
