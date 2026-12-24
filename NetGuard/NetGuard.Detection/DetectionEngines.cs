using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.DSA;

namespace NetGuard.Detection;

public static class ZScoreEngine
{
    public static ZScoreResult Evaluate(IReadOnlyList<double> baselineValues, double currentValue, double zThreshold = 2.6)
    {
        if (baselineValues.Count < 10)
        {
            return new ZScoreResult(
                SufficientSamples: false,
                ZeroVariance: false,
                Mean: 0,
                StandardDeviation: 0,
                CurrentValue: currentValue,
                ZScore: 0,
                IsAnomaly: false,
                Explanation: $"InsufficientSamples: {baselineValues.Count}/10 baseline intervals observed; statistical detection suppressed.");
        }

        double mean = baselineValues.Average();
        double variance = baselineValues.Sum(v => Math.Pow(v - mean, 2)) / baselineValues.Count;
        double stdDev = Math.Sqrt(variance);

        if (stdDev <= 1e-9)
        {
            return new ZScoreResult(
                SufficientSamples: true,
                ZeroVariance: true,
                Mean: Math.Round(mean, 2),
                StandardDeviation: 0,
                CurrentValue: currentValue,
                ZScore: 0,
                IsAnomaly: false,
                Explanation: "ZeroVariance: baseline standard deviation is zero; division by zero prevented.");
        }

        double z = (currentValue - mean) / stdDev;
        bool anomaly = Math.Abs(z) >= zThreshold;
        return new ZScoreResult(
            SufficientSamples: true,
            ZeroVariance: false,
            Mean: Math.Round(mean, 2),
            StandardDeviation: Math.Round(stdDev, 2),
            CurrentValue: Math.Round(currentValue, 2),
            ZScore: Math.Round(z, 2),
            IsAnomaly: anomaly,
            Explanation: anomaly
                ? $"Z={z:F2} exceeded |{zThreshold:F1}| (μ={mean:F1}, σ={stdDev:F1}, x={currentValue:F1})."
                : $"Within baseline envelope (Z={z:F2}, μ={mean:F1}, σ={stdDev:F1}).");
    }
}

public sealed class IsolationForestEngine
{
    private sealed class TreeNode
    {
        public int SplitFeature { get; init; } = -1;
        public double SplitValue { get; init; }
        public TreeNode? Left { get; init; }
        public TreeNode? Right { get; init; }
        public int Size { get; init; }
    }

    private readonly List<TreeNode> _trees = new();
    private readonly int _sampleSize;
    private readonly double _threshold;
    private readonly Random _rng = new(1337);

    public IsolationForestEngine(int treesCount = 40, int sampleSize = 64, double threshold = 0.58)
    {
        _sampleSize = sampleSize;
        _threshold = threshold;
        TrainDefaultSyntheticBaseline(treesCount);
    }

    public static double[] ExtractFeatures(TrafficRecord r) =>
    [
        Math.Min(1.0, r.ByteCount / 20_000.0),
        Math.Min(1.0, r.PacketCount / 100.0),
        r.Flags is { Syn: true, Ack: false } ? 1.0 : 0.0,
        r.DestinationPort > 1024 ? 0.8 : r.DestinationPort == 0 ? 1.0 : 0.1
    ];

    public double Score(TrafficRecord record)
    {
        if (_trees.Count == 0) return 0;
        var x = ExtractFeatures(record);
        double avgPath = _trees.Average(t => PathLength(x, t, 0));
        double c = AveragePathLength(_sampleSize);
        return Math.Round(Math.Pow(2.0, -avgPath / c), 4);
    }

    public IsolationForestEvaluation EvaluateSyntheticDataset()
    {
        var dataset = BuildSyntheticDataset(120);
        int tp = 0, fp = 0, tn = 0, fn = 0;

        foreach (var (record, labelAnomaly) in dataset)
        {
            bool pred = Score(record) >= _threshold;
            if (pred && labelAnomaly) tp++;
            else if (pred && !labelAnomaly) fp++;
            else if (!pred && !labelAnomaly) tn++;
            else fn++;
        }

        double precision = tp + fp == 0 ? 0 : (double)tp / (tp + fp);
        double recall = tp + fn == 0 ? 0 : (double)tp / (tp + fn);
        double f1 = precision + recall == 0 ? 0 : 2 * precision * recall / (precision + recall);
        double fpr = fp + tn == 0 ? 0 : (double)fp / (fp + tn);

        return new IsolationForestEvaluation(
            TreesCount: _trees.Count,
            SampleSize: _sampleSize,
            AnomalyThreshold: _threshold,
            Precision: Math.Round(precision, 3),
            Recall: Math.Round(recall, 3),
            F1Score: Math.Round(f1, 3),
            FalsePositiveRate: Math.Round(fpr, 3),
            EvaluatedSamples: dataset.Count);
    }

    private void TrainDefaultSyntheticBaseline(int treesCount)
    {
        var pool = BuildTrainingPool(200);
        int maxDepth = (int)Math.Ceiling(Math.Log2(_sampleSize));
        _trees.Clear();

        for (int t = 0; t < treesCount; t++)
        {
            var sample = Enumerable.Range(0, _sampleSize)
                .Select(_ => pool[_rng.Next(pool.Count)])
                .ToList();
            _trees.Add(BuildTree(sample, 0, maxDepth));
        }
    }

    private TreeNode BuildTree(List<double[]> data, int depth, int maxDepth)
    {
        if (depth >= maxDepth || data.Count <= 1)
        {
            return new TreeNode { Size = data.Count };
        }

        int feature = _rng.Next(data[0].Length);
        double min = data.Min(d => d[feature]);
        double max = data.Max(d => d[feature]);
        if (Math.Abs(max - min) <= 1e-9)
        {
            return new TreeNode { Size = data.Count };
        }

        double split = min + _rng.NextDouble() * (max - min);
        var left = data.Where(d => d[feature] < split).ToList();
        var right = data.Where(d => d[feature] >= split).ToList();

        return new TreeNode
        {
            SplitFeature = feature,
            SplitValue = split,
            Left = BuildTree(left, depth + 1, maxDepth),
            Right = BuildTree(right, depth + 1, maxDepth),
            Size = data.Count
        };
    }

    private static double PathLength(double[] x, TreeNode node, int depth)
    {
        if (node.SplitFeature < 0 || node.Left is null || node.Right is null)
        {
            return depth + AveragePathLength(node.Size);
        }

        return x[node.SplitFeature] < node.SplitValue
            ? PathLength(x, node.Left, depth + 1)
            : PathLength(x, node.Right, depth + 1);
    }

    private static double AveragePathLength(int n)
    {
        if (n <= 1) return 0;
        if (n == 2) return 1;
        return 2.0 * (Math.Log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n);
    }

    private List<double[]> BuildTrainingPool(int count)
    {
        var list = new List<double[]>(count);
        for (int i = 0; i < count; i++)
        {
            bool rareHandshake = i % 15 == 0;
            bool mildContamination = i % 25 == 0;
            list.Add(mildContamination
                ? new[] { 0.85, 0.9, 1.0, 0.9 }
                : new[] { 0.04 + _rng.NextDouble() * 0.08, 0.03 + _rng.NextDouble() * 0.06, rareHandshake ? 1.0 : 0.0, 0.1 });
        }
        return list;
    }

    private List<(TrafficRecord Record, bool IsAnomaly)> BuildSyntheticDataset(int count)
    {
        var dataset = new List<(TrafficRecord, bool)>(count);
        for (int i = 0; i < count; i++)
        {
            bool anomaly = i % 4 == 0;
            var rec = new TrafficRecord(
                Id: $"eval-{i}",
                Timestamp: DateTimeOffset.UtcNow,
                SourceIp: anomaly ? "198.51.100.77" : "10.0.1.10",
                DestinationIp: "10.0.1.1",
                SourcePort: 50000 + i,
                DestinationPort: anomaly ? 4444 : 443,
                Protocol: "TCP",
                ByteCount: anomaly ? 18500 : 420,
                PacketCount: anomaly ? 90 : 3,
                DurationMs: 10,
                SourceKind: "SyntheticEval",
                Scenario: anomaly ? ScenarioKind.SynFlood : ScenarioKind.Normal,
                Flags: anomaly ? new TcpFlags(Syn: true, Ack: false) : new TcpFlags(Ack: true));
            dataset.Add((rec, anomaly));
        }
        return dataset;
    }
}

public sealed class DetectionPipeline
{
    public static IReadOnlyList<DetectionRule> CreateDefaultRules() =>
    [
        new("RULE-01", "SYN Flood Threshold", "Detects excessive half-open TCP SYN packets.", true, 12, AlertSeverity.Critical, "synRate"),
        new("RULE-02", "Port Scan Fanout", "Detects single source probing many distinct destination ports.", true, 8, AlertSeverity.High, "distinctPorts"),
        new("RULE-03", "Byte Rate Spike", "Flags burst volume per interval above threshold.", true, 12000, AlertSeverity.High, "maxBytes"),
        new("RULE-04", "Unsupported Protocol", "Flags unexpected non-standard protocol identifiers.", true, 1, AlertSeverity.Medium, "unknownProto")
    ];

    public (MaxHeap<AlertItem> Queue, ZScoreResult ZScore) AnalyzeBatch(
        IReadOnlyList<TrafficRecord> batch,
        IReadOnlyList<double> baselineRates,
        IReadOnlyList<DetectionRule> rules,
        IsolationForestEngine forest)
    {
        var heap = new MaxHeap<AlertItem>();
        var z = ZScoreEngine.Evaluate(baselineRates, batch.Sum(b => b.PacketCount));
        if (batch.Count == 0) return (heap, z);

        var synCount = batch.Count(r => r.Flags is { Syn: true, Ack: false });
        var distinctPorts = batch.Select(r => r.DestinationPort).Distinct().Count();
        var maxBytes = batch.Max(r => r.ByteCount);
        var first = batch[0];

        var evidences = new List<AlertEvidence>();
        var ruleSyn = rules.FirstOrDefault(r => r.Id == "RULE-01" && r.Enabled);
        if (ruleSyn is not null && synCount >= ruleSyn.Threshold)
        {
            evidences.Add(new AlertEvidence($"ev-{Guid.NewGuid():N}", DetectionEngineKind.RuleBased, ruleSyn.Id, synCount, ruleSyn.Threshold,
                $"SYN flood rule triggered ({synCount} half-open packets).", batch.Select(b => b.Id).Take(5).ToList()));
        }

        var ruleScan = rules.FirstOrDefault(r => r.Id == "RULE-02" && r.Enabled);
        if (ruleScan is not null && distinctPorts >= ruleScan.Threshold)
        {
            evidences.Add(new AlertEvidence($"ev-{Guid.NewGuid():N}", DetectionEngineKind.RuleBased, ruleScan.Id, distinctPorts, ruleScan.Threshold,
                $"Port scan fanout detected across {distinctPorts} ports.", batch.Select(b => b.Id).Take(5).ToList()));
        }

        if (z.IsAnomaly)
        {
            evidences.Add(new AlertEvidence($"ev-{Guid.NewGuid():N}", DetectionEngineKind.StatisticalZScore, null, z.ZScore, 2.6,
                z.Explanation, batch.Select(b => b.Id).Take(5).ToList()));
        }

        double maxMl = batch.Max(forest.Score);
        if (maxMl >= 0.58)
        {
            evidences.Add(new AlertEvidence($"ev-{Guid.NewGuid():N}", DetectionEngineKind.IsolationForest, null, maxMl, 0.58,
                $"Isolation Forest anomaly score {maxMl:F2} exceeded 0.58.", batch.Select(b => b.Id).Take(5).ToList()));
        }

        var ruleBytes = rules.FirstOrDefault(r => r.Id == "RULE-03" && r.Enabled);
        if (ruleBytes is not null && maxBytes >= ruleBytes.Threshold)
        {
            evidences.Add(new AlertEvidence($"ev-{Guid.NewGuid():N}", DetectionEngineKind.RuleBased, ruleBytes.Id, maxBytes, ruleBytes.Threshold,
                $"Packet burst {maxBytes} bytes exceeded {ruleBytes.Threshold}.", batch.Select(b => b.Id).Take(5).ToList()));
        }

        if (evidences.Count > 0)
        {
            var sev = evidences.Count >= 2 || synCount >= 12 ? AlertSeverity.Critical : AlertSeverity.High;
            var alert = new AlertItem
            {
                Id = $"ALT-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() % 100000}",
                Title = $"{first.Scenario} Activity Detected ({evidences.Count} engine hits)",
                Severity = sev,
                SourceIp = first.SourceIp,
                DestinationIp = first.DestinationIp,
                Scenario = first.Scenario,
                PriorityScore = (int)sev * 25 + evidences.Count * 10,
                FirstSeen = first.Timestamp,
                LastSeen = batch[^1].Timestamp
            };
            foreach (var ev in evidences)
            {
                alert.Evidences.Add(ev);
                if (!alert.Engines.Contains(ev.Engine)) alert.Engines.Add(ev.Engine);
            }
            heap.Push(alert);
        }

        return (heap, z);
    }
}
