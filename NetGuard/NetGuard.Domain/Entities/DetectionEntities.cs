using NetGuard.Domain.Enums;

namespace NetGuard.Domain.Entities;

public sealed record DetectionRule(
    string Id,
    string Name,
    string Description,
    bool Enabled,
    double Threshold,
    AlertSeverity Severity,
    string MetricKey,
    RuleSensitivityProfile Profile = RuleSensitivityProfile.Balanced);

public sealed record ZScoreResult(
    bool SufficientSamples,
    bool ZeroVariance,
    double Mean,
    double StandardDeviation,
    double CurrentValue,
    double ZScore,
    bool IsAnomaly,
    string Explanation);

public sealed record IsolationForestEvaluation(
    int TreesCount,
    int SampleSize,
    double AnomalyThreshold,
    double Precision,
    double Recall,
    double F1Score,
    double FalsePositiveRate,
    int EvaluatedSamples);

public sealed record AlertEvidence(
    string Id,
    DetectionEngineKind Engine,
    string? RuleId,
    double Score,
    double Threshold,
    string Summary,
    IReadOnlyList<string> PacketIds);

public sealed class AlertItem : IComparable<AlertItem>
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public AlertSeverity Severity { get; set; }
    public AlertStatus Status { get; set; } = AlertStatus.New;
    public required string SourceIp { get; init; }
    public required string DestinationIp { get; init; }
    public ScenarioKind Scenario { get; init; }
    public double PriorityScore { get; set; }
    public int OccurrenceCount { get; set; } = 1;
    public DateTimeOffset FirstSeen { get; init; }
    public DateTimeOffset LastSeen { get; set; }
    public string? LinkedIncidentId { get; set; }
    public List<DetectionEngineKind> Engines { get; } = new();
    public List<AlertEvidence> Evidences { get; } = new();
    public List<string> AnalystNotes { get; } = new();

    public int CompareTo(AlertItem? other)
    {
        if (other is null) return 1;
        int cmp = PriorityScore.CompareTo(other.PriorityScore);
        return cmp != 0 ? cmp : LastSeen.CompareTo(other.LastSeen);
    }
}

public sealed class PlaybookStep
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required string Guidance { get; init; }
    public required string EvidenceRequired { get; init; }
    public bool Completed { get; set; }
}

public sealed record IncidentNote(string Author, string Text, DateTimeOffset CreatedAt);
public sealed record IncidentTimelineEntry(DateTimeOffset Timestamp, string Actor, string Action);

public sealed class IncidentRecord
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public AlertSeverity Severity { get; init; }
    public IncidentStatus Status { get; set; } = IncidentStatus.Open;
    public required string AssignedAnalyst { get; set; }
    public double RiskScore { get; init; }
    public required string RiskExplanation { get; init; }
    public required string PlaybookName { get; init; }
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset SlaFirstResponseDue { get; init; }
    public DateTimeOffset SlaResolutionDue { get; init; }
    public DateTimeOffset? FirstRespondedAt { get; set; }
    public List<string> AlertIds { get; } = new();
    public List<PlaybookStep> PlaybookSteps { get; } = new();
    public List<IncidentNote> Notes { get; } = new();
    public List<IncidentTimelineEntry> Timeline { get; } = new();
}
