using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;

namespace NetGuard.Analytics;

public static class PlaybookAndIncidentFactory
{
    public static IncidentRecord CreateIncidentFromAlert(AlertItem alert, string assignedAnalyst)
    {
        var now = DateTimeOffset.UtcNow;
        var (firstRespMins, resolveMins) = alert.Severity switch
        {
            AlertSeverity.Critical => (15, 120),
            AlertSeverity.High => (30, 240),
            AlertSeverity.Medium => (60, 480),
            _ => (120, 1440)
        };

        var inc = new IncidentRecord
        {
            Id = $"INC-{now.ToUnixTimeMilliseconds() % 100000}",
            Title = alert.Title,
            Severity = alert.Severity,
            Status = IncidentStatus.Open,
            AssignedAnalyst = assignedAnalyst,
            RiskScore = Math.Min(100, Math.Round(alert.PriorityScore, 1)),
            RiskExplanation = $"Correlated from {alert.Evidences.Count} engine(s) with priority {alert.PriorityScore:F0}.",
            PlaybookName = $"{alert.Scenario} Containment Playbook",
            CreatedAt = now,
            SlaFirstResponseDue = now.AddMinutes(firstRespMins),
            SlaResolutionDue = now.AddMinutes(resolveMins)
        };

        inc.AlertIds.Add(alert.Id);
        inc.Timeline.Add(new IncidentTimelineEntry(now, assignedAnalyst, $"Incident initialized from {alert.Id}"));
        inc.PlaybookSteps.Add(new PlaybookStep
        {
            Id = "step-1",
            Title = "Verify Source & Target Flow Provenance",
            Guidance = $"Inspect five-tuple flows involving {alert.SourceIp} -> {alert.DestinationIp}.",
            EvidenceRequired = "Correlated flow keys and packet counters"
        });
        inc.PlaybookSteps.Add(new PlaybookStep
        {
            Id = "step-2",
            Title = "Check Local IP Intelligence Watchlist",
            Guidance = "Determine whether source IP is internal, trusted partner, or external threat indicator.",
            EvidenceRequired = "Watchlist classification record"
        });
        inc.PlaybookSteps.Add(new PlaybookStep
        {
            Id = "step-3",
            Title = "Document Advisory Containment Recommendation",
            Guidance = "Record recommended firewall/ACL action in case notes (NetGuard performs zero auto-blocking).",
            EvidenceRequired = "Signed analyst note and containment status"
        });

        return inc;
    }
}
