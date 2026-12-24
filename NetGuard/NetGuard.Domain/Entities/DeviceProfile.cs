using NetGuard.Domain.Enums;

namespace NetGuard.Domain.Entities;

public sealed record ImportanceWeights(
    double TrafficVolume = 0.25,
    double NetworkCentrality = 0.20,
    double CommunicationFrequency = 0.15,
    double DeviceRole = 0.20,
    double AdminCriticality = 0.10,
    double HistoricalBehavior = 0.10);

public sealed record DeviceImportanceBreakdown(
    double TotalScore,
    double TrafficVolumeScore,
    double NetworkCentralityScore,
    double CommunicationFrequencyScore,
    double DeviceRoleScore,
    double AdminCriticalityScore,
    double HistoricalBehaviorScore,
    string Explanation);

public sealed record DeviceProvenance(
    ProvenanceKind Ip = ProvenanceKind.Observed,
    ProvenanceKind Mac = ProvenanceKind.Inferred,
    ProvenanceKind Category = ProvenanceKind.Inferred);

public sealed class DeviceProfile
{
    public required string Id { get; init; }
    public required string IpAddress { get; init; }
    public int IpVersion { get; init; } = 4;
    public required string Subnet { get; init; }
    public int VlanId { get; init; } = 10;
    public required string Hostname { get; set; }
    public required string MacAddress { get; set; }
    public required string Manufacturer { get; set; }
    public DeviceCategory Category { get; set; } = DeviceCategory.Unknown;
    public DeviceStatus Status { get; set; } = DeviceStatus.Online;
    public DateTimeOffset FirstSeen { get; init; }
    public DateTimeOffset LastSeen { get; set; }
    public long TotalBytes { get; set; }
    public long TotalPackets { get; set; }
    public int AnomalyCount { get; set; }
    public double AdminCriticality { get; set; } = 50;
    public List<string> Partners { get; } = new();
    public DeviceProvenance Provenance { get; set; } = new();
    public DeviceImportanceBreakdown Importance { get; set; } = new(0, 0, 0, 0, 0, 0, 0, string.Empty);
}

public sealed record NetworkHealthBreakdown(
    int Score,
    string Category,
    double DeviceAvailability,
    double FailureRateHealth,
    double TrafficStability,
    double AnomalyHeadroom,
    double Connectivity,
    double TopologyHealth,
    string Explanation);
