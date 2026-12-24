using NetGuard.Domain.Enums;

namespace NetGuard.Domain.Entities;

public sealed record TcpFlags(
    bool Syn = false,
    bool Ack = false,
    bool Fin = false,
    bool Rst = false,
    bool Psh = false);

public sealed record TrafficRecord(
    string Id,
    DateTimeOffset Timestamp,
    string SourceIp,
    string DestinationIp,
    int SourcePort,
    int DestinationPort,
    string Protocol,
    long ByteCount,
    int PacketCount,
    double DurationMs,
    string SourceKind,
    ScenarioKind Scenario,
    TcpFlags? Flags = null,
    bool IsAnomaly = false,
    int IpVersion = 4,
    TrafficDirection Direction = TrafficDirection.Internal);

public sealed class NetworkFlow
{
    public required string Key { get; init; }
    public required string InitiatorIp { get; init; }
    public int InitiatorPort { get; init; }
    public required string ResponderIp { get; init; }
    public int ResponderPort { get; init; }
    public required string Protocol { get; init; }
    public long ForwardPackets { get; set; }
    public long ReversePackets { get; set; }
    public long ForwardBytes { get; set; }
    public long ReverseBytes { get; set; }
    public long TotalPackets => ForwardPackets + ReversePackets;
    public long TotalBytes => ForwardBytes + ReverseBytes;
    public DateTimeOffset FirstSeen { get; init; }
    public DateTimeOffset LastSeen { get; set; }
    public TcpLifecycleState TcpLifecycle { get; set; } = TcpLifecycleState.NotApplicable;
    public FlowState State { get; set; } = FlowState.Active;
}
