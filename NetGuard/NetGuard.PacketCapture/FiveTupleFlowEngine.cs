using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;

namespace NetGuard.PacketCapture;

public sealed class FiveTupleFlowEngine
{
    private readonly Dictionary<string, NetworkFlow> _flows = new(StringComparer.Ordinal);
    private readonly long _idleTimeoutMs;
    private readonly long _expireTimeoutMs;

    public FiveTupleFlowEngine(long idleTimeoutMs = 30_000, long expireTimeoutMs = 120_000)
    {
        _idleTimeoutMs = idleTimeoutMs;
        _expireTimeoutMs = expireTimeoutMs;
    }

    public IReadOnlyCollection<NetworkFlow> Flows => _flows.Values;

    public NetworkFlow Ingest(TrafficRecord record)
    {
        string fwdKey = $"{record.Protocol}:{record.SourceIp}:{record.SourcePort}->{record.DestinationIp}:{record.DestinationPort}";
        string revKey = $"{record.Protocol}:{record.DestinationIp}:{record.DestinationPort}->{record.SourceIp}:{record.SourcePort}";

        if (_flows.TryGetValue(fwdKey, out var existingFwd))
        {
            existingFwd.ForwardPackets += record.PacketCount;
            existingFwd.ForwardBytes += record.ByteCount;
            if (record.Timestamp > existingFwd.LastSeen) existingFwd.LastSeen = record.Timestamp;
            UpdateTcpLifecycle(existingFwd, record);
            existingFwd.State = FlowState.Active;
            return existingFwd;
        }

        if (_flows.TryGetValue(revKey, out var existingRev))
        {
            existingRev.ReversePackets += record.PacketCount;
            existingRev.ReverseBytes += record.ByteCount;
            if (record.Timestamp > existingRev.LastSeen) existingRev.LastSeen = record.Timestamp;
            UpdateTcpLifecycle(existingRev, record);
            existingRev.State = FlowState.Active;
            return existingRev;
        }

        var created = new NetworkFlow
        {
            Key = fwdKey,
            InitiatorIp = record.SourceIp,
            InitiatorPort = record.SourcePort,
            ResponderIp = record.DestinationIp,
            ResponderPort = record.DestinationPort,
            Protocol = record.Protocol,
            ForwardPackets = record.PacketCount,
            ReversePackets = 0,
            ForwardBytes = record.ByteCount,
            ReverseBytes = 0,
            FirstSeen = record.Timestamp,
            LastSeen = record.Timestamp,
            State = FlowState.Active
        };

        UpdateTcpLifecycle(created, record);
        _flows[fwdKey] = created;
        return created;
    }

    public void RefreshStates(DateTimeOffset now)
    {
        foreach (var flow in _flows.Values)
        {
            double ageMs = (now - flow.LastSeen).TotalMilliseconds;
            flow.State = ageMs >= _expireTimeoutMs
                ? FlowState.Expired
                : ageMs >= _idleTimeoutMs
                ? FlowState.Idle
                : FlowState.Active;
        }
    }

    private static void UpdateTcpLifecycle(NetworkFlow flow, TrafficRecord record)
    {
        if (!string.Equals(record.Protocol, "TCP", StringComparison.OrdinalIgnoreCase) || record.Flags is null)
        {
            return;
        }

        if (record.Flags.Rst) flow.TcpLifecycle = TcpLifecycleState.Reset;
        else if (record.Flags.Fin) flow.TcpLifecycle = TcpLifecycleState.FinClosing;
        else if (record.Flags.Syn && record.Flags.Ack) flow.TcpLifecycle = TcpLifecycleState.Established;
        else if (record.Flags.Ack && flow.TcpLifecycle == TcpLifecycleState.SynSent) flow.TcpLifecycle = TcpLifecycleState.Established;
        else if (record.Flags.Syn && flow.TcpLifecycle == TcpLifecycleState.NotApplicable) flow.TcpLifecycle = TcpLifecycleState.SynSent;
    }
}
