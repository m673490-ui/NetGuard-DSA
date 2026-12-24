using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.Domain.Interfaces;
using NetGuard.Shared;

namespace NetGuard.PacketCapture;

public sealed class TrafficSimulatorService : ITrafficSimulator
{
    private readonly Random _rng = new(42);
    private static readonly string[] InternalHosts =
    {
        "10.0.1.1", "10.0.1.10", "10.0.1.15", "10.0.2.20",
        "192.168.10.12", "192.168.10.18", "192.168.10.24",
        "2001:db8:10::1", "2001:db8:10::14", "2001:db8:20::10"
    };

    public IReadOnlyList<TrafficRecord> CreateSeededBaseline()
        => GenerateBatch(ScenarioKind.Normal, 24);

    public IReadOnlyList<TrafficRecord> GenerateBatch(ScenarioKind scenario, int count = 12)
    {
        var list = new List<TrafficRecord>(count);
        var now = DateTimeOffset.UtcNow;

        for (int i = 0; i < count; i++)
        {
            var ts = now.AddMilliseconds(i * 40);
            string src = InternalHosts[i % InternalHosts.Length];
            string dst = InternalHosts[(i + 3) % InternalHosts.Length];
            int srcPort = 49152 + _rng.Next(1000, 15000);
            int dstPort = 443;
            string proto = "HTTPS";
            long bytes = _rng.Next(240, 1800);
            int pkts = _rng.Next(1, 5);
            TcpFlags? flags = null;
            bool isAnomaly = false;

            switch (scenario)
            {
                case ScenarioKind.SynFlood:
                    src = "198.51.100.77";
                    dst = "10.0.1.10";
                    dstPort = 443;
                    proto = "TCP";
                    bytes = 64;
                    pkts = 18;
                    flags = new TcpFlags(Syn: true, Ack: false);
                    isAnomaly = true;
                    break;
                case ScenarioKind.PortScan:
                    src = "203.0.113.45";
                    dst = "10.0.1.15";
                    dstPort = 20 + i;
                    proto = "TCP";
                    bytes = 60;
                    pkts = 2;
                    flags = new TcpFlags(Syn: true, Ack: false);
                    isAnomaly = true;
                    break;
                case ScenarioKind.DdosSpike:
                    src = $"198.51.100.{10 + (i % 8)}";
                    dst = "10.0.1.1";
                    dstPort = 80;
                    proto = "UDP";
                    bytes = 9200;
                    pkts = 45;
                    isAnomaly = true;
                    break;
                case ScenarioKind.SuspiciousIp:
                    src = "185.220.101.34";
                    dst = "10.0.2.20";
                    dstPort = 4444;
                    proto = "TCP";
                    bytes = 3200;
                    pkts = 12;
                    flags = new TcpFlags(Syn: true, Ack: true, Psh: true);
                    isAnomaly = true;
                    break;
                case ScenarioKind.DeviceFailure:
                    src = "192.168.10.24";
                    dst = "10.0.1.1";
                    dstPort = 0;
                    proto = "ICMP";
                    bytes = 0;
                    pkts = 1;
                    isAnomaly = true;
                    break;
                case ScenarioKind.AbnormalRate:
                    src = "10.0.2.20";
                    dst = "10.0.1.10";
                    dstPort = 5432;
                    proto = "TCP";
                    bytes = 18400;
                    pkts = 80;
                    flags = new TcpFlags(Ack: true, Psh: true);
                    isAnomaly = true;
                    break;
                case ScenarioKind.ProtocolAnomaly:
                    src = "192.168.10.18";
                    dst = "10.0.1.15";
                    dstPort = 53;
                    proto = "RAW-TUNNEL";
                    bytes = 4800;
                    pkts = 15;
                    isAnomaly = true;
                    break;
                case ScenarioKind.Normal:
                default:
                    if (i % 5 == 0) { proto = "DNS"; dstPort = 53; }
                    else if (i % 7 == 0) { proto = "ICMPv6"; src = "2001:db8:10::14"; dst = "2001:db8:10::1"; dstPort = 0; }
                    break;
            }

            IpAddressHelper.TryNormalize(src, out var normSrc, out var ver);
            IpAddressHelper.TryNormalize(dst, out var normDst, out _);

            list.Add(new TrafficRecord(
                Id: $"sim-{Guid.NewGuid():N}",
                Timestamp: ts,
                SourceIp: normSrc,
                DestinationIp: normDst,
                SourcePort: srcPort,
                DestinationPort: dstPort,
                Protocol: proto,
                ByteCount: bytes,
                PacketCount: pkts,
                DurationMs: 8.5,
                SourceKind: "Simulated",
                Scenario: scenario,
                Flags: flags,
                IsAnomaly: isAnomaly,
                IpVersion: ver,
                Direction: IpAddressHelper.ClassifyDirection(normSrc, normDst)));
        }

        return list;
    }
}
