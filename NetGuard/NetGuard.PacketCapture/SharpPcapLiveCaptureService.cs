using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.Domain.Interfaces;
using NetGuard.Shared;
using PacketDotNet;
using SharpPcap;

namespace NetGuard.PacketCapture;

public sealed class SharpPcapLiveCaptureService : ILiveCaptureService
{
    private ILiveDevice? _activeDevice;

    public bool IsNpcapAvailable(out string statusMessage)
    {
        if (!OperatingSystem.IsWindows())
        {
            statusMessage = "Npcap live packet capture requires Windows 10/11 with Npcap installed.";
            return false;
        }

        try
        {
            var devices = CaptureDeviceList.Instance;
            if (devices.Count == 0)
            {
                statusMessage = "No capture interfaces detected. Ensure Npcap driver is installed and running with capture privileges.";
                return false;
            }

            statusMessage = $"Npcap ready ({devices.Count} interface(s) available).";
            return true;
        }
        catch (Exception ex)
        {
            statusMessage = $"Npcap initialization unavailable: {ex.Message}";
            return false;
        }
    }

    public IReadOnlyList<string> ListCaptureInterfaces()
    {
        try
        {
            return CaptureDeviceList.Instance.Select(d => d.Description ?? d.Name).ToList();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    public async Task StartCaptureAsync(string interfaceName, Action<TrafficRecord> onPacket, CancellationToken cancellationToken)
    {
        if (!IsNpcapAvailable(out var message))
        {
            throw new InvalidOperationException(message);
        }

        var device = CaptureDeviceList.Instance.FirstOrDefault(d =>
            string.Equals(d.Description, interfaceName, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(d.Name, interfaceName, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"Capture interface '{interfaceName}' not found.");

        _activeDevice = device;
        device.OnPacketArrival += (_, e) =>
        {
            var raw = e.GetPacket();
            var packet = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var ip = packet.Extract<IPPacket>();
            if (ip is null) return;

            var tcp = packet.Extract<TcpPacket>();
            var udp = packet.Extract<UdpPacket>();
            int srcPort = tcp?.SourcePort ?? udp?.SourcePort ?? 0;
            int dstPort = tcp?.DestinationPort ?? udp?.DestinationPort ?? 0;
            string proto = tcp is not null ? "TCP" : udp is not null ? "UDP" : ip.Protocol.ToString().ToUpperInvariant();

            string srcIp = ip.SourceAddress.ToString();
            string dstIp = ip.DestinationAddress.ToString();

            var flags = tcp is not null
                ? new TcpFlags(tcp.Synchronize, tcp.Acknowledgment, tcp.Finished, tcp.Reset, tcp.Push)
                : null;

            onPacket(new TrafficRecord(
                Id: $"pcap-{Guid.NewGuid():N}",
                Timestamp: raw.Timeval.Date,
                SourceIp: srcIp,
                DestinationIp: dstIp,
                SourcePort: srcPort,
                DestinationPort: dstPort,
                Protocol: proto,
                ByteCount: raw.Data.Length,
                PacketCount: 1,
                DurationMs: 0,
                SourceKind: "LiveCapture",
                Scenario: ScenarioKind.Normal,
                Flags: flags,
                IsAnomaly: false,
                IpVersion: ip.Version == IPVersion.IPv6 ? 6 : 4,
                Direction: IpAddressHelper.ClassifyDirection(srcIp, dstIp)));
        };

        device.Open(DeviceModes.Promiscuous, 1000);
        device.StartCapture();

        try
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // Expected on cancellation
        }
        finally
        {
            StopCapture();
        }
    }

    public void StopCapture()
    {
        if (_activeDevice is null) return;
        try
        {
            if (_activeDevice.Started) _activeDevice.StopCapture();
            _activeDevice.Close();
        }
        finally
        {
            _activeDevice = null;
        }
    }
}
