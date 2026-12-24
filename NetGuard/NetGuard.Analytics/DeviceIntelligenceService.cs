using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.DSA;
using NetGuard.Shared;

namespace NetGuard.Analytics;

public sealed class DeviceIntelligenceService
{
    public List<DeviceProfile> DiscoverAndScoreDevices(
        IReadOnlyList<TrafficRecord> records,
        AdjacencyListGraph graph,
        ImportanceWeights? weights = null)
    {
        weights ??= new ImportanceWeights();
        var map = new Dictionary<string, DeviceProfile>(StringComparer.OrdinalIgnoreCase);

        foreach (var r in records)
        {
            graph.AddEdge(r.SourceIp, r.DestinationIp, Math.Max(1.0, Math.Round(1000.0 / Math.Max(1, r.ByteCount), 3)), r.ByteCount);
            Touch(map, r.SourceIp, r, true);
            Touch(map, r.DestinationIp, r, false);
        }

        long maxBytes = Math.Max(1, map.Values.Max(d => d.TotalBytes));
        int maxPartners = Math.Max(1, map.Values.Max(d => graph.GetNeighbors(d.IpAddress).Count));
        long maxPackets = Math.Max(1, map.Values.Max(d => d.TotalPackets));

        foreach (var dev in map.Values)
        {
            double vol = Math.Min(100, (double)dev.TotalBytes / maxBytes * 100);
            int degree = graph.GetNeighbors(dev.IpAddress).Count;
            double cent = Math.Min(100, (double)degree / maxPartners * 100);
            double freq = Math.Min(100, (double)dev.TotalPackets / maxPackets * 100);
            double roleScore = dev.Category switch
            {
                DeviceCategory.Gateway or DeviceCategory.Firewall => 95,
                DeviceCategory.Server => 85,
                DeviceCategory.Workstation => 55,
                _ => 40
            };
            double hist = Math.Max(10, 90 - dev.AnomalyCount * 15);
            double total = Math.Round(
                vol * weights.TrafficVolume +
                cent * weights.NetworkCentrality +
                freq * weights.CommunicationFrequency +
                roleScore * weights.DeviceRole +
                dev.AdminCriticality * weights.AdminCriticality +
                hist * weights.HistoricalBehavior, 1);

            dev.Importance = new DeviceImportanceBreakdown(
                TotalScore: total,
                TrafficVolumeScore: Math.Round(vol, 1),
                NetworkCentralityScore: Math.Round(cent, 1),
                CommunicationFrequencyScore: Math.Round(freq, 1),
                DeviceRoleScore: roleScore,
                AdminCriticalityScore: dev.AdminCriticality,
                HistoricalBehaviorScore: hist,
                Explanation: $"Weighted score across volume ({vol:F0}), centrality ({cent:F0}), role ({roleScore:F0}), and anomaly history ({hist:F0}).");
        }

        return map.Values.OrderByDescending(d => d.Importance.TotalScore).ToList();
    }

    public static NetworkHealthBreakdown ComputeNetworkHealth(
        IReadOnlyList<DeviceProfile> devices,
        IReadOnlyList<AlertItem> alerts,
        IReadOnlyList<NetworkFlow> flows)
    {
        if (devices.Count == 0)
        {
            return new NetworkHealthBreakdown(100, "Healthy", 100, 100, 100, 100, 100, 100, "No traffic ingested yet.");
        }

        double offlineRatio = (double)devices.Count(d => d.Status == DeviceStatus.Offline) / devices.Count;
        double availability = Math.Round((1 - offlineRatio) * 100, 1);
        double openAlerts = alerts.Count(a => a.Status != AlertStatus.Resolved && a.Status != AlertStatus.FalsePositive);
        double anomalyHeadroom = Math.Max(15, Math.Round(100 - openAlerts * 12, 1));
        double failureHealth = devices.Any(d => d.Status == DeviceStatus.Offline) ? 72 : 98;
        double stability = flows.Count > 0 ? 94 : 88;
        double connectivity = Math.Min(100, Math.Round(devices.Average(d => d.Partners.Count) * 22 + 30, 1));
        double topoHealth = Math.Round((availability + connectivity) / 2, 1);

        int composite = (int)Math.Round(
            availability * 0.22 +
            failureHealth * 0.16 +
            stability * 0.16 +
            anomalyHeadroom * 0.24 +
            connectivity * 0.11 +
            topoHealth * 0.11);

        string cat = composite >= 85 ? "Excellent" : composite >= 70 ? "Good" : composite >= 50 ? "Degraded" : "Critical";
        return new NetworkHealthBreakdown(
            composite, cat, availability, failureHealth, stability, anomalyHeadroom, connectivity, topoHealth,
            $"Health={composite}/100 ({cat}); {devices.Count} endpoints, {openAlerts} unresolved alerts.");
    }

    private static void Touch(Dictionary<string, DeviceProfile> map, string ip, TrafficRecord r, bool isSource)
    {
        if (!map.TryGetValue(ip, out var dev))
        {
            var category = ip.EndsWith(".1") || ip.EndsWith("::1")
                ? DeviceCategory.Gateway
                : r.DestinationPort is 443 or 5432 or 53 && !isSource
                ? DeviceCategory.Server
                : DeviceCategory.Workstation;

            dev = new DeviceProfile
            {
                Id = $"dev-{ip}",
                IpAddress = ip,
                IpVersion = ip.Contains(':') ? 6 : 4,
                Subnet = IpAddressHelper.DeriveSubnet(ip),
                VlanId = ip.Contains("192.168.") ? 20 : 10,
                Hostname = $"host-{ip.Replace(':', '-').Replace('.', '-')}",
                MacAddress = "Inferred (L3 metadata only)",
                Manufacturer = "Unknown (Metadata-only)",
                Category = category,
                Status = r.Scenario == ScenarioKind.DeviceFailure ? DeviceStatus.Offline : r.IsAnomaly ? DeviceStatus.Suspicious : DeviceStatus.Online,
                FirstSeen = r.Timestamp,
                LastSeen = r.Timestamp
            };
            map[ip] = dev;
        }

        dev.TotalBytes += r.ByteCount;
        dev.TotalPackets += r.PacketCount;
        if (r.IsAnomaly) dev.AnomalyCount++;
        if (r.Timestamp > dev.LastSeen) dev.LastSeen = r.Timestamp;
        string partner = isSource ? r.DestinationIp : r.SourceIp;
        if (!dev.Partners.Contains(partner)) dev.Partners.Add(partner);
    }
}
