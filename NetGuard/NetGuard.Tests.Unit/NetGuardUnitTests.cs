using NetGuard.Detection;
using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.DSA;
using NetGuard.PacketCapture;
using NetGuard.Security;
using NetGuard.Shared;
using Xunit;

namespace NetGuard.Tests.Unit;

public sealed class NetGuardUnitTests
{
    [Fact]
    public void CustomHashTable_Inserts_Resizes_And_Removes()
    {
        var table = new CustomHashTable<string, int>(8);
        for (int i = 0; i < 40; i++)
        {
            table.Set($"key-{i}", i);
        }

        Assert.Equal(40, table.Count);
        Assert.True(table.TryGetValue("key-25", out int val) && val == 25);
        Assert.True(table.Remove("key-25"));
        Assert.False(table.TryGetValue("key-25", out _));
    }

    [Fact]
    public void AdjacencyListGraph_Dijkstra_FindsShortestPath_AndRejectsNegativeCost()
    {
        var graph = new AdjacencyListGraph();
        graph.AddEdge("10.0.1.1", "10.0.1.10", 2);
        graph.AddEdge("10.0.1.10", "10.0.1.15", 3);
        graph.AddEdge("10.0.1.1", "10.0.1.15", 10);

        var path = graph.DijkstraShortestPath("10.0.1.1", "10.0.1.15");
        Assert.True(path.Reachable);
        Assert.Equal(5, path.TotalCost);
        Assert.Equal(new[] { "10.0.1.1", "10.0.1.10", "10.0.1.15" }, path.Path);

        Assert.Throws<ArgumentOutOfRangeException>(() => graph.AddEdge("a", "b", -1));
    }

    [Fact]
    public void IpAddressHelper_Normalizes_IPv6_And_Matches_Cidr()
    {
        Assert.True(IpAddressHelper.TryNormalize("2001:0db8:0000:0000:0000:0000:0000:0001", out var norm, out var ver));
        Assert.Equal(6, ver);
        Assert.Equal("2001:db8::1", norm);
        Assert.True(IpAddressHelper.IsInCidr("10.0.1.42", "10.0.1.0/24"));
        Assert.False(IpAddressHelper.IsInCidr("10.0.2.42", "10.0.1.0/24"));
    }

    [Fact]
    public void FlowEngine_MergesBidirectionalTraffic_WithoutDoubleCounting()
    {
        var engine = new FiveTupleFlowEngine();
        var t0 = DateTimeOffset.UtcNow;

        engine.Ingest(new TrafficRecord("1", t0, "10.0.1.10", "10.0.1.1", 51000, 443, "TCP", 64, 1, 5, "Test", ScenarioKind.Normal, new TcpFlags(Syn: true)));
        var flow = engine.Ingest(new TrafficRecord("2", t0.AddMilliseconds(20), "10.0.1.1", "10.0.1.10", 443, 51000, "TCP", 128, 2, 5, "Test", ScenarioKind.Normal, new TcpFlags(Syn: true, Ack: true)));

        Assert.Single(engine.Flows);
        Assert.Equal(1, flow.ForwardPackets);
        Assert.Equal(2, flow.ReversePackets);
        Assert.Equal(TcpLifecycleState.Established, flow.TcpLifecycle);
    }

    [Fact]
    public void IsolationForest_AchievesMeaningfulF1_OnSyntheticEvaluation()
    {
        var forest = new IsolationForestEngine();
        var eval = forest.EvaluateSyntheticDataset();
        Assert.True(eval.F1Score >= 0.70, $"Expected F1 >= 0.70, actual {eval.F1Score}");
    }

    [Fact]
    public void Authentication_EnforcesLockoutAfterFiveFailures()
    {
        var auth = new AuthenticationService(new Pbkdf2PasswordHasher());
        var reg = auth.RegisterUser("socadmin", "SOC Admin", "admin@netguard.local", "StrongPass#2026");
        Assert.True(reg.Ok);

        for (int i = 0; i < 5; i++)
        {
            var fail = auth.Authenticate("socadmin", "WrongPass#999");
            Assert.False(fail.Ok);
        }

        var locked = auth.Authenticate("socadmin", "StrongPass#2026");
        Assert.False(locked.Ok);
        Assert.Contains("locked", locked.Error, StringComparison.OrdinalIgnoreCase);
    }
}
