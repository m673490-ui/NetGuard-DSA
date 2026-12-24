using Microsoft.EntityFrameworkCore;
using NetGuard.Analytics;
using NetGuard.Application;
using NetGuard.Detection;
using NetGuard.Domain.Enums;
using NetGuard.Infrastructure;
using NetGuard.PacketCapture;
using Xunit;

namespace NetGuard.Tests.Integration;

public sealed class PipelineIntegrationTests
{
    [Fact]
    public async Task EndToEnd_Simulation_PersistsToSqlite_AndTriggersAlerts()
    {
        string dbPath = Path.Combine(Path.GetTempPath(), $"netguard_int_{Guid.NewGuid():N}.db");
        string conn = $"Data Source={dbPath}";
        try
        {
            var opts = new DbContextOptionsBuilder<NetGuardDbContext>().UseSqlite(conn).Options;
            var repo = new SqliteTrafficRepository(opts, conn);
            var svc = new SocOrchestratorService(
                new TrafficSimulatorService(),
                new CsvTrafficImporter(),
                new FiveTupleFlowEngine(),
                new DetectionPipeline(),
                new IsolationForestEngine(),
                new DeviceIntelligenceService(),
                repo);

            await svc.InitializeAsync();
            await svc.RunScenarioAsync(ScenarioKind.SynFlood, 16);

            Assert.NotEmpty(svc.Alerts);
            var persisted = await repo.GetRecentTrafficAsync(100);
            Assert.True(persisted.Count >= 16);
        }
        finally
        {
            if (File.Exists(dbPath)) File.Delete(dbPath);
        }
    }
}
