using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NetGuard.Analytics;
using NetGuard.Detection;
using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.Domain.Interfaces;
using NetGuard.DSA;
using NetGuard.Infrastructure;
using NetGuard.PacketCapture;
using NetGuard.Security;

namespace NetGuard.Application;

public sealed class SocOrchestratorService
{
    private readonly ITrafficSimulator _simulator;
    private readonly ICsvTrafficImporter _csvImporter;
    private readonly FiveTupleFlowEngine _flowEngine;
    private readonly DetectionPipeline _detectionPipeline;
    private readonly IsolationForestEngine _isolationForest;
    private readonly DeviceIntelligenceService _deviceIntelligence;
    private readonly ITrafficRepository _repository;

    public CircularQueue<TrafficRecord> PacketBuffer { get; } = new(4000);
    public MaxHeap<AlertItem> AlertQueue { get; } = new();
    public AdjacencyListGraph TopologyGraph { get; } = new();
    public List<DetectionRule> Rules { get; } = DetectionPipeline.CreateDefaultRules().ToList();
    public List<AlertItem> Alerts { get; } = new();
    public List<IncidentRecord> Incidents { get; } = new();
    public List<DeviceProfile> Devices { get; private set; } = new();
    public NetworkHealthBreakdown NetworkHealth { get; private set; } = new(100, "Healthy", 100, 100, 100, 100, 100, 100, "Initialized");
    public ZScoreResult LastZScore { get; private set; } = ZScoreEngine.Evaluate(Array.Empty<double>(), 0);

    private readonly List<double> _baselineRates = new();

    public SocOrchestratorService(
        ITrafficSimulator simulator,
        ICsvTrafficImporter csvImporter,
        FiveTupleFlowEngine flowEngine,
        DetectionPipeline detectionPipeline,
        IsolationForestEngine isolationForest,
        DeviceIntelligenceService deviceIntelligence,
        ITrafficRepository repository)
    {
        _simulator = simulator;
        _csvImporter = csvImporter;
        _flowEngine = flowEngine;
        _detectionPipeline = detectionPipeline;
        _isolationForest = isolationForest;
        _deviceIntelligence = deviceIntelligence;
        _repository = repository;
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _repository.InitializeDatabaseAsync(cancellationToken);
        var baseline = _simulator.CreateSeededBaseline();
        await IngestBatchAsync(baseline, persist: true, cancellationToken);
    }

    public Task RunScenarioAsync(ScenarioKind scenario, int count = 12, CancellationToken cancellationToken = default)
    {
        var batch = _simulator.GenerateBatch(scenario, count);
        return IngestBatchAsync(batch, persist: true, cancellationToken);
    }

    public async Task<CsvImportSummary> ImportCsvAsync(string csvContent, CancellationToken cancellationToken = default)
    {
        var summary = _csvImporter.Import(csvContent);
        if (summary.ValidRecords.Count > 0)
        {
            await IngestBatchAsync(summary.ValidRecords, persist: true, cancellationToken);
        }
        return summary;
    }

    public async Task IngestBatchAsync(IReadOnlyList<TrafficRecord> batch, bool persist = true, CancellationToken cancellationToken = default)
    {
        foreach (var r in batch)
        {
            PacketBuffer.Enqueue(r);
            _flowEngine.Ingest(r);
        }

        _baselineRates.Add(batch.Sum(b => b.PacketCount));
        if (_baselineRates.Count > 60) _baselineRates.RemoveAt(0);

        var (batchHeap, zResult) = _detectionPipeline.AnalyzeBatch(batch, _baselineRates, Rules, _isolationForest);
        LastZScore = zResult;

        while (batchHeap.TryPop(out var alert))
        {
            Alerts.Add(alert);
            AlertQueue.Push(alert);
            if (persist) await _repository.SaveAlertAsync(alert, cancellationToken);
        }

        var snapshot = PacketBuffer.SnapshotOldestToNewest();
        Devices = _deviceIntelligence.DiscoverAndScoreDevices(snapshot, TopologyGraph);
        NetworkHealth = DeviceIntelligenceService.ComputeNetworkHealth(Devices, Alerts, _flowEngine.Flows.ToList());

        if (persist)
        {
            await _repository.SaveTrafficBatchAsync(batch, cancellationToken);
        }
    }

    public async Task<IncidentRecord> EscalateAlertToIncidentAsync(AlertItem alert, string analystName, CancellationToken cancellationToken = default)
    {
        var inc = PlaybookAndIncidentFactory.CreateIncidentFromAlert(alert, analystName);
        alert.LinkedIncidentId = inc.Id;
        Incidents.Add(inc);
        await _repository.SaveIncidentAsync(inc, cancellationToken);
        return inc;
    }
}

public static class NetGuardDependencyInjection
{
    public static IServiceCollection AddNetGuardServices(this IServiceCollection services, string sqliteConnectionString = "Data Source=netguard.db")
    {
        var dbOpts = new DbContextOptionsBuilder<NetGuardDbContext>()
            .UseSqlite(sqliteConnectionString)
            .Options;

        services.AddSingleton(dbOpts);
        services.AddSingleton<ITrafficRepository>(_ => new SqliteTrafficRepository(dbOpts, sqliteConnectionString));
        services.AddSingleton<IPasswordHasher, Pbkdf2PasswordHasher>();
        services.AddSingleton<IRbacAuthorizationService, RbacAuthorizationService>();
        services.AddSingleton<AuthenticationService>();
        services.AddSingleton<ITrafficSimulator, TrafficSimulatorService>();
        services.AddSingleton<ICsvTrafficImporter, CsvTrafficImporter>();
        services.AddSingleton<ILiveCaptureService, SharpPcapLiveCaptureService>();
        services.AddSingleton<FiveTupleFlowEngine>();
        services.AddSingleton<IsolationForestEngine>();
        services.AddSingleton<DetectionPipeline>();
        services.AddSingleton<DeviceIntelligenceService>();
        services.AddSingleton<SocOrchestratorService>();
        return services;
    }
}
