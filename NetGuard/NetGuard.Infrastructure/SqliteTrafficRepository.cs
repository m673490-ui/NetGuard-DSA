using System.Data;
using Dapper;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.Domain.Interfaces;

namespace NetGuard.Infrastructure;

public sealed class TrafficEntity
{
    public required string Id { get; set; }
    public DateTimeOffset Timestamp { get; set; }
    public required string SourceIp { get; set; }
    public required string DestinationIp { get; set; }
    public int SourcePort { get; set; }
    public int DestinationPort { get; set; }
    public required string Protocol { get; set; }
    public long ByteCount { get; set; }
    public int PacketCount { get; set; }
    public string SourceKind { get; set; } = "Simulated";
    public string Scenario { get; set; } = "Normal";
    public bool IsAnomaly { get; set; }
    public int IpVersion { get; set; } = 4;
}

public sealed class AlertEntity
{
    public required string Id { get; set; }
    public required string Title { get; set; }
    public string Severity { get; set; } = "High";
    public string Status { get; set; } = "New";
    public required string SourceIp { get; set; }
    public required string DestinationIp { get; set; }
    public double PriorityScore { get; set; }
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
}

public sealed class IncidentEntity
{
    public required string Id { get; set; }
    public required string Title { get; set; }
    public string Severity { get; set; } = "High";
    public string Status { get; set; } = "Open";
    public required string AssignedAnalyst { get; set; }
    public double RiskScore { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public sealed class NetGuardDbContext : DbContext
{
    public NetGuardDbContext(DbContextOptions<NetGuardDbContext> options) : base(options) { }

    public DbSet<TrafficEntity> TrafficRecords => Set<TrafficEntity>();
    public DbSet<AlertEntity> Alerts => Set<AlertEntity>();
    public DbSet<IncidentEntity> Incidents => Set<IncidentEntity>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<TrafficEntity>(b =>
        {
            b.HasKey(x => x.Id);
            b.HasIndex(x => x.Timestamp);
            b.HasIndex(x => new { x.SourceIp, x.DestinationIp });
        });
        modelBuilder.Entity<AlertEntity>().HasKey(x => x.Id);
        modelBuilder.Entity<IncidentEntity>().HasKey(x => x.Id);
    }
}

public sealed class SqliteTrafficRepository : ITrafficRepository
{
    private readonly DbContextOptions<NetGuardDbContext> _options;
    private readonly string _connectionString;

    static SqliteTrafficRepository()
    {
        SqlMapper.AddTypeHandler(new DateTimeOffsetHandler());
    }

    public SqliteTrafficRepository(DbContextOptions<NetGuardDbContext> options, string connectionString)
    {
        _options = options;
        _connectionString = connectionString;
    }

    private sealed class DateTimeOffsetHandler : SqlMapper.TypeHandler<DateTimeOffset>
    {
        public override DateTimeOffset Parse(object value) => value switch
        {
            DateTimeOffset dto => dto,
            DateTime dt => new DateTimeOffset(dt),
            string s => DateTimeOffset.Parse(s, System.Globalization.CultureInfo.InvariantCulture),
            _ => DateTimeOffset.Parse(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)!)
        };

        public override void SetValue(IDbDataParameter parameter, DateTimeOffset value)
            => parameter.Value = value.ToString("O");
    }

    public async Task InitializeDatabaseAsync(CancellationToken cancellationToken = default)
    {
        await using var ctx = new NetGuardDbContext(_options);
        await ctx.Database.EnsureCreatedAsync(cancellationToken);
    }

    public async Task SaveTrafficBatchAsync(IEnumerable<TrafficRecord> records, CancellationToken cancellationToken = default)
    {
        await using var ctx = new NetGuardDbContext(_options);
        foreach (var r in records)
        {
            ctx.TrafficRecords.Add(new TrafficEntity
            {
                Id = r.Id,
                Timestamp = r.Timestamp,
                SourceIp = r.SourceIp,
                DestinationIp = r.DestinationIp,
                SourcePort = r.SourcePort,
                DestinationPort = r.DestinationPort,
                Protocol = r.Protocol,
                ByteCount = r.ByteCount,
                PacketCount = r.PacketCount,
                SourceKind = r.SourceKind,
                Scenario = r.Scenario.ToString(),
                IsAnomaly = r.IsAnomaly,
                IpVersion = r.IpVersion
            });
        }
        await ctx.SaveChangesAsync(cancellationToken);
    }

    public async Task SaveAlertAsync(AlertItem alert, CancellationToken cancellationToken = default)
    {
        await using var ctx = new NetGuardDbContext(_options);
        var existing = await ctx.Alerts.FindAsync(new object[] { alert.Id }, cancellationToken);
        if (existing is null)
        {
            ctx.Alerts.Add(new AlertEntity
            {
                Id = alert.Id,
                Title = alert.Title,
                Severity = alert.Severity.ToString(),
                Status = alert.Status.ToString(),
                SourceIp = alert.SourceIp,
                DestinationIp = alert.DestinationIp,
                PriorityScore = alert.PriorityScore,
                FirstSeen = alert.FirstSeen,
                LastSeen = alert.LastSeen
            });
        }
        else
        {
            existing.Status = alert.Status.ToString();
            existing.LastSeen = alert.LastSeen;
        }
        await ctx.SaveChangesAsync(cancellationToken);
    }

    public async Task SaveIncidentAsync(IncidentRecord incident, CancellationToken cancellationToken = default)
    {
        await using var ctx = new NetGuardDbContext(_options);
        ctx.Incidents.Add(new IncidentEntity
        {
            Id = incident.Id,
            Title = incident.Title,
            Severity = incident.Severity.ToString(),
            Status = incident.Status.ToString(),
            AssignedAnalyst = incident.AssignedAnalyst,
            RiskScore = incident.RiskScore,
            CreatedAt = incident.CreatedAt
        });
        await ctx.SaveChangesAsync(cancellationToken);
    }

    // Optimized query path using Dapper
    public async Task<IReadOnlyList<TrafficRecord>> GetRecentTrafficAsync(int limit = 500, CancellationToken cancellationToken = default)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(cancellationToken);
        var rows = await conn.QueryAsync<TrafficEntity>(
            "SELECT Id, Timestamp, SourceIp, DestinationIp, SourcePort, DestinationPort, Protocol, ByteCount, PacketCount, SourceKind, Scenario, IsAnomaly, IpVersion FROM TrafficRecords ORDER BY Timestamp DESC LIMIT @Limit",
            new { Limit = limit });

        return rows.Select(e => new TrafficRecord(
            e.Id,
            e.Timestamp,
            e.SourceIp,
            e.DestinationIp,
            e.SourcePort,
            e.DestinationPort,
            e.Protocol,
            e.ByteCount,
            e.PacketCount,
            0,
            e.SourceKind,
            Enum.TryParse<ScenarioKind>(e.Scenario, out var sc) ? sc : ScenarioKind.Normal,
            null,
            e.IsAnomaly,
            e.IpVersion)).ToList();
    }
}
