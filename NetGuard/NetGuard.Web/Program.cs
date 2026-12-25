using System.Collections.Concurrent;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.FileProviders;
using NetGuard.Application;
using NetGuard.Domain.Enums;
using NetGuard.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

var sqliteConn = builder.Configuration.GetConnectionString("NetGuardSqlite") ?? "Data Source=netguard.db";
var sqlServerConn = builder.Configuration.GetConnectionString("NetGuardSqlServer");
builder.Services.AddNetGuardServices(sqliteConn);
builder.Services.AddSingleton<SseEventHub>();
if (!string.IsNullOrWhiteSpace(sqlServerConn))
{
    builder.Services.AddSingleton(new SqlServerSecurityOpsRepository(sqlServerConn));
}

var allowedOrigins = builder.Configuration.GetSection("AllowedOrigins").Get<string[]>()
    ?? new[] { "http://localhost:3000", "http://localhost:5000", "https://localhost:5001" };
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
        policy.WithOrigins(allowedOrigins).AllowAnyHeader().AllowAnyMethod());
});

var app = builder.Build();
app.UseCors();

// Initialize SQLite schema & deterministic baseline packets on startup
var orchestrator = app.Services.GetRequiredService<SocOrchestratorService>();
await orchestrator.InitializeAsync();

// In-memory fallback stores used when SQL Server connection string is absent
var memComments = new ConcurrentDictionary<string, List<AlertCommentDto>>(StringComparer.OrdinalIgnoreCase);
var memTriage = new ConcurrentDictionary<string, (string Status, string? Assignee, string UpdatedBy, DateTimeOffset UpdatedAt)>(StringComparer.OrdinalIgnoreCase);
var memBlocked = new ConcurrentDictionary<int, BlockedIpDto>();
var nextCommentId = 0L;
var nextBlockId = 0;

// Serve the pure HTML/CSS/JS frontend from the repository root (or wwwroot when published)
var repoRoot = Path.GetFullPath(Path.Combine(app.Environment.ContentRootPath, "..", ".."));
if (File.Exists(Path.Combine(repoRoot, "index.html")))
{
    var fileProvider = new PhysicalFileProvider(repoRoot);
    app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = fileProvider });
    app.UseStaticFiles(new StaticFileOptions { FileProvider = fileProvider });
}
else
{
    app.UseDefaultFiles();
    app.UseStaticFiles();
}

var api = app.MapGroup("/api");

api.MapGet("/health", (SocOrchestratorService soc, SqlServerSecurityOpsRepository? sqlRepo) => Results.Ok(new
{
    status = "ok",
    runtime = ".NET 8 ASP.NET Core",
    storage = sqlRepo is not null ? "Microsoft SQL Server" : "SQLite + In-Memory Ops",
    networkHealth = soc.NetworkHealth,
    lastZScore = soc.LastZScore,
    packets = soc.PacketBuffer.Count,
    alerts = soc.Alerts.Count,
    incidents = soc.Incidents.Count,
    devices = soc.Devices.Count
}));

// ---------- Real-Time Server-Sent Events (SSE) ----------
api.MapGet("/events", async (HttpContext ctx, SseEventHub hub, CancellationToken ct) =>
{
    ctx.Response.Headers.ContentType = "text/event-stream; charset=utf-8";
    ctx.Response.Headers.CacheControl = "no-cache, no-transform";
    ctx.Response.Headers.Connection = "keep-alive";
    ctx.Response.Headers["X-Accel-Buffering"] = "no";

    var reader = hub.Subscribe(out var clientId);
    try
    {
        await ctx.Response.WriteAsync($"event: ready\ndata: {{\"type\":\"connected\",\"ts\":{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}}}\n\n", ct);
        await ctx.Response.Body.FlushAsync(ct);

        await foreach (var message in reader.ReadAllAsync(ct))
        {
            await ctx.Response.WriteAsync(message, ct);
            await ctx.Response.Body.FlushAsync(ct);
        }
    }
    catch (OperationCanceledException)
    {
        // Client disconnected cleanly
    }
    finally
    {
        hub.Unsubscribe(clientId);
    }
});

// ---------- Traffic, Alerts & Simulations ----------
api.MapGet("/traffic", (SocOrchestratorService soc, int? limit) =>
{
    var take = Math.Clamp(limit ?? 200, 1, 4000);
    var snapshot = soc.PacketBuffer.SnapshotOldestToNewest();
    var items = snapshot.Skip(Math.Max(0, snapshot.Count - take)).ToList();
    return Results.Ok(items);
});

api.MapGet("/alerts", (SocOrchestratorService soc) => Results.Ok(soc.Alerts));
api.MapGet("/incidents", (SocOrchestratorService soc) => Results.Ok(soc.Incidents));
api.MapGet("/devices", (SocOrchestratorService soc) => Results.Ok(soc.Devices));
api.MapGet("/rules", (SocOrchestratorService soc) => Results.Ok(soc.Rules));

api.MapPost("/simulate", async (SimulateRequest req, SocOrchestratorService soc, SseEventHub hub, CancellationToken ct) =>
{
    if (!Enum.TryParse<ScenarioKind>(req.Scenario, ignoreCase: true, out var scenario))
    {
        return Results.BadRequest(new { error = $"Unknown scenario '{req.Scenario}'." });
    }
    var count = Math.Clamp(req.PacketCount, 1, 500);
    await soc.RunScenarioAsync(scenario, count, ct);
    hub.Broadcast("capture_saved", new { scenarioName = scenario.ToString(), packets = count });
    return Results.Ok(new
    {
        scenario = scenario.ToString(),
        emitted = count,
        totalPackets = soc.PacketBuffer.Count,
        totalAlerts = soc.Alerts.Count,
        lastZScore = soc.LastZScore
    });
});

api.MapPost("/import/csv", async (CsvImportRequest req, SocOrchestratorService soc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.CsvContent))
    {
        return Results.BadRequest(new { error = "csvContent is required." });
    }
    var summary = await soc.ImportCsvAsync(req.CsvContent, ct);
    return Results.Ok(summary);
});

api.MapPost("/incidents/escalate/{alertId}", async (string alertId, EscalateRequest req, SocOrchestratorService soc, CancellationToken ct) =>
{
    var alert = soc.Alerts.FirstOrDefault(a => string.Equals(a.Id, alertId, StringComparison.OrdinalIgnoreCase));
    if (alert is null)
    {
        return Results.NotFound(new { error = $"Alert '{alertId}' not found." });
    }
    var analyst = string.IsNullOrWhiteSpace(req.AnalystName) ? "soc.analyst" : req.AnalystName.Trim();
    var incident = await soc.EscalateAlertToIncidentAsync(alert, analyst, ct);
    return Results.Ok(incident);
});

// ---------- Persistent Alert Triage & Shared Notes ----------
api.MapGet("/alerts/persisted", async (int? limit, IServiceProvider sp, CancellationToken ct) =>
{
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        var items = await sqlRepo.ListPersistedAlertsAsync(limit ?? 100, ct);
        return Results.Ok(new { alerts = items });
    }

    var fallback = memTriage.Select(kv => new
    {
        alertKey = kv.Key,
        status = kv.Value.Status,
        assignee = kv.Value.Assignee,
        updatedBy = kv.Value.UpdatedBy,
        updatedAt = kv.Value.UpdatedAt,
        commentCount = memComments.TryGetValue(kv.Key, out var list) ? list.Count : 0
    }).ToList();
    return Results.Ok(new { alerts = fallback });
});

api.MapPatch("/alerts/{alertKey}/triage", async (string alertKey, TriageRequest req, IServiceProvider sp, SseEventHub hub, CancellationToken ct) =>
{
    var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "New", "Acknowledged", "Investigating", "Resolved", "False Positive" };
    var status = allowed.Contains(req.Status ?? string.Empty) ? req.Status! : "Acknowledged";
    var actor = string.IsNullOrWhiteSpace(req.UpdatedBy) ? "analyst" : req.UpdatedBy.Trim();
    var assignee = string.IsNullOrWhiteSpace(req.Assignee) ? null : req.Assignee.Trim();

    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        await sqlRepo.UpsertAlertTriageAsync(alertKey, status, assignee, actor, ct);
    }
    else
    {
        memTriage[alertKey] = (status, assignee, actor, DateTimeOffset.UtcNow);
    }

    hub.Broadcast("alert_updated", new { alertKey, status, assignee, updatedBy = actor });
    return Results.Ok(new { alertKey, status, assignee, updatedBy = actor });
});

api.MapGet("/alerts/{alertKey}/comments", async (string alertKey, IServiceProvider sp, CancellationToken ct) =>
{
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        var items = await sqlRepo.ListAlertCommentsAsync(alertKey, ct);
        return Results.Ok(new { comments = items });
    }
    var list = memComments.TryGetValue(alertKey, out var existing)
        ? existing.OrderByDescending(c => c.CreatedAt).ToList()
        : new List<AlertCommentDto>();
    return Results.Ok(new { comments = list });
});

api.MapPost("/alerts/{alertKey}/comments", async (string alertKey, CommentRequest req, IServiceProvider sp, SseEventHub hub, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Body))
        return Results.BadRequest(new { error = "Comment text is required." });

    var author = string.IsNullOrWhiteSpace(req.Author) ? "user" : req.Author.Trim();
    var role = string.IsNullOrWhiteSpace(req.AuthorRole) ? "Viewer" : req.AuthorRole.Trim();

    AlertCommentDto saved;
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        saved = await sqlRepo.AddAlertCommentAsync(alertKey, author, role, req.Body, ct);
    }
    else
    {
        var id = Interlocked.Increment(ref nextCommentId);
        saved = new AlertCommentDto(id, alertKey, author, role, req.Body.Trim(), DateTimeOffset.UtcNow);
        var list = memComments.GetOrAdd(alertKey, _ => new List<AlertCommentDto>());
        lock (list) list.Add(saved);
    }

    hub.Broadcast("alert_comment", new { alertKey, author = saved.Author, authorRole = saved.AuthorRole });
    return Results.Created($"/api/alerts/{Uri.EscapeDataString(alertKey)}/comments", new { comment = saved });
});

// ---------- Firewall & Blocked IPs ----------
api.MapGet("/firewall/blocked", async (IServiceProvider sp, CancellationToken ct) =>
{
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        return Results.Ok(new { rules = await sqlRepo.ListBlockedIpsAsync(ct) });
    }
    return Results.Ok(new { rules = memBlocked.Values.OrderByDescending(r => r.CreatedAt).ToList() });
});

api.MapPost("/firewall/blocked", async (BlockIpRequest req, IServiceProvider sp, SseEventHub hub, CancellationToken ct) =>
{
    if (!FirewallRuleGenerator.IsValidIpOrCidr(req.IpOrCidr))
        return Results.BadRequest(new { error = "Enter a valid IPv4, IPv6, or CIDR address." });

    var dir = req.Direction is "Inbound" or "Outbound" or "Both" ? req.Direction : "Inbound";
    var sev = req.Severity is "Critical" or "High" or "Medium" or "Low" ? req.Severity : "High";
    var reason = string.IsNullOrWhiteSpace(req.Reason) ? "Flagged suspicious traffic" : req.Reason.Trim();
    var by = string.IsNullOrWhiteSpace(req.CreatedBy) ? "analyst" : req.CreatedBy.Trim();

    BlockedIpDto entry;
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        entry = await sqlRepo.UpsertBlockedIpAsync(req.IpOrCidr!, dir, sev, reason, by, ct);
    }
    else
    {
        var existing = memBlocked.Values.FirstOrDefault(r => string.Equals(r.IpOrCidr, req.IpOrCidr!.Trim(), StringComparison.OrdinalIgnoreCase));
        var id = existing?.Id ?? Interlocked.Increment(ref nextBlockId);
        entry = new BlockedIpDto(
            id,
            req.IpOrCidr!.Trim(),
            dir,
            sev,
            reason,
            by,
            true,
            DateTimeOffset.UtcNow,
            FirewallRuleGenerator.BuildCommands(req.IpOrCidr!, dir));
        memBlocked[id] = entry;
    }

    hub.Broadcast("firewall_updated", new { action = "blocked", ipOrCidr = entry.IpOrCidr, actor = by });
    return Results.Created($"/api/firewall/blocked/{entry.Id}", new { entry });
});

api.MapPatch("/firewall/blocked/{id:int}", async (int id, ToggleBlockRequest req, IServiceProvider sp, SseEventHub hub, CancellationToken ct) =>
{
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        var updated = await sqlRepo.ToggleBlockedIpAsync(id, req.Active, ct);
        if (!updated) return Results.NotFound(new { error = "Rule not found." });
        hub.Broadcast("firewall_updated", new { action = req.Active ? "enabled" : "paused", id });
        return Results.Ok(new { ok = true, active = req.Active });
    }
    if (!memBlocked.TryGetValue(id, out var existing))
        return Results.NotFound(new { error = "Rule not found." });
    var patched = existing with { Active = req.Active };
    memBlocked[id] = patched;
    hub.Broadcast("firewall_updated", new { action = req.Active ? "enabled" : "paused", ipOrCidr = patched.IpOrCidr });
    return Results.Ok(new { entry = patched });
});

api.MapDelete("/firewall/blocked/{id:int}", async (int id, IServiceProvider sp, SseEventHub hub, CancellationToken ct) =>
{
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is not null)
    {
        var deleted = await sqlRepo.DeleteBlockedIpAsync(id, ct);
        if (!deleted) return Results.NotFound(new { error = "Rule not found." });
    }
    else if (!memBlocked.TryRemove(id, out _))
    {
        return Results.NotFound(new { error = "Rule not found." });
    }
    hub.Broadcast("firewall_updated", new { action = "removed", id });
    return Results.Ok(new { ok = true });
});

api.MapGet("/firewall/rules", async (string? format, IServiceProvider sp, CancellationToken ct) =>
{
    IReadOnlyList<BlockedIpDto> list;
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    list = sqlRepo is not null
        ? (await sqlRepo.ListBlockedIpsAsync(ct)).Where(r => r.Active).ToList()
        : memBlocked.Values.Where(r => r.Active).OrderByDescending(r => r.CreatedAt).ToList();

    var fmt = (format ?? "iptables").ToLowerInvariant();
    var lines = list.Select(r => fmt switch
    {
        "windows" => r.Commands.Windows,
        "pfsense" => r.Commands.PfSense,
        _ => r.Commands.Iptables
    }).Where(s => !string.IsNullOrEmpty(s));

    return Results.Text(string.Join('\n', lines), "text/plain");
});

// ---------- Active Session Manager ----------
api.MapGet("/sessions", async (int? userId, bool? isAdmin, IServiceProvider sp, CancellationToken ct) =>
{
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is null)
    {
        return Results.Ok(new { sessions = Array.Empty<ActiveSessionDto>(), note = "Configure NetGuardSqlServer connection string for active SQL session listing." });
    }
    var sessions = await sqlRepo.ListActiveSessionsAsync(userId ?? 0, isAdmin ?? false, null, ct);
    return Results.Ok(new { sessions });
});

api.MapDelete("/sessions/{id:long}", async (long id, int? actorUserId, bool? isAdmin, IServiceProvider sp, SseEventHub hub, CancellationToken ct) =>
{
    var sqlRepo = sp.GetService<SqlServerSecurityOpsRepository>();
    if (sqlRepo is null) return Results.NotFound(new { error = "SQL Server session store not configured." });
    var revoked = await sqlRepo.RevokeSessionByIdAsync(id, actorUserId ?? 0, isAdmin ?? false, ct);
    if (!revoked) return Results.NotFound(new { error = "Session not found or not permitted." });
    hub.Broadcast("session_revoked", new { sessionId = id });
    return Results.Ok(new { ok = true });
});

// ---------- Current Network Speed Test (Bounded, Stateless) ----------
var speedTestPayload = new byte[512 * 1024];
Array.Fill(speedTestPayload, (byte)0x4E);

api.MapGet("/network/speedtest/ping", (HttpResponse res) =>
{
    res.Headers.CacheControl = "no-store, no-cache, must-revalidate";
    return Results.Ok(new { ok = true, ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
});

api.MapGet("/network/speedtest/download", (int? bytes, HttpResponse res) =>
{
    var size = Math.Clamp(bytes ?? 262144, 16384, speedTestPayload.Length);
    res.Headers.CacheControl = "no-store, no-cache, must-revalidate";
    return Results.Bytes(speedTestPayload.AsMemory(0, size).ToArray(), "application/octet-stream");
});

api.MapPost("/network/speedtest/upload", async (HttpRequest req, HttpResponse res, CancellationToken ct) =>
{
    var sw = System.Diagnostics.Stopwatch.StartNew();
    const int maxUpload = 1024 * 1024;
    var buffer = new byte[8192];
    long total = 0;
    int read;
    while ((read = await req.Body.ReadAsync(buffer.AsMemory(0, buffer.Length), ct)) > 0)
    {
        total += read;
        if (total > maxUpload) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }
    res.Headers.CacheControl = "no-store, no-cache, must-revalidate";
    return Results.Ok(new { receivedBytes = total, serverTimeMs = sw.ElapsedMilliseconds });
});

// ---------- Portal Separation Contract (Parity with Cloud SQL Auth Backend) ----------
api.MapPost("/auth/verify-portal", (PortalVerifyRequest req) =>
{
    var portal = (req.Portal ?? string.Empty).Trim().ToLowerInvariant();
    if (portal is not ("admin" or "viewer"))
        return Results.BadRequest(new { ok = false, error = "Please select a valid login portal (Admin or Viewer)." });

    var role = req.Role is "Admin" or "Analyst" ? req.Role : "Viewer";
    var requiredPortal = role is "Admin" or "Analyst" ? "admin" : "viewer";
    if (!string.Equals(portal, requiredPortal, StringComparison.Ordinal))
    {
        var msg = portal == "admin"
            ? "Viewer accounts cannot sign in on the Admin Login page. Please use the Viewer Login page."
            : "Administrator and Analyst accounts must sign in on the Admin Login page.";
        return Results.Json(new { ok = false, error = msg }, statusCode: StatusCodes.Status403Forbidden);
    }

    return Results.Ok(new { ok = true, portal, role });
});

app.Run();

public sealed record PortalVerifyRequest(string? Portal, string? Role);
public sealed record SimulateRequest(string Scenario, int PacketCount = 24);
public sealed record CsvImportRequest(string CsvContent);
public sealed record EscalateRequest(string? AnalystName);
public sealed record TriageRequest(string? Status, string? Assignee, string? UpdatedBy);
public sealed record CommentRequest(string? Body, string? Author, string? AuthorRole);
public sealed record BlockIpRequest(string? IpOrCidr, string? Direction, string? Severity, string? Reason, string? CreatedBy);
public sealed record ToggleBlockRequest(bool Active);

public sealed class SseEventHub
{
    private readonly ConcurrentDictionary<Guid, Channel<string>> _clients = new();

    public ChannelReader<string> Subscribe(out Guid clientId)
    {
        clientId = Guid.NewGuid();
        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(64)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });
        _clients[clientId] = channel;
        return channel.Reader;
    }

    public void Unsubscribe(Guid clientId)
    {
        if (_clients.TryRemove(clientId, out var ch))
        {
            ch.Writer.TryComplete();
        }
    }

    public void Broadcast(string eventType, object payload)
    {
        var json = JsonSerializer.Serialize(payload);
        var frame = $"event: {eventType}\ndata: {json}\n\n";
        foreach (var kv in _clients)
        {
            kv.Value.Writer.TryWrite(frame);
        }
    }
}
