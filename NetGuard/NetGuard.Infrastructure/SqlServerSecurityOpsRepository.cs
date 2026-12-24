using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace NetGuard.Infrastructure;

public sealed record PersistedAlertDto(
    long Id,
    int? SessionId,
    string AlertKey,
    string Severity,
    string Scenario,
    string SourceIp,
    string DestinationIp,
    string Engines,
    int Confidence,
    string Status,
    string? Assignee,
    string? UpdatedBy,
    string? Explanation,
    int CommentCount,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public sealed record AlertCommentDto(
    long Id,
    string AlertKey,
    string Author,
    string AuthorRole,
    string Body,
    DateTimeOffset CreatedAt);

public sealed record BlockedIpDto(
    int Id,
    string IpOrCidr,
    string Direction,
    string Severity,
    string Reason,
    string CreatedBy,
    bool Active,
    DateTimeOffset CreatedAt,
    FirewallCommandSet Commands);

public sealed record FirewallCommandSet(string Iptables, string Windows, string PfSense);

public sealed record ActiveSessionDto(
    long Id,
    int UserId,
    string Username,
    string Email,
    string Role,
    string DeviceLabel,
    bool IsCurrent,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt);

public static class FirewallRuleGenerator
{
    private static readonly Regex SafeNameRegex = new("[^a-zA-Z0-9]", RegexOptions.Compiled);
    private static readonly HashSet<string> ValidDirections = new(StringComparer.OrdinalIgnoreCase)
        { "Inbound", "Outbound", "Both" };

    public static bool IsValidIpOrCidr(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 64) return false;
        var parts = raw.Trim().Split('/');
        if (parts.Length > 2) return false;
        if (!IPAddress.TryParse(parts[0], out var ip)) return false;

        if (parts.Length == 2)
        {
            if (!int.TryParse(parts[1], out var prefix)) return false;
            var max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
            if (prefix < 0 || prefix > max) return false;
        }
        return true;
    }

    public static FirewallCommandSet BuildCommands(string ipOrCidr, string direction)
    {
        var ip = ipOrCidr.Trim();
        if (!IsValidIpOrCidr(ip))
        {
            return new FirewallCommandSet(string.Empty, string.Empty, string.Empty);
        }

        var dir = ValidDirections.Contains(direction) ? direction : "Inbound";
        var isV6 = ip.Contains(':');
        var iptBin = isV6 ? "ip6tables" : "iptables";
        var safeName = $"NetGuard-Block-{SafeNameRegex.Replace(ip, "-")}";

        var ipt = new List<string>();
        if (dir is "Inbound" or "Both") ipt.Add($"sudo {iptBin} -A INPUT -s {ip} -j DROP");
        if (dir is "Outbound" or "Both") ipt.Add($"sudo {iptBin} -A OUTPUT -d {ip} -j DROP");

        var win = new List<string>();
        if (dir is "Inbound" or "Both")
            win.Add($"New-NetFirewallRule -DisplayName \"{safeName}-In\" -Direction Inbound -Action Block -RemoteAddress {ip}");
        if (dir is "Outbound" or "Both")
            win.Add($"New-NetFirewallRule -DisplayName \"{safeName}-Out\" -Direction Outbound -Action Block -RemoteAddress {ip}");

        var pf = $"pfctl -t netguard_block -T add {ip}";
        return new FirewallCommandSet(string.Join('\n', ipt), string.Join('\n', win), pf);
    }
}

/// <summary>
/// Microsoft SQL Server (T-SQL) repository using parameterized SqlCommand queries for
/// persistent alert triage, shared investigation comments, blocked IP rules, and active sessions.
/// </summary>
public sealed class SqlServerSecurityOpsRepository
{
    private readonly string _connectionString;

    public SqlServerSecurityOpsRepository(string connectionString)
    {
        _connectionString = connectionString ?? throw new ArgumentNullException(nameof(connectionString));
    }

    public async Task<IReadOnlyList<PersistedAlertDto>> ListPersistedAlertsAsync(int limit = 100, CancellationToken ct = default)
    {
        var take = Math.Clamp(limit, 1, 250);
        const string sql = """
            SELECT TOP (@Take)
                a.Id, a.SessionId, a.AlertKey, a.Severity, a.Scenario,
                a.SourceIp, a.DestinationIp, a.Engines, a.Confidence,
                a.Status, a.Assignee, a.UpdatedBy, a.Explanation,
                (SELECT COUNT(1) FROM dbo.AlertComments c WHERE c.AlertKey = a.AlertKey) AS CommentCount,
                a.CreatedAt, a.UpdatedAt
            FROM dbo.SavedAlerts a
            ORDER BY a.UpdatedAt DESC;
            """;

        var list = new List<PersistedAlertDto>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Take", take);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            list.Add(new PersistedAlertDto(
                reader.GetInt64(0),
                reader.IsDBNull(1) ? null : reader.GetInt32(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6),
                reader.GetString(7),
                reader.GetInt32(8),
                reader.GetString(9),
                reader.IsDBNull(10) ? null : reader.GetString(10),
                reader.IsDBNull(11) ? null : reader.GetString(11),
                reader.IsDBNull(12) ? null : reader.GetString(12),
                reader.GetInt32(13),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(14), DateTimeKind.Utc)),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(15), DateTimeKind.Utc))));
        }
        return list;
    }

    public async Task UpsertAlertTriageAsync(
        string alertKey,
        string status,
        string? assignee,
        string updatedBy,
        CancellationToken ct = default)
    {
        const string sql = """
            IF EXISTS (SELECT 1 FROM dbo.SavedAlerts WHERE AlertKey = @AlertKey)
            BEGIN
                UPDATE dbo.SavedAlerts
                SET Status = @Status,
                    Assignee = @Assignee,
                    UpdatedBy = @UpdatedBy,
                    UpdatedAt = SYSUTCDATETIME()
                WHERE AlertKey = @AlertKey;
            END
            ELSE
            BEGIN
                INSERT INTO dbo.SavedAlerts (AlertKey, Severity, Scenario, SourceIp, DestinationIp, Engines, Confidence, Status, Assignee, UpdatedBy, UpdatedAt)
                VALUES (@AlertKey, N'Medium', N'Security Alert', N'0.0.0.0', N'0.0.0.0', N'Pipeline', 0, @Status, @Assignee, @UpdatedBy, SYSUTCDATETIME());
            END
            """;

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@AlertKey", alertKey.Trim()[..Math.Min(128, alertKey.Trim().Length)]);
        cmd.Parameters.AddWithValue("@Status", status);
        cmd.Parameters.AddWithValue("@Assignee", (object?)assignee ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@UpdatedBy", updatedBy);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<AlertCommentDto>> ListAlertCommentsAsync(string alertKey, CancellationToken ct = default)
    {
        const string sql = """
            SELECT TOP (100) Id, AlertKey, Author, AuthorRole, Body, CreatedAt
            FROM dbo.AlertComments
            WHERE AlertKey = @AlertKey
            ORDER BY CreatedAt DESC;
            """;

        var list = new List<AlertCommentDto>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@AlertKey", alertKey.Trim());
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            list.Add(new AlertCommentDto(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(5), DateTimeKind.Utc))));
        }
        return list;
    }

    public async Task<AlertCommentDto> AddAlertCommentAsync(
        string alertKey,
        string author,
        string authorRole,
        string body,
        CancellationToken ct = default)
    {
        const string sql = """
            INSERT INTO dbo.AlertComments (AlertKey, Author, AuthorRole, Body)
            OUTPUT INSERTED.Id, INSERTED.AlertKey, INSERTED.Author, INSERTED.AuthorRole, INSERTED.Body, INSERTED.CreatedAt
            VALUES (@AlertKey, @Author, @AuthorRole, @Body);
            """;

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@AlertKey", alertKey.Trim());
        cmd.Parameters.AddWithValue("@Author", author);
        cmd.Parameters.AddWithValue("@AuthorRole", authorRole);
        cmd.Parameters.AddWithValue("@Body", body.Trim());
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        return new AlertCommentDto(
            reader.GetInt64(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(5), DateTimeKind.Utc)));
    }

    public async Task<IReadOnlyList<BlockedIpDto>> ListBlockedIpsAsync(CancellationToken ct = default)
    {
        const string sql = """
            SELECT TOP (200) Id, IpOrCidr, Direction, Severity, Reason, CreatedBy, Active, CreatedAt
            FROM dbo.BlockedIps
            ORDER BY CreatedAt DESC;
            """;

        var list = new List<BlockedIpDto>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var ip = reader.GetString(1);
            var dir = reader.GetString(2);
            list.Add(new BlockedIpDto(
                reader.GetInt32(0),
                ip,
                dir,
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.GetBoolean(6),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(7), DateTimeKind.Utc)),
                FirewallRuleGenerator.BuildCommands(ip, dir)));
        }
        return list;
    }

    public async Task<BlockedIpDto> UpsertBlockedIpAsync(
        string ipOrCidr,
        string direction,
        string severity,
        string reason,
        string createdBy,
        CancellationToken ct = default)
    {
        if (!FirewallRuleGenerator.IsValidIpOrCidr(ipOrCidr))
            throw new ArgumentException("Invalid IPv4, IPv6, or CIDR address.", nameof(ipOrCidr));

        const string sql = """
            IF EXISTS (SELECT 1 FROM dbo.BlockedIps WHERE IpOrCidr = @Ip)
            BEGIN
                UPDATE dbo.BlockedIps
                SET Direction = @Dir, Severity = @Sev, Reason = @Reason, Active = 1
                WHERE IpOrCidr = @Ip;
            END
            ELSE
            BEGIN
                INSERT INTO dbo.BlockedIps (IpOrCidr, Direction, Severity, Reason, CreatedBy, Active)
                VALUES (@Ip, @Dir, @Sev, @Reason, @By, 1);
            END
            SELECT Id, IpOrCidr, Direction, Severity, Reason, CreatedBy, Active, CreatedAt
            FROM dbo.BlockedIps WHERE IpOrCidr = @Ip;
            """;

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Ip", ipOrCidr.Trim());
        cmd.Parameters.AddWithValue("@Dir", direction);
        cmd.Parameters.AddWithValue("@Sev", severity);
        cmd.Parameters.AddWithValue("@Reason", reason.Trim());
        cmd.Parameters.AddWithValue("@By", createdBy);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        var ip = reader.GetString(1);
        var dir = reader.GetString(2);
        return new BlockedIpDto(
            reader.GetInt32(0),
            ip,
            dir,
            reader.GetString(3),
            reader.GetString(4),
            reader.GetString(5),
            reader.GetBoolean(6),
            new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(7), DateTimeKind.Utc)),
            FirewallRuleGenerator.BuildCommands(ip, dir));
    }

    public async Task<bool> ToggleBlockedIpAsync(int id, bool active, CancellationToken ct = default)
    {
        const string sql = "UPDATE dbo.BlockedIps SET Active = @Active WHERE Id = @Id;";
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Active", active);
        cmd.Parameters.AddWithValue("@Id", id);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task<bool> DeleteBlockedIpAsync(int id, CancellationToken ct = default)
    {
        const string sql = "DELETE FROM dbo.BlockedIps WHERE Id = @Id;";
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Id", id);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task<IReadOnlyList<ActiveSessionDto>> ListActiveSessionsAsync(
        int userId,
        bool isAdmin,
        string? currentTokenHash,
        CancellationToken ct = default)
    {
        var sql = isAdmin
            ? """
              SELECT TOP (100) s.Id, s.UserId, u.Username, u.Email, u.Role, s.DeviceLabel, s.TokenHash, s.CreatedAt, s.ExpiresAt
              FROM dbo.LoginSessions s
              INNER JOIN dbo.Users u ON s.UserId = u.Id
              WHERE s.RevokedAt IS NULL AND s.ExpiresAt > SYSUTCDATETIME()
              ORDER BY s.CreatedAt DESC;
              """
            : """
              SELECT TOP (50) s.Id, s.UserId, u.Username, u.Email, u.Role, s.DeviceLabel, s.TokenHash, s.CreatedAt, s.ExpiresAt
              FROM dbo.LoginSessions s
              INNER JOIN dbo.Users u ON s.UserId = u.Id
              WHERE s.UserId = @UserId AND s.RevokedAt IS NULL AND s.ExpiresAt > SYSUTCDATETIME()
              ORDER BY s.CreatedAt DESC;
              """;

        var list = new List<ActiveSessionDto>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        if (!isAdmin) cmd.Parameters.AddWithValue("@UserId", userId);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var tokenHash = reader.GetString(6).Trim();
            list.Add(new ActiveSessionDto(
                reader.GetInt64(0),
                reader.GetInt32(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                !string.IsNullOrEmpty(currentTokenHash) && string.Equals(tokenHash, currentTokenHash, StringComparison.Ordinal),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(7), DateTimeKind.Utc)),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(8), DateTimeKind.Utc))));
        }
        return list;
    }

    public async Task<bool> RevokeSessionByIdAsync(long sessionId, int actorUserId, bool isAdmin, CancellationToken ct = default)
    {
        var sql = isAdmin
            ? "UPDATE dbo.LoginSessions SET RevokedAt = SYSUTCDATETIME() WHERE Id = @Id AND RevokedAt IS NULL;"
            : "UPDATE dbo.LoginSessions SET RevokedAt = SYSUTCDATETIME() WHERE Id = @Id AND UserId = @UserId AND RevokedAt IS NULL;";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Id", sessionId);
        if (!isAdmin) cmd.Parameters.AddWithValue("@UserId", actorUserId);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }
}
