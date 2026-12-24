using System.Data;
using Microsoft.Data.SqlClient;

namespace NetGuard.Infrastructure;

/// <summary>
/// Parameterized Microsoft SQL Server repository matching /NetGuard/Database/SqlServer_Schema.sql.
/// Requires the Microsoft.Data.SqlClient NuGet package when compiling on a .NET 8 host.
/// </summary>
public sealed class SqlServerAuthRepository
{
    private readonly string _connectionString;

    public SqlServerAuthRepository(string connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new ArgumentException("SQL Server connection string is required.", nameof(connectionString));
        _connectionString = connectionString;
    }

    public async Task<SqlUserRecord?> FindByUsernameOrEmailAsync(string identifier, CancellationToken ct = default)
    {
        const string sql = @"
            SELECT TOP 1 Id, Uid, Username, DisplayName, Email, Role, Provider, Approved,
                         PasswordSalt, PasswordHash, FailedAttempts, LockedUntil, AvatarUrl,
                         LastLoginAt, LastLoginDevice, CreatedAt
            FROM dbo.Users
            WHERE LOWER(Username) = LOWER(@Identifier) OR LOWER(Email) = LOWER(@Identifier);";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add(new SqlParameter("@Identifier", SqlDbType.NVarChar, 256) { Value = identifier.Trim() });

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? MapUser(reader) : null;
    }

    public async Task<int> InsertUserAsync(
        string uid,
        string username,
        string displayName,
        string email,
        string role,
        string provider,
        bool approved,
        string? passwordSalt,
        string? passwordHash,
        CancellationToken ct = default)
    {
        const string sql = @"
            INSERT INTO dbo.Users
                (Uid, Username, DisplayName, Email, Role, Provider, Approved, PasswordSalt, PasswordHash)
            OUTPUT INSERTED.Id
            VALUES
                (@Uid, @Username, @DisplayName, @Email, @Role, @Provider, @Approved, @Salt, @Hash);";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add(new SqlParameter("@Uid", SqlDbType.NVarChar, 128) { Value = uid });
        cmd.Parameters.Add(new SqlParameter("@Username", SqlDbType.NVarChar, 64) { Value = username.Trim().ToLowerInvariant() });
        cmd.Parameters.Add(new SqlParameter("@DisplayName", SqlDbType.NVarChar, 120) { Value = displayName.Trim() });
        cmd.Parameters.Add(new SqlParameter("@Email", SqlDbType.NVarChar, 256) { Value = email.Trim().ToLowerInvariant() });
        cmd.Parameters.Add(new SqlParameter("@Role", SqlDbType.NVarChar, 24) { Value = role });
        cmd.Parameters.Add(new SqlParameter("@Provider", SqlDbType.NVarChar, 32) { Value = provider });
        cmd.Parameters.Add(new SqlParameter("@Approved", SqlDbType.Bit) { Value = approved });
        cmd.Parameters.Add(new SqlParameter("@Salt", SqlDbType.NVarChar, 128) { Value = (object?)passwordSalt ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@Hash", SqlDbType.NVarChar, 256) { Value = (object?)passwordHash ?? DBNull.Value });

        var idObj = await cmd.ExecuteScalarAsync(ct);
        return Convert.ToInt32(idObj);
    }

    public async Task RecordLoginSessionAsync(
        int userId,
        string tokenHashHex,
        string deviceLabel,
        string? userAgent,
        DateTime expiresAtUtc,
        CancellationToken ct = default)
    {
        const string sql = @"
            INSERT INTO dbo.LoginSessions (UserId, TokenHash, DeviceLabel, UserAgent, ExpiresAt)
            VALUES (@UserId, @TokenHash, @DeviceLabel, @UserAgent, @ExpiresAt);";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add(new SqlParameter("@UserId", SqlDbType.Int) { Value = userId });
        cmd.Parameters.Add(new SqlParameter("@TokenHash", SqlDbType.Char, 64) { Value = tokenHashHex });
        cmd.Parameters.Add(new SqlParameter("@DeviceLabel", SqlDbType.NVarChar, 160) { Value = deviceLabel });
        cmd.Parameters.Add(new SqlParameter("@UserAgent", SqlDbType.NVarChar, 300) { Value = (object?)userAgent ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@ExpiresAt", SqlDbType.DateTime2) { Value = expiresAtUtc });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task LogAuthEventAsync(
        int? userId,
        string actor,
        string eventType,
        string? deviceInfo,
        string? ipAddress,
        string? details,
        CancellationToken ct = default)
    {
        const string sql = @"
            INSERT INTO dbo.AuthAuditLogs (UserId, Actor, EventType, DeviceInfo, IpAddress, Details)
            VALUES (@UserId, @Actor, @EventType, @DeviceInfo, @IpAddress, @Details);";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add(new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)userId ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@Actor", SqlDbType.NVarChar, 128) { Value = actor });
        cmd.Parameters.Add(new SqlParameter("@EventType", SqlDbType.NVarChar, 64) { Value = eventType });
        cmd.Parameters.Add(new SqlParameter("@DeviceInfo", SqlDbType.NVarChar, 160) { Value = (object?)deviceInfo ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@IpAddress", SqlDbType.NVarChar, 64) { Value = (object?)ipAddress ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@Details", SqlDbType.NVarChar, 512) { Value = (object?)details ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static SqlUserRecord MapUser(SqlDataReader r) => new(
        Id: r.GetInt32(0),
        Uid: r.GetString(1),
        Username: r.GetString(2),
        DisplayName: r.GetString(3),
        Email: r.GetString(4),
        Role: r.GetString(5),
        Provider: r.GetString(6),
        Approved: r.GetBoolean(7),
        PasswordSalt: r.IsDBNull(8) ? null : r.GetString(8),
        PasswordHash: r.IsDBNull(9) ? null : r.GetString(9),
        FailedAttempts: r.GetInt32(10),
        LockedUntil: r.IsDBNull(11) ? null : r.GetDateTime(11),
        AvatarUrl: r.IsDBNull(12) ? null : r.GetString(12),
        LastLoginAt: r.IsDBNull(13) ? null : r.GetDateTime(13),
        LastLoginDevice: r.IsDBNull(14) ? null : r.GetString(14),
        CreatedAt: r.GetDateTime(15)
    );
}

public sealed record SqlUserRecord(
    int Id,
    string Uid,
    string Username,
    string DisplayName,
    string Email,
    string Role,
    string Provider,
    bool Approved,
    string? PasswordSalt,
    string? PasswordHash,
    int FailedAttempts,
    DateTime? LockedUntil,
    string? AvatarUrl,
    DateTime? LastLoginAt,
    string? LastLoginDevice,
    DateTime CreatedAt);
