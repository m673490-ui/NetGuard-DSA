using System.Data;
using Microsoft.Data.SqlClient;

namespace NetGuard.Infrastructure;

/// <summary>
/// Parameterized Microsoft SQL Server repository for persisting simulations, live captures,
/// packet records, and triggered alerts. Matches /NetGuard/Database/SqlServer_Schema.sql.
/// </summary>
public sealed class SqlServerTrafficRepository
{
    private readonly string _connectionString;

    public SqlServerTrafficRepository(string connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new ArgumentException("SQL Server connection string is required.", nameof(connectionString));
        _connectionString = connectionString;
    }

    public async Task<int> CreateCaptureSessionAsync(
        int? userId,
        string ownerUsername,
        string sourceType,
        string scenarioName,
        string? sourceIp = null,
        string? targetIp = null,
        string? speedProfile = null,
        string? notes = null,
        CancellationToken ct = default)
    {
        const string sql = @"
            INSERT INTO dbo.CaptureSessions
                (UserId, OwnerUsername, SourceType, ScenarioName, SourceIp, TargetIp, SpeedProfile, Status, Notes)
            OUTPUT INSERTED.Id
            VALUES
                (@UserId, @OwnerUsername, @SourceType, @ScenarioName, @SourceIp, @TargetIp, @SpeedProfile, N'Running', @Notes);";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add(new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)userId ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@OwnerUsername", SqlDbType.NVarChar, 64) { Value = ownerUsername });
        cmd.Parameters.Add(new SqlParameter("@SourceType", SqlDbType.NVarChar, 32) { Value = sourceType });
        cmd.Parameters.Add(new SqlParameter("@ScenarioName", SqlDbType.NVarChar, 128) { Value = scenarioName });
        cmd.Parameters.Add(new SqlParameter("@SourceIp", SqlDbType.NVarChar, 64) { Value = (object?)sourceIp ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@TargetIp", SqlDbType.NVarChar, 64) { Value = (object?)targetIp ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@SpeedProfile", SqlDbType.NVarChar, 32) { Value = (object?)speedProfile ?? DBNull.Value });
        cmd.Parameters.Add(new SqlParameter("@Notes", SqlDbType.NVarChar, 512) { Value = (object?)notes ?? DBNull.Value });

        var idObj = await cmd.ExecuteScalarAsync(ct);
        return Convert.ToInt32(idObj);
    }

    public async Task InsertTrafficBatchAsync(
        int sessionId,
        IEnumerable<SqlTrafficPacketRow> packets,
        CancellationToken ct = default)
    {
        const string sql = @"
            INSERT INTO dbo.TrafficRecords
                (SessionId, PacketId, TimestampMs, SourceIp, DestinationIp, SourcePort, DestinationPort,
                 Protocol, IpVersion, PacketSize, Direction, SourceType, TcpFlags, Label, VlanId)
            VALUES
                (@SessionId, @PacketId, @TimestampMs, @SourceIp, @DestinationIp, @SourcePort, @DestinationPort,
                 @Protocol, @IpVersion, @PacketSize, @Direction, @SourceType, @TcpFlags, @Label, @VlanId);";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var tx = (SqlTransaction)await conn.BeginTransactionAsync(ct);

        int count = 0;
        long bytes = 0;

        try
        {
            await using var cmd = new SqlCommand(sql, conn, tx);
            var pSession = cmd.Parameters.Add("@SessionId", SqlDbType.Int);
            var pId = cmd.Parameters.Add("@PacketId", SqlDbType.NVarChar, 96);
            var pTs = cmd.Parameters.Add("@TimestampMs", SqlDbType.BigInt);
            var pSrc = cmd.Parameters.Add("@SourceIp", SqlDbType.NVarChar, 64);
            var pDst = cmd.Parameters.Add("@DestinationIp", SqlDbType.NVarChar, 64);
            var pSp = cmd.Parameters.Add("@SourcePort", SqlDbType.Int);
            var pDp = cmd.Parameters.Add("@DestinationPort", SqlDbType.Int);
            var pProto = cmd.Parameters.Add("@Protocol", SqlDbType.NVarChar, 24);
            var pVer = cmd.Parameters.Add("@IpVersion", SqlDbType.NVarChar, 8);
            var pSize = cmd.Parameters.Add("@PacketSize", SqlDbType.Int);
            var pDir = cmd.Parameters.Add("@Direction", SqlDbType.NVarChar, 24);
            var pSrcType = cmd.Parameters.Add("@SourceType", SqlDbType.NVarChar, 32);
            var pFlags = cmd.Parameters.Add("@TcpFlags", SqlDbType.NVarChar, 64);
            var pLabel = cmd.Parameters.Add("@Label", SqlDbType.NVarChar, 128);
            var pVlan = cmd.Parameters.Add("@VlanId", SqlDbType.Int);

            foreach (var r in packets)
            {
                pSession.Value = sessionId;
                pId.Value = r.PacketId;
                pTs.Value = r.TimestampMs;
                pSrc.Value = r.SourceIp;
                pDst.Value = r.DestinationIp;
                pSp.Value = r.SourcePort;
                pDp.Value = r.DestinationPort;
                pProto.Value = r.Protocol;
                pVer.Value = r.IpVersion;
                pSize.Value = r.PacketSize;
                pDir.Value = r.Direction;
                pSrcType.Value = r.SourceType;
                pFlags.Value = (object?)r.TcpFlags ?? DBNull.Value;
                pLabel.Value = (object?)r.Label ?? DBNull.Value;
                pVlan.Value = (object?)r.VlanId ?? DBNull.Value;

                await cmd.ExecuteNonQueryAsync(ct);
                count++;
                bytes += Math.Max(0, r.PacketSize);
            }

            if (count > 0)
            {
                const string updateSql = @"
                    UPDATE dbo.CaptureSessions
                    SET PacketCount = PacketCount + @AddPackets,
                        ByteCount = ByteCount + @AddBytes
                    WHERE Id = @SessionId;";
                await using var upd = new SqlCommand(updateSql, conn, tx);
                upd.Parameters.Add(new SqlParameter("@AddPackets", SqlDbType.Int) { Value = count });
                upd.Parameters.Add(new SqlParameter("@AddBytes", SqlDbType.BigInt) { Value = bytes });
                upd.Parameters.Add(new SqlParameter("@SessionId", SqlDbType.Int) { Value = sessionId });
                await upd.ExecuteNonQueryAsync(ct);
            }

            await tx.CommitAsync(ct);
        }
        catch
        {
            await tx.RollbackAsync(ct);
            throw;
        }
    }

    public async Task CompleteCaptureSessionAsync(
        int sessionId,
        string status,
        int alertCount,
        CancellationToken ct = default)
    {
        var safeStatus = status is "Completed" or "Stopped" ? status : "Completed";
        const string sql = @"
            UPDATE dbo.CaptureSessions
            SET Status = @Status,
                AlertCount = @AlertCount,
                CompletedAt = SYSUTCDATETIME()
            WHERE Id = @SessionId;";

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add(new SqlParameter("@Status", SqlDbType.NVarChar, 24) { Value = safeStatus });
        cmd.Parameters.Add(new SqlParameter("@AlertCount", SqlDbType.Int) { Value = Math.Max(0, alertCount) });
        cmd.Parameters.Add(new SqlParameter("@SessionId", SqlDbType.Int) { Value = sessionId });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<SqlCaptureSessionSummary>> ListCaptureSessionsAsync(int take = 50, CancellationToken ct = default)
    {
        var limit = Math.Clamp(take, 1, 200);
        const string sql = @"
            SELECT TOP (@Take) Id, OwnerUsername, SourceType, ScenarioName, SourceIp, TargetIp,
                               SpeedProfile, Status, PacketCount, ByteCount, AlertCount, StartedAt, CompletedAt
            FROM dbo.CaptureSessions
            ORDER BY StartedAt DESC;";

        var list = new List<SqlCaptureSessionSummary>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add(new SqlParameter("@Take", SqlDbType.Int) { Value = limit });
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new SqlCaptureSessionSummary(
                Id: r.GetInt32(0),
                OwnerUsername: r.GetString(1),
                SourceType: r.GetString(2),
                ScenarioName: r.GetString(3),
                SourceIp: r.IsDBNull(4) ? null : r.GetString(4),
                TargetIp: r.IsDBNull(5) ? null : r.GetString(5),
                SpeedProfile: r.IsDBNull(6) ? null : r.GetString(6),
                Status: r.GetString(7),
                PacketCount: r.GetInt32(8),
                ByteCount: r.GetInt64(9),
                AlertCount: r.GetInt32(10),
                StartedAt: r.GetDateTime(11),
                CompletedAt: r.IsDBNull(12) ? null : r.GetDateTime(12)
            ));
        }
        return list;
    }
}

public sealed record SqlTrafficPacketRow(
    string PacketId,
    long TimestampMs,
    string SourceIp,
    string DestinationIp,
    int SourcePort,
    int DestinationPort,
    string Protocol,
    string IpVersion,
    int PacketSize,
    string Direction,
    string SourceType,
    string? TcpFlags,
    string? Label,
    int? VlanId);

public sealed record SqlCaptureSessionSummary(
    int Id,
    string OwnerUsername,
    string SourceType,
    string ScenarioName,
    string? SourceIp,
    string? TargetIp,
    string? SpeedProfile,
    string Status,
    int PacketCount,
    long ByteCount,
    int AlertCount,
    DateTime StartedAt,
    DateTime? CompletedAt);
