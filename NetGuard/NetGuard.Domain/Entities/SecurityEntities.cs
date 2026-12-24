using NetGuard.Domain.Enums;

namespace NetGuard.Domain.Entities;

public sealed class UserAccount
{
    public required string Id { get; init; }
    public required string Username { get; init; }
    public required string DisplayName { get; set; }
    public required string Email { get; init; }
    public UserRole Role { get; set; }
    public required string PasswordHash { get; set; }
    public required string Salt { get; set; }
    public bool Approved { get; set; }
    public int FailedAttempts { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public DateTimeOffset CreatedAt { get; init; }
}

public sealed record AuditLogEntry(
    string Id,
    DateTimeOffset Timestamp,
    string Actor,
    UserRole Role,
    string Action,
    string Details);

public sealed record IpReputationEntry(
    string Ip,
    IpReputationClass Classification,
    string Source,
    string Confidence,
    string Notes,
    DateTimeOffset UpdatedAt);

public sealed record RetentionPolicy(
    int TrafficDays = 30,
    int AlertsDays = 90,
    int AuditLogsDays = 180,
    int SimulationDays = 14,
    int DetectionHistoryDays = 60,
    int BackupsDays = 365);

public sealed record CsvImportError(int RowNumber, string Field, string Message);

public sealed record CsvImportSummary(
    int TotalRows,
    int ImportedCount,
    int DuplicateCount,
    int ErrorCount,
    IReadOnlyList<TrafficRecord> ValidRecords,
    IReadOnlyList<CsvImportError> Errors);
