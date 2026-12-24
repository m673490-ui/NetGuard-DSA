using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;

namespace NetGuard.Domain.Interfaces;

public interface ILiveCaptureService
{
    bool IsNpcapAvailable(out string statusMessage);
    IReadOnlyList<string> ListCaptureInterfaces();
    Task StartCaptureAsync(string interfaceName, Action<TrafficRecord> onPacket, CancellationToken cancellationToken);
    void StopCapture();
}

public interface ITrafficSimulator
{
    IReadOnlyList<TrafficRecord> GenerateBatch(ScenarioKind scenario, int count = 12);
    IReadOnlyList<TrafficRecord> CreateSeededBaseline();
}

public interface ICsvTrafficImporter
{
    CsvImportSummary Import(string csvContent, IReadOnlySet<string>? existingFingerprints = null);
}

public interface IPasswordHasher
{
    (string HashBase64, string SaltBase64) HashPassword(string password);
    bool VerifyPassword(string password, string storedHashBase64, string storedSaltBase64);
}

public interface IRbacAuthorizationService
{
    bool CanPerform(UserRole role, string permission);
}

public interface ITrafficRepository
{
    Task InitializeDatabaseAsync(CancellationToken cancellationToken = default);
    Task SaveTrafficBatchAsync(IEnumerable<TrafficRecord> records, CancellationToken cancellationToken = default);
    Task SaveAlertAsync(AlertItem alert, CancellationToken cancellationToken = default);
    Task SaveIncidentAsync(IncidentRecord incident, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<TrafficRecord>> GetRecentTrafficAsync(int limit = 500, CancellationToken cancellationToken = default);
}
