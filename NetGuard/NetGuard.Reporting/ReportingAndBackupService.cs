using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NetGuard.Domain.Entities;

namespace NetGuard.Reporting;

public sealed record SignedBackupEnvelope(
    string Version,
    DateTimeOffset ExportedAt,
    string PayloadJson,
    string Sha256Hex);

public static class ReportingAndBackupService
{
    public static string ExportTrafficCsv(IEnumerable<TrafficRecord> records)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Timestamp,SourceIp,DestinationIp,SourcePort,DestinationPort,Protocol,ByteCount,PacketCount,Direction,Scenario,IsAnomaly");
        foreach (var r in records)
        {
            sb.AppendLine($"{r.Timestamp:O},{r.SourceIp},{r.DestinationIp},{r.SourcePort},{r.DestinationPort},{r.Protocol},{r.ByteCount},{r.PacketCount},{r.Direction},{r.Scenario},{r.IsAnomaly}");
        }
        return sb.ToString();
    }

    public static string ExportSignedBackupJson(object payload)
    {
        string payloadJson = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = false });
        string digest = ComputeSha256Hex(payloadJson);
        var envelope = new SignedBackupEnvelope("1.0", DateTimeOffset.UtcNow, payloadJson, digest);
        return JsonSerializer.Serialize(envelope, new JsonSerializerOptions { WriteIndented = true });
    }

    public static (bool Ok, string Error, string? PayloadJson) VerifyBackupJson(string envelopeJson)
    {
        try
        {
            var env = JsonSerializer.Deserialize<SignedBackupEnvelope>(envelopeJson);
            if (env is null || string.IsNullOrEmpty(env.PayloadJson) || string.IsNullOrEmpty(env.Sha256Hex))
            {
                return (false, "Invalid backup envelope format.", null);
            }

            string actual = ComputeSha256Hex(env.PayloadJson);
            if (!string.Equals(actual, env.Sha256Hex, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "Backup SHA-256 checksum verification failed; file may be modified or corrupted.", null);
            }

            return (true, string.Empty, env.PayloadJson);
        }
        catch (Exception ex)
        {
            return (false, $"Backup parse error: {ex.Message}", null);
        }
    }

    private static string ComputeSha256Hex(string text)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
