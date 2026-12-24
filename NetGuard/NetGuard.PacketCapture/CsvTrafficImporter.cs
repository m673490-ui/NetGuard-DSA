using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.Domain.Interfaces;
using NetGuard.Shared;

namespace NetGuard.PacketCapture;

public sealed class CsvTrafficImporter : ICsvTrafficImporter
{
    public CsvImportSummary Import(string csvContent, IReadOnlySet<string>? existingFingerprints = null)
    {
        var errors = new List<CsvImportError>();
        var valid = new List<TrafficRecord>();
        var seen = existingFingerprints is null
            ? new HashSet<string>(StringComparer.Ordinal)
            : new HashSet<string>(existingFingerprints, StringComparer.Ordinal);

        if (string.IsNullOrWhiteSpace(csvContent))
        {
            errors.Add(new CsvImportError(0, "File", "CSV input is empty."));
            return new CsvImportSummary(0, 0, 0, errors.Count, valid, errors);
        }

        var lines = csvContent.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length < 2)
        {
            errors.Add(new CsvImportError(1, "Header", "CSV must contain a header row and at least one data row."));
            return new CsvImportSummary(0, 0, 0, errors.Count, valid, errors);
        }

        var headers = lines[0].Split(',').Select(h => h.Trim().ToLowerInvariant()).ToArray();
        int idxTs = FindHeader(headers, "timestamp", "time", "ts");
        int idxSrc = FindHeader(headers, "sourceip", "source_ip", "src_ip", "srcip");
        int idxDst = FindHeader(headers, "destinationip", "destination_ip", "dst_ip", "dstip", "dest_ip");
        int idxSrcPort = FindHeader(headers, "sourceport", "source_port", "src_port", "sport");
        int idxDstPort = FindHeader(headers, "destinationport", "destination_port", "dst_port", "dport");
        int idxProto = FindHeader(headers, "protocol", "proto");
        int idxBytes = FindHeader(headers, "bytes", "bytecount", "byte_count", "size");
        int idxPkts = FindHeader(headers, "packets", "packetcount", "packet_count");

        if (idxSrc < 0 || idxDst < 0 || idxProto < 0)
        {
            errors.Add(new CsvImportError(1, "Header", "Required columns missing: source_ip, destination_ip, protocol."));
            return new CsvImportSummary(lines.Length - 1, 0, 0, errors.Count, valid, errors);
        }

        int duplicateCount = 0;
        for (int row = 1; row < lines.Length; row++)
        {
            var cols = lines[row].Split(',').Select(c => c.Trim()).ToArray();
            int rowNum = row + 1;
            if (cols.Length <= Math.Max(idxSrc, Math.Max(idxDst, idxProto)))
            {
                errors.Add(new CsvImportError(rowNum, "Row", "Insufficient column count."));
                continue;
            }

            if (!IpAddressHelper.TryNormalize(cols[idxSrc], out var srcIp, out var srcVer))
            {
                errors.Add(new CsvImportError(rowNum, "SourceIp", $"Invalid IP address '{cols[idxSrc]}'."));
                continue;
            }

            if (!IpAddressHelper.TryNormalize(cols[idxDst], out var dstIp, out _))
            {
                errors.Add(new CsvImportError(rowNum, "DestinationIp", $"Invalid IP address '{cols[idxDst]}'."));
                continue;
            }

            int srcPort = idxSrcPort >= 0 && idxSrcPort < cols.Length && int.TryParse(cols[idxSrcPort], out var sp) ? sp : 0;
            int dstPort = idxDstPort >= 0 && idxDstPort < cols.Length && int.TryParse(cols[idxDstPort], out var dp) ? dp : 0;
            if (srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535)
            {
                errors.Add(new CsvImportError(rowNum, "Port", "Port must be between 0 and 65535."));
                continue;
            }

            var proto = cols[idxProto].ToUpperInvariant();
            if (string.IsNullOrWhiteSpace(proto))
            {
                errors.Add(new CsvImportError(rowNum, "Protocol", "Protocol is required."));
                continue;
            }

            long bytes = idxBytes >= 0 && idxBytes < cols.Length && long.TryParse(cols[idxBytes], out var b) ? b : 64;
            int packets = idxPkts >= 0 && idxPkts < cols.Length && int.TryParse(cols[idxPkts], out var p) ? p : 1;
            if (bytes < 0 || packets <= 0)
            {
                errors.Add(new CsvImportError(rowNum, "Counters", "ByteCount must be >= 0 and PacketCount > 0."));
                continue;
            }

            DateTimeOffset ts = idxTs >= 0 && idxTs < cols.Length && DateTimeOffset.TryParse(cols[idxTs], out var parsedTs)
                ? parsedTs
                : DateTimeOffset.UtcNow;

            string fingerprint = $"{ts:O}|{srcIp}|{dstIp}|{srcPort}|{dstPort}|{proto}|{bytes}|{packets}";
            if (!seen.Add(fingerprint))
            {
                duplicateCount++;
                continue;
            }

            valid.Add(new TrafficRecord(
                Id: $"csv-{Guid.NewGuid():N}",
                Timestamp: ts,
                SourceIp: srcIp,
                DestinationIp: dstIp,
                SourcePort: srcPort,
                DestinationPort: dstPort,
                Protocol: proto,
                ByteCount: bytes,
                PacketCount: packets,
                DurationMs: 12.0,
                SourceKind: "CsvImport",
                Scenario: ScenarioKind.Normal,
                IpVersion: srcVer,
                Direction: IpAddressHelper.ClassifyDirection(srcIp, dstIp)));
        }

        return new CsvImportSummary(lines.Length - 1, valid.Count, duplicateCount, errors.Count, valid, errors);
    }

    private static int FindHeader(string[] headers, params string[] aliases)
    {
        for (int i = 0; i < headers.Length; i++)
        {
            if (aliases.Contains(headers[i])) return i;
        }
        return -1;
    }
}
