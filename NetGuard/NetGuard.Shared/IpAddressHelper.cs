using System.Net;
using System.Net.Sockets;
using NetGuard.Domain.Enums;

namespace NetGuard.Shared;

public static class IpAddressHelper
{
    public static bool TryNormalize(string? rawIp, out string normalized, out int ipVersion)
    {
        normalized = string.Empty;
        ipVersion = 0;
        if (string.IsNullOrWhiteSpace(rawIp))
        {
            return false;
        }

        var trimmed = rawIp.Trim();
        var zoneIdx = trimmed.IndexOf('%');
        if (zoneIdx > 0)
        {
            trimmed = trimmed[..zoneIdx];
        }

        if (!IPAddress.TryParse(trimmed, out var parsed))
        {
            return false;
        }

        if (parsed.IsIPv4MappedToIPv6)
        {
            parsed = parsed.MapToIPv4();
        }

        normalized = parsed.ToString();
        ipVersion = parsed.AddressFamily == AddressFamily.InterNetworkV6 ? 6 : 4;
        return true;
    }

    public static bool IsPrivateOrInternal(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr))
        {
            return false;
        }

        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = addr.GetAddressBytes();
            if (bytes[0] == 10) return true;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
            if (bytes[0] == 192 && bytes[1] == 168) return true;
            if (bytes[0] == 127) return true;
            return false;
        }

        if (IPAddress.IsLoopback(addr) || addr.IsIPv6LinkLocal)
        {
            return true;
        }

        var v6 = addr.GetAddressBytes();
        // ULA fc00::/7 or documentation 2001:db8::/32 used in isolated lab baselines
        if ((v6[0] & 0xFE) == 0xFC) return true;
        if (v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x0D && v6[3] == 0xB8) return true;
        return false;
    }

    public static string DeriveSubnet(string normalizedIp)
    {
        if (!IPAddress.TryParse(normalizedIp, out var addr))
        {
            return "unknown";
        }

        var bytes = addr.GetAddressBytes();
        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            return $"{bytes[0]}.{bytes[1]}.{bytes[2]}.0/24";
        }

        var prefixBytes = new byte[16];
        Array.Copy(bytes, prefixBytes, 8);
        return $"{new IPAddress(prefixBytes)}/64";
    }

    public static bool IsInCidr(string ip, string cidr)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(ip, out var addr) || !IPAddress.TryParse(parts[0], out var net))
        {
            return false;
        }

        if (addr.AddressFamily != net.AddressFamily || !int.TryParse(parts[1], out int prefixLen))
        {
            return false;
        }

        var addrBytes = addr.GetAddressBytes();
        var netBytes = net.GetAddressBytes();
        int totalBits = addrBytes.Length * 8;
        if (prefixLen < 0 || prefixLen > totalBits)
        {
            return false;
        }

        int fullBytes = prefixLen / 8;
        int remBits = prefixLen % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (addrBytes[i] != netBytes[i]) return false;
        }

        if (remBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remBits));
            if ((addrBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask)) return false;
        }

        return true;
    }

    public static TrafficDirection ClassifyDirection(string sourceIp, string destIp)
    {
        bool srcInt = IsPrivateOrInternal(sourceIp);
        bool dstInt = IsPrivateOrInternal(destIp);
        if (srcInt && dstInt) return TrafficDirection.Internal;
        if (!srcInt && dstInt) return TrafficDirection.Inbound;
        if (srcInt && !dstInt) return TrafficDirection.Outbound;
        return TrafficDirection.External;
    }
}
