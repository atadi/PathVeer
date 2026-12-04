using System.Net;
using System.Net.Sockets;

namespace PathVeer.Core.Tests.Domains;

/// <summary>
/// Test helper: finds a UDP port that is both free AND outside the
/// Windows excluded port ranges (Hyper-V/WSL reserve dynamic ranges,
/// which makes ephemeral binds flaky on this host).
/// </summary>
public static class UdpTestPorts
{
    public static int FindAvailable()
    {
        HashSet<int> excluded = GetExcludedUdpRanges();

        for (int attempt = 0; attempt < 64; attempt++)
        {
            int candidate = Random.Shared.Next(20000, 49000);

            if (IsInExcludedRange(candidate, excluded))
            {
                continue;
            }

            try
            {
                UdpClient probe = new(new IPEndPoint(IPAddress.Loopback, candidate));
                probe.Dispose();
                return candidate;
            }
            catch (SocketException)
            {
                continue;
            }
        }

        throw new InvalidOperationException(
            "Could not find an available UDP test port outside the " +
            "Windows excluded port ranges.");
    }

    private static bool IsInExcludedRange(int port, HashSet<int> excluded)
    {
        // Excluded ranges arrive as sorted start/end pairs.
        int[] sorted = [.. excluded];
        for (int i = 0; i + 1 < sorted.Length; i += 2)
        {
            if (port >= sorted[i] && port <= sorted[i + 1])
            {
                return true;
            }
        }

        return false;
    }

    private static HashSet<int> GetExcludedUdpRanges()
    {
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = "netsh",
            Arguments = "interface ipv4 show excludedportrange protocol=udp",
            RedirectStandardOutput = true,
            UseShellExecute = false
        };

        using System.Diagnostics.Process process =
            System.Diagnostics.Process.Start(psi)!;

        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit(5000);

        HashSet<int> ports = [];

        foreach (string line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            if (parts.Length >= 2
                && int.TryParse(parts[0], out int start)
                && int.TryParse(parts[1], out int end))
            {
                ports.Add(start);
                ports.Add(end);
            }
        }

        return ports;
    }
}
