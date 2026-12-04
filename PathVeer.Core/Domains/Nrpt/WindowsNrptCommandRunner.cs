using System.Diagnostics;

namespace PathVeer.Core.Domains.Nrpt;

/// <summary>
/// Runs NRPT PowerShell cmdlets via powershell.exe. The Service runs as
/// LocalSystem, which has the required elevation for NRPT cmdlets.
/// </summary>
public sealed class WindowsNrptCommandRunner : INrptCommandRunner
{
    public async Task<string> RunAsync(
        string command,
        CancellationToken cancellationToken = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -NonInteractive -Command \"{command}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using Process process = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start powershell.exe.");

        string stdout = await process.StandardOutput.ReadToEndAsync(cancellationToken);
        string stderr = await process.StandardError.ReadToEndAsync(cancellationToken);

        await process.WaitForExitAsync(cancellationToken);

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"NRPT PowerShell command failed (exit {process.ExitCode}): " +
                $"{stderr.Trim()}");
        }

        return stdout;
    }
}
