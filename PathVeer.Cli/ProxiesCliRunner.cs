using PathVeer.Core.Configuration;
using PathVeer.Core.CustomRoutes;
using PathVeer.Core.Ipc;
using PathVeer.Core.Networking;

namespace PathVeer.Cli;

public static class ProxiesCliRunner
{
    private const int ExitSuccess = 0;
    private const int ExitFailure = 1;
    private const int ExitTimeout = 3;
    private const int ExitCanceled = 4;
    private const int ExitUsage = 6;

    /// <summary>
    /// Phase 3C: `proxies export [--format proxifier] [output-file]`.
    ///
    /// Emits the Service's authoritative direct-target snapshot as a
    /// Proxifier v4 Target Hosts list (semicolon-separated). With an
    /// output-file argument the export is written to that file and a
    /// human summary goes to stdout; without one, the export itself goes
    /// to stdout (machine-readable) and diagnostics go to stderr.
    /// </summary>
    public static async Task<int> RunAsync(
        string[] args,
        TextWriter? stdout = null,
        TextWriter? stderr = null)
    {
        stdout ??= Console.Out;
        stderr ??= Console.Error;

        if (args.Length < 1
            || !string.Equals(
                args[0],
                "export",
                StringComparison.OrdinalIgnoreCase))
        {
            stderr.WriteLine(
                "Error: expected 'export'. Usage: PathVeer.Cli " +
                "proxies export [--format proxifier] [output-file]");
            return ExitUsage;
        }

        string? outputFile = null;

        for (int i = 1; i < args.Length; i++)
        {
            string argument = args[i];

            if (string.Equals(
                    argument,
                    "--format",
                    StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length
                    || !string.Equals(
                        args[i + 1],
                        "proxifier",
                        StringComparison.OrdinalIgnoreCase))
                {
                    stderr.WriteLine(
                        "Error: --format supports only 'proxifier'.");
                    return ExitUsage;
                }

                i++;
                continue;
            }

            if (argument.StartsWith("--", StringComparison.Ordinal))
            {
                stderr.WriteLine($"Error: unknown option '{argument}'.");
                return ExitUsage;
            }

            if (outputFile is not null)
            {
                stderr.WriteLine(
                    "Error: only one output file can be specified.");
                return ExitUsage;
            }

            outputFile = argument;
        }

        try
        {
            PathVeerServiceClient client = new();

            ServiceResponse response =
                await client.SendAsync(
                    PathVeerCommand.DirectTargetsExport);

            if (!response.Success)
            {
                string prefix =
                    string.IsNullOrWhiteSpace(response.ErrorCode)
                        ? ""
                        : $"[{response.ErrorCode}] ";

                stderr.WriteLine(prefix + response.Message);
                return ExitFailure;
            }

            DirectTargetsSnapshot? snapshot = response.DirectTargets;

            if (snapshot is null)
            {
                stderr.WriteLine(
                    "[INVALID_RESPONSE] The Service returned no " +
                    "direct-target snapshot. Upgrade the PathVeer " +
                    "Service and try again.");
                return ExitFailure;
            }

            string export =
                ProxifierTargetHostsBuilder.Build(snapshot);

            int customTargetCount = snapshot.CustomRoutes
                .Where(route => route.Enabled)
                .Select(route => route.Value.Trim())
                .Where(value => value.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();
            int destinationCount =
                customTargetCount + snapshot.CountryPrefixes.Count;

            if (outputFile is not null)
            {
                // Written only after a successful authoritative snapshot:
                // a failed export never overwrites an existing file.
                string directory =
                    Path.GetDirectoryName(
                        Path.GetFullPath(outputFile))!;
                Directory.CreateDirectory(directory);
                await File.WriteAllTextAsync(outputFile, export);

                stdout.WriteLine(
                    $"Exported {destinationCount} destination(s) " +
                    $"(country {snapshot.CountryCode}, " +
                    $"{snapshot.CountryPrefixes.Count} prefix(es), " +
                    $"{customTargetCount} custom target(s)) to " +
                    $"{outputFile}.");
                return ExitSuccess;
            }

            stdout.WriteLine(export);
            return ExitSuccess;
        }
        catch (TimeoutException exception)
        {
            stderr.WriteLine(
                "The PathVeer Service is unavailable: " +
                exception.Message);
            return ExitTimeout;
        }
        catch (OperationCanceledException)
        {
            stderr.WriteLine("The operation was canceled.");
            return ExitCanceled;
        }
        catch (Exception exception)
        {
            stderr.WriteLine(
                $"PathVeer command failed: {exception.Message}");
            return ExitFailure;
        }
    }
}
