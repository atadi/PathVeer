using PathVeer.Core.Installer;
using Xunit;

namespace PathVeer.Setup.Tests;

/// <summary>
/// Focused Setup / installer-security regressions for the explicit
/// development-code-signing authorization handoff.
///
/// These tests exercise argument-level process seams (elevation argument
/// construction and PowerShell child environment propagation). They do NOT
/// launch a UAC prompt or claim to certify real elevated execution; the real
/// installer's inventory/Authenticode enforcement is covered separately by
/// the InstallerTransactionTests.ps1 security scenarios.
/// </summary>
public class DevelopmentTrustTests
{
    private const string ValidThumbprint =
        "3D4AD78B16F2EAD052D1C5126812D25469A95336";

    private const string OtherThumbprint =
        "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678";

    private static void WithProcessEnvironment(string? value, Action action)
    {
        string? previous = Environment.GetEnvironmentVariable(
            Program.DevelopmentTrustEnvironmentVariable,
            EnvironmentVariableTarget.Process);
        try
        {
            Environment.SetEnvironmentVariable(
                Program.DevelopmentTrustEnvironmentVariable,
                value,
                EnvironmentVariableTarget.Process);
            action();
        }
        finally
        {
            Environment.SetEnvironmentVariable(
                Program.DevelopmentTrustEnvironmentVariable,
                previous,
                EnvironmentVariableTarget.Process);
        }
    }

    private static string FakeEnvironmentProbeScript()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "PathVeer.Fake." + Guid.NewGuid().ToString("N") + ".ps1");
        File.WriteAllText(path, @"
param(
    [string]$Action,
    [string]$PackageDirectory,
    [string]$RecoveryScriptDirectory,
    [string]$ExpectedVersion,
    [switch]$RegisterShell,
    [switch]$InstallTray,
    [switch]$PurgeState,
    [string]$ProgressFile,
    [string]$ResultFile
)
$value = $env:PATHVEER_DEV_CODESIGN_THUMBPRINT
if ([string]::IsNullOrEmpty($value)) { $value = 'ABSENT' }
$res = @{
    success = $true
    category = 'Success'
    message = $value
    Timestamp = [DateTimeOffset]::UtcNow
} | ConvertTo-Json -Compress
Set-Content -Path $ResultFile -Value $res
exit 0
");
        return path;
    }

    private static string RunEnvironmentProbe()
    {
        string script = FakeEnvironmentProbeScript();
        try
        {
            var controller = new InstallController(script, Path.GetTempPath());
            string? observed = null;
            controller.Completed += result => observed = result.Message;
            int exit = controller.RunInstall(
                new InstallOptions
                {
                    InstallTray = false,
                    LaunchTrayAfterInstall = false,
                });
            Assert.Equal(SetupExitCodes.Success, exit);
            Assert.NotNull(observed);
            return observed!;
        }
        finally
        {
            File.Delete(script);
        }
    }

    // --- Explicit argument parsing (fail closed) ----------------------------

    [Theory]
    [InlineData("3d4ad78b16f2ead052d1c5126812d25469a95336")]
    [InlineData("3D4AD78B16F2EAD052D1C5126812D25469A95336")]
    public void Parse_ValidThumbprint_NormalizesUppercase(string value)
    {
        var parsed = Program.ParseDevelopmentTrustArgument(
            new[] { "--dev-trust-thumbprint", value });

        Assert.True(parsed.IsSpecified);
        Assert.Null(parsed.Error);
        Assert.Equal(ValidThumbprint, parsed.Thumbprint);
    }

    [Fact]
    public void Parse_AbsentArgument_IsNotSpecified()
    {
        var parsed = Program.ParseDevelopmentTrustArgument(
            new[] { "--install", "/quiet" });

        Assert.False(parsed.IsSpecified);
        Assert.Null(parsed.Error);
        Assert.Null(parsed.Thumbprint);
    }

    [Fact]
    public void Parse_DuplicateIdenticalValues_Accepted()
    {
        var parsed = Program.ParseDevelopmentTrustArgument(
            new[]
            {
                "--dev-trust-thumbprint", ValidThumbprint.ToLowerInvariant(),
                "--dev-trust-thumbprint", ValidThumbprint,
            });

        Assert.True(parsed.IsSpecified);
        Assert.Null(parsed.Error);
        Assert.Equal(ValidThumbprint, parsed.Thumbprint);
    }

    [Theory]
    [InlineData("--dev-trust-thumbprint")]
    [InlineData("--dev-trust-thumbprint", "")]
    [InlineData("--dev-trust-thumbprint", "3D4AD78B16F2EAD052D1C5126812D25469A9533")]
    [InlineData("--dev-trust-thumbprint", "3D4AD78B16F2EAD052D1C5126812D25469A953360")]
    [InlineData("--dev-trust-thumbprint", "ZZ4AD78B16F2EAD052D1C5126812D25469A95336")]
    [InlineData("--dev-trust-thumbprint", "--help")]
    [InlineData("--dev-trust-thumbprint", "value with space")]
    public void Parse_MalformedThumbprint_FailsClosed(params string[] args)
    {
        var parsed = Program.ParseDevelopmentTrustArgument(args);

        Assert.True(parsed.IsSpecified);
        Assert.NotNull(parsed.Error);
        Assert.Null(parsed.Thumbprint);
    }

    [Fact]
    public void Parse_ConflictingThumbprints_FailsClosed()
    {
        var parsed = Program.ParseDevelopmentTrustArgument(
            new[]
            {
                "--dev-trust-thumbprint", ValidThumbprint,
                "--dev-trust-thumbprint", OtherThumbprint,
            });

        Assert.True(parsed.IsSpecified);
        Assert.NotNull(parsed.Error);
        Assert.Null(parsed.Thumbprint);
    }

    [Fact]
    public void Main_MalformedThumbprint_ReturnsInvalidArguments_WithoutSettingTrust()
    {
        WithProcessEnvironment(null, () =>
        {
            int exit = Program.Main(
                new[] { "--dev-trust-thumbprint", "not-a-thumbprint", "--help" });

            Assert.Equal(SetupExitCodes.InvalidArguments, exit);
            Assert.Null(Environment.GetEnvironmentVariable(
                Program.DevelopmentTrustEnvironmentVariable,
                EnvironmentVariableTarget.Process));
        });
    }

    [Fact]
    public void Main_ValidThumbprint_WithHelp_SetsProcessScopedTrust()
    {
        WithProcessEnvironment(null, () =>
        {
            int exit = Program.Main(
                new[]
                {
                    "--dev-trust-thumbprint", ValidThumbprint.ToLowerInvariant(),
                    "--help",
                });

            Assert.Equal(SetupExitCodes.Success, exit);
            Assert.Equal(
                ValidThumbprint,
                Environment.GetEnvironmentVariable(
                    Program.DevelopmentTrustEnvironmentVariable,
                    EnvironmentVariableTarget.Process));
        });
    }

    // --- Elevation argument handoff (argument level, no UAC launch) ---------

    [Fact]
    public void BuildElevationArguments_PreservesArgumentsAndQuoting()
    {
        string[] originalArgs =
        [
            "--package",
            @"C:\Program Files\PathVeer\PathVeer-1.0.0-devsign.22",
            "--note",
            "value with \"quotes\", spaces & symbols; $not-expanded",
            "--uninstall",
        ];

        IReadOnlyList<string> built = Program.BuildElevationArguments(
            originalArgs,
            quiet: true,
            developmentThumbprint: ValidThumbprint.ToLowerInvariant(),
            operationId: "op-test");

        Assert.Equal(
            new[]
            {
                "--launch-operation-id",
                "op-test",
                "--dev-trust-thumbprint",
                ValidThumbprint,
                "/quiet",
                "--package",
                @"C:\Program Files\PathVeer\PathVeer-1.0.0-devsign.22",
                "--note",
                "value with \"quotes\", spaces & symbols; $not-expanded",
                "--uninstall",
            },
            built);

        // Tokens remain distinct argument-list entries; no manual outer quotes
        // are added to values that will be passed through ProcessStartInfo.
        Assert.DoesNotContain(built, a => a.StartsWith('"') && a.EndsWith('"'));
    }

    [Fact]
    public void BuildElevationArguments_NormalProductionInvocation_AddsNoTrustArgument()
    {
        string[] originalArgs = [ "--install" ];

        IReadOnlyList<string> built = Program.BuildElevationArguments(
            originalArgs,
            quiet: false,
            developmentThumbprint: null,
            operationId: "op-production");

        Assert.Equal(
            new[]
            {
                "--launch-operation-id",
                "op-production",
                "--install",
            },
            built);
        Assert.DoesNotContain(Program.DevelopmentTrustArgument, built);
        Assert.DoesNotContain("/quiet", built);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-thumbprint")]
    [InlineData("3D4AD78B16F2EAD052D1C5126812D25469A9533")]
    [InlineData("ZZ4AD78B16F2EAD052D1C5126812D25469A95336")]
    public void BuildElevationArguments_InvalidThumbprint_IsNeverForwarded(string thumbprint)
    {
        IReadOnlyList<string> built = Program.BuildElevationArguments(
            new[] { "--install" },
            quiet: true,
            developmentThumbprint: thumbprint,
            operationId: "op-invalid");

        Assert.DoesNotContain(Program.DevelopmentTrustArgument, built);
        Assert.Equal(
            new[]
            {
                "--launch-operation-id",
                "op-invalid",
                "/quiet",
                "--install",
            },
            built);
    }

    // --- Process-scoped child propagation -----------------------------------

    [Fact]
    public void InstallController_PropagatesExplicitThumbprint_ToPowerShellChild()
    {
        WithProcessEnvironment(ValidThumbprint, () =>
        {
            Assert.Equal(ValidThumbprint, RunEnvironmentProbe());
        });
    }

    [Fact]
    public void InstallController_MissingTrust_DoesNotAuthorizeChild()
    {
        WithProcessEnvironment(null, () =>
        {
            Assert.Equal("ABSENT", RunEnvironmentProbe());
        });
    }
}
