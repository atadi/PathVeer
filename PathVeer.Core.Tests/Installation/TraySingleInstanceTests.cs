using PathVeer.Core.Installer;
using Xunit;

namespace PathVeer.Core.Tests.Installation;

/// <summary>
/// PathVeer Tray single-instance primitive (per-interactive-user-session).
///
/// The Tray itself must be the authority: a duplicate launch must not create a
/// second Tray process. These tests exercise the primitive directly (acquire /
/// release / duplicate / re-acquire). The real 10x-process-count proof lives in
/// tools/Test-TraySingleInstance.ps1 (runs the actual published EXE).
/// </summary>
public class TraySingleInstanceTests
{
    // A unique per-test object name: the installed Tray (or another test run)
    // may legitimately own the production names on this machine. Production
    // behavior is unchanged; isolation is test-only.
    private static string IsolatedName() =>
        @"Local\PathVeer.Tray.SingleInstance.Test." + Guid.NewGuid().ToString("N");

    [Fact]
    public void TryAcquire_ReturnsOwner_FirstCall()
    {
        using var guard = TraySingleInstance.TryAcquire(IsolatedName());
        Assert.NotNull(guard);
        Assert.True(guard!.IsOwned);
    }

    [Fact]
    public void TryAcquire_DuplicateInSameProcess_ReturnsNull()
    {
        string name = IsolatedName();
        using var owner = TraySingleInstance.TryAcquire(name);
        Assert.NotNull(owner);

        // A second acquire (same process, same name) sees the live owner and
        // must return null - no second instance.
        using var duplicate = TraySingleInstance.TryAcquire(name);
        Assert.Null(duplicate);
    }

    [Fact]
    public void TryAcquire_AfterRelease_Reacquires()
    {
        string name = IsolatedName();
        var first = TraySingleInstance.TryAcquire(name);
        Assert.NotNull(first);
        first!.Dispose();

        // Released: the next acquire should succeed.
        using var second = TraySingleInstance.TryAcquire(name);
        Assert.NotNull(second);
        Assert.True(second!.IsOwned);
    }

    [Fact]
    public void Scope_IsSessionLocal_NotGlobal()
    {
        // The contract requires per-user-session scope, not machine-global.
        Assert.StartsWith(@"Local\", TraySingleInstance.DefaultMutexName);
        Assert.False(TraySingleInstance.DefaultMutexName.StartsWith(@"Global\"));
    }

    [Fact]
    public void SignalExisting_WhenNoPrimary_IsNoOp()
    {
        // Must not throw when no primary has created the show-event yet.
        TraySingleInstance.SignalExisting();
    }
}
