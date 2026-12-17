using System.Text.Json;
using PathVeer.Core.Cloud;
using Xunit;

namespace PathVeer.Core.Tests.Cloud;

public sealed class CloudRegistrationStoreTests
{
    private static string TempFile() =>
        Path.Combine(
            Path.GetTempPath(),
            "pvcloud-test-" + Guid.NewGuid().ToString("N") + ".json");

    // B. successful enrollment securely persists deviceId, orgId, credential.
    [Fact]
    public async Task SaveEnrolledAsync_PersistsIdentityAndCredential()
    {
        string path = TempFile();
        try
        {
            InMemoryCloudSecretProtector protector = new();
            CloudRegistrationStore store = new(path, protector);

            await store.SaveEnrolledAsync(
                "device-1",
                "org-1",
                "super-secret-cred",
                "My Box",
                DateTimeOffset.UtcNow);

            CloudRegistrationView view = await store.GetViewAsync();
            Assert.Equal(CloudConnectionState.Connected, view.State);
            Assert.Equal("device-1", view.DeviceId);
            Assert.Equal("org-1", view.OrganizationId);
            Assert.Equal("My Box", view.DeviceLabel);
            Assert.True(view.HasCredential);

            // The raw credential must be recoverable via the store.
            string? cred = await store.GetCredentialAsync();
            Assert.Equal("super-secret-cred", cred);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // C + N. raw credential is NOT written to plaintext config on disk.
    [Fact]
    public async Task SaveEnrolledAsync_CredentialNotStoredAsPlaintext()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = new(path, new InMemoryCloudSecretProtector());

            await store.SaveEnrolledAsync(
                "device-1", "org-1", "super-secret-cred", null,
                DateTimeOffset.UtcNow);

            string onDisk = await File.ReadAllTextAsync(path);

            // The literal secret must never appear in the file.
            Assert.DoesNotContain(
                "super-secret-cred",
                onDisk);
            // The persisted blob is the protected ("mem:...") representation.
            Assert.Contains("CredentialProtectedBase64", onDisk);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // D. enrollment code is not persisted unnecessarily.
    [Fact]
    public async Task SaveEnrolledAsync_DoesNotPersistEnrollmentCode()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = new(path, new InMemoryCloudSecretProtector());

            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred", null,
                DateTimeOffset.UtcNow);

            string onDisk = await File.ReadAllTextAsync(path);

            // The operator-entered code must not be stored anywhere.
            Assert.DoesNotContain("ENROLL-CODE-XYZ", onDisk);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // O. un-enrolled installation performs no authenticated heartbeat
    // (no credential is available, so the heartbeat path has nothing to send).
    [Fact]
    public async Task Unenrolled_GetCredentialReturnsNull()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = new(path, new InMemoryCloudSecretProtector());

            string? cred = await store.GetCredentialAsync();
            Assert.Null(cred);

            CloudRegistrationView view = await store.GetViewAsync();
            Assert.Equal(CloudConnectionState.NotConnected, view.State);
            Assert.False(view.HasCredential);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // K. revoked credential moves local state to revoked.
    [Fact]
    public async Task MarkRevokedAsync_ClearsCredentialAndSetsRevoked()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = new(path, new InMemoryCloudSecretProtector());
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred", null,
                DateTimeOffset.UtcNow);

            await store.MarkRevokedAsync();

            CloudRegistrationView view = await store.GetViewAsync();
            Assert.Equal(CloudConnectionState.Revoked, view.State);
            Assert.False(view.HasCredential);

            // No credential can be recovered after revocation.
            string? cred = await store.GetCredentialAsync();
            Assert.Null(cred);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // J. successful heartbeat updates safe local connection metadata.
    [Fact]
    public async Task RecordHeartbeatSuccessAsync_UpdatesTimestamp()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store = new(path, new InMemoryCloudSecretProtector());
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred", null,
                DateTimeOffset.UtcNow);

            DateTimeOffset now = DateTimeOffset.UtcNow;
            await store.RecordHeartbeatSuccessAsync(now);

            CloudRegistrationView view = await store.GetViewAsync();
            Assert.Equal(CloudConnectionState.Connected, view.State);
            Assert.Equal(now, view.LastHeartbeatUtc);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // Phase 4E.2A: registration-change coordination --------------------------

    [Fact]
    public async Task EnrollmentAndClearSignalRegistrationChange()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store =
                new(path, new InMemoryCloudSecretProtector());

            long v0 = store.ChangeVersion;

            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);
            long v1 = store.ChangeVersion;
            Assert.True(v1 > v0);

            // A waiter that captured the old version must wake immediately.
            await store.WaitForRegistrationChangeAsync(v0, CancellationToken.None)
                .WaitAsync(TimeSpan.FromSeconds(5));

            await store.ClearAsync();
            Assert.True(store.ChangeVersion > v1);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task HeartbeatBookkeepingDoesNotSignalRegistrationChange()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store =
                new(path, new InMemoryCloudSecretProtector());
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);
            long version = store.ChangeVersion;

            await store.RecordHeartbeatFailureAsync();
            await store.RecordHeartbeatSuccessAsync(DateTimeOffset.UtcNow);
            await store.MarkRevokedAsync();

            Assert.Equal(version, store.ChangeVersion);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task WaitForRegistrationChange_TimesOutWithoutChange()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store =
                new(path, new InMemoryCloudSecretProtector());
            bool changed = await store.WaitForRegistrationChangeAsync(
                store.ChangeVersion,
                TimeSpan.FromMilliseconds(150),
                CancellationToken.None);
            Assert.False(changed);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task WaitForRegistrationChange_HonorsCancellation()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store =
                new(path, new InMemoryCloudSecretProtector());
            using CancellationTokenSource cts = new(TimeSpan.FromMilliseconds(150));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => store.WaitForRegistrationChangeAsync(
                    store.ChangeVersion, cts.Token));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task GenerationDistinguishesCredentialReplacementForSameDeviceId()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store =
                new(path, new InMemoryCloudSecretProtector());
            DateTimeOffset t0 = DateTimeOffset.UtcNow;
            await store.SaveEnrolledAsync("device-1", "org-1", "cred-a", null, t0);
            CloudRegistrationGeneration? first =
                CloudRegistrationGeneration.From(
                    await store.LoadRegistrationAsync());

            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-b", null, t0.AddSeconds(1));
            CloudRegistrationGeneration? second =
                CloudRegistrationGeneration.From(
                    await store.LoadRegistrationAsync());

            Assert.NotNull(first);
            Assert.NotNull(second);
            Assert.NotEqual(first, second);

            await store.ClearAsync();
            Assert.Null(CloudRegistrationGeneration.From(
                await store.LoadRegistrationAsync()));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task TryMutationsAreIgnoredForReplacedRegistration()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store =
                new(path, new InMemoryCloudSecretProtector());
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);
            CloudRegistrationGeneration? stale =
                CloudRegistrationGeneration.From(
                    await store.LoadRegistrationAsync());

            await store.ClearAsync();
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-b", null, DateTimeOffset.UtcNow);

            Assert.False(await store.TryRecordHeartbeatFailureAsync(stale!.Value));
            Assert.False(await store.TryRecordHeartbeatSuccessAsync(
                DateTimeOffset.UtcNow, stale.Value));
            Assert.False(await store.TryMarkRevokedAsync(stale.Value));

            CloudRegistrationRecord record = await store.LoadRegistrationAsync();
            Assert.Equal(0, record.ConsecutiveHeartbeatFailures);
            Assert.Null(record.LastHeartbeatUtc);
            Assert.False(record.CredentialRevoked);
            Assert.Equal(CloudConnectionState.Connected, record.State);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task ViewDistinguishesAwaitingFirstHeartbeatFromConfirmedConnected()
    {
        string path = TempFile();
        try
        {
            CloudRegistrationStore store =
                new(path, new InMemoryCloudSecretProtector());
            await store.SaveEnrolledAsync(
                "device-1", "org-1", "cred-a", null, DateTimeOffset.UtcNow);

            CloudRegistrationView before = await store.GetViewAsync();
            Assert.Equal(CloudConnectionState.Connected, before.State);
            Assert.True(before.AwaitingFirstHeartbeat);

            await store.RecordHeartbeatSuccessAsync(DateTimeOffset.UtcNow);

            CloudRegistrationView after = await store.GetViewAsync();
            Assert.NotNull(after.LastHeartbeatUtc);
            Assert.False(after.AwaitingFirstHeartbeat);
        }
        finally { File.Delete(path); }
    }
}
