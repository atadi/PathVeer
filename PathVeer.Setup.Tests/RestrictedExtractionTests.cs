using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace PathVeer.Setup.Tests;

/// <summary>
/// Phase 5A.2B secure privileged extraction qualification.
///
/// The bootstrapper runs elevated. Its extracted PowerShell scripts are later
/// executed by an elevated child, so the extraction directory must NEVER be
/// writable by the ordinary (non-elevated) token of the same user.
/// </summary>
public class RestrictedExtractionTests
{
    [Fact]
    public void ExtractionDirectory_HasPrivilegedOnlyDacl_NoInheritance_NoReparsePoint()
    {
        string dir = Program.CreateRestrictedExtractionDirectory();
        try
        {
            var info = new DirectoryInfo(dir);
            Assert.False(info.Attributes.HasFlag(FileAttributes.ReparsePoint));
            Assert.Null(info.LinkTarget);

            var acl = info.GetAccessControl();
            Assert.True(acl.AreAccessRulesProtected, "Access rule inheritance must be disabled.");

            var rules = acl.GetAccessRules(true, false, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .Where(r => r.AccessControlType == AccessControlType.Allow)
                .ToList();

            var allowedSids = rules.Select(r => ((SecurityIdentifier)r.IdentityReference).Value).ToHashSet();
            string system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;
            string admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value;
            string currentUser = WindowsIdentity.GetCurrent().User!.Value;

            Assert.Contains(system, allowedSids);
            Assert.Contains(admins, allowedSids);
            Assert.DoesNotContain(currentUser, allowedSids);
            Assert.True(allowedSids.Count == 2,
                $"Expected exactly SYSTEM+Administrators; found: {string.Join(", ", allowedSids)}");
        }
        finally
        {
            // Best-effort cleanup: in production Setup is elevated and can delete
            // this privileged-only directory; a non-elevated test runner cannot,
            // which itself confirms the DACL blocks the ordinary user token.
            Program.CleanupExtractionDirectory(Path.Combine(dir, "Install-PathVeer.ps1"));
        }
    }
}
