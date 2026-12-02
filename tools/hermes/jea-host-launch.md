# JEA host launch: wsmprovhost.exe vs powershell.exe (silent no-op defect)

## The defect

Inside a JEA/WinRM session, `$pid` is **`wsmprovhost.exe`**, not `powershell.exe`. A trusted
module that launches the installer via:

```powershell
$hostExe = (Get-Process -Id $pid).Path
& $hostExe @psiArgs        # $psiArgs = '-NoProfile','-File',Install-PathVeer.ps1,...
```

does NOT execute the installer script. `wsmprovhost.exe` does not accept `-File`/`-NoProfile`
PowerShell parameters, so the `&` call returns immediately **without running any of the installer
body**. Consequences, exactly matching a real GATE-5 failure:

- `installerStarted = $true` (the `&` call returned)
- `installerReturned = $true`
- `installerExitCode = $null`  (no real process exit; `$LASTEXITCODE` stale/null)
- `installerResult = $null` / `installerProgress = $null`  (installer never wrote the files)
- service absent, install-manifest absent  (installer body never ran `Set-PathVeerService` /
  `Write-InstallManifest`)

**Root-cause class: HARNESS/JEA trusted-module defect (wrong child host), NOT a product installer
defect.** The installer's parameter contract was correct and was passed correctly; it simply never
executed.

## The fix (in the trusted module that launches the installer)

```powershell
$psiArgs = @('-NoProfile','-File', $script:InstallScript)
$psiArgs += '-Action';            $psiArgs += $Action
$psiArgs += '-PackageDirectory';  $psiArgs += $script:InstallPackage
# ...pass validated switches + -ResultFile/-ProgressFile (no caller-controlled content)...
$hostExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
& $hostExe @psiArgs
$installerExitCode = $LASTEXITCODE
```

`powershell.exe` is always on the virtual account's system root/PATH; it runs the installer as the
same privileged identity. The path and all arguments are fixed/validated by trusted code.

## AD-HOC verification recipe (mirrors `scripts/verify-jea-host-launch.ps1`)

1. Build a dummy package dir containing only a minimal `package.json`
   (`{ "version": "9.9.9-verify" }`) but **no** `package-hashes.sha256`. The installer reads
   `.version` (proving the body ran) then fails at package-verification — so it never touches the
   real system (no service/manifest creation). Safe.
2. Launch with the EXACT wrapper argument shape via the explicit `powershell.exe` host:
   `-NoProfile -File Install-PathVeer.ps1 -Action install -PackageDirectory <pkg> -RegisterShell
    -InstallTray -ResultFile <rf> -ProgressFile <pf>`.
3. Assert: `RESULT_FILE_EXISTS=True`, `PROGRESS_FILE_EXISTS=True`, `CHILD_EXIT=104`, and the result
   JSON shows `category: PackageVerificationFail`. These prove the body entered and wrote the result
   contract. (Pre-fix, under the wsmprovhost pattern, NONE of these would be true — silent no-op.)
4. The `PackageVerificationFail` is expected for the dummy package; the real promoted payload carries
   `package-hashes.sha256`, so a real install proceeds past that gate.
5. Clean up the dummy dir + result/progress files afterward.

## Caveats

- This is AD-HOC / NOT real-VM proof. Real proof requires JEA redeploy + PV-CERT-HARNESS refresh +
  a real GATE-5 run (the module bytes changed → redeploy required).
- A `powershell.exe` child launched this way is a NEW process; the JEA `RestrictedRemoteServer`
  language-mode restriction applies to the *caller's* session, not to the privileged child the
  trusted module spawns. The child runs with FullLanguage as the virtual account — which is the
  intended privileged context for the installer.
