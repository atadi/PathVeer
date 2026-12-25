# Installation, Upgrade and Environment Transition

Phase 5A.2. Applies to the PathVeer Windows installer (`PathVeerSetup-<version>-win-x64.exe`).

## Fresh installation defaults

A **genuine fresh installation** (no installation manifest, no Service, no
installed component directories) receives production Cloud configuration in
`Service\appsettings.json`:

| Setting | Production default |
|---|---|
| `Cloud.BaseUrl` | `https://app.pathveer.com` |
| `Cloud.HeartbeatInterval` | `00:15:00` |
| `Cloud.RequestTimeout` | `00:00:20` |

`HeartbeatMaxBackoff` (15 min), `MaxRetryAfter` (15 min), jitter, credential
generation, immediate first heartbeat and terminal-credential handling keep
their built-in defaults. The `UpstreamProxy` section is absent by default =
**System** proxy mode. Domain Intelligence stays disabled.

Explicit alternatives for certification/development:

```powershell
# staging Cloud (30-second heartbeat)
Install-PathVeer.ps1 -PackageDirectory <pkg> -CloudEnvironment staging
# do not configure Cloud at all
Install-PathVeer.ps1 -PackageDirectory <pkg> -CloudEnvironment none
```

The Setup executable passes no `-CloudEnvironment`, so a fresh install through
the EXE uses `production`.

## Repair / upgrade semantics

- **Ordinary upgrade**: the installed `appsettings.json` is preserved exactly
  (Cloud endpoint, heartbeat interval, proxy settings), together with custom
  routes, desired configuration and the DPAPI-protected registration under
  `%ProgramData%\PathVeer`.
- **Repair** (existing installation with a missing `appsettings.json`): the
  installer does **NOT** redirect it to production. It warns and leaves the
  packaged default in place for operator review.
- Fresh-install detection uses the installation manifest / Service /
  component presence - never the mere absence of `appsettings.json`.

## Explicit environment transition (administrative, authorized)

Changing a machine between staging and production is an explicit operator
action, never automatic:

1. Obtain explicit operator authorization.
2. Back up `Service\appsettings.json` and `%ProgramData%\PathVeer`.
3. Edit `Service\appsettings.json`:
   - Production: `Cloud.BaseUrl = https://app.pathveer.com`,
     `Cloud.HeartbeatInterval = "00:15:00"`.
   - Staging: `Cloud.BaseUrl = https://staging.pathveer.com`,
     `Cloud.HeartbeatInterval = "00:00:30"`.
   - Leave `RequestTimeout` at `00:00:20`; do not change routing or proxy settings.
4. Restart the PathVeer Service.
5. In the Tray: **PathVeer Cloud → Reset / Re-enroll**, then enroll with a code
   from the target environment (codes are single-use and expire after 15 minutes).
6. Verify the Cloud dialog shows the new device and a heartbeat.

Credentials are **never** copied between environments, and an obsolete
registration is never restored automatically. Production and staging use
separate databases and authentication secrets.

## Transactional upgrade, rollback and recovery

- Installations are serialized (`.installer.lock` under the install root); a
  concurrent operation fails safely.
- The previous installation is moved to `%ProgramFiles%\PathVeer\.rollback\<tx>` (same volume) and a durable record is kept in
  `%ProgramFiles%\PathVeer\.install-transaction.json`.
- If activation, Service startup or IPC readiness fails, the previous
  components, manifest and configuration are restored automatically and the
  prior Service running state is re-established.
- If automatic rollback itself fails, recovery material is preserved and the
  installer reports the exact incomplete state with a failure exit code.
- On the next installer run, an interrupted pre-commit transaction is restored
  and a committed one is cleaned up. Recovery from arbitrary power failure or
  disk corruption is **not** guaranteed.
- A fresh-install failure removes only the files created by that attempt;
  `%ProgramData%\PathVeer` is never purged.

## Post-install verification (never trust cached file metadata)

```powershell
# After the installer process exits:
Get-Content 'C:\Program Files\PathVeer\install-manifest.json' -Raw | ConvertFrom-Json
# Re-query binaries fresh (do not reuse an old FileInfo/VersionInfo object):
(Get-Item 'C:\Program Files\PathVeer\Service\PathVeer.Service.exe').VersionInfo.ProductVersion
Get-Service PathVeer
& 'C:\Program Files\PathVeer\Cli\PathVeer.Cli.exe' status
```

**Quiet installs (`/quiet`) intentionally do not relaunch the Tray.** Start it
from the Start Menu (or next sign-in); it must never run elevated/LocalSystem.
Interactive setup offers "Launch PathVeer Tray after setup" and launches it in
the ordinary user session.

## Authenticated payload trust chain

The component payload is supplied as a sibling `PathVeer-<version>` directory
to the signed `PathVeerSetup-<version>-win-x64.exe`; it is NOT embedded inside
Setup. Before any destructive operation the elevated installer authenticates
the complete payload through this chain:

1. **Authenticode-signed Setup** embeds the canonical `Install-PathVeer.ps1`,
   which carries the built-in ES256 public trust anchors matching
   `PathVeer.Core.Update.BuiltInReleaseTrust` (`pv-meta-prod-2026-01` and
   `pv-meta-dev-2026-01`); no external trust configuration is used.
2. Setup passes `-ExpectedVersion` from its own assembly version.
3. **`package-inventory.json`** is generated over every file in the finalized
   package (after Authenticode signing of the component EXEs) and signed with
   the existing ES256 release-metadata infrastructure by
   `New-PathVeerRelease.ps1` / `Sign-ReleaseManifest.ps1`.
4. The elevated installer verifies the ES256 signature against the embedded
   public key, requires `version` in the signed inventory to equal
   `-ExpectedVersion` and `package.json`, and requires an **exact file-set
   match**: every file under the package must be listed in the signed inventory
   and match its SHA-256; missing, modified, unexpected, rooted, parent-
   traversing or reparse-point files cause rejection.
5. Authenticode is required on Service, Cli and Tray executables. The
   development metadata key and development Authenticode certificate are
   accepted **only** through the explicit `PATHVEER_DEV_CODESIGN_THUMBPRINT`
   mechanism; production never silently falls back to unsigned or dev-signed
   behavior. Unsigned `Development/Unsigned` packages are rejected by the
   installer.

`package-hashes.sha256` is retained only as a legacy integrity sidecar; it is
itself listed in the signed inventory and is never a trust anchor.

## Post-install verification wrapper disposition

No post-install verification wrapper with stale `VersionInfo` reads exists in
this repository. The previously used wrapper was an external operator script.
Use the reliable procedure in the section above: installer exit code, a fresh
read of `install-manifest.json`, a fresh binary identity query, and Service
readiness through IPC (`PathVeer.Cli.exe status`). Do not reuse cached
`Get-Item`/`VersionInfo` objects from before the installer exit.
