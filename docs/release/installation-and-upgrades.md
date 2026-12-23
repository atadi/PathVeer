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

## Payload authenticity

Before any destructive operation the installer verifies: the package hash
inventory (with traversal/rooted-path rejection), the package version against
the signed Setup executable's own version, and Authenticode signatures of the
three component executables. A development signature is accepted only through
the explicit `PATHVEER_DEV_CODESIGN_THUMBPRINT` mechanism (never silently).
