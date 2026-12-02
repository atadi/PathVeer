# Hermes/JEA Reference Archive

Provenance: preserved 2026-12-02 from `C:\codespace\PathVeer-local-archive\hermes-f3708b9e`
(the local Hermes agent-workspace archive) during Phase 1C repository cleanup,
immediately before that directory was retired. The archive was not a Git
repository; these two files were its only non-generated content.

Contents:

- `jea-host-launch.md` — root-cause analysis of the JEA/WinRM silent no-op
  installer-launch defect (`wsmprovhost.exe` does not honor
  `-NoProfile -File`; the trusted module must spawn an explicit
  `powershell.exe`). Matches the GATE-5 failure evidence from the installer
  certification sequence.
- `verify-jea-host-launch.ps1` — ad-hoc, self-cleaning verifier that proves an
  installer launch enters the installer body and writes the
  result/progress contract using a deliberately invalid dummy package
  (fails safely at package verification; no system side effects).

Status: engineering reference only. This tooling is NOT part of the certified
application runtime, is not wired into any build, and must not be treated as a
committed test suite. The verifier's default `-InstallerPath` targets
`tools/Install-PathVeer.ps1` and can be overridden.
