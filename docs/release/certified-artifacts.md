# PathVeer — Certified / Frozen Artifact Registry

This is the single canonical record of frozen and certified release specimens.
It is the authority for "what is frozen and why", referenced by
`AI/CURRENT.md`, `AI-START-HERE.md`, and release-readiness docs.

Freeze semantics (immutable):

- bytes remain unchanged;
- version is never rebuilt into the same release identity;
- signatures are never replaced;
- metadata is never rewritten;
- release output is never overwritten;
- certification evidence remains attributable to the original bytes;
- corrections are made in documentation, not by altering the specimen.

`FROZEN + CERTIFIED DEVELOPMENT/SIGNED` does NOT mean: production-signed,
production-released, or production-published.

All SHA-256 values below were computed from the actual artifact bytes at the
time of this record. They are not copied from memory.

---

## 1.0.0-beta.1

Status:

```text
FROZEN HISTORICAL ARTIFACT
```

SHA-256 (PathVeerSetup-1.0.0-beta.1-win-x64.exe):

```text
7E5B4301756DFA617509C8A533AED3000E7025D2B3470150B0E6933361FFA24D
```

Rules: no rebuild, no re-sign, no overwrite, no republish.
Any new candidate after a source/signing change uses a NEW version.

---

## 1.0.0-devsign.8

Status:

```text
FROZEN FAILED REGRESSION SPECIMEN
```

Reason: successful backend deployment could leave the Setup GUI in `Working...`
due to a progress-reader lifecycle / result-processing defect (the
`Finished` record was lost and `Completed` never fired). This defect was closed
in a later specimen.

SHA-256 (PathVeerSetup-1.0.0-devsign.8-win-x64.exe):

```text
05B5BAD6C0A2D499265A5C9E49E18DC441879C4CAA379BC1D42E6F404C8A3A75
```

---

## 1.0.0-devsign.9

Status:

```text
FROZEN FAILED REGRESSION SPECIMEN
```

Important devsign.9 outcomes:

- the progress-reader defect was closed;
- but live operator testing found:
  - Tray launched `Elevated=True` (the elevated Setup child launched it);
  - same-version Repair failed while the old installed Tray locked
    `Accessibility.dll`.

Both defects were closed in devsign.10.

Note: during the documentation refresh, the detailed
`certification-devsign.9-proof.md` file was removed from the repository; the
artifact directory (`artifacts/releases/1.0.0-devsign.9`) remains frozen. This
registry preserves its freeze status.

SHA-256 (PathVeerSetup-1.0.0-devsign.9-win-x64.exe):

```text
A937F851330EFF03D6D177186C134644ED66F9F3F990688220422F65C3DFF342
```

---

## 1.0.0-devsign.10

Status:

```text
FROZEN CERTIFIED DEVELOPMENT/SIGNED SPECIMEN
```

Artifact:

```text
PathVeerSetup-1.0.0-devsign.10-win-x64.exe
```

Artifact source commit:

```text
aea0e8c1151327920ef1b0f1bd67ea2acec4b243
```

Certification evidence/tooling HEAD (post-artifact fixes; does NOT rebuild the
binary):

```text
4474403f89142b6e6522d949c586ebb90180f6e2
```

Trust:

```text
Development/Signed
pv-meta-dev-2026-01
```

Important: certified **development** artifact — NOT a production publication
artifact.

SHA-256 (PathVeerSetup-1.0.0-devsign.10-win-x64.exe):

```text
0E49CADA3CD7B12090130F1F2883908C609A6229E1CE11D8D5B686E9B177049F
```

Live operator acceptance: PASS (TESTS 1-5). Detailed evidence in
`certification-devsign.10-proof.md`.

---

## 1.0.0-devsign.19 through 1.0.0-devsign.22 - Candidate Disposition

These specimens remain frozen and are never rebuilt, re-signed, overwritten,
republished, or redistributed. All four were Development/Signed (`pv-meta-dev-2026-01`)
and are NOT production release artifacts.

### 1.0.0-devsign.19

```text
Status: FROZEN REJECTED DEVELOPMENT/SIGNED SPECIMEN
Source commit: 3705ce3e0088866cc302533fff47bd9672628aca
Source tree: clean at build time (pre-release-guard)
SHA-256 (PathVeerSetup-1.0.0-devsign.19-win-x64.exe):
AB938EC1D2FFB3AC45E2C7761BD06D77228FD3739766BABECB22CF186111D439
```

Verification: Authenticode Development/Signed; signed release metadata present.
Disposition: rejected/replaced by the later signed-payload-inventory fixes;
superseded by devsign.20. Frozen and untouched.

### 1.0.0-devsign.20

```text
Status: FROZEN REJECTED DEVELOPMENT/SIGNED SPECIMEN
Source commit: 9a1a33776097c626b1ba808756768b726c2b2641
Source tree: clean at build time (pre-release-guard)
SHA-256 (PathVeerSetup-1.0.0-devsign.20-win-x64.exe):
54283EDA651D020061FE93B28793E134042C06BBEEFAD81B6D1C0D7767D4ACD1
```

Verification: Authenticode Development/Signed; signed release metadata present.
Disposition: rejected because the installer verified the package before
locking/staging and did not revalidate staged bytes before activation; the
revalidation fix landed in `3f46018` and devsign.21. Frozen and untouched.

### 1.0.0-devsign.21

```text
Status: FROZEN REJECTED DEVELOPMENT/SIGNED SPECIMEN
Source commit: 3f46018925c2f0a7b86e3670b556d140bb16aa1f
Source tree: clean at build time (pre-release-guard)
SHA-256 (PathVeerSetup-1.0.0-devsign.21-win-x64.exe):
EC09AA1599D61EEE5CC0538AD73F40836D7653AC735F2706853C6AD56736F2E0
```

Verification: Authenticode Development/Signed; signed release metadata present.
Disposition: rejected because the explicit development authorization was not
propagated to the elevated installer (`PATHVEER_DEV_CODESIGN_THUMBPRINT`
missing after UAC/elevation handoff). Frozen and untouched.

### 1.0.0-devsign.22

```text
Status: FROZEN OPERATIONAL SPECIMEN - NOT COMMIT-REPRODUCIBLE
Base commit: 3f46018925c2f0a7b86e3670b556d140bb16aa1f
Source tree: DIRTY (uncommitted PathVeer.Setup/Program.cs and
             PathVeer.Setup/InstallController.cs development-trust handoff)
Embedded informational version:
1.0.0-devsign.22+3f46018925c2f0a7b86e3670b556d140bb16aa1f
SHA-256 (PathVeerSetup-1.0.0-devsign.22-win-x64.exe):
63DC46D071CD567DD98F8C6AF414E538CCA31656A49612B243985F56039D3A20
```

Verification: Authenticode Development/Signed; signed package inventory and
component Authenticode checks passed; installed successfully on the operator
host and accepted operationally for the current installed state. Because the
Setup authorization fix was built from a dirty tree, devsign.22 is NOT a
commit-reproducible release artifact; it must remain installed/immutable until
explicitly superseded, never rebuilt, re-signed, or redistributed.

---

## Source Provenance Guard

`tools/New-PathVeerRelease.ps1` also refuses to allocate a release output when
the Git working tree has uncommitted, staged, or untracked changes (ignored
build output such as `bin/`, `obj/`, and `artifacts/` is allowed). The check is
`tools/Assert-PathVeerCleanGitTree.ps1`, invoked before the overwrite guard and
before any artifact directory is created. Normal development builds remain
usable because they do not use the release entrypoint. Reproducible validation:
`tools/Test-PathVeerReleaseCleanTreeGuard.ps1`.

---

## Overwrite Safety

`tools/New-PathVeerRelease.ps1` now refuses to build a version whose target
arch release root already exists (fail-closed; no `-Force`/`-Overwrite` bypass).
A changed build must use a NEW version. Verified by
`tools/Test-PathVeerReleaseOverwriteGuard.ps1`.

---

## Summary Table

| Version            | Status                                | Trust                | Setup EXE SHA-256 (upper)                                                  |
|--------------------|---------------------------------------|---------------------|----------------------------------------------------------------------------|
| 1.0.0-beta.1       | FROZEN HISTORICAL                     | (immutable)         | 7E5B4301756DFA617509C8A533AED3000E7025D2B3470150B0E6933361FFA24D           |
| 1.0.0-devsign.8    | FROZEN FAILED REGRESSION SPECIMEN     | (n/a)               | 05B5BAD6C0A2D499265A5C9E49E18DC441879C4CAA379BC1D42E6F404C8A3A75           |
| 1.0.0-devsign.9    | FROZEN FAILED REGRESSION SPECIMEN     | (n/a)               | A937F851330EFF03D6D177186C134644ED66F9F3F990688220422F65C3DFF342           |
| 1.0.0-devsign.10   | FROZEN CERTIFIED DEVELOPMENT/SIGNED   | pv-meta-dev-2026-01 | 0E49CADA3CD7B12090130F1F2883908C609A6229E1CE11D8D5B686E9B177049F           |
| 1.0.0-devsign.19   | FROZEN REJECTED DEVELOPMENT/SIGNED    | pv-meta-dev-2026-01 | AB938EC1D2FFB3AC45E2C7761BD06D77228FD3739766BABECB22CF186111D439           |
| 1.0.0-devsign.20   | FROZEN REJECTED DEVELOPMENT/SIGNED    | pv-meta-dev-2026-01 | 54283EDA651D020061FE93B28793E134042C06BBEEFAD81B6D1C0D7767D4ACD1           |
| 1.0.0-devsign.21   | FROZEN REJECTED DEVELOPMENT/SIGNED    | pv-meta-dev-2026-01 | EC09AA1599D61EEE5CC0538AD73F40836D7653AC735F2706853C6AD56736F2E0           |
| 1.0.0-devsign.22   | FROZEN OPERATIONAL, NOT REPRODUCIBLE  | pv-meta-dev-2026-01 | 63DC46D071CD567DD98F8C6AF414E538CCA31656A49612B243985F56039D3A20           |
