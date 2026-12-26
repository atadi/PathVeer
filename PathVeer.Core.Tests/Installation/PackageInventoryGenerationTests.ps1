# Phase 5A.3 regression: actual release-generation sequence for the signed
# package inventory (initial generation -> component Authenticode signing ->
# -HashOnly refresh -> ES256 inventory signing -> real Test-PackageIntegrity),
# plus repeated-refresh and self-reference checks. Uses an isolated temp package
# with self-signed dev Authenticode PEs; never modifies a release artifact.
[CmdletBinding()]
param(
    [string]$DevThumbprint = '3D4AD78B16F2EAD052D1C5126812D25469A95336'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$packageScript = Join-Path $repo 'tools\New-PathVeerPackage.ps1'
$manifestSigner = Join-Path $repo 'tools\Sign-ReleaseManifest.ps1'
$installer = Join-Path $repo 'tools\Install-PathVeer.ps1'
$signtool = & (Join-Path $repo 'tools\Find-PathVeerSignTool.ps1')
$devKeyStore = Join-Path $env:LOCALAPPDATA 'PathVeer\Secrets'

if (-not (Test-Path $devKeyStore)) { throw "Development metadata key store not found: $devKeyStore" }

$root = Join-Path $env:TEMP ('pv-inventory-gen-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root -Force | Out-Null
$pkg = Join-Path $root 'PathVeer-9.9.9'

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    "PASS: $Message"
}

try {
    # 1. Build a realistic package fixture with real signable PE binaries.
    foreach ($component in @('Service', 'Cli', 'Tray')) {
        New-Item -ItemType Directory -Path (Join-Path $pkg $component) -Force | Out-Null
        Copy-Item "$env:WINDIR\System32\notepad.exe" (Join-Path $pkg "$component\PathVeer.$component.exe") -Force
    }
    @{ Logging = @{ LogLevel = @{ Default = 'Information' } } } | ConvertTo-Json -Depth 5 |
        Set-Content (Join-Path $pkg 'Service\appsettings.json')
    Set-Content (Join-Path $pkg 'Cli\PathVeer.Core.dll') 'runtime-dll-placeholder'
    @{ product = 'PathVeer'; version = '9.9.9' } | ConvertTo-Json |
        Set-Content (Join-Path $pkg 'package.json')

    # 2. Initial inventory generation (real New-PathVeerPackage.ps1 -HashOnly).
    & pwsh -NoLogo -NoProfile -File $packageScript -Version 9.9.9 `
        -OutputDirectory $root -HashOnly | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Initial -HashOnly generation failed.' }
    Assert ((Test-Path (Join-Path $pkg 'package-inventory.json')) -and
            (Test-Path (Join-Path $pkg 'package-hashes.sha256'))) `
        'initial inventory and hash sidecar generated'

    # 3. Component Authenticode signing (changes PE bytes after initial hashes).
    foreach ($component in @('Service', 'Cli', 'Tray')) {
        $exe = Join-Path $pkg "$component\PathVeer.$component.exe"
        & $signtool sign /fd sha256 /sha1 $DevThumbprint $exe 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Dev Authenticode signing failed for $exe" }
    }
    $signedStates = @()
    foreach ($component in @('Service', 'Cli', 'Tray')) {
        $signedStates += (Get-AuthenticodeSignature (Join-Path $pkg "$component\PathVeer.$component.exe")).Status
    }
    Assert (@($signedStates | Where-Object { $_ -ne 'Valid' }).Count -eq 0) `
        'component Authenticode signing finalized PE bytes'

    # 4. Sign-inventory refresh cycle (repeat to prove no self-referential drift).
    . $installer -DefinitionOnly
    $ExpectedVersion = '9.9.9'
    $env:PATHVEER_DEV_CODESIGN_THUMBPRINT = $DevThumbprint

    for ($pass = 1; $pass -le 3; $pass++) {
        & pwsh -NoLogo -NoProfile -File $packageScript -Version 9.9.9 `
            -OutputDirectory $root -HashOnly | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "-HashOnly refresh pass $pass failed." }

        $invPath = Join-Path $pkg 'package-inventory.json'
        $node = [Text.Json.Nodes.JsonNode]::Parse((Get-Content $invPath -Raw))
        $keys = @($node['files'].AsObject() | ForEach-Object { $_.Key })
        Assert ($keys -notcontains 'package-inventory.json') `
            "refresh pass ${pass}: inventory excludes itself"
        Assert (@(Get-Content (Join-Path $pkg 'package-hashes.sha256') | Where-Object { $_ -match 'package-inventory\.json$' }).Count -eq 0) `
            "refresh pass ${pass}: hash sidecar excludes inventory"

        & pwsh -NoLogo -NoProfile -File $manifestSigner `
            -ManifestPath $invPath -KeyId 'pv-meta-dev-2026-01' `
            -ProductionKeyStore $devKeyStore -FailIfUnavailable:$true | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "ES256 inventory signing pass $pass failed." }

        Test-PackageIntegrity $pkg
        $actual = @(Get-ChildItem -LiteralPath $pkg -Recurse -File -Force |
            Where-Object { $_.Name -ne 'package-inventory.json' } |
            ForEach-Object { [IO.Path]::GetRelativePath($pkg, $_.FullName).Replace('/', '\') })
        Assert ((($keys | Sort-Object) -join '|') -eq (($actual | Sort-Object) -join '|')) `
            "refresh pass ${pass}: exact file-set equality and real Test-PackageIntegrity"
    }

    # 5. Self-reference defense: signed inventory with a self entry must reject.
    $copy = Join-Path $root 'self-check'
    Copy-Item -LiteralPath $pkg -Destination $copy -Recurse
    $copyInv = Join-Path $copy 'package-inventory.json'
    $tampered = [Text.Json.Nodes.JsonNode]::Parse((Get-Content $copyInv -Raw))
    $tampered['files']['package-inventory.json'] = 'a' * 64
    [IO.File]::WriteAllText($copyInv, $tampered.ToString(), [Text.UTF8Encoding]::new($false))
    $ecdsa = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $p = $ecdsa.ExportParameters($true)
    $qx = [byte[]]::new(32); $qy = [byte[]]::new(32)
    [Array]::Copy($p.Q.X, 0, $qx, 0, [Math]::Min(32, $p.Q.X.Length))
    [Array]::Copy($p.Q.Y, 0, $qy, 0, [Math]::Min(32, $p.Q.Y.Length))
    $pub = [Convert]::ToBase64String([byte[]]($qx + $qy))
    $TrustedReleaseKeys = @{ 'pv-meta-dev-2026-01' = $pub }
    $clean = [Text.Json.Nodes.JsonNode]::Parse($tampered.ToString())
    $clean.AsObject().Remove('signature') | Out-Null
    $clean.AsObject().Remove('signed') | Out-Null
    $doc = [Text.Json.JsonDocument]::Parse($clean.ToString())
    $payload = [Text.Encoding]::UTF8.GetBytes((ConvertTo-PathVeerCanonicalJson $doc.RootElement))
    $doc.Dispose()
    $sig = [Convert]::ToBase64String($ecdsa.SignData($payload, [Security.Cryptography.HashAlgorithmName]::SHA256))
    $tampered['signed'] = $true
    $tampered['signature'] = [Text.Json.Nodes.JsonNode]::Parse(
        (@{ algorithm = 'ES256'; keyId = 'pv-meta-dev-2026-01'; value = $sig } | ConvertTo-Json -Compress))
    [IO.File]::WriteAllText($copyInv, $tampered.ToString(), [Text.UTF8Encoding]::new($false))
    $rejected = $false
    try { Test-PackageIntegrity $copy } catch { $rejected = ($_.Exception.Message -match 'self-referential') }
    Assert $rejected 'signed self-referential inventory entry is rejected'

    'PASS: complete inventory-generation regression'
}
finally {
    Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
}
