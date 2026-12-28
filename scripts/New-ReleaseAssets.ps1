#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BinaryPath,
    [Parameter(Mandatory)] [ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+$')] [string] $VersionTag,
    [Parameter()] [string] $CertificateThumbprint,
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [switch] $TrustSelfSigned
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$binary = (Get-Item -LiteralPath $BinaryPath).FullName
$tapSource = Join-Path (Split-Path -Parent $binary) 'takt_tap.dll'
$signed = -not [string]::IsNullOrWhiteSpace($CertificateThumbprint)
$cert = $null
$signTool = $null

if ($signed) {
    if ($CertificateThumbprint -notmatch '^[A-Fa-f0-9]{40}$') {
        throw 'CertificateThumbprint must be a 40-character hexadecimal SHA-1 thumbprint.'
    }
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CertificateThumbprint"
    if (-not $cert.HasPrivateKey) {
        throw 'The signing certificate in CurrentUser\My must have a private key.'
    }

    $signTool = (Get-Command signtool.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1).Source
    if (-not $signTool) {
        $sdkPattern = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\*\x64\signtool.exe'
        $signTool = (Get-ChildItem -Path $sdkPattern -File -ErrorAction SilentlyContinue |
            Sort-Object { $_.Directory.Parent.Name -as [version] } -Descending |
            Select-Object -First 1).FullName
    }
    if (-not $signTool) {
        throw 'SignTool was not found. Install the Windows SDK.'
    }
}

$output = (New-Item -Path $OutputDirectory -ItemType Directory -Force).FullName
$workingExe = Join-Path $output 'takt.exe'
$workingTap = Join-Path $output 'takt_tap.dll'
$standalone = Join-Path $output "takt-$VersionTag-x86_64-windows.exe"
$portable = Join-Path $output "takt-$VersionTag-x86_64-windows-portable.zip"
$publicCert = Join-Path $output 'takt-signing.cer'
$rootPath = if ($signed) { "Cert:\LocalMachine\Root\$CertificateThumbprint" } else { $null }
$addedRoot = $false
try {
    Copy-Item -LiteralPath $binary -Destination $workingExe
    if ($signed) {
        & $signTool sign /sha1 $CertificateThumbprint /fd SHA256 `
            /tr http://timestamp.digicert.com /td SHA256 $workingExe
        if ($LASTEXITCODE -ne 0) { throw 'Authenticode signing or timestamping failed.' }

        Export-Certificate -Cert $cert -FilePath $publicCert | Out-Null
        if ($TrustSelfSigned -and $cert.Subject -eq $cert.Issuer -and -not (Test-Path -LiteralPath $rootPath)) {
            Import-Certificate -FilePath $publicCert -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
            $addedRoot = $true
        }
        & $signTool verify /pa /tw /v $workingExe
        if ($LASTEXITCODE -ne 0) { throw 'Authenticode verification failed.' }
    }

    Copy-Item -LiteralPath $workingExe -Destination $standalone
    $bundleFiles = [System.Collections.Generic.List[string]]@(
        $workingExe,
        "$repo/README.md",
        "$repo/CHANGELOG.md",
        "$repo/LICENSE"
    )
    if (Test-Path -LiteralPath $tapSource) {
        Copy-Item -LiteralPath $tapSource -Destination $workingTap
        if ($signed) {
            & $signTool sign /sha1 $CertificateThumbprint /fd SHA256 `
                /tr http://timestamp.digicert.com /td SHA256 $workingTap
            if ($LASTEXITCODE -ne 0) { throw 'Authenticode signing for takt_tap.dll failed.' }
        }
        $bundleFiles.Add($workingTap)
    }
    Compress-Archive -LiteralPath $bundleFiles -DestinationPath $portable -Force
    $checksumTargets = if ($signed) { @($standalone, $portable, $publicCert) } else { @($standalone, $portable) }
    $checksums = foreach ($asset in $checksumTargets) {
        $hash = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $([IO.Path]::GetFileName($asset))"
    }
    [IO.File]::WriteAllText((Join-Path $output 'SHA256SUMS.txt'), ($checksums -join "`n") + "`n")
} finally {
    if ($addedRoot) { Remove-Item -LiteralPath $rootPath }
    if (Test-Path -LiteralPath $workingExe) { Remove-Item -LiteralPath $workingExe -Force }
    if (Test-Path -LiteralPath $workingTap) { Remove-Item -LiteralPath $workingTap -Force }
}
