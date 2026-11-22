# Runs a built release archive the way a user would, on a runner of the archive's architecture:
# unpack it, verify archive contents (and static musl linkage on Linux), require the binary to
# report the version it is released as, then run the project's own scenario.
param(
    [Parameter(Mandatory)] [string] $Archive,
    [Parameter(Mandatory)] [ValidateSet(
        "x64",
        "arm64",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "aarch64-apple-darwin"
    )] [string] $Arch,
    [Parameter(Mandatory)] [string] $Tag
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw "RUNNER_TEMP must be set"
}

$root = Join-Path $env:RUNNER_TEMP "smoke-$Arch"
if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
New-Item -ItemType Directory -Path $root | Out-Null

if ($Archive.EndsWith('.zip')) {
    Expand-Archive -LiteralPath $Archive -DestinationPath $root
} elseif ($Archive.EndsWith('.tar.gz')) {
    tar -xzf $Archive -C $root
    if ($LASTEXITCODE -ne 0) { throw "tar -xzf failed with exit code $LASTEXITCODE" }
} else {
    throw "Unsupported archive extension: $Archive"
}

$subdirs = @(Get-ChildItem -LiteralPath $root -Directory)
$packageDir = if ($subdirs.Count -eq 1 -and $subdirs[0].Name -like "flareway-*") {
    $subdirs[0].FullName
} else {
    $root
}

$expectWindows = ($Arch -like "*windows*") -or (($Arch -in @("x64", "arm64")) -and ($IsWindows -or $env:OS -eq "Windows_NT"))
$binaryName = if ($expectWindows) { "flareway.exe" } else { "flareway" }
$binary = Join-Path $packageDir $binaryName
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    throw "Missing packaged binary: $binary"
}

$requiredMembers = @(
    "LICENSE",
    "README.md",
    "FEATURES.md",
    "SPEC.md",
    "ARCHITECTURE.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "docs",
    "proto/NOTICE",
    "flareway.1",
    "completions/flareway.bash",
    "completions/_flareway",
    "completions/flareway.fish",
    "completions/_flareway.ps1",
    "completions/flareway.elv"
)
foreach ($member in $requiredMembers) {
    $memberPath = Join-Path $packageDir $member
    if (-not (Test-Path -LiteralPath $memberPath)) {
        throw "Missing packaged archive member: $member"
    }
}

if ($Arch -like "*linux-musl*") {
    $elfInfo = & readelf -l -d $binary
    if ($LASTEXITCODE -ne 0) { throw "readelf failed with exit code $LASTEXITCODE" }
    if (($elfInfo -join "`n") -match '\bINTERP\b|\(NEEDED\)') {
        throw "musl release binary must be statically linked without PT_INTERP or DT_NEEDED"
    }
}

# Why: the binary must report the version it is released as; a tag computed apart from the
#      manifest once shipped a binary reporting the previous version.
$reported = (& $binary --version | Select-Object -Last 1).Trim()
if ($LASTEXITCODE -ne 0) { throw "flareway --version exited $LASTEXITCODE" }
if ($reported -ne "flareway $($Tag.TrimStart('v'))") {
    throw "flareway reports '$reported' but is released as $Tag"
}

# The project's own end-to-end scenario: what a user does first with the binary. It receives
# the unpacked folder and the binary, and throws on any failure.
& (Join-Path $PSScriptRoot "smoke-scenario.ps1") -Root $packageDir -Binary $binary -Arch $Arch

Write-Output "Release archive for ${Arch}: version $Tag and scenario verified"
