# The first thing a user does with flareway, run against the released archive:
# check saved status (writing to isolated state and log directories), add/verify/remove an SSH alias
# through real OpenSSH, and generate shell completions and the manual page.
param(
    [Parameter(Mandatory)] [string] $Root,
    [Parameter(Mandatory)] [string] $Binary,
    [Parameter(Mandatory)] [string] $Arch
)

$ErrorActionPreference = "Stop"

$work = Join-Path $env:RUNNER_TEMP "smoke-scenario-$Arch"
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
$logs = Join-Path $work "logs"
$state = Join-Path $work "state"
New-Item -ItemType Directory -Path $logs,$state | Out-Null

$previousStateDir = $env:FLAREWAY_STATE_DIR
try {
    $env:FLAREWAY_STATE_DIR = $state

    # 1. Status subcommand executes cleanly and writes its log file without requiring network access.
    & $Binary --log-dir $logs status | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "flareway status exited $LASTEXITCODE" }
    if ((Get-ChildItem -LiteralPath $logs -File).Count -lt 1) {
        throw "Expected flareway status to write a log file under $logs"
    }

    # 2. Add and resolve an SSH alias through real OpenSSH without disturbing existing entries.
    $sshConfig = Join-Path $work "ssh-config"
    $originalText = "# personal`nHost personal`n  HostName personal.example`n"
    [IO.File]::WriteAllText($sshConfig, $originalText, [Text.UTF8Encoding]::new($false))
    $originalBytes = [IO.File]::ReadAllBytes($sshConfig)

    & $Binary --log-dir $logs ssh add smoke-box smoke.example.workers.dev --config $sshConfig --user smoke-user --program $Binary
    if ($LASTEXITCODE -ne 0) { throw "flareway ssh add exited $LASTEXITCODE" }

    $resolved = & ssh -G -F $sshConfig smoke-box
    if ($LASTEXITCODE -ne 0) { throw "ssh -G exited $LASTEXITCODE" }
    $options = @{}
    foreach ($line in $resolved) {
        $parts = $line -split ' ', 2
        if ($parts.Count -eq 2) {
            $options[$parts[0]] = $parts[1]
        }
    }
    if ($options['hostname'] -ne 'smoke.example.workers.dev') {
        throw "Expected ssh -G hostname 'smoke.example.workers.dev', got '$($options['hostname'])'"
    }
    if ($options['user'] -ne 'smoke-user') {
        throw "Expected ssh -G user 'smoke-user', got '$($options['user'])'"
    }
    if ($options['proxycommand'] -notmatch '\bproxy\b') {
        throw "Expected ssh -G proxycommand to invoke proxy, got '$($options['proxycommand'])'"
    }

    # 3. Removing the managed alias restores the user's original SSH config byte-for-byte.
    & $Binary --log-dir $logs ssh remove smoke-box --config $sshConfig
    if ($LASTEXITCODE -ne 0) { throw "flareway ssh remove exited $LASTEXITCODE" }
    $restoredBytes = [IO.File]::ReadAllBytes($sshConfig)
    if (-not [Linq.Enumerable]::SequenceEqual($originalBytes, $restoredBytes)) {
        throw "Expected ssh remove to restore the original SSH config bytes"
    }

    # 4. Packaged binary generates shell completions and the manual page.
    $completions = (& $Binary completions bash) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "flareway completions bash exited $LASTEXITCODE" }
    if (-not $completions.Contains('flareway')) {
        throw "Expected bash completion output to reference flareway"
    }

    $manPage = (& $Binary man) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "flareway man exited $LASTEXITCODE" }
    if (-not $manPage.Contains('flareway')) {
        throw "Expected man page output to reference flareway"
    }
} finally {
    if ($null -eq $previousStateDir) {
        Remove-Item Env:FLAREWAY_STATE_DIR -ErrorAction SilentlyContinue
    } else {
        $env:FLAREWAY_STATE_DIR = $previousStateDir
    }
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
