param(
    [string]$EvidenceDirectory = '.local-ci/evidence',
    [switch]$IncludeDesktop
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'ci-evidence.ps1')

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $repoRoot
$env:CI = 'true'
if ([string]::IsNullOrWhiteSpace($env:UV_CACHE_DIR)) {
    $env:UV_CACHE_DIR = Join-Path $repoRoot '.cache/uv'
}

$steps = [System.Collections.Generic.List[object]]::new()
$startedAt = [DateTimeOffset]::UtcNow
$source = Get-EgoPulseSourceState
$head = $source.Commit
$dirty = $source.Dirty
$target = Get-EgoPulseBuildTarget
$profileName = if ($IncludeDesktop) { 'full' } else { 'local' }

function Invoke-External {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments
    )

    # Native tools commonly write harmless diagnostics (for example Git's
    # line-ending warning) to stderr.  With Stop enabled PowerShell promotes
    # that stream to an exception before the process exit code is inspected.
    # The local gate contract is process-exit based, so preserve the stream
    # while treating only a non-zero exit code as command failure.
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $Command @Arguments
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        throw "Command failed with exit code $exitCode`: $Command $($Arguments -join ' ')"
    }
}

function Invoke-GateStep {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )

    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Output "local_ci_step=started name=$Name"
    try {
        & $Body
        $timer.Stop()
        $steps.Add([ordered]@{
            name = $Name
            status = 'passed'
            duration_ms = $timer.ElapsedMilliseconds
        })
        Write-Output "local_ci_step=passed name=$Name duration_ms=$($timer.ElapsedMilliseconds)"
    } catch {
        $timer.Stop()
        $steps.Add([ordered]@{
            name = $Name
            status = 'failed'
            duration_ms = $timer.ElapsedMilliseconds
            error = $_.Exception.Message
        })
        Write-Output "local_ci_step=failed name=$Name duration_ms=$($timer.ElapsedMilliseconds)"
        throw
    }
}

function Write-Evidence {
    param(
        [Parameter(Mandatory = $true)][string]$Status,
        [AllowNull()][string]$Failure
    )

    $finishedAt = [DateTimeOffset]::UtcNow
    $finish = Get-EgoPulseSourceState
    if ($Status -eq 'passed' -and $finish.Commit -cne $head) {
        throw 'HEAD changed during local CI. Run the gate again on a stable revision.'
    }
    $evidenceRoot = Join-Path $repoRoot $EvidenceDirectory
    New-Item -ItemType Directory -Force -Path $evidenceRoot | Out-Null
    $report = [ordered]@{
        schema_version = 2
        status = $Status
        profile = $profileName
        target_triple = $target
        commit = $head
        worktree_dirty_at_start = $dirty
        worktree_dirty_at_finish = $finish.Dirty
        started_at = $startedAt.ToString('o')
        finished_at = $finishedAt.ToString('o')
        duration_ms = [long]($finishedAt - $startedAt).TotalMilliseconds
        machine = $env:COMPUTERNAME
        steps = $steps
        failure = $Failure
    }
    $json = $report | ConvertTo-Json -Depth 8
    $stamp = $startedAt.ToString('yyyyMMddTHHmmssfffZ')
    $shortHead = $head.Substring(0, 12)
    Set-Content -LiteralPath (Join-Path $evidenceRoot "$stamp-$shortHead.json") -Value $json -Encoding utf8
    Set-Content -LiteralPath (Join-Path $evidenceRoot 'latest.json') -Value $json -Encoding utf8
}

try {
    Invoke-GateStep 'git-diff-integrity' {
        Invoke-External git diff --check
        Invoke-External git diff --cached --check
    }

    Invoke-GateStep 'locked-node-manifest' {
        # Do not invoke pnpm install from CI: pnpm 11 may remove workspace
        # links even in lockfile-only mode on Windows. A clean checkout must
        # run `pnpm install --frozen-lockfile` once before CI; this gate only
        # proves that the installed manifest is present and usable.
        if (-not (Test-Path -LiteralPath (Join-Path $repoRoot 'node_modules\.modules.yaml'))) {
            throw 'Root pnpm manifest is missing; run pnpm install --frozen-lockfile once'
        }
        if (-not (Test-Path -LiteralPath (Join-Path $repoRoot 'node_modules\.pnpm'))) {
            throw 'pnpm virtual store is missing; run pnpm install --frozen-lockfile once'
        }
        Write-Output 'node_workspace_manifest=present'
    }

    Invoke-GateStep 'contracts-boundaries-typescript' {
        Invoke-External pnpm run check
    }

    if ($IncludeDesktop) {
        Invoke-GateStep 'desktop-frontend' {
            Invoke-External pnpm --filter '@egopulse/desktop' run build
        }
    } else {
        Write-Output 'local_ci_step=skipped name=desktop-frontend reason=phase-one-cli-tui-scope'
    }

    # Rust integration targets launch the locked Worker. Create its
    # interpreter first, including on a checkout with no existing .venv.
    Invoke-GateStep 'python-memory-rag' {
        Invoke-External uv sync --project workers/memory-rag --frozen
        Invoke-External uv run --project workers/memory-rag --frozen pytest workers/memory-rag --rootdir workers/memory-rag
    }

    Invoke-GateStep 'rust-workspace' {
        & (Join-Path $PSScriptRoot 'check-rust.ps1')
        if ($LASTEXITCODE -ne 0) { throw "Rust gate failed with exit code $LASTEXITCODE" }
    }

    Invoke-GateStep 'python-foundation-probe' {
        Invoke-External uv sync --project workers/foundation-probe --frozen
        Invoke-External uv run --project workers/foundation-probe --frozen pytest workers/foundation-probe --rootdir workers/foundation-probe
    }

    Invoke-GateStep 'python-contract-bindings' {
        Invoke-External uv sync --project workers/contract-bindings --frozen
        Invoke-External uv run --project workers/contract-bindings --frozen pytest workers/contract-bindings --rootdir workers/contract-bindings
    }

    Write-Evidence -Status 'passed' -Failure $null
    Write-Output "local_ci=passed commit=$head dirty_at_start=$dirty profile=$profileName target=$target"
} catch {
    Write-Evidence -Status 'failed' -Failure $_.Exception.Message
    Write-Error $_
    exit 1
}
