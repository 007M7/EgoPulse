# Local evidence describes one checkout and one native build. Never infer a
# successful gate from a file name, a profile name, or a subset of its steps.
function Get-EgoPulseBuildTarget {
    $version = @(& rustc -vV)
    if ($LASTEXITCODE -ne 0) { throw 'Unable to identify the Rust host' }
    $hosts = @($version | Where-Object { $_ -cmatch '^host: \S+$' })
    if ($hosts.Count -ne 1) { throw 'Expected one Rust host triple' }
    $native = $hosts[0].Substring(6)
    if ($env:CARGO_BUILD_TARGET -and $env:CARGO_BUILD_TARGET -cne $native) {
        throw 'Local CI and Windows packaging require a native build'
    }
    return $native
}

function Get-EgoPulseSourceState {
    $commit = & git rev-parse --verify HEAD
    if ($LASTEXITCODE -ne 0 -or !$commit) { throw 'Unable to resolve the current Git commit' }
    $changes = @(& git status --porcelain)
    if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect the worktree' }
    return [pscustomobject]@{ Commit = $commit.Trim(); Dirty = ($changes.Count -gt 0) }
}

function Assert-EgoPulseLocalCiEvidence {
    param(
        [Parameter(Mandatory = $true)]$Evidence,
        [Parameter(Mandatory = $true)][string]$Commit,
        [Parameter(Mandatory = $true)][string]$Target,
        [switch]$IncludeDesktop
    )
    if ($Evidence -is [array] -or
        ($Evidence.schema_version -isnot [int] -and $Evidence.schema_version -isnot [long]) -or
        $Evidence.schema_version -ne 2 -or $Evidence.status -isnot [string] -or $Evidence.status -cne 'passed' -or
        $Evidence.commit -isnot [string] -or $Evidence.commit -cne $Commit -or
        $Evidence.target_triple -isnot [string] -or $Evidence.target_triple -cne $Target -or
        $Evidence.worktree_dirty_at_start -isnot [bool] -or $Evidence.worktree_dirty_at_start -or
        $Evidence.worktree_dirty_at_finish -isnot [bool] -or $Evidence.worktree_dirty_at_finish -or
        ![string]::IsNullOrEmpty($Evidence.failure) -or $Evidence.steps -isnot [array]) {
        throw 'Local CI requires a clean successful run for this commit and target'
    }
    if ($Evidence.profile -isnot [string] -or $Evidence.profile -cnotin @('local', 'full') -or
        ($IncludeDesktop -and $Evidence.profile -cne 'full')) {
        throw 'Ineligible local CI profile for this package'
    }

    $required = @('git-diff-integrity', 'locked-node-manifest', 'contracts-boundaries-typescript')
    if ($Evidence.profile -ceq 'full') { $required += 'desktop-frontend' }
    $required += @('python-memory-rag', 'rust-workspace', 'python-foundation-probe', 'python-contract-bindings')
    $steps = @($Evidence.steps)
    if ($steps.Count -ne $required.Count) { throw 'Incomplete local CI steps' }
    for ($i = 0; $i -lt $required.Count; ++$i) {
        if ($steps[$i].name -isnot [string] -or $steps[$i].status -isnot [string] -or
            $steps[$i].name -cne $required[$i] -or $steps[$i].status -cne 'passed') {
            throw "Missing or failed local CI step $($required[$i])"
        }
    }
}
