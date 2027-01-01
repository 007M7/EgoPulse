# Use Cargo's workspace identity, including in a shared CARGO_TARGET_DIR.
# Keep test executables, sibling binaries and build intermediates together.
. (Join-Path $PSScriptRoot 'ci-evidence.ps1')

function Get-EgoPulseCargoLayout {
    param([Parameter(Mandatory = $true)][string]$Cargo)

    $native = Get-EgoPulseBuildTarget
    $config = Join-Path $PSScriptRoot 'cargo-output.toml'
    $metadata = & $Cargo metadata --no-deps --locked --format-version 1 --config $config
    if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve the Cargo workspace and output directories' }
    $workspace = $metadata | ConvertFrom-Json
    $prefix = [IO.Path]::GetFullPath((Join-Path $workspace.workspace_root 'ep-ci')) + [IO.Path]::DirectorySeparatorChar
    $keyed = [IO.Path]::GetFullPath($workspace.build_directory)
    if (!$keyed.StartsWith($prefix, [StringComparison]::Ordinal) -or
        $keyed.Substring($prefix.Length) -cnotmatch '^[0-9a-f]+([\\/][0-9a-f]+)*$') {
        throw 'Cargo did not resolve a workspace-specific build directory'
    }

    $base = Join-Path $workspace.target_directory 'ep-ci'
    $directory = Join-Path $base $keyed.Substring($prefix.Length)
    # The path goes into a TOML literal as well as a separate native argument.
    if ($directory.Contains("'''") -or $directory -match "[\r\n]") {
        throw 'Unsupported Cargo output path'
    }
    return [pscustomobject]@{
        Directory = $directory
        Binaries = Join-Path $directory $native
        Options = @('--target-dir', $directory, '--target', $native, '--config', "build.build-dir='''$directory'''")
    }
}
