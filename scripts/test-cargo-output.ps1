# Two independent checkouts of the same package can have identical relative
# source names and timestamps. Exercise Cargo itself, without external crates.
param([string]$Cargo = 'cargo')

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'cargo-output.ps1')

$parent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root = Join-Path $parent ('egopulse cargo ' + [Guid]::NewGuid().ToString('N'))
$encoding = [Text.UTF8Encoding]::new($false)
$previous = $env:CARGO_TARGET_DIR
$previousBuild = $env:CARGO_BUILD_BUILD_DIR
$cache = Join-Path $root 'shared cache'
$first = $null
$time = [DateTime]::UtcNow.AddMinutes(-5)
$null = New-Item -ItemType Directory -Path $root
try {
    $env:CARGO_TARGET_DIR = $cache
    $env:CARGO_BUILD_BUILD_DIR = Join-Path $root 'shared intermediates'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../rust-toolchain.toml') -Destination $root
    $null = New-Item -ItemType Directory -Path (Join-Path $root '.cargo')
    [IO.File]::WriteAllText((Join-Path $root '.cargo/config.toml'), @'
[alias]
test-core = ["test", "--frozen", "--quiet"]
'@, $encoding)
    foreach ($label in 'left', 'next') {
        $workspace = Join-Path $root $label
        $null = New-Item -ItemType Directory -Path (Join-Path $workspace 'src')
        $scripts = New-Item -ItemType Directory -Path (Join-Path $workspace 'scripts')
        foreach ($file in 'test-core.mjs', 'cargo-output.toml') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $scripts.FullName
        }
        $source = Join-Path $workspace 'src/main.rs'
        [IO.File]::WriteAllText((Join-Path $workspace 'Cargo.toml'), @'
[workspace]
[package]
name = "ep-cache-probe"
version = "0.0.0"
edition = "2024"
'@, $encoding)
        [IO.File]::WriteAllText((Join-Path $workspace 'expected'), $label, $encoding)
        [IO.File]::WriteAllText($source, @"
fn main() { println!("$label"); }
#[test]
fn own_checkout() { assert_eq!(std::fs::read_to_string("expected").unwrap(), "$label"); }
"@, $encoding)
        [IO.File]::SetLastWriteTimeUtc($source, $time)
        Push-Location -LiteralPath $workspace
        try {
            & $Cargo generate-lockfile --offline --quiet
            if ($LASTEXITCODE) { throw 'Cannot prepare the Cargo test fixture' }
            $layout = Get-EgoPulseCargoLayout -Cargo $Cargo
            $options = $layout.Options
            # The portable runner goes first. Its tests must appear in the
            # directory the native gate will use for this specific checkout.
            & node scripts/test-core.mjs
            $deps = Join-Path $layout.Binaries 'debug/deps'
            if ($LASTEXITCODE -or !(Test-Path -LiteralPath $deps -PathType Container)) {
                throw 'The core launcher and native gate must use the same checkout'
            }
            & $Cargo test @options --frozen --quiet
            if ($LASTEXITCODE) { throw 'Tests came from a different checkout or could not run' }
            foreach ($variant in 'debug', 'release') {
                $flags = @()
                if ($variant -eq 'release') { $flags += '--release' }
                & $Cargo build @options @flags --frozen --quiet
                if ($LASTEXITCODE) { throw "Cannot build the $variant Cargo fixture" }
                $exe = Join-Path $layout.Binaries "$variant/ep-cache-probe.exe"
                $actual = & $exe
                if ($LASTEXITCODE -or $actual -cne $label) { throw "Wrong $variant executable" }
                if (!$first) { $first = $exe }
            }
        } finally { Pop-Location }
    }
    $original = & $first
    if ($LASTEXITCODE -or $original -cne 'left') { throw 'The second build replaced the first binary' }
    Write-Output 'cargo_checkout_isolation=passed'
} finally {
    if ($null -eq $previous) { Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue }
    else { $env:CARGO_TARGET_DIR = $previous }
    if ($null -eq $previousBuild) { Remove-Item Env:CARGO_BUILD_BUILD_DIR -ErrorAction SilentlyContinue }
    else { $env:CARGO_BUILD_BUILD_DIR = $previousBuild }
    $dir = Get-Item -LiteralPath $root -Force
    if ($dir.FullName -cne $root -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        !$root.StartsWith($parent, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected test directory' }
    Remove-Item -LiteralPath $root -Recurse -Force
}
