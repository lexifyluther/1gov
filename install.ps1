param(
  [string]$Cli = "all",
  [string]$Scope = "",
  [string]$Target = "",
  [string]$InstallBin = "",
  [string]$StateDir = "",
  [switch]$DryRun,
  [switch]$Uninstall,
  [switch]$PurgeState,
  [switch]$WithGitHook,
  [switch]$RemoveBin,
  [switch]$AllowSelf,
  [switch]$Force
)

$ErrorActionPreference = "Stop"
$PluginRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $InstallBin) { $InstallBin = Join-Path $env:USERPROFILE ".local\bin" }
if (-not $Scope) { $Scope = if ($Target) { "project" } else { "global" } }
if (-not $Target) { $Target = if ($Scope -eq "global") { $env:USERPROFILE } else { (Get-Location).Path } }

$PyCmd = Get-Command python3 -ErrorAction SilentlyContinue
if (-not $PyCmd) { $PyCmd = Get-Command python -ErrorAction SilentlyContinue }
if (-not $PyCmd) { throw "[1gov-install] ERROR: Python 3.9+ not found on PATH." }
$PyBin = $PyCmd.Source
$OneGovBin = Join-Path $PluginRoot "bin\1gov"

if ($Scope -eq "project" -and -not $AllowSelf) {
  $pRes = (Resolve-Path $PluginRoot).Path.TrimEnd('\').ToLowerInvariant()
  $tRes = (Resolve-Path $Target).Path.TrimEnd('\').ToLowerInvariant()
  if ($pRes -eq $tRes) {
    throw "[1gov-install] ERROR: --target equals 1gov source repo; pass -AllowSelf to override."
  }
}

$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

if ($Uninstall) {
  $uArgs = @("-I", $OneGovBin, "uninstall", "--cli", $Cli, "--scope", $Scope, "--target", $Target, "--json")
  if ($InstallBin) { $uArgs += @("--install-bin", $InstallBin) }
  if ($StateDir) { $uArgs += @("--state-dir", $StateDir) }
  if ($DryRun) { $uArgs += "--dry-run" }
  if ($PurgeState) { $uArgs += "--purge-state" }
  if ($RemoveBin) { $uArgs += "--remove-bin" }
  & $PyBin @uArgs
  exit $LASTEXITCODE
}

$iArgs = @("-I", $OneGovBin, "install", "--cli", $Cli, "--scope", $Scope, "--target", $Target, "--install-bin", $InstallBin, "--json")
if ($StateDir) { $iArgs += @("--state-dir", $StateDir) }
if ($DryRun) { $iArgs += "--dry-run" }
if ($WithGitHook) { $iArgs += "--with-git-hook" }
if ($Force) { $iArgs += "--force" }
& $PyBin @iArgs
exit $LASTEXITCODE
