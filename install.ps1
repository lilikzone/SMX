<#
SMX installer (Windows PowerShell) — drops the self-contained steering files into a Kiro steering dir.

  pwsh ./install.ps1                      # user-level: $HOME\.kiro\steering (reusable everywhere)
  pwsh ./install.ps1 -Workspace .         # into THIS project: .\.kiro\steering
  pwsh ./install.ps1 -Workspace C:\proj
  pwsh ./install.ps1 -Regen               # regenerate steering from skills\ first, then install
  pwsh ./install.ps1 -Uninstall           # remove SMX steering files from the target

The steering files are self-contained (skill content inlined), so nothing else
needs copying for Kiro to use them.
#>
[CmdletBinding()]
param(
  [string]$Workspace,
  [switch]$Regen,
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Src  = Join-Path $Here "steering"

if ($Workspace) {
  $Dest = Join-Path (Resolve-Path $Workspace) ".kiro\steering"
} else {
  $Dest = Join-Path $HOME ".kiro\steering"
}

if ($Uninstall) {
  $n = 0
  Get-ChildItem "$Src\*.md" | ForEach-Object {
    $t = Join-Path $Dest $_.Name
    if (Test-Path $t) { Remove-Item $t -Force; $n++ }
  }
  Write-Host "Removed $n SMX steering files from $Dest"
  return
}

if ($Regen) { python3 (Join-Path $Here "tools\gen_steering.py") }

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$n = 0
Get-ChildItem "$Src\*.md" | ForEach-Object { Copy-Item $_.FullName $Dest -Force; $n++ }
Write-Host "Installed $n SMX steering files into $Dest"
Write-Host "Restart Kiro (or reload the workspace) so it picks up the new steering."
Write-Host "Then just describe what you are testing - the matching skill loads automatically."
