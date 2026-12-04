#Requires -Version 5.1
<#
.SYNOPSIS
    Fetch threat indicators for review. This script never modifies hosts or firewall rules.
#>
param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    $Python = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $Python) {
    Write-Error "Python 3.9+ is required. Install Python from https://www.python.org/downloads/."
    exit 1
}

$ArgsList = @("-m", "fireblock", "update")
if ($DryRun) { $ArgsList += "--dry-run" }

& $Python.Source @ArgsList
exit $LASTEXITCODE
