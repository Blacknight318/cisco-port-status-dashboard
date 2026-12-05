$ErrorActionPreference = 'Stop'
$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($env:CREDENTIALS_ENCRYPTION_KEY)) {
    throw 'Set CREDENTIALS_ENCRYPTION_KEY as a protected environment variable before starting the dashboard.'
}
& (Join-Path $AppDir 'cisco-port-status-dashboard.exe')
