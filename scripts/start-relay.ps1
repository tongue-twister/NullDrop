$root = $PSScriptRoot
$relay = Join-Path $root 'relay.exe'
if (-not (Test-Path $relay)) { Write-Error 'relay.exe missing'; exit 1 }
$env:NULLDROP_WEB_DIR  = Join-Path $root 'web'
$env:NULLDROP_BIND     = '127.0.0.1:8080'
$env:NULLDROP_DATA_DIR = Join-Path $root 'data'
New-Item -ItemType Directory -Force -Path $env:NULLDROP_DATA_DIR | Out-Null
Write-Host 'NullDrop relay starting on http://localhost:8080 ...'
Start-Process 'http://localhost:8080'
& $relay serve
