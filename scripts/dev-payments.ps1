# NullDrop local same-origin payments & blind-credits preview (Windows PowerShell 5.1, loopback only)
# Usage:
#   .\scripts\dev-payments.ps1
#   .\scripts\dev-payments.ps1 -RebuildWeb
#   .\scripts\dev-payments.ps1 -ExePath .\nulldrop-2.8.0-windows-x64.exe

[CmdletBinding()]
param(
    [string]$ExePath = "target\debug\nulldrop.exe",
    [switch]$RebuildWeb
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

# 1. Resolve or build nulldrop.exe
$ResolvedExe = if ([System.IO.Path]::IsPathRooted($ExePath)) { $ExePath } else { Join-Path $RepoRoot $ExePath }
if (-not (Test-Path $ResolvedExe)) {
    Write-Host "Building nulldrop CLI binary (cargo build -p nulldrop-cli --bin nulldrop)..."
    Push-Location $RepoRoot
    try {
        cargo build -p nulldrop-cli --bin nulldrop
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
    $ResolvedExe = Join-Path $RepoRoot "target\debug\nulldrop.exe"
    if (-not (Test-Path $ResolvedExe)) {
        throw "Could not locate nulldrop binary at $ResolvedExe"
    }
}

# 2. Build web/dist if requested or missing
$WebDir = Join-Path $RepoRoot "web"
$WebDistIndex = Join-Path $WebDir "dist\index.html"
if ($RebuildWeb -or -not (Test-Path $WebDistIndex)) {
    Write-Host "Building web UI into web\dist via node:22-bookworm-slim..."
    docker run --rm -v "${WebDir}:/web" -w /web node:22-bookworm-slim npm run build
    if ($LASTEXITCODE -ne 0) { throw "Web UI build failed with exit code $LASTEXITCODE" }
}

# 3. Prepare temp loopback data dirs + demo Ed25519 keypair
$BaseDir = Join-Path $env:TEMP "nd-dev-local"
$VendingDir = Join-Path $BaseDir "vending"
$RelayDir = Join-Path $BaseDir "relay"
New-Item -ItemType Directory -Force -Path $VendingDir, $RelayDir | Out-Null

$PrivKeyPath = Join-Path $VendingDir "privkey.pem"
$PubKeyPath = Join-Path $VendingDir "pubkey.txt"
if (-not (Test-Path $PrivKeyPath) -or -not (Test-Path $PubKeyPath)) {
    Write-Host "Generating temporary demo Ed25519 keypair in $VendingDir..."
    & $ResolvedExe license keygen --out-priv $PrivKeyPath --out-pub $PubKeyPath
    if ($LASTEXITCODE -ne 0) { throw "license keygen failed with exit code $LASTEXITCODE" }
}
$PubKeyValue = (Get-Content -Path $PubKeyPath -Raw).Trim()

Add-Type -AssemblyName System.Net.Http

$VendingProc = $null
$RelayProc = $null
$Listener = $null
$HttpClient = $null

try {
    # 4. Launch vending serve (127.0.0.1:8090, demo provider, loopback only)
    $VendingArgs = @(
        "vending", "serve",
        "--bind", "127.0.0.1:8090",
        "--data-dir", $VendingDir,
        "--privkey", $PrivKeyPath,
        "--provider", "demo",
        "--public-url", "http://127.0.0.1:8085"
    )
    $VendingProc = Start-Process -FilePath $ResolvedExe -ArgumentList $VendingArgs -PassThru -NoNewWindow

    # 5. Launch relay serve (127.0.0.1:8080, web/dist, 1 MiB free cap, /buy same-origin payment URL)
    $PrevWebDir = $env:NULLDROP_WEB_DIR
    $PrevPubKey = $env:NULLDROP_LICENSE_PUBKEY
    $PrevBind = $env:NULLDROP_BIND
    $PrevDataDir = $env:NULLDROP_DATA_DIR
    $env:NULLDROP_WEB_DIR = (Join-Path $WebDir "dist")
    $env:NULLDROP_LICENSE_PUBKEY = $PubKeyValue
    $env:NULLDROP_BIND = "127.0.0.1:8080"
    $env:NULLDROP_DATA_DIR = $RelayDir
    try {
        $RelayArgs = @(
            "relay", "serve",
            "--port", "8080",
            "--max-drop-bytes", "1048576",
            "--payment-url", "/buy"
        )
        $RelayProc = Start-Process -FilePath $ResolvedExe -ArgumentList $RelayArgs -PassThru -NoNewWindow
    } finally {
        $env:NULLDROP_WEB_DIR = $PrevWebDir
        $env:NULLDROP_LICENSE_PUBKEY = $PrevPubKey
        $env:NULLDROP_BIND = $PrevBind
        $env:NULLDROP_DATA_DIR = $PrevDataDir
    }

    # 6. Loopback-only same-origin reverse proxy on http://127.0.0.1:8085/
    $Handler = New-Object System.Net.Http.HttpClientHandler
    $Handler.AllowAutoRedirect = $false
    $Handler.UseCookies = $false
    $HttpClient = New-Object System.Net.Http.HttpClient($Handler)
    $HttpClient.Timeout = [TimeSpan]::FromMinutes(10)

    $Listener = New-Object System.Net.HttpListener
    $Listener.Prefixes.Add("http://127.0.0.1:8085/")
    $Listener.Start()

    Write-Host ""
    Write-Host "Open http://127.0.0.1:8085 in your browser (Ctrl+C to stop)" -ForegroundColor Green
    Write-Host "  /buy*  -> http://127.0.0.1:8090 (vending demo)"
    Write-Host "  /*     -> http://127.0.0.1:8080 (relay + web\dist, 1 MiB free cap)"
    Write-Host ""

    $HopByHop = @("connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "host")

    while ($Listener.IsListening) {
        $Async = $Listener.BeginGetContext($null, $null)
        while (-not $Async.AsyncWaitHandle.WaitOne(200)) {
            if ($VendingProc.HasExited -or $RelayProc.HasExited) {
                throw "A child process exited unexpectedly."
            }
        }
        $Ctx = $Listener.EndGetContext($Async)
        try {
            $Req = $Ctx.Request
            $RawUrl = $Req.RawUrl
            $BackendBase = if ($RawUrl -match '^/buy(/|\?|$)') { "http://127.0.0.1:8090" } else { "http://127.0.0.1:8080" }
            $TargetUri = New-Object System.Uri("$BackendBase$RawUrl")

            $ForwardReq = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($Req.HttpMethod)), $TargetUri)
            if ($Req.HasEntityBody) {
                $ForwardReq.Content = New-Object System.Net.Http.StreamContent($Req.InputStream)
            }
            foreach ($Key in $Req.Headers.AllKeys) {
                if (-not $Key) { continue }
                if ($HopByHop -contains $Key.ToLowerInvariant()) { continue }
                $Val = $Req.Headers[$Key]
                if (-not $ForwardReq.Headers.TryAddWithoutValidation($Key, $Val)) {
                    if ($null -ne $ForwardReq.Content) {
                        $null = $ForwardReq.Content.Headers.TryAddWithoutValidation($Key, $Val)
                    }
                }
            }

            $BackendResp = $HttpClient.SendAsync($ForwardReq, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                $Resp = $Ctx.Response
                $Resp.StatusCode = [int]$BackendResp.StatusCode
                foreach ($Hdr in $BackendResp.Headers) {
                    if ($HopByHop -contains $Hdr.Key.ToLowerInvariant()) { continue }
                    foreach ($v in $Hdr.Value) { $Resp.AddHeader($Hdr.Key, $v) }
                }
                foreach ($Hdr in $BackendResp.Content.Headers) {
                    if ($HopByHop -contains $Hdr.Key.ToLowerInvariant()) { continue }
                    if ($Hdr.Key.ToLowerInvariant() -eq "content-length") {
                        $Resp.ContentLength64 = [int64]($Hdr.Value | Select-Object -First 1)
                        continue
                    }
                    foreach ($v in $Hdr.Value) { $Resp.AddHeader($Hdr.Key, $v) }
                }
                $BodyStream = $BackendResp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                try {
                    $BodyStream.CopyTo($Resp.OutputStream)
                } finally {
                    $BodyStream.Dispose()
                }
                $Resp.OutputStream.Close()
            } finally {
                $BackendResp.Dispose()
                $ForwardReq.Dispose()
            }
        } catch {
            try {
                $Ctx.Response.StatusCode = 502
                $Ctx.Response.OutputStream.Close()
            } catch {}
        }
    }
} finally {
    Write-Host "Stopping local preview processes..."
    if ($null -ne $Listener) { try { $Listener.Stop(); $Listener.Close() } catch {} }
    if ($null -ne $HttpClient) { try { $HttpClient.Dispose() } catch {} }
    if ($null -ne $RelayProc -and -not $RelayProc.HasExited) {
        try { Stop-Process -Id $RelayProc.Id -Force } catch {}
    }
    if ($null -ne $VendingProc -and -not $VendingProc.HasExited) {
        try { Stop-Process -Id $VendingProc.Id -Force } catch {}
    }
}
