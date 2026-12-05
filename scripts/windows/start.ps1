# ============================================================================
#  RAT Flea Cortex - one-command launcher for Windows (Docker Desktop)
#  Apache-2.0. Copyright 2026 Sudheer Kumar.
#
#    powershell -ExecutionPolicy Bypass -File scripts\windows\start.ps1
#        Build & start with LOGIN REQUIRED (generates a JWT secret on first run).
#
#    ...\start.ps1 -Demo      Open demo console, no login (shows a DEMO banner).
#    ...\start.ps1 -Sso       Also start bundled Keycloak SSO (login + "Sign in with SSO").
#    ...\start.ps1 -Stop      Stop the stack.
#    ...\start.ps1 -Reset     Stop and delete all data/volumes.
#    ...\start.ps1 -Build     Force a no-cache rebuild.
#    ...\start.ps1 -NoBrowser Do not open the browser.
# ============================================================================
param([switch]$Demo, [switch]$Sso, [switch]$Stop, [switch]$Reset, [switch]$Build, [switch]$NoBrowser)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Root
$EnvFile = Join-Path $Root ".env"
$Url = "http://localhost:8000"

function Ok($m)   { Write-Host "  [ok]   $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  [note] $m" -ForegroundColor Yellow }
function Step($m) { Write-Host "`n== $m" -ForegroundColor Cyan }

# Build the compose argument list (overlay the SSO file when -Sso is given).
$Compose = @("compose", "-f", "docker-compose.yml")
if ($Sso) { $Compose += @("-f", "deploy/sso/docker-compose.sso.yml") }

function Dc {
  # docker writes progress to stderr; show it as plain text so PowerShell does not flag it as an error.
  $ErrorActionPreference = "Continue"
  & docker @Compose @args 2>&1 | ForEach-Object { "$_" } | Out-Host
  $code = $LASTEXITCODE
  $ErrorActionPreference = "Stop"
  return $code
}

# --- docker present? ---
try { & docker version --format '{{.Server.Version}}' | Out-Null }
catch { Write-Host "Docker Desktop is not running. Start it and try again." -ForegroundColor Red; exit 1 }

if ($Stop -or $Reset) {
  Step ($(if ($Reset) { "Stopping and DELETING all data" } else { "Stopping" }))
  if ($Reset) { Dc down -v | Out-Null } else { Dc down | Out-Null }
  Ok "stopped"; exit 0
}

# --- .env: create on first run ---
if ($Demo) {
  Step "Demo mode (no login)"
  if (-not (Test-Path $EnvFile)) {
    "NERVE_AUTH_ENABLED=false" | Set-Content -Encoding ASCII $EnvFile
  } else {
    (Get-Content $EnvFile) -replace '^NERVE_AUTH_ENABLED=.*', 'NERVE_AUTH_ENABLED=false' | Set-Content -Encoding ASCII $EnvFile
  }
  Warn "login disabled - a DEMO MODE banner will show in the console"
} else {
  if (-not (Test-Path $EnvFile)) {
    Step "First run - creating .env with login enabled"
    $secret = [Convert]::ToBase64String((1..48 | ForEach-Object { Get-Random -Maximum 256 }))
    Copy-Item (Join-Path $Root ".env.example") $EnvFile
    (Get-Content $EnvFile) `
      -replace '^NERVE_AUTH_ENABLED=.*', 'NERVE_AUTH_ENABLED=true' `
      -replace '^NERVE_JWT_SECRET=.*', "NERVE_JWT_SECRET=$secret" | Set-Content -Encoding ASCII $EnvFile
    Ok "generated a JWT secret and enabled login"
  } else {
    (Get-Content $EnvFile) -replace '^NERVE_AUTH_ENABLED=.*', 'NERVE_AUTH_ENABLED=true' | Set-Content -Encoding ASCII $EnvFile
    Ok "login enabled (.env already present)"
  }
}

Step "Building and starting"
$upArgs = @("up", "-d")
if ($Build) { Dc build --no-cache | Out-Null } else { $upArgs += "--build" }
$rc = Dc @upArgs
if ($rc -ne 0) { Write-Host "compose up failed (exit $rc). See the output above." -ForegroundColor Red; exit $rc }

Step "Ready"
Ok "Console:  $Url"
if ($Sso) {
  Ok "Keycloak: http://localhost:8080  (admin: kcadmin / kcadmin)"
  Write-Host "  SSO sign-in users (click 'Sign in with SSO'):" -ForegroundColor Gray
  Write-Host "    sso-admin / Sso@Admin#2026   ·   sso-analyst / Sso@Analyst#2026" -ForegroundColor Gray
} elseif (-not $Demo) {
  Write-Host "  Sign in with:" -ForegroundColor Gray
  Write-Host "    admin / Nerve@Admin#2026   (rotate: docker compose exec cortex python nervectl user passwd admin)" -ForegroundColor Gray
}
if (-not $NoBrowser) { Start-Process $Url }
