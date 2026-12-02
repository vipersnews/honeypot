param(
  [int]$Port = 0,
  [int]$HttpsPort = 0
)

# The server reads HOST, PORT, HTTPS_PORT, and TLS settings from .env. Passing
# these parameters overrides the .env values for this run.
if ($Port -gt 0) { $env:PORT = [string]$Port }
if ($HttpsPort -gt 0) { $env:HTTPS_PORT = [string]$HttpsPort }

Set-Location $PSScriptRoot
$httpLabel = if ($env:PORT) { $env:PORT } else { 'from .env / 80' }
$httpsLabel = if ($env:HTTPS_PORT) { $env:HTTPS_PORT } else { 'from .env / 443' }
Write-Host "Starting Harborline (HTTP $httpLabel, HTTPS $httpsLabel)..."
node server.js
