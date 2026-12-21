$ErrorActionPreference = "Stop"

Write-Host "==> [1/4] Testing & Building Frontend SPA (web/dist)..." -ForegroundColor Cyan
Push-Location "$PSScriptRoot\web"
try {
    npm test
    if ($LASTEXITCODE -ne 0) { throw "Frontend tests failed" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
} finally {
    Pop-Location
}

Write-Host "==> [2/4] Running Go Vet & Unit Tests..." -ForegroundColor Cyan
Push-Location "$PSScriptRoot"
try {
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw "go test failed" }

    New-Item -ItemType Directory -Force -Path "$PSScriptRoot\bin" | Out-Null

    Write-Host "==> [3/4] Building Windows Local Binary (for local-ui / dev)..." -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags="-s -w" -o "$PSScriptRoot\bin\wg-panel-windows-amd64.exe" ./cmd/wg-panel
    if ($LASTEXITCODE -ne 0) { throw "Windows build failed" }

    Write-Host "==> [4/4] Cross-Compiling Linux VPS Binaries (amd64 & arm64)..." -ForegroundColor Cyan
    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags="-s -w" -o "$PSScriptRoot\bin\wg-panel-linux-amd64" ./cmd/wg-panel
    if ($LASTEXITCODE -ne 0) { throw "Linux amd64 build failed" }

    $env:GOARCH = "arm64"
    go build -trimpath -ldflags="-s -w" -o "$PSScriptRoot\bin\wg-panel-linux-arm64" ./cmd/wg-panel
    if ($LASTEXITCODE -ne 0) { throw "Linux arm64 build failed" }
} finally {
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

Write-Host "Build selesai! Output berada di folder .\bin\" -ForegroundColor Green
Get-ChildItem "$PSScriptRoot\bin"
