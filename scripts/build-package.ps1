<#
.SYNOPSIS
    Builds standalone Windows x64 executables (CLI + windowless background runner) using PyInstaller
    and packages them with one-click Setup.cmd/Status.cmd/Sign-In.cmd/Uninstall.cmd into a ZIP bundle.
#>
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PyInstaller = Join-Path $RepoRoot ".venv\Scripts\pyinstaller.exe"
$BuildDir = Join-Path $RepoRoot "build"
$DistDir = Join-Path $RepoRoot "dist"
$StageDir = Join-Path $DistDir "entragate-windows-x64"
$ZipPath = Join-Path $DistDir "entragate-windows-x64.zip"
$EntryPoint = Join-Path $RepoRoot "src\entragate\__main__.py"

if (-not (Test-Path $PyInstaller)) {
    throw "PyInstaller not found at $PyInstaller. Install with: pip install pyinstaller"
}

Write-Host "Cleaning previous build/dist..." -ForegroundColor Cyan
Remove-Item -Path $BuildDir, $StageDir, $ZipPath -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

$CommonFlags = @(
    "--onefile",
    "--clean",
    "--noconfirm",
    "--paths", (Join-Path $RepoRoot "src"),
    "--collect-data", "certifi",
    "--hidden-import", "entragate",
    "--distpath", $StageDir,
    "--workpath", $BuildDir,
    "--specpath", $BuildDir
)

Write-Host "[1/3] Building CLI executable (entragate.exe)..." -ForegroundColor Cyan
& $PyInstaller @CommonFlags --console --name "entragate" $EntryPoint
if ($LASTEXITCODE -ne 0) { throw "PyInstaller CLI build failed." }

Write-Host "[2/3] Building silent background executable (entragate-bg.exe)..." -ForegroundColor Cyan
& $PyInstaller @CommonFlags --noconsole --name "entragate-bg" $EntryPoint
if ($LASTEXITCODE -ne 0) { throw "PyInstaller background build failed." }

Write-Host "[3/3] Staging user scripts, docs, and creating ZIP..." -ForegroundColor Cyan
Copy-Item (Join-Path $RepoRoot "packaging\*") -Destination $StageDir -Force
Copy-Item (Join-Path $RepoRoot "config.example.toml") -Destination $StageDir -Force
Copy-Item (Join-Path $RepoRoot "README.md") -Destination $StageDir -Force
if (Test-Path (Join-Path $RepoRoot "docs")) {
    Copy-Item (Join-Path $RepoRoot "docs") -Destination (Join-Path $StageDir "docs") -Recurse -Force
}

Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -Force
$Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
"$Hash  entragate-windows-x64.zip" | Set-Content -Path "$ZipPath.sha256" -Encoding ascii

Write-Host ""
Write-Host "Build complete!" -ForegroundColor Green
Write-Host "  Staged folder: $StageDir"
Write-Host "  ZIP package:   $ZipPath"
Write-Host "  SHA-256:       $Hash"
