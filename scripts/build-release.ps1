param(
    [string]$OutputDir = "dist",
    [string]$Compiler = "g++"
)

$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $scriptRoot "..")).Path
$outputDir = Join-Path $repoRoot $OutputDir
$source = Join-Path $repoRoot "main.cpp"
$binary = Join-Path $outputDir "r2p.exe"
$checksum = Join-Path $outputDir "r2p.exe.sha256"

New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

$compileArgs = @(
    $source,
    "-o", $binary,
    "-O3",
    "-DNDEBUG",
    "-std=c++20",
    "-pipe",
    "-mavx2",
    "-mbmi",
    "-mbmi2",
    "-mlzcnt",
    "-mpopcnt",
    "-flto=auto",
    "-fuse-linker-plugin",
    "-fno-exceptions",
    "-fno-rtti",
    "-static",
    "-s",
    "-lntdll"
)

Write-Host "Compiling with $Compiler ..."
& $Compiler @compileArgs

if ($LASTEXITCODE -ne 0) {
    throw "Build failed."
}

Write-Host "Smoke testing $binary ..."
& $binary --help | Out-Null

if ($LASTEXITCODE -ne 0) {
    throw "Smoke test failed."
}

$stream = [System.IO.File]::OpenRead($binary)
try {
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha256.ComputeHash($stream)
    }
    finally {
        $sha256.Dispose()
    }
}
finally {
    $stream.Dispose()
}

$hash = ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLower()
Set-Content -Path $checksum -Value "$hash *r2p.exe"

Write-Host "Built: $binary"
Write-Host "SHA256: $hash"
