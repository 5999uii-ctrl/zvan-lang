# =====================================================================
# Zvan Beta 1.0 (v14.1) Real Windows System Installer
#   - Installs to C:\Program Files\Zvan (with auto UAC elevation!)
#   - Registers System PATH (zvan & zvanc work from ANY folder!)
#   - Registers .zvan file association & Windows Add/Remove Programs entry
#   - Installs VS Code / Antigravity syntax color extension automatically!
# =====================================================================
param(
    [string]$InstallDir = "C:\Program Files\Zvan",
    [switch]$SkipElevation,
    [switch]$UserOnly
)

$ErrorActionPreference = "Stop"
$SourceDir = Split-Path -Parent $PSScriptRoot

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not $UserOnly -and -not $SkipElevation -and -not (Test-IsAdmin)) {
    Write-Host "Requesting Administrator permission to install Zvan into '$InstallDir'..." -ForegroundColor Yellow
    $argList = "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -InstallDir `"$InstallDir`""
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList -Wait
    exit $LASTEXITCODE
}

if ($UserOnly -and $InstallDir -eq "C:\Program Files\Zvan") {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Zvan"
}

Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host "  Zvan Programming Language Beta 1.0 (v14.1) — Setup " -ForegroundColor Cyan
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host "Install Location : $InstallDir" -ForegroundColor White

$BinDir = Join-Path $InstallDir "bin"
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "examples") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "benchmarks") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "vscode-zvan") -Force | Out-Null

# 1. Copy Core Binaries & Runtime
Write-Host "[1/5] Installing Zvan compiler, VM, and native runtime..." -ForegroundColor Green
foreach ($f in @("zvanc.exe", "zavn.exe", "zvan.exe", "zvan_rt.bin", "zvanc_self.exe", "zvan_self_vm.exe", "zvan_bit.exe", "bit_self.exe")) {
    $srcFile = Join-Path $SourceDir $f
    if (-not (Test-Path $srcFile)) { throw "Missing build file: $srcFile (run build.ps1 first!)" }
    Copy-Item $srcFile (Join-Path $BinDir $f) -Force
}
Copy-Item (Join-Path $SourceDir "bit_self.exe") (Join-Path $BinDir "bit.exe") -Force
Copy-Item (Join-Path $SourceDir "run_qemu.ps1") (Join-Path $InstallDir "run_qemu.ps1") -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $SourceDir "README.md") (Join-Path $InstallDir "README.md") -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $SourceDir "RELEASE_NOTES.md") (Join-Path $InstallDir "RELEASE_NOTES.md") -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $SourceDir "LICENSE") (Join-Path $InstallDir "LICENSE") -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $SourceDir "examples\*.zvan") (Join-Path $InstallDir "examples\") -Force
Copy-Item (Join-Path $SourceDir "examples\*.bit") (Join-Path $InstallDir "examples\") -Force -ErrorAction SilentlyContinue
if (Test-Path (Join-Path $SourceDir "benchmarks")) {
    Copy-Item (Join-Path $SourceDir "benchmarks\*.zvan") (Join-Path $InstallDir "benchmarks\") -Force -ErrorAction SilentlyContinue
}
Copy-Item (Join-Path $SourceDir "vscode-zvan\*") (Join-Path $InstallDir "vscode-zvan\") -Recurse -Force
Copy-Item (Join-Path $PSScriptRoot "uninstall_zvan.ps1") (Join-Path $InstallDir "uninstall_zvan.ps1") -Force

# 2. Update Windows PATH Environment Variable
Write-Host "[2/5] Adding '$BinDir' to Windows PATH..." -ForegroundColor Green
$scope = if ($UserOnly -or -not (Test-IsAdmin)) { "User" } else { "Machine" }
$curPath = [Environment]::GetEnvironmentVariable("Path", $scope)
if (-not $curPath) { $curPath = "" }
$parts = $curPath -split ";" | Where-Object { $_ -and ($_.TrimEnd('\') -ne $BinDir.TrimEnd('\')) }
$newPath = ($parts + $BinDir) -join ";"
[Environment]::SetEnvironmentVariable("Path", $newPath, $scope)

# 3. Register .zvan File Association & Windows Apps/Uninstall Entry
Write-Host "[3/5] Registering .zvan file type & Windows Installed Apps entry..." -ForegroundColor Green
$regRoot = if ($scope -eq "Machine") { "HKLM:\SOFTWARE" } else { "HKCU:\Software" }
$clsRoot = if ($scope -eq "Machine") { "HKLM:\SOFTWARE\Classes" } else { "HKCU:\Software\Classes" }

New-Item -Path "$clsRoot\.zvan" -Force | Out-Null
Set-ItemProperty -Path "$clsRoot\.zvan" -Name "(Default)" -Value "ZvanSourceFile"
New-Item -Path "$clsRoot\ZvanSourceFile\shell\open\command" -Force | Out-Null
Set-ItemProperty -Path "$clsRoot\ZvanSourceFile" -Name "(Default)" -Value "Zvan Source Code"
Set-ItemProperty -Path "$clsRoot\ZvanSourceFile\shell\open\command" -Name "(Default)" -Value "`"$BinDir\zvan.exe`" `"%1`""

$uninstKey = "$regRoot\Microsoft\Windows\CurrentVersion\Uninstall\ZvanLanguage"
New-Item -Path $uninstKey -Force | Out-Null
Set-ItemProperty -Path $uninstKey -Name "DisplayName"     -Value "Zvan Programming Language Beta 1.0 (v14.1)"
Set-ItemProperty -Path $uninstKey -Name "DisplayVersion"  -Value "1.0.0-beta"
Set-ItemProperty -Path $uninstKey -Name "Publisher"       -Value "Zvan Language Project"
Set-ItemProperty -Path $uninstKey -Name "InstallLocation" -Value $InstallDir
Set-ItemProperty -Path $uninstKey -Name "UninstallString" -Value "powershell.exe -ExecutionPolicy Bypass -File `"$InstallDir\uninstall_zvan.ps1`""
Set-ItemProperty -Path $uninstKey -Name "NoModify"        -Value 1 -Type DWord
Set-ItemProperty -Path $uninstKey -Name "NoRepair"        -Value 1 -Type DWord

# 4. Install Syntax Highlighting Extension into VS Code / Antigravity
Write-Host "[4/5] Installing Zvan Syntax Color Extension (VS Code / Antigravity)..." -ForegroundColor Green
foreach ($edDir in @(
    (Join-Path $env:USERPROFILE ".vscode\extensions\zvan-lang-1.0.0-beta"),
    (Join-Path $env:USERPROFILE ".antigravity\extensions\zvan-lang-1.0.0-beta")
)) {
    $parent = Split-Path -Parent $edDir
    if (Test-Path (Split-Path -Parent $parent)) {
        New-Item -ItemType Directory -Path $edDir -Force | Out-Null
        Copy-Item (Join-Path $InstallDir "vscode-zvan\*") $edDir -Recurse -Force
        Write-Host "        Installed syntax colors -> $edDir" -ForegroundColor Cyan
    }
}

# 5. Verify Installed Binaries
Write-Host "[5/5] Verifying installed toolchain..." -ForegroundColor Green
& (Join-Path $BinDir "zvanc.exe") --help | Select-Object -First 2
& (Join-Path $BinDir "zvan.exe")  --help | Select-Object -First 2
$smokeOut = (& (Join-Path $BinDir "zvan.exe") -e "print 6 * 7" | Out-String).Trim()
if ($smokeOut -ne "42") { throw "Installed zvan.exe smoke test failed (got: $smokeOut)" }
Write-Host "        Smoke test (zvan -e 'print 6 * 7') -> $smokeOut OK!" -ForegroundColor Cyan

Write-Host ""
Write-Host "ZVAN Beta 1.0 (v14.1) SUCCESSFULLY INSTALLED TO: $InstallDir" -ForegroundColor Green
Write-Host "Open a new terminal and run:  zvan repl   OR   zavn hello.zvan" -ForegroundColor Yellow
