# =====================================================================
# Zvan Beta 1.0 (v14.1) Windows System Uninstaller
# =====================================================================
param(
    [string]$InstallDir = $PSScriptRoot
)
$ErrorActionPreference = "SilentlyContinue"
$BinDir = Join-Path $InstallDir "bin"

Write-Host "Uninstalling Zvan Programming Language from '$InstallDir'..." -ForegroundColor Yellow
foreach ($scope in @("Machine", "User")) {
    $curPath = [Environment]::GetEnvironmentVariable("Path", $scope)
    if ($curPath) {
        $parts = $curPath -split ";" | Where-Object { $_ -and ($_.TrimEnd('\') -ne $BinDir.TrimEnd('\')) }
        [Environment]::SetEnvironmentVariable("Path", ($parts -join ";"), $scope)
    }
}
Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZvanLanguage" -Recurse -Force
Remove-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZvanLanguage" -Recurse -Force
Remove-Item -Path "HKLM:\SOFTWARE\Classes\.zvan", "HKLM:\SOFTWARE\Classes\ZvanSourceFile" -Recurse -Force
Remove-Item -Path "HKCU:\Software\Classes\.zvan", "HKCU:\Software\Classes\ZvanSourceFile" -Recurse -Force
Remove-Item -Path (Join-Path $env:USERPROFILE ".vscode\extensions\zvan-lang-*") -Recurse -Force
Remove-Item -Path (Join-Path $env:USERPROFILE ".antigravity\extensions\zvan-lang-*") -Recurse -Force

Write-Host "Zvan uninstalled cleanly. You may now remove '$InstallDir'." -ForegroundColor Green
