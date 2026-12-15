param(
    [string]$Image = "$PSScriptRoot\examples\12_full_native_os_kernel.img"
)
$qemu = "C:\Program Files\qemu\qemu-system-x86_64.exe"
if (-not (Test-Path $qemu)) {
    Write-Host "QEMU not found at $qemu" -ForegroundColor Red
    exit 1
}
Write-Host "Booting Zvan Bare-Metal OS Image in QEMU: $Image" -ForegroundColor Cyan
& $qemu -drive format=raw,file="$Image" -serial stdio -no-reboot
