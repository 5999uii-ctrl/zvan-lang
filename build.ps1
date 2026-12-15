$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "Building Zvan Native Runtime Stub (zvan_rt.bin)..." -ForegroundColor Cyan
g++ -std=c++17 -O3 -s -static src/runtime_stub.cpp -o zvan_rt.bin -lws2_32 -lwinhttp
if ($LASTEXITCODE -ne 0) { throw "Failed to build zvan_rt.bin" }

Write-Host "Building Zvan Compiler (zvanc.exe & zavn.exe)..." -ForegroundColor Cyan
g++ -std=c++17 -O3 -s -static src/zvanc_main.cpp -o zvanc.exe -lws2_32 -lwinhttp
if ($LASTEXITCODE -ne 0) { throw "Failed to build zvanc.exe" }
Copy-Item zvanc.exe zavn.exe -Force

Write-Host "Building Zvan Virtual Machine & Inspector (zvan.exe)..." -ForegroundColor Cyan
g++ -std=c++17 -O3 -s -static src/zvan_main.cpp -o zvan.exe -lws2_32 -lwinhttp
if ($LASTEXITCODE -ne 0) { throw "Failed to build zvan.exe" }

Write-Host "Bootstrapping Self-Hosted Zvan Compiler (zvanc_self.exe from self_compiler.zvan)..." -ForegroundColor Cyan
.\zvanc.exe self_compiler.zvan -o zvanc_self.exe
if ($LASTEXITCODE -ne 0) { throw "Failed to bootstrap zvanc_self.exe" }

Write-Host "Bootstrapping Self-Hosted Pure Native Zvan VM (zvan_self_vm.exe from src/self_vm.zvan)..." -ForegroundColor Cyan
.\zvanc.exe src/self_vm.zvan -o zvan_self_vm.exe
if ($LASTEXITCODE -ne 0) { throw "Failed to bootstrap zvan_self_vm.exe" }

Write-Host "Building Bit Roman Urdu Assembler (zvan_bit.exe from src/bit_asm.zvan)..." -ForegroundColor Cyan
.\zvanc.exe src/bit_asm.zvan -t exe -o zvan_bit.exe
if ($LASTEXITCODE -ne 0) { throw "Failed to build zvan_bit.exe" }

Write-Host "Bootstrapping 100% Self-Hosted Bit Assembler (bit_self.exe from src/bit_self.bit)..." -ForegroundColor Cyan
.\zvan_bit.exe src/bit_self.bit -o bit_self.exe
if ($LASTEXITCODE -ne 0) { throw "Failed to bootstrap bit_self.exe" }

Write-Host "Build Successful!" -ForegroundColor Green
Get-Item zvan_rt.bin, zvanc.exe, zvanc_self.exe, zvan.exe, zvan_self_vm.exe, zvan_bit.exe, bit_self.exe | Select-Object Name, Length
