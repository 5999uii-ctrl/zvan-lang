# Zvan Programming Language — Beta 1.0 (v14.1)

**Small, Fast, Low-Level Language + Multi-Target Native AOT (`!VM.!GC`: x86-64 / ARM64 / RISC-V 64) + Self-Hosted Roman Urdu Assembly (`Bit`) + 64-Bit OS Kernels**

> **Beta 1.0 Guidance:** Use **VM mode** (`zvan script.zvan`) for learning, scripting, web, and high-level prototyping; use **Pure Native `!VM.!GC` mode** (`zavn -t exe|elf`) for maximum speed (50–80x faster than VM, 2–12 KB binaries); built-in cryptography is verified against NIST/RFC test vectors but has **not** undergone an external security audit. See [RELEASE_NOTES.md](RELEASE_NOTES.md).

---

## Highlights

- **High-Level Scripting VM (`zvan` / `zvan repl`)**:
  - Plain-English syntax: `if/else`, `match/case`, `where`/`map`, pipelines `|>`, string interpolation `` `Hello {name}` ``, OOP classes, `try/catch`, multi-file `import "./lib.zvan"`.
  - **Built-in HTTP Web Server & HTTPS/TLS Client**: `on web "/hello" -> reply "Hi!"`, `start web on 8080`, `fetch "https://..."`, `post "..." body "..."`.
  - **Real Multi-Threaded Concurrency**: `in background`, `run together`, thread-safe `channel`, `send ... to`, `take from`.
  - **Security & Data**: JSON, Base64, SHA-256 / HMAC / AEAD authenticated encryption, cycle-breaking Mark-and-Sweep GC, and an irreversible locked Security Sandbox (`sandbox strict`, `sandbox lock`).
  - **Interactive REPL & Instant Run**: `zvan repl`, `zvan -e "print 6 * 7"`, or `zvan script.zvan` (with real source line numbers in runtime errors).
  - **Self-Healing Execution & Encrypted State Capsules (v14.0)**: `immune` fault recovery (`on div_zero`, `on bad_index -> clamp`, `on overflow -> saturate`, `on null_access`), plus `freeze` / `revive` authenticated live-state snapshots.

- **Pure Native Zero-VM Zero-GC Mode (`import zavn.lowworkofHW.!VM.!GC;`)**:
  - Compiles directly to **~2.5 KB – 4.6 KB** standalone native binaries (Zero VM, Zero GC, Zero C/C++ Runtime).
  - Targets: Windows PE64 (`.exe`), Linux ELF64 (`.elf`), Raw x86-64 (`.bin`), **ARM64 (`--arch aarch64`)**, **RISC-V 64 (`--arch riscv64`)**, **Roman Urdu Bit Assembly (`-t bit`)**, and **WebAssembly 1.0 (`.wasm`)**.
  - **Low-Level Hardware Controls (v14.0)**: `vault` (64B cache-line aligned zero-GC RAM wiped via `REP STOSB` + `CLFLUSH` + `MFENCE`), `morph fn` / `patch` (runtime machine-code immediate patching), and `within N cycles` (`LFENCE; RDTSC` / `RDTSCP` hardware cycle budgets).
  - Hardware **SSE2 `f64`** floating-point, **128-bit SSE2 SIMD**, Zero-CRT File I/O (`save`/`load`), Zero-GC string concatenation, **Free-List Heap (`alloc` + `free`)**, and **Arbitrary Windows DLL FFI** (`extern fn ... from "kernel32.dll"`).

- **Bare-Metal OS Development & Hardware Control**:
  - 16-bit BIOS MBR Bootloader (`-t boot`), 32-bit Ring-0 OS Kernel (`-t os`), **True 64-Bit Long-Mode Ring-0 OS Kernel (`-t os64`, PML4/PAE/EFER.LME/`REX.W` @ `0x8200`)**, 64-bit UEFI PE32+ (`-t uefi`), and Multiboot2 ELF32 (`-t multiboot`).
  - Direct CPU registers (`rax..r15`, `cr0..cr4`, `cs..ss`), `on irq`, `on int 0x80`, `on fault page/gp`, inline `asm`, VGA framebuffer (`draw pixel`, `draw box`), PS/2 keyboard (`read key`), PCI bus scanner, ATA PIO disk driver, ZvanFS disk filesystem, Multi-Core SMP (`LAPIC` INIT-SIPI), and Ethernet NIC ops.

- **Self-Hosting**:
  - Self-Hosted Compiler: [`self_compiler.zvan`](self_compiler.zvan) -> `zvanc_self.exe` (3-stage fixed-point verified).
  - Self-Hosted Pure Native Core VM: [`src/self_vm.zvan`](src/self_vm.zvan) -> `zvan_self_vm.exe` (**~32 KB**, 95% Pure Native Zvan + 5% inline x86-64 `asm`, Zero C++).
  - 100% Fixed-Point Self-Hosted Roman Urdu Assembler (`Bit`): [`src/bit_self.bit`](src/bit_self.bit) -> `bit_self.exe` (**~21 KB**, Stage 1 == Stage 2 == Stage 3 SHA-256 verified).

---

## Quick Examples

### 1. Web Server & Multi-Threaded Concurrency ([examples/20_web_and_concurrency_v9.zvan](examples/20_web_and_concurrency_v9.zvan))
```zvan
on web "/hello" -> reply "Hello from Zvan!"
start web on 18089 in background
print fetch "http://127.0.0.1:18089/hello"
stop web

box = channel
run together
    task "A" -> send 100 to box
    task "B" -> send 200 to box
end
print take from box + take from box
```

### 2. Pure Native `!VM.!GC` Float64, DLL FFI & Free-List Heap ([examples/26_native_ffi_and_free_v11.zvan](examples/26_native_ffi_and_free_v11.zvan))
```zvan
import zavn.lowworkofHW.!VM.!GC;

extern fn GetCurrentProcessId() from "kernel32.dll"
extern fn strlen(s) from "msvcrt.dll"

print "PID:", GetCurrentProcessId(), "| len:", strlen("ZvanNative")

p1 = alloc 64
ram64[p1] = 123456
free p1
p2 = alloc 64    # Reuses the freed block!
```

### 3. True 64-Bit Long-Mode Ring-0 OS Kernel ([examples/27_true_64bit_os_kernel_v11.zvan](examples/27_true_64bit_os_kernel_v11.zvan))
```zvan
import zvan.generate os64 .VM;

fn fact64(n)
    if n <= 1 then return 1
    return n * fact64(n - 1)
end

print "64-bit Ring-0 fact64(10) ->", fact64(10)
```

---

## Building & Testing

### Windows (PowerShell + MinGW-w64 `g++` C++17)
```powershell
# Build runtime, compiler, VM, self-hosted compiler & self-hosted native VM
.\build.ps1

# Run all 40 automated tests
.\test_all.ps1

# Start interactive REPL
.\zvan.exe repl

# Run a script directly (run from repository root — examples 06, 21, 35 write to relative `examples/...` paths)
.\zvan.exe examples/01_pure_bytecode.zvan

# Compile to WebAssembly (.wasm)
.\zvanc.exe -t wasm examples/24_native_str_and_wasm_loops_v10.zvan -o app.wasm
```

### Linux
```bash
./build_linux.sh
```

---

## Repository Layout

- `src/` — Compiler (`compiler.hpp`, `lexer.hpp`), O(1) Slot-Cached VM (`zvan_vm.hpp`), Native AOT x86-64 (`native_aot.hpp`), Ring-0 OS32 AOT (`native_aot_os32.hpp`), Portable ARM64/RISC-V64 (`native_portable.hpp`), Target Generators (`codegen_targets.hpp`), Self-Hosted Native VM (`self_vm.zvan`), Roman Urdu Bit Assembler (`bit_asm.zvan` & 100% self-hosted `bit_self.bit`)
- `examples/` — 37 runnable examples covering bytecode, 2–12 KB native binaries, Roman Urdu Bit assembly, ARM64/RISC-V64 QEMU boot, 64-bit OS kernels, `immune`, `freeze`/`revive`, `vault`, `morph fn`/`patch`, and `within N cycles`
- `benchmarks/` — Reproducible VM vs Pure Native `!VM.!GC` speed benchmarks
- `.github/workflows/ci.yml` — Linux CI with QEMU ARM64/RISC-V64 & NIST/RFC crypto test vectors
- `vscode-zvan/` — VS Code syntax highlighting extension
- `installer/` — Windows installer scripts
- `self_compiler.zvan` — Self-hosted Zvan compiler
- `test_all.ps1` — 40-test automated verification suite
- `RELEASE_NOTES.md` — Beta 1.0 (v14.1) release notes, benchmarks, and limitations

---

## Primary Focus & Security Notice

- **Primary Use-Cases:** (1) Small, zero-dependency **2–12 KB native binaries & bare-metal OS/bootloader kernels** (`!VM.!GC` x86-64 + ARM64/RISC-V64), and (2) **Roman Urdu Assembly (`Bit`)** with a fixed-point self-hosted 21 KB assembler (`bit_self.exe`).
- **Cryptography Disclaimer:** Built-in `sha256`, `hmac`, `base64`, and authenticated `encrypt`/`decrypt` (OS CSPRNG + CTR + HMAC-SHA256) are verified against official **NIST FIPS 180-4**, **RFC 4231**, and **RFC 4648** test vectors (`test_all.ps1` Test 38), **but have not undergone an independent third-party cryptographic security audit**. Do not use them for regulated high-assurance production secrets without external review.

---

## License

MIT License — see [LICENSE](LICENSE).
