# Zvan Programming Language — Beta 1.0 (v14.1) Release Notes

## Overview & Honest Guidance

Zvan **Beta 1.0 (v14.1)** is the first public beta milestone bringing together Zvan's high-level scripting VM, Pure Native (`!VM.!GC`) multi-architecture AOT compiler, bare-metal OS/bootloader targets, and the 100% self-hosted Roman Urdu assembly language (`Bit`).

**Before you start, keep these three rules in mind:**
1. **VM Mode (`zvan script.zvan`) is for learning, scripting, web servers, and prototyping.** It prioritizes readability, safety, and interactive features (`repl`, `immune`, `freeze`/`revive`, `sandbox`), not raw C-like speed.
2. **Pure Native Mode (`import zavn.lowworkofHW.!VM.!GC;`) is for speed and tiny binaries.** It compiles directly to 2–12 KB standalone executables with zero VM and zero GC — running **~56x faster** than the optimized VM on CPU-bound benchmarks.
3. **Built-in Cryptography is NOT externally audited.** Built-in `sha256`, `hmac_sha256`, `base64`, and authenticated `encrypt`/`decrypt` (OS CSPRNG + CTR + HMAC-SHA256) are verified against official **NIST FIPS 180-4**, **RFC 4231**, and **RFC 4648** test vectors, but have **not** undergone an independent third-party security audit. Do not rely on them for regulated or high-assurance production secrets without external review.

---

## What's New in Beta 1.0 (v14.1)

### Reliability & Developer Experience
- **Real Source Line Numbers in VM Runtime Errors**: Unhandled VM exceptions now report exact source line numbers and function context (e.g., `Division by zero [Line 4 in boom @ ip=19]`) via a backwards-compatible trailing `ZLIN` bytecode line table.
- **Threaded VM Optimization**: Replaced 112-byte `Value` stack/local churn with `FastValVec` primitive fast-paths, `memcpy` operand decoding, Computed-Goto threaded dispatch, and inline `LOAD_LOCAL`/`LOAD_GLOBAL` superinstructions — reducing the `fib(25)` + 200k loop benchmark from `735M` cycles to **`~47.8M` cycles** (~16 ms in-script / ~61 ms total wall time; CPython 3 on the same machine measured ~50 ms in-script / ~102 ms total wall time), and raised recursion depth from `512` to `8192`.
- **Linux `stop web` Hang Fix**: Added `shutdown(s, SHUT_RDWR)` before `close(s)` in `zvanCloseSock` so Linux `accept()` threads wake and exit cleanly.
- **Clearer Syntax Errors**: Incomplete expressions like `print 1 +` now report `Unexpected end of line (incomplete expression)` instead of `Unexpected token '\n'`.
- **QEMU Portability Fix**: Added `-nic none` to ARM64 and RISC-V 64 QEMU commands in `test_all.ps1` and `.github/workflows/ci.yml` so environments without `efi-virtio.rom` run cleanly.

### High-Level & Low-Level Features (v14.0)
- **Self-Healing Execution (`immune` + `heal_report()`)**: Declarative recovery for `div_zero`, `bad_index -> clamp`, `overflow -> saturate`, and `null_access`.
- **Encrypted Live State Capsules (`freeze` / `revive`)**: Authenticated binary snapshots of live VM state.
- **Zero-Trace `vault` Memory**: 64-byte cache-line aligned zero-GC RAM automatically wiped on block exit and early `return` using `REP STOSB` + `CLFLUSH` + `MFENCE`.
- **Live-Patchable `morph fn` / `patch` & `within N cycles`**: Runtime machine-code immediate patching and serialized `LFENCE; RDTSC` / `RDTSCP` cycle-budget guards.

### Multi-Architecture & Self-Hosting (v12.0 – v13.0)
- **Hardware-Independent Native Targets**: Compile the same Zvan source to x86-64 PE64/ELF64, **ARM64 (`--arch aarch64`)**, and **RISC-V 64 (`--arch riscv64`)** with byte-for-byte identical UART output verified under QEMU.
- **Bit Language (Pure Roman Urdu x86-64 Assembly)**: Standalone assembler (`zvan_bit.exe`) and 100% fixed-point self-hosted 21 KB assembler (`bit_self.exe`, Stage 1 == Stage 2 == Stage 3 SHA-256), plus Zvan-to-Bit emitter (`zavn -t bit`) with push/pop peephole optimization.

### Security & Verification
- **Full-Codebase Security & Memory Audit (18 Real Bugs Fixed)**: Patched heap bounds checks in `VAULT_OP`, `SCREEN_CLEAR`, `BUF_PATCH`, `LOAD_LOCAL`/`STORE_LOCAL`, and capsule/PE/ELF parsers; fixed GC rooting order and RAII active-root guards; hardened `sandbox lock` against step/memory limit bypasses and child-VM escapes; fixed double-free pointer aliasing in `FREE_RAW`, `os64` MBR/serial encodings, Linux `ELF64` 2-pass layout, `.abs`/`abs()` across 3 backends, and Bit arithmetic-plus-add codegen.
- **NIST/RFC Crypto & Sandbox Proof (`examples/37_v14_crypto_and_sandbox_proof.zvan`)**: Automated verification of NIST FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, RFC 4648 Base64, AEAD tamper rejection, and irreversible `sandbox strict` + `sandbox lock` escape blocking.
- **40-Test Automated Verification Suite (`test_all.ps1`) & Linux CI (`.github/workflows/ci.yml`)**: Covers VM, Native x86-64/ARM64/RISC-V 64 under QEMU, self-hosted compiler & VM, 100% fixed-point self-hosted Bit assembler, crypto/sandbox proofs, and audit regression tests.

---

## Reproducible Benchmarks (`fib(25)` + 200k loop)

| Mode | CPU Cycles | Notes |
| :--- | ---: | :--- |
| VM (v14.0 baseline) | ~735,237,750 | Before FastValVec & threaded dispatch |
| Python 3 (CPython, same machine) | ~150,000,000 | ~50 ms in-script / ~102 ms total wall time |
| **VM (Beta 1.0 / v14.1 Threaded)** | **~47,783,951** | **15.4x faster than v14.0 VM (~16 ms in-script / ~61 ms wall)** |
| **Pure Native `!VM.!GC`** | **~8,986,493** | **~5.3x faster than threaded VM (~3 KB `.exe`)** |

---

## Known Limitations in Beta 1.0
- Pure Native `!VM.!GC` mode supports a focused systems subset (integers, `f64`, strings, pointers, `ram8..ram64`, `alloc`/`free`, FFI, `vault`, `morph fn`, `within N cycles`), not full dynamic VM objects (classes, channels, HTTP server).
- `Bit` assembler and Windows DLL FFI currently target Windows PE64 x86-64; Linux ELF64 and ARM64/RISC-V 64 Bit backends are planned for post-Beta releases.
- No full Language Server Protocol (LSP) or interactive step-debugger yet (VS Code syntax highlighting is included in `vscode-zvan/`).
