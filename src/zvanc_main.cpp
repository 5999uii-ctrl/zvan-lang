#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

#include "compiler.hpp"
#include "codegen_targets.hpp"
#include "native_aot.hpp"
#include "native_aot_os32.hpp"
#include "native_portable.hpp"
#include "zvan_vm.hpp"
#include <filesystem>
#include <set>

struct ZvanSrcLineInfo {
    std::string file;
    int origLine = 1;
    std::string text;
};

static std::string trimLeft(const std::string& s) {
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')) i++;
    return s.substr(i);
}

static void resolveZvanFileRec(const std::filesystem::path& filePath,
                               std::set<std::string>& visited,
                               std::set<std::string>& inStack,
                               std::string& mergedOut,
                               std::vector<ZvanSrcLineInfo>& lineMap) {
    namespace fs = std::filesystem;
    fs::path resolved = filePath;
    if (!fs::exists(resolved) && resolved.extension().empty()) {
        fs::path withExt = resolved;
        withExt += ".zvan";
        if (fs::exists(withExt)) resolved = withExt;
    }
    std::string canon = fs::weakly_canonical(resolved).string();
    if (inStack.count(canon))
        throw std::runtime_error("Circular module import detected: '" + resolved.string() + "'");
    if (visited.count(canon)) return;

    inStack.insert(canon);
    auto bytes = zvan::readAllBytes(resolved.string());
    std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (text.size() >= 3 &&
        static_cast<uint8_t>(text[0]) == 0xEF &&
        static_cast<uint8_t>(text[1]) == 0xBB &&
        static_cast<uint8_t>(text[2]) == 0xBF) {
        text.erase(0, 3);
    }

    std::istringstream iss(text);
    std::string line;
    int origLn = 0;
    while (std::getline(iss, line)) {
        origLn++;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string t = trimLeft(line);
        std::string tl = zvan::toLower(t);
        bool isFileImport = false;
        std::string relPath;
        if ((tl.rfind("import ", 0) == 0 || tl.rfind("use ", 0) == 0)) {
            size_t q1 = t.find('"');
            if (q1 != std::string::npos) {
                size_t q2 = t.find('"', q1 + 1);
                if (q2 != std::string::npos) {
                    isFileImport = true;
                    relPath = t.substr(q1 + 1, q2 - q1 - 1);
                }
            }
        }
        if (isFileImport) {
            fs::path child = resolved.parent_path() / relPath;
            resolveZvanFileRec(child, visited, inStack, mergedOut, lineMap);
        } else {
            mergedOut += line + "\n";
            lineMap.push_back({resolved.filename().string(), origLn, line});
        }
    }
    inStack.erase(canon);
    visited.insert(canon);
}

static std::string getExecutableDir(const char* argv0) {
    std::string fullPath;
#ifdef _WIN32
    char buf[MAX_PATH * 4] = {0};
    DWORD len = GetModuleFileNameA(NULL, buf, sizeof(buf) - 1);
    if (len > 0) fullPath.assign(buf, len);
#elif defined(__linux__)
    char buf[4096] = {0};
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len > 0) fullPath.assign(buf, static_cast<size_t>(len));
#endif
    if (fullPath.empty() && argv0) fullPath = argv0;
    size_t slash = fullPath.find_last_of("\\/");
    if (slash != std::string::npos) return fullPath.substr(0, slash + 1);
    return "./";
}

static std::string stripExtension(const std::string& path) {
    size_t slash = path.find_last_of("\\/");
    size_t dot = path.find_last_of('.');
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash))
        return path.substr(0, dot);
    return path;
}

static std::string baseNameOnly(const std::string& path) {
    std::string noExt = stripExtension(path);
    size_t slash = noExt.find_last_of("\\/");
    std::string base = (slash != std::string::npos) ? noExt.substr(slash + 1) : noExt;
    std::string clean;
    for (char c : base) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_')
            clean.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return clean.empty() ? "app" : clean;
}

static void printUsage() {
    std::cout << "Zvan Compiler (zvanc / zavn) v13.0 [Hardware-Independent AOT + Pure Roman Urdu Bit Backend + Universal VM]\n"
              << "Usage:\n"
              << "  zavn <source.zvan> [-o <output>] [-t <exe|elf|bin|os|os64|boot|uefi|wasm|asm|bit>] [--arch <x86_64|aarch64|riscv64>] [-S] [--emit-bit] [--run]\n\n"
              << "Modes:\n"
              << "  1) Normal High-Level Mode (No import)                  -> Pure Zvan VM Bytecode (.zbc) or .exe (via zavn)\n"
              << "  2) import zvan.generate <exe|ELF|bin|apk|boot|os|os64> .VM; -> Dual OS + Universal VM Binary\n"
              << "  3) import zavn.lowworkofHW.!VM.!GC;                    -> Pure Native Zero-VM Zero-GC Machine Code (x86_64 / ARM64 / RISC-V64 / Bit)!\n";
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printUsage();
        return 0;
    }

    std::vector<ZvanSrcLineInfo> srcLineMap;
    try {
        std::string srcPath;
        std::string outPath;
        std::string cliTarget;
        std::string cliArch = "x86_64";
        bool runAfter = false;
        bool showMachineCode = false;

        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                printUsage();
                return 0;
            } else if ((arg == "-o" || arg == "o") && i + 1 < argc) {
                outPath = argv[++i];
            } else if ((arg == "-t" || arg == "--target") && i + 1 < argc) {
                cliTarget = argv[++i];
            } else if ((arg == "--arch" || arg == "-a") && i + 1 < argc) {
                cliArch = zvan::toLower(argv[++i]);
            } else if (arg == "--run" || arg == "-r") {
                runAfter = true;
            } else if (arg == "--show-machine-code" || arg == "--disasm") {
                showMachineCode = true;
            } else if (arg == "-S" || arg == "--emit-asm") {
                cliTarget = "asm";
            } else if (arg == "-B" || arg == "--emit-bit") {
                cliTarget = "bit";
            } else if (srcPath.empty()) {
                srcPath = arg;
            }
        }

        if (srcPath.empty()) {
            std::cerr << "Error: No .zvan source file specified.\n";
            return 1;
        }

        std::string srcText;
        std::set<std::string> visitedMods, activeMods;
        resolveZvanFileRec(std::filesystem::path(srcPath), visitedMods, activeMods, srcText, srcLineMap);

        zvan::Lexer lexer(srcText);
        auto tokens = lexer.tokenize();

        zvan::Compiler compiler(std::move(tokens));
        zvan::BytecodeModule mod = compiler.compile();
        if (mod.lowWorkNoVmNoGc) zvan::optimizeBytecodePeephole(mod);

        std::string exeBase = (argc > 0 && argv[0]) ? baseNameOnly(argv[0]) : "zvanc";
        if (exeBase == "zavn" && !mod.hasVmGenerateImport && !mod.lowWorkNoVmNoGc && cliTarget.empty()) {
            mod.hasVmGenerateImport = true;
            mod.targetFormat = "exe";
        }
        if (!cliTarget.empty()) mod.targetFormat = cliTarget;
        std::string fmtLower = zvan::toLower(mod.targetFormat);

        bool isPortableArch = (cliArch == "aarch64" || cliArch == "arm64" || cliArch == "riscv64" || cliArch == "rv64");

        if (outPath.empty()) {
            if (isPortableArch) {
                std::string tag = (cliArch == "arm64" || cliArch == "aarch64") ? "aarch64" : "riscv64";
                outPath = stripExtension(srcPath) + "_" + tag + ".elf";
            } else if (!mod.hasVmGenerateImport && !mod.lowWorkNoVmNoGc && cliTarget.empty()) {
                outPath = stripExtension(srcPath) + ".zbc";
            } else if (fmtLower == "elf" || fmtLower == "multiboot" || fmtLower == "multiboot2") {
                outPath = stripExtension(srcPath) + ".elf";
            } else if (fmtLower == "uefi" || fmtLower == "efi") {
                outPath = stripExtension(srcPath) + ".efi";
            } else if (fmtLower == "wasm") {
                outPath = stripExtension(srcPath) + ".wasm";
            } else if (fmtLower == "asm" || fmtLower == "s" || fmtLower == "bit") {
                outPath = stripExtension(srcPath) + ".bit";
            } else if (fmtLower == "nasm") {
                outPath = stripExtension(srcPath) + ".asm";
            } else if (fmtLower == "boot" || fmtLower == "bootloader" || fmtLower == "mbr" || fmtLower == "os" || fmtLower == "kernel" || fmtLower == "os64" || fmtLower == "kernel64") {
                outPath = stripExtension(srcPath) + ".img";
            } else {
                outPath = stripExtension(srcPath) + "." + fmtLower;
            }
        }

        std::vector<uint8_t> outputBytes;
        std::string modeDesc;

        // --- HARDWARE-INDEPENDENT PORTABLE NATIVE BACKEND (`--arch aarch64 | riscv64`) ---
        if (isPortableArch) {
            outputBytes = zvan::buildPortableElf(mod, cliArch);
            std::string archLabel = (cliArch == "arm64" || cliArch == "aarch64")
                ? "ARM64 (AArch64) Bare-Metal ELF64 (QEMU virt PL011 UART @ 0x09000000)"
                : "RISC-V 64-Bit Bare-Metal ELF64 (QEMU virt NS16550 UART @ 0x10000000)";
            modeDesc = "[Portable !VM.!GC] " + archLabel + " — Zero VM, Zero GC, Zero OS!";
        }
        // --- PURE ROMAN URDU BIT ASSEMBLY OUTPUT (`zavn -S` / `-t asm` / `-t bit`) ---
        else if (fmtLower == "bit" || fmtLower == "asm" || fmtLower == "s" || fmtLower == "nasm") {
            bool wantNasm = (fmtLower == "nasm") ||
                (outPath.size() >= 4 && zvan::toLower(outPath.substr(outPath.size() - 4)) == ".asm");
            if (wantNasm) {
                std::string asmText = zvan::generateIntelAsmX64(mod);
                outputBytes.assign(asmText.begin(), asmText.end());
                modeDesc = "Intel-Syntax x86-64 Assembly (.asm) — NASM Compatible!";
            } else {
                std::string bitText = zvan::generateBitRomanUrdu(mod);
                outputBytes.assign(bitText.begin(), bitText.end());
                modeDesc = "Pure Roman Urdu Bit Assembly (.bit) — Assemble directly with bit_self.exe (Zero NASM/GCC)!";
            }
        }
        // --- PURE NATIVE ZERO-VM ZERO-GC MODE (`import zavn.lowworkofHW.!VM.!GC;`) ---
        else if (mod.lowWorkNoVmNoGc) {
            if (fmtLower == "exe" || fmtLower == "pe") {
                zvan::NativeAotX64 aot(mod, zvan::NativeAotX64::OsAbi::WIN64_PE);
                outputBytes = aot.buildPe64Exe();
                modeDesc = "[!VM.!GC] Pure Native x86-64 Windows PE64 (.exe) — Zero VM, Zero GC, Zero CRT!";
            } else if (fmtLower == "elf") {
                zvan::NativeAotX64 aot(mod, zvan::NativeAotX64::OsAbi::LINUX_ELF64);
                outputBytes = aot.buildElf64();
                modeDesc = "[!VM.!GC] Pure Native x86-64 Linux ELF64 (.elf) — Zero VM, Zero GC, Pure Syscalls!";
            } else if (fmtLower == "bin") {
                zvan::NativeAotX64 aot(mod, zvan::NativeAotX64::OsAbi::RAW_BIN);
                outputBytes = aot.buildRawBin();
                modeDesc = "[!VM.!GC] Pure Raw x86-64 CPU Machine Code (.bin) — Zero VM, Zero GC!";
            } else if (fmtLower == "boot" || fmtLower == "bootloader" || fmtLower == "mbr") {
                outputBytes = zvan::generateBootloaderMbr(mod, compiler.staticStdoutPreview, false);
                modeDesc = "[!VM.!GC] Pure 512-Byte x86-16 BIOS MBR Bootloader (0x7C00 + 0xAA55) — Zero VM!";
            } else if (fmtLower == "os" || fmtLower == "kernel") {
                zvan::NativeAotKernel32 k32(mod);
                outputBytes = k32.buildOsImage(false);
                modeDesc = "[!VM.!GC] Full 32-Bit Protected-Mode Ring-0 Native AOT OS Kernel (Functions/Loops/IDT/ISRs) — Zero VM, Zero GC!";
            } else if (fmtLower == "os64" || fmtLower == "kernel64") {
                zvan::NativeAotX64 k64(mod, zvan::NativeAotX64::OsAbi::OS64_KERNEL);
                outputBytes = k64.buildOs64Image(false);
                modeDesc = "[!VM.!GC] True 64-Bit Long-Mode Ring-0 Native AOT OS Kernel (PML4/PAE/EFER.LME/REX.W @ 0x8200) — Zero VM, Zero GC!";
            } else if (fmtLower == "uefi" || fmtLower == "efi") {
                zvan::NativeAotX64 uefiAot(mod, zvan::NativeAotX64::OsAbi::UEFI_PE64);
                outputBytes = uefiAot.buildUefiPe64(false);
                modeDesc = "[!VM.!GC] Full Compiled 64-Bit UEFI PE32+ EFI Application (Subsystem=10, Functions/Loops/Vars/ConOut) — Zero VM!";
            } else if (fmtLower == "multiboot" || fmtLower == "multiboot2") {
                outputBytes = zvan::generateMultiboot2Elf32(mod, compiler.staticStdoutPreview, false);
                modeDesc = "[!VM.!GC] Multiboot2 ELF32 OS Kernel (0xE85250D6 GRUB2/QEMU Ready) — Zero VM!";
            } else if (fmtLower == "wasm") {
                outputBytes = zvan::generateWasmBinary(mod);
                modeDesc = "[!VM.!GC] Pure WebAssembly 1.0 Binary (.wasm) — Zero VM, Browser/Wasmtime Ready!";
            } else {
                throw std::runtime_error("[!VM.!GC Mode] Unsupported bare-hardware target '" + mod.targetFormat + "' (use exe, elf, bin, boot, os, uefi, multiboot, or wasm)");
            }
        }
        // --- NORMAL HIGH-LEVEL / UNIVERSAL VM MODES ---
        else if (fmtLower == "os64" || fmtLower == "kernel64") {
            zvan::NativeAotX64 k64(mod, zvan::NativeAotX64::OsAbi::OS64_KERNEL);
            outputBytes = k64.buildOs64Image(true);
            modeDesc = "True 64-Bit Long-Mode Ring-0 Native AOT OS Kernel (PML4/PAE/EFER.LME/REX.W @ 0x8200) + Zvan VM Capsule";
        } else if (fmtLower == "wasm") {
            outputBytes = zvan::generateWasmBinary(mod);
            modeDesc = "WebAssembly 1.0 Binary (.wasm) — Browser/Node/Wasmtime Ready!";
        } else if (fmtLower == "uefi" || fmtLower == "efi") {
            std::vector<ZvanSrcLineInfo> srcLineMap;
    try {
                zvan::NativeAotX64 uefiAot(mod, zvan::NativeAotX64::OsAbi::UEFI_PE64);
                outputBytes = uefiAot.buildUefiPe64(true);
                modeDesc = "Full Compiled 64-Bit UEFI PE32+ EFI Application (Subsystem=10, Functions/Loops/Vars/ConOut) + Zvan VM Capsule";
            } catch (...) {
                outputBytes = zvan::generateUefiPe64(mod, compiler.staticStdoutPreview, true);
                modeDesc = "64-Bit UEFI PE32+ EFI Application (Subsystem=10) + Zvan VM Capsule";
            }
        } else if (fmtLower == "multiboot" || fmtLower == "multiboot2") {
            outputBytes = zvan::generateMultiboot2Elf32(mod, compiler.staticStdoutPreview, true);
            modeDesc = "Multiboot2 ELF32 OS Kernel (0xE85250D6) + Zvan VM Capsule";
        } else if (!mod.hasVmGenerateImport) {
            outputBytes = mod.serialize();
            modeDesc = "Standard High-Level Zvan VM Bytecode (.zbc)";
        } else if (fmtLower == "exe") {
            std::string exeDir = getExecutableDir(argv[0]);
            std::string stubPath = exeDir + "zvan_rt.bin";
            outputBytes = zvan::generateWindowsExe(mod, stubPath);
            modeDesc = "Standalone Windows PE64 Executable (.exe) + Zvan VM Capsule";
        } else if (fmtLower == "elf") {
            outputBytes = zvan::generateElf64(mod, compiler.staticStdoutPreview, compiler.staticExitCode);
            modeDesc = "Linux x86-64 ELF64 Executable + .zvan VM Section";
        } else if (fmtLower == "bin") {
            outputBytes = zvan::generateFlatBin(mod, compiler.staticExitCode);
            modeDesc = "Raw x86-64 Machine Code Flat Binary (.bin) + Zvan VM Capsule";
        } else if (fmtLower == "apk") {
            outputBytes = zvan::generateAndroidApk(mod, baseNameOnly(srcPath));
            modeDesc = "Android Application Package (.apk: AndroidManifest.xml + classes.dex + Zvan VM)";
        } else if (fmtLower == "boot" || fmtLower == "bootloader" || fmtLower == "mbr") {
            outputBytes = zvan::generateBootloaderMbr(mod, compiler.staticStdoutPreview, true);
            modeDesc = "x86-16 Bare-Metal BIOS MBR Bootloader (0x7C00 + 0xAA55) + Zvan VM Capsule";
        } else if (fmtLower == "os" || fmtLower == "kernel") {
            std::vector<ZvanSrcLineInfo> srcLineMap;
    try {
                zvan::NativeAotKernel32 k32(mod);
                outputBytes = k32.buildOsImage(true);
                modeDesc = "Full 32-Bit Protected-Mode Ring-0 Native AOT OS Kernel (Functions/Loops/IDT/ISRs) + Zvan VM Capsule";
            } catch (...) {
                outputBytes = zvan::generateOsKernel32(mod, compiler.staticStdoutPreview, true);
                modeDesc = "32-bit Protected-Mode x86 OS Kernel Image (Stage-1 MBR + Stage-2 Ring-0 Kernel + Zvan VM)";
            }
        } else {
            outputBytes = zvan::generateCustomTarget(mod);
            modeDesc = "Universal Custom File Format (." + mod.targetFormat + ") + Zvan VM Capsule";
        }

        zvan::writeAllBytes(outPath, outputBytes);
        std::cout << "[zvanc] Compiled '" << srcPath << "' -> '" << outPath << "' ("
                  << outputBytes.size() << " bytes)\n"
                  << "        Mode: " << modeDesc << "\n";

        if (showMachineCode) {
            std::cout << "=== [--show-machine-code] Generated Machine Code Preview (" << outPath << ") ===\n";
            size_t startOff = 0;
            if (fmtLower == "exe" || fmtLower == "uefi" || fmtLower == "efi") startOff = (outputBytes.size() > 0x200) ? 0x200 : 0;
            else if (fmtLower == "os" || fmtLower == "kernel") startOff = (outputBytes.size() > 512) ? 512 : 0;
            else if (fmtLower == "multiboot" || fmtLower == "multiboot2") startOff = (outputBytes.size() > 0x80) ? 0x80 : 0;
            size_t showLen = std::min<size_t>(128, outputBytes.size() - startOff);
            for (size_t i = 0; i < showLen; i += 16) {
                std::cout << "  0x" << std::hex << std::setw(4) << std::setfill('0') << (startOff + i) << ": ";
                for (size_t j = 0; j < 16 && (i + j) < showLen; ++j) {
                    std::cout << std::setw(2) << static_cast<int>(outputBytes[startOff + i + j]) << " ";
                }
                std::cout << "\n";
            }
            std::cout << std::dec;
        }

        if (runAfter) {
            if (mod.lowWorkNoVmNoGc) {
                std::cout << "[!VM.!GC] Run '" << outPath << "' directly on native hardware/OS!\n";
            } else {
                std::cout << "--- Running on Zvan VM ---\n";
                zvan::ZvanVM vm;
                vm.hostExeDir = getExecutableDir(argv[0]);
                vm.run(mod);
            }
        }
        return 0;
    } catch (const std::exception& ex) {
        std::string msg = ex.what();
        std::cerr << "[zvanc Compile Error] " << msg << "\n";
        size_t pos = msg.find("Line ");
        if (pos != std::string::npos && !srcLineMap.empty()) {
            try {
                int mergedLn = std::stoi(msg.substr(pos + 5));
                if (mergedLn >= 1 && static_cast<size_t>(mergedLn) <= srcLineMap.size()) {
                    const auto& info = srcLineMap[static_cast<size_t>(mergedLn - 1)];
                    std::cerr << "  --> " << info.file << ":" << info.origLine << "\n"
                              << "    | " << info.text << "\n"
                              << "    | ^^^^^^\n";
                }
            } catch (...) {}
        }
        return 1;
    }
}
