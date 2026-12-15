#ifndef ZVAN_FORMATS_HPP
#define ZVAN_FORMATS_HPP

#include "zvan_common.hpp"

namespace zvan {

struct BinaryInspection {
    std::string format = "unknown";   // "ZBC", "EXE", "ELF", "APK", "DEX", "BIN", or custom format name
    std::string arch = "zvan-vm";
    uint64_t entryPoint = 0;
    uint64_t fileSize = 0;
    bool valid = false;
    bool hasZvanPayload = false;
    std::vector<std::string> sections;
    std::map<std::string, std::string> metadata;
    BytecodeModule embeddedModule;

    // Raw machine code slice (for native ELF / PE / BIN execution fallback in Mini-CPU)
    std::vector<uint8_t> machineCode;
    uint64_t codeBaseVAddr = 0;
    std::vector<uint8_t> rodataBytes;
    uint64_t rodataBaseVAddr = 0;
};

// Little-endian helpers
inline uint16_t rd16(const std::vector<uint8_t>& b, size_t off) {
    if (off + 2 > b.size()) return 0;
    return static_cast<uint16_t>(b[off]) | (static_cast<uint16_t>(b[off + 1]) << 8);
}
inline uint32_t rd32(const std::vector<uint8_t>& b, size_t off) {
    if (off + 4 > b.size()) return 0;
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}
inline uint64_t rd64(const std::vector<uint8_t>& b, size_t off) {
    if (off + 8 > b.size()) return 0;
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(b[off + i]) << (i * 8));
    return v;
}

// Built-in lightweight x86-64 Mini-CPU interpreter so Zvan VM can also directly run raw .bin / simple ELF64 / PE64 machine code!
struct MiniX64Result {
    bool executed = false;
    int64_t rax = 0;
    std::string stdoutText;
};

inline MiniX64Result runMiniX64(const std::vector<uint8_t>& memImage, uint64_t startOffset = 0, uint64_t baseVAddr = 0) {
    MiniX64Result res;
    if (memImage.empty() || startOffset >= memImage.size()) return res;

    // 64KB RAM workspace: copy image at 0, stack at top
    const size_t RAM_SIZE = std::max<size_t>(65536, memImage.size() + 16384);
    std::vector<uint8_t> ram(RAM_SIZE, 0);
    std::memcpy(ram.data(), memImage.data(), memImage.size());

    int64_t regs[16] = {0}; // RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15
    regs[4] = static_cast<int64_t>(RAM_SIZE - 128); // RSP
    // Push sentinel return address 0xFFFFFFFFFFFF0000
    regs[4] -= 8;
    uint64_t sentinel = 0x0000DEAD0000DEADULL;
    std::memcpy(ram.data() + regs[4], &sentinel, 8);

    size_t ip = static_cast<size_t>(startOffset);
    int64_t lastCmp = 0;
    size_t steps = 0;
    const size_t MAX_STEPS = 200000;

    while (ip < memImage.size() && steps++ < MAX_STEPS) {
        uint8_t rex = 0;
        if ((ram[ip] & 0xF0) == 0x40) {
            rex = ram[ip++];
            if (ip >= memImage.size()) break;
        }
        bool rexW = (rex & 0x08) != 0;
        bool rexR = (rex & 0x04) != 0;
        bool rexB = (rex & 0x01) != 0;
        (void)rexW;

        uint8_t op = ram[ip++];
        res.executed = true;

        if (op == 0x90) { // NOP
            continue;
        } else if (op == 0xC3) { // RET
            uint64_t retAddr = 0;
            if (regs[4] >= 0 && static_cast<size_t>(regs[4] + 8) <= RAM_SIZE) {
                std::memcpy(&retAddr, ram.data() + regs[4], 8);
                regs[4] += 8;
            }
            if (retAddr == sentinel) break;
            ip = static_cast<size_t>(retAddr);
        } else if (op >= 0xB8 && op <= 0xBF) { // MOV reg, imm64 / imm32
            int reg = (op - 0xB8) + (rexB ? 8 : 0);
            if (rex & 0x08) {
                uint64_t imm = 0;
                if (ip + 8 <= ram.size()) std::memcpy(&imm, ram.data() + ip, 8);
                ip += 8;
                regs[reg] = static_cast<int64_t>(imm);
            } else {
                uint32_t imm = 0;
                if (ip + 4 <= ram.size()) std::memcpy(&imm, ram.data() + ip, 4);
                ip += 4;
                regs[reg] = static_cast<int64_t>(imm);
            }
        } else if (op == 0xC7 && ip + 5 <= ram.size() && (ram[ip] & 0xF8) == 0xC0) { // MOV r/m64, imm32
            int reg = (ram[ip++] & 0x07) + (rexB ? 8 : 0);
            int32_t imm = 0;
            std::memcpy(&imm, ram.data() + ip, 4);
            ip += 4;
            regs[reg] = imm;
        } else if (op >= 0x50 && op <= 0x57) { // PUSH reg
            int reg = (op - 0x50) + (rexB ? 8 : 0);
            regs[4] -= 8;
            if (regs[4] >= 0 && static_cast<size_t>(regs[4] + 8) <= RAM_SIZE)
                std::memcpy(ram.data() + regs[4], &regs[reg], 8);
        } else if (op >= 0x58 && op <= 0x5F) { // POP reg
            int reg = (op - 0x58) + (rexB ? 8 : 0);
            if (regs[4] >= 0 && static_cast<size_t>(regs[4] + 8) <= RAM_SIZE) {
                std::memcpy(&regs[reg], ram.data() + regs[4], 8);
                regs[4] += 8;
            }
        } else if (op == 0x89 && ip < ram.size()) { // MOV r/m, r
            uint8_t modrm = ram[ip++];
            int src = ((modrm >> 3) & 7) + (rexR ? 8 : 0);
            int dst = (modrm & 7) + (rexB ? 8 : 0);
            if ((modrm & 0xC0) == 0xC0) regs[dst] = regs[src];
        } else if (op == 0x01 && ip < ram.size()) { // ADD r/m, r
            uint8_t modrm = ram[ip++];
            int src = ((modrm >> 3) & 7) + (rexR ? 8 : 0);
            int dst = (modrm & 7) + (rexB ? 8 : 0);
            if ((modrm & 0xC0) == 0xC0) regs[dst] += regs[src];
        } else if (op == 0x29 && ip < ram.size()) { // SUB r/m, r
            uint8_t modrm = ram[ip++];
            int src = ((modrm >> 3) & 7) + (rexR ? 8 : 0);
            int dst = (modrm & 7) + (rexB ? 8 : 0);
            if ((modrm & 0xC0) == 0xC0) regs[dst] -= regs[src];
        } else if (op == 0x31 && ip < ram.size()) { // XOR r/m, r
            uint8_t modrm = ram[ip++];
            int src = ((modrm >> 3) & 7) + (rexR ? 8 : 0);
            int dst = (modrm & 7) + (rexB ? 8 : 0);
            if ((modrm & 0xC0) == 0xC0) regs[dst] ^= regs[src];
        } else if (op == 0x39 && ip < ram.size()) { // CMP r/m, r
            uint8_t modrm = ram[ip++];
            int src = ((modrm >> 3) & 7) + (rexR ? 8 : 0);
            int dst = (modrm & 7) + (rexB ? 8 : 0);
            if ((modrm & 0xC0) == 0xC0) lastCmp = regs[dst] - regs[src];
        } else if (op == 0x83 && ip + 2 <= ram.size()) { // GRP1 r/m, imm8
            uint8_t modrm = ram[ip++];
            int subop = (modrm >> 3) & 7;
            int dst = (modrm & 7) + (rexB ? 8 : 0);
            int8_t imm = static_cast<int8_t>(ram[ip++]);
            if ((modrm & 0xC0) == 0xC0) {
                if (subop == 0) regs[dst] += imm;
                else if (subop == 5) regs[dst] -= imm;
                else if (subop == 7) lastCmp = regs[dst] - imm;
            }
        } else if (op == 0x0F && ip < ram.size()) {
            uint8_t op2 = ram[ip++];
            if (op2 == 0x05) { // SYSCALL (Linux x86-64 ABI!)
                int64_t sysno = regs[0]; // RAX
                if (sysno == 1) { // sys_write(rdi=fd, rsi=buf, rdx=count)
                    uint64_t addr = static_cast<uint64_t>(regs[6]); // RSI
                    uint64_t len = static_cast<uint64_t>(regs[2]);  // RDX
                    if (addr >= baseVAddr) {
                        uint64_t relOff = addr - baseVAddr;
                        if (relOff <= ram.size() && len <= ram.size() - relOff) {
                            res.stdoutText.append(reinterpret_cast<const char*>(ram.data() + relOff), static_cast<size_t>(len));
                        }
                    }
                    regs[0] = static_cast<int64_t>(len);
                } else if (sysno == 60) { // sys_exit(rdi=code)
                    regs[0] = regs[7]; // exit code in RDI
                    break;
                }
            } else if (op2 == 0xAF && ip < ram.size()) { // IMUL r, r/m
                uint8_t modrm = ram[ip++];
                int dst = ((modrm >> 3) & 7) + (rexR ? 8 : 0);
                int src = (modrm & 7) + (rexB ? 8 : 0);
                if ((modrm & 0xC0) == 0xC0) regs[dst] *= regs[src];
            }
        } else if (op == 0xE8 && ip + 4 <= ram.size()) { // CALL rel32
            int32_t rel = 0;
            std::memcpy(&rel, ram.data() + ip, 4);
            ip += 4;
            uint64_t retAddr = ip;
            regs[4] -= 8;
            if (regs[4] >= 0 && static_cast<size_t>(regs[4] + 8) <= RAM_SIZE)
                std::memcpy(ram.data() + regs[4], &retAddr, 8);
            ip = static_cast<size_t>(static_cast<int64_t>(ip) + rel);
        } else if (op == 0xE9 && ip + 4 <= ram.size()) { // JMP rel32
            int32_t rel = 0;
            std::memcpy(&rel, ram.data() + ip, 4);
            ip += 4;
            ip = static_cast<size_t>(static_cast<int64_t>(ip) + rel);
        } else if (op == 0xEB && ip < ram.size()) { // JMP rel8
            int8_t rel = static_cast<int8_t>(ram[ip++]);
            ip = static_cast<size_t>(static_cast<int64_t>(ip) + rel);
        } else if (op >= 0x74 && op <= 0x7F && ip < ram.size()) { // Jcc rel8
            int8_t rel = static_cast<int8_t>(ram[ip++]);
            bool take = false;
            if (op == 0x74) take = (lastCmp == 0);      // JE
            else if (op == 0x75) take = (lastCmp != 0); // JNE
            else if (op == 0x7C) take = (lastCmp < 0);  // JL
            else if (op == 0x7D) take = (lastCmp >= 0); // JGE
            else if (op == 0x7E) take = (lastCmp <= 0); // JLE
            else if (op == 0x7F) take = (lastCmp > 0);  // JG
            if (take) ip = static_cast<size_t>(static_cast<int64_t>(ip) + rel);
        } else {
            // Unrecognized opcode: halt cleanly
            break;
        }
    }

    res.rax = regs[0];
    return res;
}

// Parse ZIP/APK archive entries (supports uncompressed STORED entries used by Zvan APK builder & standard uncompressed APK assets)
struct ZipEntryView {
    std::string name;
    uint16_t method = 0;
    uint32_t compSize = 0;
    uint32_t uncompSize = 0;
    size_t dataOffset = 0;
};

inline std::vector<ZipEntryView> parseZipEntries(const std::vector<uint8_t>& bytes) {
    std::vector<ZipEntryView> entries;
    size_t pos = 0;
    while (pos + 30 <= bytes.size()) {
        if (bytes[pos] == 'P' && bytes[pos + 1] == 'K' && bytes[pos + 2] == 0x03 && bytes[pos + 3] == 0x04) {
            uint16_t method = rd16(bytes, pos + 8);
            uint32_t compSz = rd32(bytes, pos + 18);
            uint32_t uncompSz = rd32(bytes, pos + 22);
            uint16_t nameLen = rd16(bytes, pos + 26);
            uint16_t extraLen = rd16(bytes, pos + 28);
            if (pos + 30 + nameLen + extraLen > bytes.size()) break;
            std::string name(reinterpret_cast<const char*>(bytes.data() + pos + 30), nameLen);
            size_t dataOff = pos + 30 + nameLen + extraLen;
            if (dataOff + compSz > bytes.size()) break;
            entries.push_back({name, method, compSz, uncompSz, dataOff});
            pos = dataOff + compSz;
        } else {
            break;
        }
    }
    return entries;
}

// Universal Binary Inspector & Loader for Zvan VM
inline BinaryInspection inspectBinaryBytes(const std::vector<uint8_t>& bytes) {
    BinaryInspection info;
    info.fileSize = bytes.size();

    // Check for Universal Capsule trailer on any format
    if (extractUniversalCapsule(bytes, info.embeddedModule)) {
        info.hasZvanPayload = true;
    }

    // 1. Pure Zvan Bytecode (.zbc)
    if (BytecodeModule::isZbcHeader(bytes.data(), bytes.size())) {
        info.format = "ZBC";
        info.arch = "zvan-vm";
        info.valid = true;
        info.embeddedModule = BytecodeModule::deserialize(bytes.data(), bytes.size());
        info.hasZvanPayload = true;
        info.metadata["target"] = info.embeddedModule.targetFormat;
        info.metadata["vm_import"] = info.embeddedModule.hasVmGenerateImport ? "true" : "false";
        return info;
    }

    // 2. WebAssembly 1.0 Binary (\0asm\x01\x00\x00\x00)
    if (bytes.size() >= 8 && bytes[0] == 0x00 && bytes[1] == 'a' && bytes[2] == 's' && bytes[3] == 'm') {
        info.format = "WASM";
        info.arch = "wasm32/wasm64";
        info.valid = true;
        uint32_t ver = rd32(bytes, 4);
        info.metadata["wasm_version"] = std::to_string(ver);
        info.sections.push_back("WASM Binary v" + std::to_string(ver));
        return info;
    }

    // 2. Linux / Unix ELF (0x7F 'E' 'L' 'F')
    if (bytes.size() >= 52 && bytes[0] == 0x7F && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F') {
        info.format = "ELF";
        info.valid = true;
        bool is64 = (bytes[4] == 2);
        uint16_t machine = rd16(bytes, 18);
        if (machine == 0x3E) info.arch = "x86_64";
        else if (machine == 0x03) info.arch = "x86";
        else if (machine == 0xB7) info.arch = "aarch64";
        else if (machine == 0xF3) info.arch = "riscv64";
        else if (machine == 0x28) info.arch = "arm";
        else if (machine == 0xF3) info.arch = "riscv";
        else info.arch = "elf-machine-" + std::to_string(machine);

        info.metadata["class"] = is64 ? "ELF64" : "ELF32";
        info.metadata["endian"] = (bytes[5] == 1) ? "little" : "big";

        if (is64 && bytes.size() >= 64) {
            info.entryPoint = rd64(bytes, 24);
            uint64_t phoff = rd64(bytes, 32);
            uint64_t shoff = rd64(bytes, 40);
            uint16_t phentsize = rd16(bytes, 54);
            uint16_t phnum = rd16(bytes, 56);
            uint16_t shentsize = rd16(bytes, 58);
            uint16_t shnum = rd16(bytes, 60);
            uint16_t shstrndx = rd16(bytes, 62);
            info.metadata["program_headers"] = std::to_string(phnum);

            // Capture loadable segment for Mini-CPU execution
            for (uint16_t i = 0; i < phnum; ++i) {
                size_t p = static_cast<size_t>(phoff + i * phentsize);
                if (p + 56 <= bytes.size() && rd32(bytes, p) == 1) { // PT_LOAD
                    uint64_t offset = rd64(bytes, p + 8);
                    uint64_t vaddr  = rd64(bytes, p + 16);
                    uint64_t filesz = rd64(bytes, p + 32);
                    if (offset == 0 && filesz <= bytes.size()) {
                        info.codeBaseVAddr = vaddr;
                        info.machineCode.assign(bytes.begin(), bytes.begin() + static_cast<size_t>(filesz));
                    }
                }
            }

            // Read section names & check for .zvan section
            std::string shstrtab;
            if (shoff > 0 && shstrndx < shnum) {
                uint64_t sp64 = shoff + static_cast<uint64_t>(shstrndx) * shentsize;
                if (sp64 <= bytes.size() && bytes.size() - static_cast<size_t>(sp64) >= 64) {
                    size_t sp = static_cast<size_t>(sp64);
                    uint64_t soff = rd64(bytes, sp + 24);
                    uint64_t ssz  = rd64(bytes, sp + 32);
                    if (soff <= bytes.size() && ssz <= bytes.size() - static_cast<size_t>(soff)) {
                        shstrtab.assign(reinterpret_cast<const char*>(bytes.data() + soff), static_cast<size_t>(ssz));
                    }
                }
            }
            for (uint16_t i = 0; i < shnum; ++i) {
                uint64_t sp64 = shoff + static_cast<uint64_t>(i) * shentsize;
                if (sp64 > bytes.size() || bytes.size() - static_cast<size_t>(sp64) < 64) break;
                size_t sp = static_cast<size_t>(sp64);
                uint32_t nameOff = rd32(bytes, sp);
                uint64_t soff = rd64(bytes, sp + 24);
                uint64_t ssz  = rd64(bytes, sp + 32);
                std::string sname = (nameOff < shstrtab.size()) ? std::string(shstrtab.c_str() + nameOff) : ("sec_" + std::to_string(i));
                if (!sname.empty()) info.sections.push_back(sname);
                if (sname == ".zvan" && soff <= bytes.size() && ssz <= bytes.size() - static_cast<size_t>(soff) && ssz >= 8) {
                    if (BytecodeModule::isZbcHeader(bytes.data() + soff, static_cast<size_t>(ssz))) {
                        info.embeddedModule = BytecodeModule::deserialize(bytes.data() + soff, static_cast<size_t>(ssz));
                        info.hasZvanPayload = true;
                    }
                }
            }
        }
        return info;
    }

    // 3. Windows PE / EXE ('M' 'Z')
    if (bytes.size() >= 64 && bytes[0] == 'M' && bytes[1] == 'Z') {
        info.format = "EXE";
        info.valid = true;
        uint32_t peOff = rd32(bytes, 0x3C);
        if (peOff <= bytes.size() && bytes.size() - peOff >= 24 &&
            bytes[peOff] == 'P' && bytes[peOff + 1] == 'E' && bytes[peOff + 2] == 0 && bytes[peOff + 3] == 0) {
            uint16_t machine = rd16(bytes, peOff + 4);
            uint16_t numSecs = rd16(bytes, peOff + 6);
            uint16_t optSize = rd16(bytes, peOff + 20);
            if (machine == 0x8664) info.arch = "x86_64";
            else if (machine == 0x014C) info.arch = "x86";
            else if (machine == 0xAA64) info.arch = "arm64";
            else info.arch = "pe-machine-" + std::to_string(machine);

            size_t optOff = peOff + 24;
            if (optOff + 20 <= bytes.size()) {
                uint16_t magic = rd16(bytes, optOff);
                info.metadata["pe_type"] = (magic == 0x20B) ? "PE32+ (64-bit)" : "PE32 (32-bit)";
                info.entryPoint = rd32(bytes, optOff + 16);
            }

            size_t secTable = optOff + optSize;
            for (uint16_t i = 0; i < numSecs; ++i) {
                size_t s = secTable + i * 40;
                if (s + 40 > bytes.size()) break;
                char nameBuf[9] = {0};
                std::memcpy(nameBuf, bytes.data() + s, 8);
                std::string sname(nameBuf);
                info.sections.push_back(sname);
                uint32_t rawSz  = rd32(bytes, s + 16);
                uint32_t rawPtr = rd32(bytes, s + 20);
                if (sname == ".text" && rawPtr <= bytes.size() && rawSz <= bytes.size() - rawPtr) {
                    info.machineCode.assign(bytes.begin() + rawPtr, bytes.begin() + rawPtr + rawSz);
                }
                if (sname == ".zvan" && rawPtr <= bytes.size() && rawSz <= bytes.size() - rawPtr && rawSz >= 8) {
                    if (BytecodeModule::isZbcHeader(bytes.data() + rawPtr, rawSz)) {
                        info.embeddedModule = BytecodeModule::deserialize(bytes.data() + rawPtr, rawSz);
                        info.hasZvanPayload = true;
                    }
                }
            }
        } else {
            info.arch = "dos-mz";
        }
        return info;
    }

    // 4. Android APK / ZIP Container ('P' 'K' 0x03 0x04)
    if (bytes.size() >= 30 && bytes[0] == 'P' && bytes[1] == 'K' && bytes[2] == 0x03 && bytes[3] == 0x04) {
        auto entries = parseZipEntries(bytes);
        bool hasManifest = false;
        bool hasDex = false;
        for (const auto& e : entries) {
            info.sections.push_back(e.name);
            if (e.name == "AndroidManifest.xml") hasManifest = true;
            if (e.name == "classes.dex") {
                hasDex = true;
                if (e.method == 0 && e.compSize >= 40) {
                    std::string dexMagic(reinterpret_cast<const char*>(bytes.data() + e.dataOffset), 7);
                    if (dexMagic.rfind("dex\n", 0) == 0) {
                        info.metadata["dex_version"] = dexMagic.substr(4, 3);
                        info.metadata["dex_size"] = std::to_string(rd32(bytes, e.dataOffset + 32));
                    }
                }
            }
            if (e.name == "assets/program.zbc" && e.method == 0 && e.compSize >= 8) {
                if (BytecodeModule::isZbcHeader(bytes.data() + e.dataOffset, e.compSize)) {
                    info.embeddedModule = BytecodeModule::deserialize(bytes.data() + e.dataOffset, e.compSize);
                    info.hasZvanPayload = true;
                }
            }
        }
        info.format = (hasManifest || hasDex) ? "APK" : "ZIP";
        info.arch = hasDex ? "dalvik-dex" : "archive";
        info.valid = true;
        info.metadata["entries"] = std::to_string(entries.size());
        info.metadata["has_manifest"] = hasManifest ? "true" : "false";
        info.metadata["has_classes_dex"] = hasDex ? "true" : "false";
        return info;
    }

    // 5. Standalone Android DEX ('d' 'e' 'x' '\n')
    if (bytes.size() >= 40 && bytes[0] == 'd' && bytes[1] == 'e' && bytes[2] == 'x' && bytes[3] == '\n') {
        info.format = "DEX";
        info.arch = "dalvik-dex";
        info.valid = true;
        info.metadata["dex_size"] = std::to_string(rd32(bytes, 32));
        return info;
    }

    // 6a. Bare-Metal 64-Bit Long-Mode OS Kernel Image (MBR 0xAA55 + "ZVANOS64" @ 0x202)
    if (bytes.size() >= 1024 && bytes[510] == 0x55 && bytes[511] == 0xAA &&
        std::memcmp(bytes.data() + 514, "ZVANOS64", 8) == 0) {
        info.format = "OS_KERNEL_64";
        info.arch = "x86_64-long-mode";
        info.entryPoint = 0x8200;
        info.valid = true;
        info.metadata["bios_load_addr"] = "0x7C00";
        info.metadata["boot_signature"] = "0xAA55";
        info.metadata["kernel_entry"] = "0x8200 (64-bit Ring-0 Long Mode)";
        info.sections.push_back("stage1_mbr (512B @ 0x7C00)");
        info.sections.push_back("stage2_longmode_boot (512B @ 0x8000: GDT64/PML4/PAE/EFER.LME)");
        info.sections.push_back("stage2_kernel64 (@ 0x8200: 64-bit REX.W Native AOT)");
        if (info.hasZvanPayload) info.sections.push_back("zvan_vm_capsule");
        return info;
    }

    // 6. x86-16 BIOS MBR Bootloader OR Multi-Sector 32-bit Protected-Mode OS Kernel Image (0x55 0xAA at 510..511)
    if (bytes.size() >= 512 && bytes[510] == 0x55 && bytes[511] == 0xAA) {
        bool isOsKernel = false;
        if (info.hasZvanPayload) {
            std::string tf = toLower(info.embeddedModule.targetFormat);
            if (tf == "os" || tf == "kernel") isOsKernel = true;
        }
        if (!isOsKernel && bytes.size() >= 528) {
            // Check for ZVANOS32 signature inside Stage-2 kernel header area
            for (size_t k = 512; k + 8 <= std::min<size_t>(bytes.size(), 1024); ++k) {
                if (std::memcmp(bytes.data() + k, ZVOS_MAGIC, 8) == 0) { isOsKernel = true; break; }
            }
        }
        info.format = isOsKernel ? "OS_KERNEL" : "BOOT";
        info.arch = isOsKernel ? "x86_32-protected-mode" : "x86_16-realmode";
        info.entryPoint = isOsKernel ? 0x8000 : 0x7C00;
        info.valid = true;
        info.sections.push_back("stage1_mbr (512B @ 0x7C00)");
        if (isOsKernel) info.sections.push_back("stage2_kernel32 (@ 0x8000: GDT/IDT/PIC/PIT/VGA)");
        if (info.hasZvanPayload) info.sections.push_back("zvan_vm_capsule");
        info.metadata["boot_signature"] = "0xAA55";
        info.metadata["bios_load_addr"] = "0x7C00";
        if (isOsKernel) info.metadata["kernel_entry"] = "0x8000 (32-bit Ring-0)";
        info.machineCode.assign(bytes.begin(), bytes.begin() + 512);
        return info;
    }

    // 7. Flat Raw Binary (.bin) or Custom File
    info.format = "BIN";
    info.arch = "raw-x86_64/binary";
    info.valid = !bytes.empty();
    if (!bytes.empty()) {
        // Strip capsule trailer from raw machine code slice if present
        size_t codeLen = bytes.size();
        if (info.hasZvanPayload && bytes.size() >= 16 && std::memcmp(bytes.data() + bytes.size() - 8, ZVNC_MAGIC, 8) == 0) {
            size_t p = bytes.size() - 16;
            uint64_t zsz = BytecodeModule::readU64(bytes.data(), bytes.size(), p);
            if (zsz <= bytes.size() - 16) codeLen = bytes.size() - static_cast<size_t>(zsz) - 16;
        }
        info.machineCode.assign(bytes.begin(), bytes.begin() + codeLen);
    }
    return info;
}

} // namespace zvan

#endif // ZVAN_FORMATS_HPP
