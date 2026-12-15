#ifndef ZVAN_CODEGEN_TARGETS_HPP
#define ZVAN_CODEGEN_TARGETS_HPP

#include "zvan_common.hpp"
#include <set>

namespace zvan {

// Standard CRC-32 for valid ZIP / APK archive generation
inline uint32_t crc32Compute(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            if (crc & 1) crc = (crc >> 1) ^ 0xEDB88320U;
            else crc >>= 1;
        }
    }
    return ~crc;
}

// Standard Adler-32 for valid Android classes.dex header checksum
inline uint32_t adler32Compute(const uint8_t* data, size_t len) {
    const uint32_t MOD_ADLER = 65521;
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    return (b << 16) | a;
}

// 1. Generate real Linux x86-64 ELF64 executable with native x86-64 machine code + .zvan bytecode section
inline std::vector<uint8_t> generateElf64(const BytecodeModule& mod, const std::string& staticMsg, int64_t exitCode) {
    std::vector<uint8_t> zbc = mod.serialize();
    std::string msg = staticMsg.empty() ? ("[Zvan ELF64 Native Binary]\n") : staticMsg;

    const uint64_t BASE_VADDR = 0x400000;
    const uint64_t EHDR_SIZE  = 64;
    const uint64_t PHDR_SIZE  = 56;
    const uint64_t CODE_OFF   = EHDR_SIZE + PHDR_SIZE; // 120 (0x78)

    // Build x86-64 Linux machine code:
    // mov rax, 1          ; 48 C7 C0 01 00 00 00 (7)
    // mov rdi, 1          ; 48 C7 C7 01 00 00 00 (7)
    // movabs rsi, msgAddr ; 48 BE <8 bytes>      (10)
    // mov rdx, msgLen     ; 48 C7 C2 <4 bytes>   (7)
    // syscall             ; 0F 05                (2)
    // mov rax, 60         ; 48 C7 C0 3C 00 00 00 (7)
    // mov rdi, exitCode   ; 48 C7 C7 <4 bytes>   (7)
    // syscall             ; 0F 05                (2)
    // Total code size = 49 bytes
    const uint64_t CODE_SIZE  = 49;
    const uint64_t RODATA_OFF = CODE_OFF + CODE_SIZE;
    const uint64_t MSG_VADDR  = BASE_VADDR + RODATA_OFF;

    std::vector<uint8_t> text;
    auto emitBytes = [&](std::initializer_list<uint8_t> list) { text.insert(text.end(), list); };
    // sys_write(1, MSG_VADDR, msg.size())
    emitBytes({0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00});
    emitBytes({0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00});
    emitBytes({0x48, 0xBE});
    BytecodeModule::writeU64(text, MSG_VADDR);
    emitBytes({0x48, 0xC7, 0xC2});
    BytecodeModule::writeU32(text, static_cast<uint32_t>(msg.size()));
    emitBytes({0x0F, 0x05});
    // sys_exit(exitCode)
    emitBytes({0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00});
    emitBytes({0x48, 0xC7, 0xC7});
    BytecodeModule::writeU32(text, static_cast<uint32_t>(exitCode & 0xFFFFFFFF));
    emitBytes({0x0F, 0x05});

    uint64_t loadableSize = RODATA_OFF + msg.size();
    uint64_t zvanSecOff   = loadableSize;
    uint64_t zvanSecSize  = zbc.size();

    // Section header string table: "\0.text\0.rodata\0.zvan\0.shstrtab\0"
    const std::string shstrtab("\0.text\0.rodata\0.zvan\0.shstrtab\0", 31);
    uint64_t shstrOff = zvanSecOff + zvanSecSize;
    uint64_t shdrOff  = shstrOff + shstrtab.size();
    // Align section header offset to 8 bytes
    uint64_t padLen = (8 - (shdrOff % 8)) % 8;
    shdrOff += padLen;

    std::vector<uint8_t> elf;
    // Elf64_Ehdr (64 bytes)
    elf.insert(elf.end(), {0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0,0,0,0,0,0,0,0});
    BytecodeModule::writeU16(elf, 2);          // e_type = ET_EXEC
    BytecodeModule::writeU16(elf, 0x3E);       // e_machine = EM_X86_64
    BytecodeModule::writeU32(elf, 1);          // e_version
    BytecodeModule::writeU64(elf, BASE_VADDR + CODE_OFF); // e_entry
    BytecodeModule::writeU64(elf, EHDR_SIZE);  // e_phoff
    BytecodeModule::writeU64(elf, shdrOff);    // e_shoff
    BytecodeModule::writeU32(elf, 0);          // e_flags
    BytecodeModule::writeU16(elf, 64);         // e_ehsize
    BytecodeModule::writeU16(elf, 56);         // e_phentsize
    BytecodeModule::writeU16(elf, 1);          // e_phnum
    BytecodeModule::writeU16(elf, 64);         // e_shentsize
    BytecodeModule::writeU16(elf, 5);          // e_shnum (NULL, .text, .rodata, .zvan, .shstrtab)
    BytecodeModule::writeU16(elf, 4);          // e_shstrndx = 4

    // Elf64_Phdr (56 bytes) - PT_LOAD
    BytecodeModule::writeU32(elf, 1);          // p_type = PT_LOAD
    BytecodeModule::writeU32(elf, 5);          // p_flags = PF_R | PF_X
    BytecodeModule::writeU64(elf, 0);          // p_offset
    BytecodeModule::writeU64(elf, BASE_VADDR); // p_vaddr
    BytecodeModule::writeU64(elf, BASE_VADDR); // p_paddr
    BytecodeModule::writeU64(elf, loadableSize); // p_filesz
    BytecodeModule::writeU64(elf, loadableSize); // p_memsz
    BytecodeModule::writeU64(elf, 0x1000);     // p_align

    // .text + .rodata + .zvan + .shstrtab + padding
    elf.insert(elf.end(), text.begin(), text.end());
    elf.insert(elf.end(), msg.begin(), msg.end());
    elf.insert(elf.end(), zbc.begin(), zbc.end());
    elf.insert(elf.end(), shstrtab.begin(), shstrtab.end());
    for (uint64_t i = 0; i < padLen; ++i) elf.push_back(0);

    auto writeShdr = [&](uint32_t name, uint32_t type, uint64_t flags, uint64_t addr, uint64_t off, uint64_t size) {
        BytecodeModule::writeU32(elf, name);
        BytecodeModule::writeU32(elf, type);
        BytecodeModule::writeU64(elf, flags);
        BytecodeModule::writeU64(elf, addr);
        BytecodeModule::writeU64(elf, off);
        BytecodeModule::writeU64(elf, size);
        BytecodeModule::writeU32(elf, 0); // sh_link
        BytecodeModule::writeU32(elf, 0); // sh_info
        BytecodeModule::writeU64(elf, 1); // sh_addralign
        BytecodeModule::writeU64(elf, 0); // sh_entsize
    };

    // 0: NULL
    writeShdr(0, 0, 0, 0, 0, 0);
    // 1: .text (offset 1 in shstrtab)
    writeShdr(1, 1 /*SHT_PROGBITS*/, 6 /*SHF_ALLOC|SHF_EXECINSTR*/, BASE_VADDR + CODE_OFF, CODE_OFF, CODE_SIZE);
    // 2: .rodata (offset 7 in shstrtab)
    writeShdr(7, 1 /*SHT_PROGBITS*/, 2 /*SHF_ALLOC*/, MSG_VADDR, RODATA_OFF, msg.size());
    // 3: .zvan (offset 15 in shstrtab)
    writeShdr(15, 1 /*SHT_PROGBITS*/, 0, 0, zvanSecOff, zvanSecSize);
    // 4: .shstrtab (offset 21 in shstrtab)
    writeShdr(21, 3 /*SHT_STRTAB*/, 0, 0, shstrOff, shstrtab.size());

    return elf;
}

// 2. Generate raw flat x86-64 machine code (.bin) + Zvan Universal Capsule
inline std::vector<uint8_t> generateFlatBin(const BytecodeModule& mod, int64_t exitCode) {
    std::vector<uint8_t> bin;
    // movabs rax, exitCode ; 48 B8 <8-byte imm64>
    // ret                  ; C3
    bin.push_back(0x48);
    bin.push_back(0xB8);
    BytecodeModule::writeU64(bin, static_cast<uint64_t>(exitCode));
    bin.push_back(0xC3);

    appendUniversalCapsule(bin, mod);
    return bin;
}

// 3. Generate valid Android APK (ZIP archive with AndroidManifest.xml, classes.dex, META-INF/MANIFEST.MF, assets/program.zbc)
inline std::vector<uint8_t> generateAndroidApk(const BytecodeModule& mod, const std::string& appName) {
    // Build a valid minimal 112-byte Android Dalvik Executable (classes.dex) header
    std::vector<uint8_t> dex(112, 0);
    const char dexMagic[8] = {'d', 'e', 'x', '\n', '0', '3', '5', '\0'};
    std::memcpy(dex.data(), dexMagic, 8);
    // File size = 112 at offset 32, header size = 112 (0x70) at offset 36, endian_tag = 0x12345678 at offset 40
    uint32_t dexFileSize = 112;
    uint32_t dexHdrSize  = 0x70;
    uint32_t endianTag   = 0x12345678;
    std::memcpy(dex.data() + 32, &dexFileSize, 4);
    std::memcpy(dex.data() + 36, &dexHdrSize, 4);
    std::memcpy(dex.data() + 40, &endianTag, 4);
    // Compute real Adler-32 checksum over bytes [12..112) and store at offset 8
    uint32_t adler = adler32Compute(dex.data() + 12, dex.size() - 12);
    std::memcpy(dex.data() + 8, &adler, 4);

    std::string manifestXml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"\n"
        "    package=\"com.zvan." + appName + "\" android:versionCode=\"1\" android:versionName=\"1.0\">\n"
        "    <application android:label=\"" + appName + "\">\n"
        "        <activity android:name=\"com.zvan.runtime.ZvanActivity\" android:exported=\"true\" />\n"
        "    </application>\n"
        "</manifest>\n";

    std::string metaManifest =
        "Manifest-Version: 1.0\r\n"
        "Created-By: Zvan Compiler 1.0 (Universal VM)\r\n\r\n";

    std::vector<uint8_t> zbc = mod.serialize();

    struct ApkFile {
        std::string path;
        std::vector<uint8_t> data;
        uint32_t crc = 0;
        uint32_t localHeaderOffset = 0;
    };

    std::vector<ApkFile> files = {
        {"AndroidManifest.xml", std::vector<uint8_t>(manifestXml.begin(), manifestXml.end())},
        {"classes.dex", dex},
        {"assets/program.zbc", zbc},
        {"META-INF/MANIFEST.MF", std::vector<uint8_t>(metaManifest.begin(), metaManifest.end())}
    };

    std::vector<uint8_t> apk;
    for (auto& f : files) {
        f.crc = crc32Compute(f.data.data(), f.data.size());
        f.localHeaderOffset = static_cast<uint32_t>(apk.size());

        // Local File Header (PK\x03\x04)
        BytecodeModule::writeU32(apk, 0x04034B50U);
        BytecodeModule::writeU16(apk, 20); // version needed
        BytecodeModule::writeU16(apk, 0);  // flags
        BytecodeModule::writeU16(apk, 0);  // compression = 0 (STORED)
        BytecodeModule::writeU16(apk, 0);  // mod time
        BytecodeModule::writeU16(apk, 0);  // mod date
        BytecodeModule::writeU32(apk, f.crc);
        BytecodeModule::writeU32(apk, static_cast<uint32_t>(f.data.size()));
        BytecodeModule::writeU32(apk, static_cast<uint32_t>(f.data.size()));
        BytecodeModule::writeU16(apk, static_cast<uint16_t>(f.path.size()));
        BytecodeModule::writeU16(apk, 0);  // extra len
        apk.insert(apk.end(), f.path.begin(), f.path.end());
        apk.insert(apk.end(), f.data.begin(), f.data.end());
    }

    uint32_t cdStart = static_cast<uint32_t>(apk.size());
    for (const auto& f : files) {
        // Central Directory File Header (PK\x01\x02)
        BytecodeModule::writeU32(apk, 0x02014B50U);
        BytecodeModule::writeU16(apk, 20); // version made by
        BytecodeModule::writeU16(apk, 20); // version needed
        BytecodeModule::writeU16(apk, 0);  // flags
        BytecodeModule::writeU16(apk, 0);  // method = STORED
        BytecodeModule::writeU16(apk, 0);  // time
        BytecodeModule::writeU16(apk, 0);  // date
        BytecodeModule::writeU32(apk, f.crc);
        BytecodeModule::writeU32(apk, static_cast<uint32_t>(f.data.size()));
        BytecodeModule::writeU32(apk, static_cast<uint32_t>(f.data.size()));
        BytecodeModule::writeU16(apk, static_cast<uint16_t>(f.path.size()));
        BytecodeModule::writeU16(apk, 0);  // extra
        BytecodeModule::writeU16(apk, 0);  // comment
        BytecodeModule::writeU16(apk, 0);  // disk start
        BytecodeModule::writeU16(apk, 0);  // internal attr
        BytecodeModule::writeU32(apk, 0);  // external attr
        BytecodeModule::writeU32(apk, f.localHeaderOffset);
        apk.insert(apk.end(), f.path.begin(), f.path.end());
    }

    uint32_t cdSize = static_cast<uint32_t>(apk.size()) - cdStart;
    // End of Central Directory Record (PK\x05\x06)
    BytecodeModule::writeU32(apk, 0x06054B50U);
    BytecodeModule::writeU16(apk, 0); // disk num
    BytecodeModule::writeU16(apk, 0); // disk with CD
    BytecodeModule::writeU16(apk, static_cast<uint16_t>(files.size()));
    BytecodeModule::writeU16(apk, static_cast<uint16_t>(files.size()));
    BytecodeModule::writeU32(apk, cdSize);
    BytecodeModule::writeU32(apk, cdStart);
    BytecodeModule::writeU16(apk, 0); // comment len

    return apk;
}

// 4. Generate Standalone Native Windows PE64 (.exe) using Zvan's Native Runtime Stub + Universal Capsule
inline std::vector<uint8_t> generateWindowsExe(const BytecodeModule& mod, const std::string& runtimeStubPath) {
    std::vector<uint8_t> exeBytes = readAllBytes(runtimeStubPath);
    appendUniversalCapsule(exeBytes, mod);
    return exeBytes;
}

// 5. Generate Real 16-bit x86 BIOS MBR Bootloader (ORG 0x7C00, 0x55AA signature + Sector-aligned Zvan VM Capsule)
inline std::vector<uint8_t> generateBootloaderMbr(const BytecodeModule& mod, const std::string& fallbackText, bool embedCapsule = true) {
    std::vector<uint8_t> code;
    auto emit = [&](std::initializer_list<uint8_t> b) { code.insert(code.end(), b); };

    // 16-bit Real Mode setup at 0x7C00:
    // cli; xor ax,ax; mov ds,ax; mov es,ax; mov ss,ax; mov sp,0x7C00; cld; sti
    emit({0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFC, 0xFB});

    struct StrPatch {
        size_t immOffset; // where uint16_t (0x7C00 + strOff) goes
        std::string str;
    };
    struct CallPatch {
        size_t relOffset; // where int16_t rel16 to printHelper goes
    };
    std::vector<StrPatch> strPatches;
    std::vector<CallPatch> callPatches;

    std::vector<BootAction> actions = mod.bootActions;
    if (actions.empty() && !fallbackText.empty()) {
        actions.push_back({BootActKind::PRINT_LINE, 7, 0, 0, 0, fallbackText});
    }

    for (const auto& act : actions) {
        uint8_t attr = static_cast<uint8_t>(((act.bg & 0x0F) << 4) | (act.fg & 0x0F));
        switch (act.kind) {
            case BootActKind::CLEAR_SCREEN: {
                // mov ax, 0x0600; mov bh, attr; xor cx, cx; mov dx, 0x184F; int 0x10
                emit({0xB8, 0x00, 0x06, 0xB7, attr, 0x31, 0xC9, 0xBA, 0x4F, 0x18, 0xCD, 0x10});
                // mov ah, 0x02; mov bh, 0x00; xor dx, dx; int 0x10 (cursor home)
                emit({0xB4, 0x02, 0xB7, 0x00, 0x31, 0xD2, 0xCD, 0x10});
                break;
            }
            case BootActKind::SET_COLOR:
                break;
            case BootActKind::PRINT_LINE: {
                // mov si, imm16; call printHelper
                code.push_back(0xBE);
                size_t immPos = code.size();
                emit({0x00, 0x00});
                strPatches.push_back({immPos, act.text + "\r\n"});

                code.push_back(0xE8);
                size_t callPos = code.size();
                emit({0x00, 0x00});
                callPatches.push_back({callPos});
                break;
            }
            case BootActKind::PORT_OUT_IMM: {
                // mov dx, port; mov al, val; out dx, al
                code.push_back(0xBA);
                BytecodeModule::writeU16(code, act.portOrAddr);
                code.push_back(0xB0);
                code.push_back(static_cast<uint8_t>(act.value & 0xFF));
                code.push_back(0xEE);
                break;
            }
            case BootActKind::VGA_PUT_CHAR: {
                // push 0xB800; pop es
                emit({0x68, 0x00, 0xB8, 0x07});
                for (size_t i = 0; i < act.text.size(); ++i) {
                    uint16_t vgaOff = static_cast<uint16_t>((act.portOrAddr + i) * 2);
                    uint16_t cellWord = static_cast<uint16_t>((static_cast<uint16_t>(attr) << 8) | static_cast<uint8_t>(act.text[i]));
                    // es: mov word [vgaOff], cellWord -> 26 C7 06 <off16> <word16>
                    emit({0x26, 0xC7, 0x06});
                    BytecodeModule::writeU16(code, vgaOff);
                    BytecodeModule::writeU16(code, cellWord);
                }
                // xor ax, ax; mov es, ax
                emit({0x31, 0xC0, 0x8E, 0xC0});
                break;
            }
            case BootActKind::RAM_POKE8: {
                // mov byte [addr], val -> C6 06 <addr16> <val8>
                emit({0xC6, 0x06});
                BytecodeModule::writeU16(code, act.portOrAddr);
                code.push_back(static_cast<uint8_t>(act.value & 0xFF));
                break;
            }
            case BootActKind::RAM_POKE16: {
                // mov word [addr], val -> C7 06 <addr16> <val16>
                emit({0xC7, 0x06});
                BytecodeModule::writeU16(code, static_cast<uint16_t>(act.portOrAddr));
                BytecodeModule::writeU16(code, static_cast<uint16_t>(act.value));
                break;
            }
            case BootActKind::REG_SET_IMM: {
                // Real 16-bit register loads: ax=0(B8), bx=1(BB), cx=2(B9), dx=3(BA), si=4(BE), di=5(BF), bp=6(BD), sp=7(BC)
                static const uint8_t regOpc[8] = {0xB8, 0xBB, 0xB9, 0xBA, 0xBE, 0xBF, 0xBD, 0xBC};
                if (act.portOrAddr < 8) {
                    code.push_back(regOpc[act.portOrAddr]);
                    BytecodeModule::writeU16(code, static_cast<uint16_t>(act.value & 0xFFFF));
                }
                break;
            }
            case BootActKind::CPU_INT_IMM: {
                // int <vec> -> CD <vec>
                code.push_back(0xCD);
                code.push_back(static_cast<uint8_t>(act.value & 0xFF));
                break;
            }
            case BootActKind::RAW_ASM_BYTES: {
                code.insert(code.end(), act.rawBytes.begin(), act.rawBytes.end());
                break;
            }
            default: break;
            case BootActKind::WAIT_KEY: {
                // xor ah, ah; int 0x16
                emit({0x30, 0xE4, 0xCD, 0x16});
                break;
            }
            case BootActKind::HALT_CPU: {
                // cli; hlt; jmp $-2
                emit({0xFA, 0xF4, 0xEB, 0xFC});
                break;
            }
        }
    }

    // Always finish main boot flow with safe CPU halt loop (cli; hlt; jmp $-2)
    emit({0xFA, 0xF4, 0xEB, 0xFC});

    // Helper subroutine: print null-terminated string at DS:SI to BIOS VGA (INT 0x10) AND Serial COM1 (0x3F8)
    size_t helperOffset = code.size();
    // .loop: lodsb (AC); or al,al (08 C0); jz .done (74 0C);
    //        mov ah,0x0E (B4 0E); xor bx,bx (31 DB); int 0x10 (CD 10);
    //        mov dx,0x03F8 (BA F8 03); out dx,al (EE);
    //        jmp .loop (EB EF); .done: ret (C3)
    emit({
        0xAC,
        0x08, 0xC0,
        0x74, 0x0C,
        0xB4, 0x0E,
        0x31, 0xDB,
        0xCD, 0x10,
        0xBA, 0xF8, 0x03,
        0xEE,
        0xEB, 0xEF,
        0xC3
    });

    for (const auto& cp : callPatches) {
        int16_t rel = static_cast<int16_t>(static_cast<int32_t>(helperOffset) - static_cast<int32_t>(cp.relOffset + 2));
        code[cp.relOffset]     = static_cast<uint8_t>(rel & 0xFF);
        code[cp.relOffset + 1] = static_cast<uint8_t>((rel >> 8) & 0xFF);
    }

    for (const auto& sp : strPatches) {
        uint16_t strVAddr = static_cast<uint16_t>(0x7C00 + code.size());
        code[sp.immOffset]     = static_cast<uint8_t>(strVAddr & 0xFF);
        code[sp.immOffset + 1] = static_cast<uint8_t>((strVAddr >> 8) & 0xFF);
        code.insert(code.end(), sp.str.begin(), sp.str.end());
        code.push_back(0);
    }

    if (code.size() > 510) {
        throw std::runtime_error("Bootloader MBR Sector 0 code+strings exceed 510 bytes (" + std::to_string(code.size()) + " bytes)");
    }

    // Pad Sector 0 up to 510 bytes and write BIOS boot signature 0x55, 0xAA
    code.resize(510, 0);
    code.push_back(0x55);
    code.push_back(0xAA);

    if (embedCapsule) appendUniversalCapsule(code, mod, 512);
    return code;
}

// 6. Generate Multi-Sector 32-bit Protected-Mode x86 OS Kernel Image (`import zvan.generate os .VM;` / `kernel`)
// Layout:
//   - Sector 0 (512B @ 0x7C00): Stage-1 BIOS MBR Disk Loader (INT 0x13 loads Stage-2 Kernel to 0x8000 + 0x55AA)
//   - Sector 1..K (@ 0x8000): Stage-2 32-bit Protected-Mode Ring-0 OS Kernel (A20, Flat 4GB GDT, CR0, PIC, PIT, IDT, 32-bit VGA & Serial)
//   - Final Sectors: Sector-aligned Zvan Universal Capsule (`ZVANCAP1`) so Zvan VM also inspects & runs the OS Kernel!
inline std::vector<uint8_t> generateOsKernel32(const BytecodeModule& mod, const std::string& fallbackText, bool embedCapsule = true) {
    const uint32_t KERNEL_BASE = 0x8000;
    std::vector<uint8_t> k;
    auto emit = [&](std::initializer_list<uint8_t> b) { k.insert(k.end(), b); };

    // 0x8000..0x802F (48 bytes): Jump + ZVANOS32 magic + GDTR + 3-entry Flat 4GB GDT + IDTR
    emit({0xEB, 0x2E}); // jmp short 0x8030
    k.insert(k.end(), ZVOS_MAGIC, ZVOS_MAGIC + 8); // 0x8002..0x8009: "ZVANOS32"
    // 0x800A: GDTR (limit=23, base=0x00008010)
    BytecodeModule::writeU16(k, 23);
    BytecodeModule::writeU32(k, KERNEL_BASE + 0x10);
    // 0x8010: GDT[0] Null, GDT[1] 0x08 Ring-0 32-bit Code, GDT[2] 0x10 Ring-0 32-bit Data
    BytecodeModule::writeU64(k, 0x0000000000000000ULL);
    BytecodeModule::writeU64(k, 0x00CF9A000000FFFFULL);
    BytecodeModule::writeU64(k, 0x00CF92000000FFFFULL);
    // 0x8028: IDTR (limit=48*8-1=383, base=0x00006000)
    BytecodeModule::writeU16(k, 48 * 8 - 1);
    BytecodeModule::writeU32(k, 0x00006000U);
    emit({0x00, 0x00}); // pad to 0x8030

    // 0x8030 [BITS 16]: cli -> Fast A20 -> lgdt [0x800A] -> CR0.PE=1 -> jmp dword 0x08:pm32_entry
    emit({0xFA});                         // cli
    emit({0xE4, 0x92, 0x0C, 0x02, 0xE6, 0x92}); // in al,0x92; or al,2; out 0x92,al
    emit({0x0F, 0x01, 0x16, 0x0A, 0x80}); // lgdt [0x800A]
    emit({0x0F, 0x20, 0xC0});             // mov eax, cr0
    emit({0x66, 0x83, 0xC8, 0x01});       // or eax, 1
    emit({0x0F, 0x22, 0xC0});             // mov cr0, eax
    emit({0x66, 0xEA});                   // jmp dword 0x08:pm32_entry
    size_t pm32PatchPos = k.size();
    BytecodeModule::writeU32(k, 0);
    BytecodeModule::writeU16(k, 0x0008);

    // [BITS 32] Protected-Mode Kernel Entry
    uint32_t pm32VAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
    for (int i = 0; i < 4; ++i) k[pm32PatchPos + i] = static_cast<uint8_t>((pm32VAddr >> (i * 8)) & 0xFF);

    // Load 32-bit Data/Stack segments (0x10) and ESP = 0x90000
    emit({0x66, 0xB8, 0x10, 0x00}); // mov ax, 0x10
    emit({0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xE0, 0x8E, 0xE8, 0x8E, 0xD0}); // ds,es,fs,gs,ss = ax
    emit({0xBC, 0x00, 0x00, 0x09, 0x00}); // mov esp, 0x90000
    // [0x5000] = IRQ0 tick counter = 0; [0x5004] = 32-bit VGA cursor row = 0
    emit({0xC7, 0x05, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    emit({0xC7, 0x05, 0x04, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});

    struct StrPatch32 { size_t immOff; std::string str; };
    struct CallPatch32 { size_t relOff; int targetId; }; // 1=kprint32, 2=kserial32, 3=init_idt32
    std::vector<StrPatch32> strPatches;
    std::vector<CallPatch32> callPatches;

    std::vector<BootAction> actions = mod.bootActions;
    if (actions.empty() && !fallbackText.empty()) {
        actions.push_back({BootActKind::PRINT_LINE, 7, 0, 0, 0, fallbackText});
    }

    auto emitOut8 = [&](uint8_t port, uint8_t val) {
        emit({0xB0, val, 0xE6, port}); // mov al, val; out port, al
    };

    for (const auto& act : actions) {
        uint8_t attr = static_cast<uint8_t>(((act.bg & 0x0F) << 4) | (act.fg & 0x0F));
        switch (act.kind) {
            case BootActKind::OS_ENABLE_A20:
            case BootActKind::OS_SETUP_GDT:
            case BootActKind::OS_ENTER_32BIT:
                // Handled in Stage-2 entry trampoline; keep clean NOP marker
                k.push_back(0x90);
                break;
            case BootActKind::OS_SETUP_PIC: {
                // Remap 8259 Master (0x20->INT 0x20..0x27) & Slave (0xA0->INT 0x28..0x2F)
                emitOut8(0x20, 0x11); emitOut8(0xA0, 0x11);
                emitOut8(0x21, 0x20); emitOut8(0xA1, 0x28);
                emitOut8(0x21, 0x04); emitOut8(0xA1, 0x02);
                emitOut8(0x21, 0x01); emitOut8(0xA1, 0x01);
                emitOut8(0x21, 0xFE); emitOut8(0xA1, 0xFF); // Unmask IRQ0 timer
                break;
            }
            case BootActKind::OS_ENABLE_TIMER: {
                uint32_t hz = (act.value == 0) ? 100 : act.value;
                uint16_t div = static_cast<uint16_t>(std::max<uint32_t>(1, std::min<uint32_t>(65535, 1193180U / hz)));
                emitOut8(0x43, 0x36);
                emitOut8(0x40, static_cast<uint8_t>(div & 0xFF));
                emitOut8(0x40, static_cast<uint8_t>((div >> 8) & 0xFF));
                break;
            }
            case BootActKind::OS_SETUP_IDT: {
                k.push_back(0xE8);
                size_t cp = k.size();
                BytecodeModule::writeU32(k, 0);
                callPatches.push_back({cp, 3});
                // lidt [0x8028]
                emit({0x0F, 0x01, 0x1D});
                BytecodeModule::writeU32(k, KERNEL_BASE + 0x28);
                break;
            }
            case BootActKind::OS_CLI: k.push_back(0xFA); break;
            case BootActKind::OS_STI: k.push_back(0xFB); break;
            case BootActKind::CLEAR_SCREEN: {
                // mov edi, 0xB8000; mov ecx, 2000; mov ax, (attr<<8)|' '; rep stosw; [0x5004]=0
                emit({0xBF, 0x00, 0x80, 0x0B, 0x00});
                emit({0xB9, 0xD0, 0x07, 0x00, 0x00});
                emit({0x66, 0xB8, 0x20, attr});
                emit({0x66, 0xF3, 0xAB});
                emit({0xC7, 0x05, 0x04, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
                break;
            }
            case BootActKind::PRINT_LINE: {
                // mov esi, strAddr; mov bl, attr; call kprint32
                k.push_back(0xBE);
                size_t sp = k.size();
                BytecodeModule::writeU32(k, 0);
                strPatches.push_back({sp, act.text});
                emit({0xB3, attr});
                k.push_back(0xE8);
                size_t cp = k.size();
                BytecodeModule::writeU32(k, 0);
                callPatches.push_back({cp, 1});
                break;
            }
            case BootActKind::SERIAL_STR: {
                k.push_back(0xBE);
                size_t sp = k.size();
                BytecodeModule::writeU32(k, 0);
                strPatches.push_back({sp, act.text});
                k.push_back(0xE8);
                size_t cp = k.size();
                BytecodeModule::writeU32(k, 0);
                callPatches.push_back({cp, 2});
                break;
            }
            case BootActKind::VGA_PUT_CHAR:
            case BootActKind::VGA_AT_POS: {
                for (size_t i = 0; i < act.text.size(); ++i) {
                    uint32_t vgaAddr = 0xB8000U + (act.portOrAddr + static_cast<uint32_t>(i)) * 2U;
                    uint16_t word = static_cast<uint16_t>((static_cast<uint16_t>(attr) << 8) | static_cast<uint8_t>(act.text[i]));
                    emit({0x66, 0xC7, 0x05});
                    BytecodeModule::writeU32(k, vgaAddr);
                    BytecodeModule::writeU16(k, word);
                }
                break;
            }
            case BootActKind::RAM_POKE8: {
                emit({0xC6, 0x05});
                BytecodeModule::writeU32(k, act.portOrAddr);
                k.push_back(static_cast<uint8_t>(act.value & 0xFF));
                break;
            }
            case BootActKind::RAM_POKE16: {
                emit({0x66, 0xC7, 0x05});
                BytecodeModule::writeU32(k, act.portOrAddr);
                BytecodeModule::writeU16(k, static_cast<uint16_t>(act.value & 0xFFFF));
                break;
            }
            case BootActKind::RAM_POKE32: {
                emit({0xC7, 0x05});
                BytecodeModule::writeU32(k, act.portOrAddr);
                BytecodeModule::writeU32(k, act.value);
                break;
            }
            case BootActKind::PORT_OUT_IMM: {
                emit({0x66, 0xBA});
                BytecodeModule::writeU16(k, static_cast<uint16_t>(act.portOrAddr & 0xFFFF));
                emit({0xB0, static_cast<uint8_t>(act.value & 0xFF), 0xEE});
                break;
            }
            case BootActKind::HALT_CPU: {
                emit({0xFA, 0xF4, 0xEB, 0xFC});
                break;
            }
            default: break;
        }
    }

    // Safe kernel halt loop at end
    emit({0xFA, 0xF4, 0xEB, 0xFC});

    // --- 32-bit Protected-Mode Kernel Subroutines ---
    // 1) kprint32: prints null-terminated string at ESI with attr BL to VGA row [0x5004] AND COM1 0x3F8
    size_t kprintOff = k.size();
    // imul edi, dword [0x5004], 160 -> 69 3D 04 50 00 00 A0 00 00 00
    // add edi, 0xB8000              -> 81 C7 00 80 0B 00
    // .lp: lodsb (AC); test al,al (84 C0); jz .dn (74 0F);
    // mov ah, bl (88 DC); stosw (66 AB);
    // mov dx, 0x3F8 (66 BA F8 03); out dx, al (EE); jmp .lp (EB ED)
    // .dn: mov dx, 0x3F8 (66 BA F8 03); mov al, 10 (B0 0A); out dx, al (EE);
    // inc dword [0x5004] (FF 05 04 50 00 00); ret (C3)
    emit({
        0x69, 0x3D, 0x04, 0x50, 0x00, 0x00, 0xA0, 0x00, 0x00, 0x00,
        0x81, 0xC7, 0x00, 0x80, 0x0B, 0x00,
        0xAC, 0x84, 0xC0, 0x74, 0x0B,
        0x88, 0xDC, 0x66, 0xAB,
        0x66, 0xBA, 0xF8, 0x03, 0xEE,
        0xEB, 0xF0,
        0x66, 0xBA, 0xF8, 0x03, 0xB0, 0x0A, 0xEE,
        0xFF, 0x05, 0x04, 0x50, 0x00, 0x00,
        0xC3
    });

    // 2) kserial32: prints null-terminated string at ESI to COM1 0x3F8
    size_t kserialOff = k.size();
    emit({
        0x66, 0xBA, 0xF8, 0x03,
        0xAC, 0x84, 0xC0, 0x74, 0x03,
        0xEE, 0xEB, 0xF8,
        0xC3
    });

    // 3) default_isr32 & timer_isr32 & init_idt32
    uint32_t defaultIsrVAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
    emit({0x50, 0xB0, 0x20, 0xE6, 0x20, 0x58, 0xCF}); // push eax; mov al,0x20; out 0x20,al; pop eax; iretd

    uint32_t timerIsrVAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
    emit({0x50, 0xFF, 0x05, 0x00, 0x50, 0x00, 0x00, 0xB0, 0x20, 0xE6, 0x20, 0x58, 0xCF}); // inc [0x5000] + EOI + iretd

    size_t initIdtOff = k.size();
    // Fill 48 IDT gates at 0x6000 with defaultIsrVAddr, then set gate 0x20 (0x6100) to timerIsrVAddr
    uint32_t defLo = (0x0008U << 16) | (defaultIsrVAddr & 0xFFFFU);
    uint32_t defHi = (defaultIsrVAddr & 0xFFFF0000U) | 0x8E00U;
    uint32_t timLo = (0x0008U << 16) | (timerIsrVAddr & 0xFFFFU);
    uint32_t timHi = (timerIsrVAddr & 0xFFFF0000U) | 0x8E00U;
    // mov edi, 0x6000; mov ecx, 48; .lp: mov dword [edi], defLo; mov dword [edi+4], defHi; add edi, 8; loop .lp
    emit({0xBF, 0x00, 0x60, 0x00, 0x00});
    emit({0xB9, 0x30, 0x00, 0x00, 0x00});
    emit({0xC7, 0x07}); BytecodeModule::writeU32(k, defLo);
    emit({0xC7, 0x47, 0x04}); BytecodeModule::writeU32(k, defHi);
    emit({0x83, 0xC7, 0x08});
    emit({0xE2, 0xEE});
    // Set IRQ0 Gate 0x20 at 0x6000 + 32*8 = 0x6100
    emit({0xC7, 0x05, 0x00, 0x61, 0x00, 0x00}); BytecodeModule::writeU32(k, timLo);
    emit({0xC7, 0x05, 0x04, 0x61, 0x00, 0x00}); BytecodeModule::writeU32(k, timHi);
    k.push_back(0xC3);

    // Patch calls
    for (const auto& cp : callPatches) {
        size_t targetOff = (cp.targetId == 1) ? kprintOff : ((cp.targetId == 2) ? kserialOff : initIdtOff);
        int32_t rel = static_cast<int32_t>(targetOff) - static_cast<int32_t>(cp.relOff + 4);
        for (int i = 0; i < 4; ++i) k[cp.relOff + i] = static_cast<uint8_t>((rel >> (i * 8)) & 0xFF);
    }

    // Emit strings & patch 32-bit string pointers
    for (const auto& sp : strPatches) {
        uint32_t sAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
        for (int i = 0; i < 4; ++i) k[sp.immOff + i] = static_cast<uint8_t>((sAddr >> (i * 8)) & 0xFF);
        k.insert(k.end(), sp.str.begin(), sp.str.end());
        k.push_back(0);
    }

    // Pad Stage-2 kernel to 512-byte sector boundary
    size_t rem = k.size() % 512;
    if (rem != 0) k.insert(k.end(), 512 - rem, 0);
    uint8_t stage2Sectors = static_cast<uint8_t>(std::min<size_t>(63, k.size() / 512));

    // Build Sector 0 (Stage-1 MBR @ 0x7C00) that loads `stage2Sectors` from disk into 0x0000:0x8000 and jumps to 0x8000!
    std::vector<uint8_t> mbr;
    auto mEmit = [&](std::initializer_list<uint8_t> b) { mbr.insert(mbr.end(), b); };
    mEmit({0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB});
    // INT 0x13 AH=0x02 read sectors to ES:BX = 0x0000:0x8000 (preserves DL boot drive)
    mEmit({0xB4, 0x02, 0xB0, stage2Sectors, 0x31, 0xC9, 0xB1, 0x02, 0x30, 0xF6, 0xBB, 0x00, 0x80, 0xCD, 0x13});
    // jmp 0x0000:0x8000
    mEmit({0xEA, 0x00, 0x80, 0x00, 0x00});
    mbr.resize(510, 0);
    mbr.push_back(0x55);
    mbr.push_back(0xAA);

    // Combine Stage-1 MBR + Stage-2 32-bit OS Kernel + Sector-aligned Zvan Universal Capsule
    std::vector<uint8_t> image = mbr;
    image.insert(image.end(), k.begin(), k.end());
    if (embedCapsule) appendUniversalCapsule(image, mod, 512);
    return image;
}

// 7. Generate ANY Custom External + VM-Executable Format (`import zvan.generate <custom> .VM;`)
inline std::vector<uint8_t> generateCustomTarget(const BytecodeModule& mod) {
    std::vector<uint8_t> out;
    if (!mod.customHeaderPrefix.empty()) {
        out = mod.customHeaderPrefix;
    } else {
        // Check if user defined a `format <targetFormat>` with default zero-initialized layout + magic!
        bool matchedFormat = false;
        for (const auto& fmt : mod.formats) {
            if (toLower(fmt.name) == toLower(mod.targetFormat)) {
                matchedFormat = true;
                for (const auto& f : fmt.fields) {
                    if (f.kind == FieldKind::MAGIC) {
                        out.insert(out.end(), f.magicValue.begin(), f.magicValue.end());
                    } else if (f.kind == FieldKind::U8) out.push_back(0);
                    else if (f.kind == FieldKind::U16) BytecodeModule::writeU16(out, 0);
                    else if (f.kind == FieldKind::U32 || f.kind == FieldKind::I32) BytecodeModule::writeU32(out, 0);
                    else if (f.kind == FieldKind::U64) BytecodeModule::writeU64(out, 0);
                    else if (f.kind == FieldKind::STR_FIXED || f.kind == FieldKind::BYTES_FIXED) {
                        out.insert(out.end(), f.length, 0);
                    } else if (f.kind == FieldKind::STR_Z) out.push_back(0);
                }
                break;
            }
        }
        if (!matchedFormat) {
            std::string banner = "ZVAN_FMT:" + mod.targetFormat + "\n";
            out.insert(out.end(), banner.begin(), banner.end());
        }
    }
    appendUniversalCapsule(out, mod);
    return out;
}

// 8. Generate Real 64-Bit UEFI PE32+ EFI Application (`-t uefi` -> BOOTX64.EFI, Subsystem=10 EFI_APPLICATION!)
inline std::vector<uint8_t> generateUefiPe64(const BytecodeModule& mod, const std::string& bannerText, bool embedCapsule = false) {
    // Minimal real x86-64 UEFI PE32+ image:
    //   Entry EfiMain(EFI_HANDLE ImageHandle [rcx], EFI_SYSTEM_TABLE* SystemTable [rdx]):
    //     sub rsp, 0x28
    //     mov rcx, [rdx + 0x40]       ; SystemTable->ConOut (EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL*)
    //     lea rdx, [rip + utf16Str]   ; UTF-16LE banner string
    //     call qword [rcx + 0x08]     ; ConOut->OutputString(ConOut, utf16Str)
    //     xor eax, eax                ; return EFI_SUCCESS (0)
    //     add rsp, 0x28
    //     ret
    std::string msg = bannerText.empty() ? "Zvan v7.0 UEFI 64-Bit Native Bootloader Ready!\r\n" : bannerText;
    std::vector<uint8_t> utf16;
    for (char c : msg) {
        if (c == '\n') { utf16.push_back('\r'); utf16.push_back(0); }
        utf16.push_back(static_cast<uint8_t>(c));
        utf16.push_back(0);
    }
    utf16.push_back(0); utf16.push_back(0);

    std::vector<uint8_t> text = {
        0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28
        0x48, 0x8B, 0x4A, 0x40,             // mov rcx, [rdx + 0x40] (ConOut)
        0x48, 0x8D, 0x15, 0x0A, 0x00, 0x00, 0x00, // lea rdx, [rip + 10] (exact start of utf16Str after ret!)
        0xFF, 0x51, 0x08,                   // call qword [rcx + 8] (OutputString)
        0x31, 0xC0,                         // xor eax, eax (EFI_SUCCESS)
        0x48, 0x83, 0xC4, 0x28,             // add rsp, 0x28
        0xC3                                // ret
    };
    text.insert(text.end(), utf16.begin(), utf16.end());

    const uint32_t FILE_ALIGN = 0x200;
    const uint32_t SEC_ALIGN  = 0x1000;
    auto alignUp = [](uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); };
    uint32_t textRawSz  = alignUp(static_cast<uint32_t>(text.size()), FILE_ALIGN);
    uint32_t textVirtSz = static_cast<uint32_t>(text.size());
    uint32_t sizeOfImage = 0x1000 + alignUp(textVirtSz, SEC_ALIGN);

    std::vector<uint8_t> pe(0x200 + textRawSz, 0);
    auto w16 = [&](size_t o, uint16_t v) { pe[o]=v&0xFF; pe[o+1]=(v>>8)&0xFF; };
    auto w32 = [&](size_t o, uint32_t v) { for (int i=0;i<4;++i) pe[o+i]=(v>>(i*8))&0xFF; };
    auto w64 = [&](size_t o, uint64_t v) { for (int i=0;i<8;++i) pe[o+i]=(v>>(i*8))&0xFF; };

    // DOS Header
    pe[0] = 'M'; pe[1] = 'Z';
    w32(0x3C, 0x80);
    // PE Signature + COFF Header (x86-64)
    pe[0x80]='P'; pe[0x81]='E';
    w16(0x84, 0x8664); // AMD64
    w16(0x86, 1);      // 1 section (.text)
    w16(0x94, 0xF0);   // SizeOfOptionalHeader (PE32+)
    w16(0x96, 0x022E); // Characteristics (Executable + LargeAddressAware)
    // Optional Header PE32+
    size_t opt = 0x98;
    w16(opt + 0, 0x020B);       // PE32+ Magic
    w32(opt + 4, textRawSz);    // SizeOfCode
    w32(opt + 16, 0x1000);      // AddressOfEntryPoint
    w32(opt + 20, 0x1000);      // BaseOfCode
    w64(opt + 24, 0x140000000ULL); // ImageBase
    w32(opt + 32, SEC_ALIGN);
    w32(opt + 36, FILE_ALIGN);
    w32(opt + 56, sizeOfImage);
    w32(opt + 60, 0x200);       // SizeOfHeaders
    w16(opt + 68, 10);          // Subsystem = 10 (IMAGE_SUBSYSTEM_EFI_APPLICATION!)
    w32(opt + 108, 16);         // NumberOfRvaAndSizes
    // Section Header (.text) at 0x98 + 0xF0 = 0x188
    size_t sec = opt + 0xF0;
    std::memcpy(pe.data() + sec, ".text", 5);
    w32(sec + 8, textVirtSz);
    w32(sec + 12, 0x1000);
    w32(sec + 16, textRawSz);
    w32(sec + 20, 0x200);
    w32(sec + 36, 0x60000020U); // CODE | EXECUTE | READ
    std::memcpy(pe.data() + 0x200, text.data(), text.size());

    if (embedCapsule) appendUniversalCapsule(pe, mod);
    return pe;
}

// 9. Generate Real Multiboot2 ELF32 Kernel (`-t multiboot` -> GRUB2 / QEMU `-kernel` ready!)
inline std::vector<uint8_t> generateMultiboot2Elf32(const BytecodeModule& mod, const std::string& bannerText, bool embedCapsule = false) {
    // Real ELF32 header + PT_LOAD + Multiboot2 Header (Magic 0xE85250D6, Arch 0, Valid Checksum) + 32-bit Ring-0 code
    std::vector<uint8_t> k;
    // Multiboot2 Header (24 bytes, 8-byte aligned)
    const uint32_t MB2_MAGIC = 0xE85250D6U;
    const uint32_t MB2_ARCH  = 0U;
    const uint32_t MB2_LEN   = 24U;
    const uint32_t MB2_CHK   = static_cast<uint32_t>(0U - (MB2_MAGIC + MB2_ARCH + MB2_LEN));
    BytecodeModule::writeU32(k, MB2_MAGIC);
    BytecodeModule::writeU32(k, MB2_ARCH);
    BytecodeModule::writeU32(k, MB2_LEN);
    BytecodeModule::writeU32(k, MB2_CHK);
    // End Tag (type=0, flags=0, size=8)
    BytecodeModule::writeU16(k, 0); BytecodeModule::writeU16(k, 0); BytecodeModule::writeU32(k, 8);

    // 32-bit Entry right at offset +24 (VAddr = 0x00100080 + 24 = 0x00100098)
    uint32_t entryVAddr = 0x00100080U + 24U;
    // Write banner to VGA 0xB8000 & COM1 0x3F8 then cli; hlt; jmp $-2
    std::string msg = bannerText.empty() ? "Zvan v7.0 Multiboot2 Kernel Ready!" : bannerText;
    // mov edi, 0xB8000; mov ah, 0x0F
    k.insert(k.end(), {0xBF, 0x00, 0x80, 0x0B, 0x00, 0xB4, 0x0F, 0x66, 0xBA, 0xF8, 0x03});
    for (char c : msg) {
        if (c == '\n') continue;
        k.insert(k.end(), {0xB0, static_cast<uint8_t>(c), 0x66, 0xAB, 0xEE});
    }
    k.insert(k.end(), {0xFA, 0xF4, 0xEB, 0xFC});

    // Wrap in valid ELF32 executable loaded at 0x00100000
    std::vector<uint8_t> elf(0x80 + k.size(), 0);
    auto w16 = [&](size_t o, uint16_t v) { elf[o]=v&0xFF; elf[o+1]=(v>>8)&0xFF; };
    auto w32 = [&](size_t o, uint32_t v) { for (int i=0;i<4;++i) elf[o+i]=(v>>(i*8))&0xFF; };
    elf[0]=0x7F; elf[1]='E'; elf[2]='L'; elf[3]='F';
    elf[4]=1; elf[5]=1; elf[6]=1; // ELF32, little-endian, v1
    w16(16, 2);           // ET_EXEC
    w16(18, 3);           // EM_386
    w32(20, 1);           // EV_CURRENT
    w32(24, entryVAddr);  // e_entry
    w32(28, 52);          // e_phoff
    w16(40, 52);          // e_ehsize
    w16(42, 32);          // e_phentsize
    w16(44, 1);           // e_phnum
    // Program Header (PT_LOAD) at offset 52
    w32(52 + 0, 1);       // PT_LOAD
    w32(52 + 4, 0);       // p_offset
    w32(52 + 8, 0x100000);// p_vaddr
    w32(52 + 12, 0x100000);// p_paddr
    w32(52 + 16, static_cast<uint32_t>(elf.size()));
    w32(52 + 20, static_cast<uint32_t>(elf.size()));
    w32(52 + 24, 7);      // RWX
    w32(52 + 28, 0x1000);
    std::memcpy(elf.data() + 0x80, k.data(), k.size());

    if (embedCapsule) appendUniversalCapsule(elf, mod);
    return elf;
}

// 10. Instruction-Aware, Jump-Target-Safe Peephole Bytecode Constant-Folding Optimizer
inline size_t optimizeBytecodePeephole(BytecodeModule& mod) {
    const auto& c = mod.code;
    const size_t n = c.size();
    if (n < 19) return 0;

    auto instrLen = [&](size_t ip) -> size_t {
        if (ip >= n) return 1;
        Op op = static_cast<Op>(c[ip]);
        switch (op) {
            case Op::PUSH_BOOL: case Op::LIST_REMOVE: case Op::BUF_PACK: case Op::BUF_PATCH:
            case Op::RAM_READ: case Op::RAM_WRITE: case Op::REG_GET: case Op::REG_SET:
            case Op::PORT_OUT: case Op::PORT_IN: case Op::SCREEN_CLEAR: case Op::CPU_INT:
            case Op::OS_OP: case Op::SANDBOX_OP: case Op::HW_CTRL: case Op::HW_DESC:
            case Op::HW_PAGE_MAP: case Op::HW_OS_MODE: case Op::HW_SIMD: case Op::HW_DISK_IO:
            case Op::NET_OP: case Op::CONC_OP: case Op::FILE_IO_OP: case Op::OS_GFX_OP: case Op::OS_DISK_FS:
            case Op::FFI_OP: case Op::HW_SMP_OP: case Op::HW_NIC_OP:
            case Op::IMMUNE_OP: case Op::CAPSULE_OP: case Op::VAULT_OP: case Op::CYCLE_OP:
                return 2;
            case Op::LOAD_LOCAL: case Op::STORE_LOCAL: case Op::SCREEN_COLOR: case Op::PRINT:
                return 3;
            case Op::PUSH_STR: case Op::PUSH_BYTES: case Op::LOAD_GLOBAL: case Op::STORE_GLOBAL:
            case Op::JMP: case Op::JMP_IF_FALSE: case Op::JMP_IF_TRUE: case Op::MAKE_LIST:
            case Op::MAKE_MAP: case Op::PROP_GET: case Op::TRY_PUSH: case Op::DEF_FORMAT:
            case Op::CONST_LOCK: case Op::FN_ADDR: case Op::MORPH_LOAD: case Op::MORPH_PATCH:
                return 5;
            case Op::HW_MUTEX_OP:
                return 6;
            case Op::HW_ATOMIC_ADD:
                return (ip + 1 < n && c[ip + 1] == 1) ? 6 : 2;
            case Op::CALL: case Op::CALL_METHOD:
                return 7;
            case Op::PUSH_INT: case Op::PUSH_FLOAT:
                return 9;
            case Op::RAW_ASM: {
                if (ip + 3 > n) return 1;
                uint16_t rawLen = static_cast<uint16_t>(c[ip + 1]) | (static_cast<uint16_t>(c[ip + 2]) << 8);
                return 3 + static_cast<size_t>(rawLen);
            }
            default: return 1;
        }
    };

    // Pass 1: Collect all instruction offsets and all jump/function/try targets
    std::vector<size_t> instrOffs;
    std::vector<bool> isTarget(n + 1, false);
    for (const auto& fn : mod.functions) if (fn.codeOffset < n) isTarget[fn.codeOffset] = true;
    for (size_t ip = 0; ip < n; ) {
        instrOffs.push_back(ip);
        Op op = static_cast<Op>(c[ip]);
        size_t len = instrLen(ip);
        if ((op == Op::JMP || op == Op::JMP_IF_FALSE || op == Op::JMP_IF_TRUE || op == Op::TRY_PUSH) && ip + 5 <= n) {
            size_t p = ip + 1;
            uint32_t tgt = BytecodeModule::readU32(c.data(), n, p);
            if (tgt < n) isTarget[tgt] = true;
        }
        ip += (len == 0 ? 1 : len);
    }

    // Pass 2: Fold safe `PUSH_INT a; PUSH_INT b; ADD/SUB/MUL` where neither b nor op is a jump target!
    size_t folded = 0;
    auto& cm = mod.code;
    for (size_t k = 0; k + 2 < instrOffs.size(); ++k) {
        size_t i0 = instrOffs[k], i1 = instrOffs[k + 1], i2 = instrOffs[k + 2];
        if (i1 == i0 + 9 && i2 == i0 + 18 && !isTarget[i1] && !isTarget[i2] &&
            cm[i0] == static_cast<uint8_t>(Op::PUSH_INT) && cm[i1] == static_cast<uint8_t>(Op::PUSH_INT)) {
            Op op = static_cast<Op>(cm[i2]);
            if (op == Op::ADD || op == Op::SUB || op == Op::MUL || op == Op::BIT_AND || op == Op::BIT_OR || op == Op::BIT_XOR || op == Op::SHL || op == Op::SHR) {
                size_t p1 = i0 + 1, p2 = i1 + 1;
                int64_t a = static_cast<int64_t>(BytecodeModule::readU64(cm.data(), n, p1));
                int64_t b = static_cast<int64_t>(BytecodeModule::readU64(cm.data(), n, p2));
                int64_t res = 0;
                if (op == Op::ADD) res = a + b;
                else if (op == Op::SUB) res = a - b;
                else if (op == Op::MUL) res = a * b;
                else if (op == Op::BIT_AND) res = a & b;
                else if (op == Op::BIT_OR) res = a | b;
                else if (op == Op::BIT_XOR) res = a ^ b;
                else if (op == Op::SHL) res = a << (b & 63);
                else res = a >> (b & 63);
                uint64_t ures = static_cast<uint64_t>(res);
                for (int bIdx = 0; bIdx < 8; ++bIdx) cm[i0 + 1 + bIdx] = static_cast<uint8_t>((ures >> (bIdx * 8)) & 0xFF);
                for (size_t z = i1; z <= i2; ++z) cm[z] = static_cast<uint8_t>(Op::NOP);
                folded++;
                k += 2;
            }
        }
    }
    return folded;
}

// ============================================================================
// Zvan v9.0 WebAssembly (WASM 1.0) Binary Compiler (`-t wasm` / `target wasm`)
// Compiles Zvan functions directly into a valid `\0asm\x01\x00\x00\x00` binary!
// ============================================================================
inline std::vector<uint8_t> generateWasmBinary(const BytecodeModule& mod) {
    auto writeUleb = [](std::vector<uint8_t>& out, uint64_t v) {
        do {
            uint8_t b = static_cast<uint8_t>(v & 0x7F);
            v >>= 7;
            if (v != 0) b |= 0x80;
            out.push_back(b);
        } while (v != 0);
    };
    auto writeSleb = [](std::vector<uint8_t>& out, int64_t v) {
        bool more = true;
        while (more) {
            uint8_t b = static_cast<uint8_t>(v & 0x7F);
            v >>= 7;
            if ((v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0)) more = false;
            else b |= 0x80;
            out.push_back(b);
        }
    };
    auto addSection = [&](std::vector<uint8_t>& wasm, uint8_t secId, const std::vector<uint8_t>& payload) {
        wasm.push_back(secId);
        writeUleb(wasm, payload.size());
        wasm.insert(wasm.end(), payload.begin(), payload.end());
    };

    std::vector<uint8_t> wasm = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00}; // \0asm v1

    // Map function names -> WASM function index & bytecode range
    std::map<std::string, uint32_t> fnIndexMap;
    std::vector<std::pair<uint32_t, uint32_t>> fnRanges;
    for (size_t i = 0; i < mod.functions.size(); ++i) {
        const auto& fn = mod.functions[i];
        fnIndexMap[fn.name] = static_cast<uint32_t>(i);
        uint32_t endOff = static_cast<uint32_t>(mod.code.size());
        if (fn.codeOffset >= 5 && mod.code[fn.codeOffset - 5] == static_cast<uint8_t>(Op::JMP)) {
            size_t p = fn.codeOffset - 4;
            endOff = BytecodeModule::readU32(mod.code.data(), mod.code.size(), p);
        }
        fnRanges.push_back({fn.codeOffset, endOff});
    }

    // Section 1: Type Section (each fn: (i64 * arity) -> (i64))
    if (!mod.functions.empty()) {
        std::vector<uint8_t> sec;
        writeUleb(sec, mod.functions.size());
        for (const auto& fn : mod.functions) {
            sec.push_back(0x60); // functype
            writeUleb(sec, fn.arity);
            for (uint16_t a = 0; a < fn.arity; ++a) sec.push_back(0x7E); // i64
            writeUleb(sec, 1);
            sec.push_back(0x7E); // returns i64
        }
        addSection(wasm, 1, sec);

        // Section 3: Function Section
        std::vector<uint8_t> fsec;
        writeUleb(fsec, mod.functions.size());
        for (size_t i = 0; i < mod.functions.size(); ++i) writeUleb(fsec, i);
        addSection(wasm, 3, fsec);
    }

    // Section 5: Memory Section (1 page = 64KB)
    {
        std::vector<uint8_t> msec = {0x01, 0x00, 0x01};
        addSection(wasm, 5, msec);
    }

    // Section 7: Export Section ("memory" + every user function)
    {
        std::vector<uint8_t> esec;
        writeUleb(esec, 1 + mod.functions.size());
        // Export memory
        std::string memName = "memory";
        writeUleb(esec, memName.size());
        esec.insert(esec.end(), memName.begin(), memName.end());
        esec.push_back(0x02); // memory export
        writeUleb(esec, 0);
        // Export functions
        for (size_t i = 0; i < mod.functions.size(); ++i) {
            const std::string& nm = mod.functions[i].name;
            writeUleb(esec, nm.size());
            esec.insert(esec.end(), nm.begin(), nm.end());
            esec.push_back(0x00); // func export
            writeUleb(esec, i);
        }
        addSection(wasm, 7, esec);
    }

    // Section 10: Code Section
    if (!mod.functions.empty()) {
        std::vector<uint8_t> csec;
        writeUleb(csec, mod.functions.size());
        const uint8_t* code = mod.code.data();
        const size_t codeSize = mod.code.size();

        for (size_t fi = 0; fi < mod.functions.size(); ++fi) {
            const auto& fn = mod.functions[fi];
            std::vector<uint8_t> body;
            uint16_t extraLocals = (fn.localCount > fn.arity) ? (fn.localCount - fn.arity) : 0;
            if (extraLocals > 0) {
                writeUleb(body, 1);
                writeUleb(body, extraLocals);
                body.push_back(0x7E); // i64 locals
            } else {
                writeUleb(body, 0);
            }

            size_t ip = fnRanges[fi].first;
            size_t endIp = std::min<size_t>(fnRanges[fi].second, codeSize);
            std::vector<uint32_t> openIfEnds;

            // Pre-scan for backward JMPs (while/for loop back-edges: loopHeader -> loopExitIp)
            std::map<uint32_t, uint32_t> loopHeaders;
            std::map<uint32_t, uint32_t> loopBackJmps;
            for (size_t scan = ip; scan < endIp; ) {
                size_t curOff = scan;
                Op sop = static_cast<Op>(BytecodeModule::readU8(code, codeSize, scan));
                if (sop == Op::JMP && scan + 4 <= codeSize) {
                    uint32_t tgt = BytecodeModule::readU32(code, codeSize, scan);
                    if (tgt >= fnRanges[fi].first && tgt < curOff) {
                        loopHeaders[tgt] = static_cast<uint32_t>(scan);
                        loopBackJmps[static_cast<uint32_t>(curOff)] = tgt;
                    }
                } else if (sop == Op::PUSH_INT || sop == Op::PUSH_FLOAT) scan += 8;
                else if (sop == Op::CALL || sop == Op::CALL_METHOD) scan += 6;
                else if (sop == Op::HW_MUTEX_OP) scan += 5;
                else if (sop == Op::HW_ATOMIC_ADD) scan += (scan < codeSize && code[scan] == 1) ? 5 : 1;
                else if (sop == Op::PUSH_STR || sop == Op::PUSH_BYTES || sop == Op::LOAD_GLOBAL || sop == Op::STORE_GLOBAL ||
                         sop == Op::JMP_IF_FALSE || sop == Op::JMP_IF_TRUE || sop == Op::MAKE_LIST || sop == Op::MAKE_MAP ||
                         sop == Op::PROP_GET || sop == Op::TRY_PUSH || sop == Op::DEF_FORMAT || sop == Op::CONST_LOCK ||
                         sop == Op::FN_ADDR || sop == Op::MORPH_LOAD || sop == Op::MORPH_PATCH) scan += 4;
                else if (sop == Op::LOAD_LOCAL || sop == Op::STORE_LOCAL || sop == Op::SCREEN_COLOR || sop == Op::PRINT) scan += 2;
                else if (sop == Op::RAW_ASM && scan + 2 <= codeSize) { uint16_t rl = BytecodeModule::readU16(code, codeSize, scan); scan += rl; }
                else if (sop == Op::PUSH_BOOL || sop == Op::LIST_REMOVE || sop == Op::BUF_PACK || sop == Op::BUF_PATCH ||
                         sop == Op::RAM_READ || sop == Op::RAM_WRITE || sop == Op::REG_GET || sop == Op::REG_SET ||
                         sop == Op::PORT_OUT || sop == Op::PORT_IN || sop == Op::SCREEN_CLEAR || sop == Op::CPU_INT ||
                         sop == Op::OS_OP || sop == Op::SANDBOX_OP || sop == Op::HW_CTRL || sop == Op::HW_DESC ||
                         sop == Op::HW_PAGE_MAP || sop == Op::HW_OS_MODE || sop == Op::HW_SIMD || sop == Op::HW_DISK_IO ||
                         sop == Op::NET_OP || sop == Op::CONC_OP || sop == Op::FILE_IO_OP || sop == Op::OS_GFX_OP ||
                         sop == Op::OS_DISK_FS || sop == Op::FFI_OP || sop == Op::HW_SMP_OP || sop == Op::HW_NIC_OP ||
                         sop == Op::IMMUNE_OP || sop == Op::CAPSULE_OP || sop == Op::VAULT_OP || sop == Op::CYCLE_OP) scan += 1;
            }
            std::vector<uint32_t> openLoopExits;

            while (ip < endIp) {
                while (!openIfEnds.empty() && ip >= openIfEnds.back()) {
                    body.push_back(0x0B); // end if
                    openIfEnds.pop_back();
                }
                auto lhit = loopHeaders.find(static_cast<uint32_t>(ip));
                if (lhit != loopHeaders.end()) {
                    body.push_back(0x02); body.push_back(0x40); // block (void) -> break target (depth 1)
                    body.push_back(0x03); body.push_back(0x40); // loop  (void) -> continue target (depth 0)
                    openLoopExits.push_back(lhit->second);
                }
                size_t instrStartIp = ip;
                Op op = static_cast<Op>(BytecodeModule::readU8(code, codeSize, ip));
                switch (op) {
                    case Op::NOP: break;
                    case Op::PUSH_INT: {
                        int64_t v = static_cast<int64_t>(BytecodeModule::readU64(code, codeSize, ip));
                        body.push_back(0x42); writeSleb(body, v); // i64.const
                        break;
                    }
                    case Op::PUSH_BOOL: {
                        uint8_t b = BytecodeModule::readU8(code, codeSize, ip);
                        body.push_back(0x42); writeSleb(body, b ? 1 : 0);
                        break;
                    }
                    case Op::PUSH_NULL:
                        body.push_back(0x42); writeSleb(body, 0);
                        break;
                    case Op::LOAD_LOCAL: {
                        uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                        body.push_back(0x20); writeUleb(body, slot); // local.get
                        break;
                    }
                    case Op::STORE_LOCAL: {
                        uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                        body.push_back(0x21); writeUleb(body, slot); // local.set
                        break;
                    }
                    case Op::POP:     body.push_back(0x1A); break; // drop
                    case Op::ADD:     body.push_back(0x7C); break; // i64.add
                    case Op::SUB:     body.push_back(0x7D); break; // i64.sub
                    case Op::MUL:     body.push_back(0x7E); break; // i64.mul
                    case Op::DIV:     body.push_back(0x7F); break; // i64.div_s
                    case Op::MOD:     body.push_back(0x81); break; // i64.rem_s
                    case Op::NEG:
                        body.push_back(0x42); writeSleb(body, -1);
                        body.push_back(0x7E); // i64.mul by -1
                        break;
                    case Op::NOT:
                        body.push_back(0x50); // i64.eqz -> i32
                        body.push_back(0xAC); // i64.extend_i32_s
                        break;
                    case Op::BIT_AND: body.push_back(0x83); break; // i64.and
                    case Op::BIT_OR:  body.push_back(0x84); break; // i64.or
                    case Op::BIT_XOR: body.push_back(0x85); break; // i64.xor
                    case Op::SHL:     body.push_back(0x86); break; // i64.shl
                    case Op::SHR:     body.push_back(0x87); break; // i64.shr_s
                    case Op::EQ:      body.push_back(0x51); body.push_back(0xAC); break;
                    case Op::NEQ:     body.push_back(0x52); body.push_back(0xAC); break;
                    case Op::LT:      body.push_back(0x53); body.push_back(0xAC); break;
                    case Op::LTE:     body.push_back(0x57); body.push_back(0xAC); break;
                    case Op::GT:      body.push_back(0x55); body.push_back(0xAC); break;
                    case Op::GTE:     body.push_back(0x59); body.push_back(0xAC); break;
                    case Op::JMP_IF_FALSE: {
                        uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                        if (!openLoopExits.empty() && target == openLoopExits.back()) {
                            // Loop exit condition: if cond == 0, break out of enclosing `block` (depth 1)!
                            body.push_back(0x50); // i64.eqz -> i32
                            body.push_back(0x0D); writeUleb(body, 1); // br_if 1
                        } else {
                            body.push_back(0x42); writeSleb(body, 0);
                            body.push_back(0x52); // i64.ne -> i32
                            body.push_back(0x04); body.push_back(0x40); // if (void)
                            openIfEnds.push_back(target);
                        }
                        break;
                    }
                    case Op::JMP: {
                        uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                        if (loopBackJmps.count(static_cast<uint32_t>(instrStartIp))) {
                            // Loop back-edge: continue loop (`br 0`), then close `loop` and `block`!
                            body.push_back(0x0C); writeUleb(body, 0); // br 0
                            body.push_back(0x0B); // end loop
                            body.push_back(0x0B); // end block
                            if (!openLoopExits.empty()) openLoopExits.pop_back();
                        } else if (!openIfEnds.empty() && ip == openIfEnds.back() && target > ip) {
                            body.push_back(0x05); // else
                            openIfEnds.back() = target;
                        }
                        break;
                    }
                    case Op::CALL: {
                        uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                        uint16_t argc = BytecodeModule::readU16(code, codeSize, ip);
                        const std::string& callee = mod.stringPool.at(nameIdx);
                        auto it = fnIndexMap.find(callee);
                        if (it != fnIndexMap.end()) {
                            body.push_back(0x10); writeUleb(body, it->second); // call
                        } else {
                            for (uint16_t a = 0; a < argc; ++a) body.push_back(0x1A); // drop unused args
                            body.push_back(0x42); writeSleb(body, 0);
                        }
                        break;
                    }
                    case Op::RET:
                        body.push_back(0x0F); // return
                        break;
                    // Properly skip operands of any non-WASM opcodes so `ip` NEVER desyncs!
                    case Op::PUSH_FLOAT:
                        ip += 8; body.push_back(0x42); writeSleb(body, 0); break;
                    case Op::PUSH_STR: case Op::PUSH_BYTES: case Op::LOAD_GLOBAL: case Op::STORE_GLOBAL:
                    case Op::JMP_IF_TRUE: case Op::MAKE_LIST: case Op::MAKE_MAP: case Op::PROP_GET:
                    case Op::TRY_PUSH: case Op::DEF_FORMAT: case Op::CONST_LOCK: case Op::FN_ADDR:
                    case Op::MORPH_LOAD: case Op::MORPH_PATCH:
                        ip += 4; break;
                    case Op::HW_MUTEX_OP:
                        ip += 5; break;
                    case Op::HW_ATOMIC_ADD:
                        ip += (ip < codeSize && code[ip] == 1) ? 5 : 1; break;
                    case Op::CALL_METHOD:
                        ip += 6; break;
                    case Op::SCREEN_COLOR: case Op::PRINT: {
                        uint16_t cnt = BytecodeModule::readU16(code, codeSize, ip);
                        if (op == Op::PRINT) for (uint16_t a = 0; a < cnt; ++a) body.push_back(0x1A);
                        break;
                    }
                    case Op::RAW_ASM: {
                        uint16_t rlen = BytecodeModule::readU16(code, codeSize, ip);
                        ip += rlen;
                        break;
                    }
                    case Op::LIST_REMOVE: case Op::BUF_PACK: case Op::BUF_PATCH:
                    case Op::RAM_READ: case Op::RAM_WRITE: case Op::REG_GET: case Op::REG_SET:
                    case Op::PORT_OUT: case Op::PORT_IN: case Op::SCREEN_CLEAR: case Op::CPU_INT:
                    case Op::OS_OP: case Op::SANDBOX_OP: case Op::HW_CTRL: case Op::HW_DESC:
                    case Op::HW_PAGE_MAP: case Op::HW_OS_MODE: case Op::HW_SIMD: case Op::HW_DISK_IO:
                    case Op::NET_OP: case Op::CONC_OP: case Op::FILE_IO_OP: case Op::OS_GFX_OP: case Op::OS_DISK_FS:
                    case Op::FFI_OP: case Op::HW_SMP_OP: case Op::HW_NIC_OP:
                    case Op::IMMUNE_OP: case Op::CAPSULE_OP: case Op::VAULT_OP: case Op::CYCLE_OP:
                        ip += 1; break;
                    default:
                        break;
                }
            }
            while (!openIfEnds.empty()) {
                body.push_back(0x0B);
                openIfEnds.pop_back();
            }
            body.push_back(0x42); writeSleb(body, 0); // fallback i64.const 0
            body.push_back(0x0B); // end func

            writeUleb(csec, body.size());
            csec.insert(csec.end(), body.begin(), body.end());
        }
        addSection(wasm, 10, csec);
    }

    return wasm;
}

// ============================================================================
// Zvan v11.0 100% Real NASM-Assemblable Intel-Syntax x86-64 Assembly Emitter
// (`zavn -S file.zvan` -> `nasm -f win64 file.asm -o file.obj && gcc file.obj -o file.exe`)
// ============================================================================
inline std::string generateIntelAsmX64(const BytecodeModule& mod) {
    std::ostringstream out;
    out << "; ==========================================================================\n";
    out << "; Generated by Zvan Compiler (zavn -S) — 100% Real NASM x86-64 Assembly\n";
    out << "; Assemble & Link: nasm -f win64 <file>.asm -o <file>.obj && gcc <file>.obj -o <file>.exe\n";
    out << "; ==========================================================================\n";
    out << "bits 64\n";
    out << "default rel\n\n";

    std::set<std::string> externSyms = {"GetStdHandle", "WriteFile", "ExitProcess"};
    std::map<std::string, ExternFuncDef> externMap;
    out << "extern GetStdHandle, WriteFile, ExitProcess\n";
    for (const auto& ef : mod.externFuncs) {
        externMap[ef.name] = ef;
        if (externSyms.insert(ef.symbolName).second) {
            out << "extern " << ef.symbolName << " ; from \"" << ef.dllName << "\"\n";
        }
    }

    out << "\nsection .data\n";
    for (size_t i = 0; i < mod.stringPool.size(); ++i) {
        out << "    str_" << i << ": db ";
        const std::string& s = mod.stringPool[i];
        bool inQuotes = false, needComma = false;
        for (unsigned char ch : s) {
            if (ch >= 32 && ch <= 126 && ch != '"' && ch != '\\') {
                if (!inQuotes) { if (needComma) out << ", "; out << "\""; inQuotes = true; }
                out << static_cast<char>(ch);
            } else {
                if (inQuotes) { out << "\""; inQuotes = false; needComma = true; }
                if (needComma) out << ", ";
                out << static_cast<int>(ch);
                needComma = true;
            }
        }
        if (inQuotes) { out << "\""; needComma = true; }
        if (needComma) out << ", ";
        out << "0\n";
    }

    const uint8_t* code = mod.code.data();
    const size_t n = mod.code.size();

    // Map function bytecode ranges (skipping their bodies in `main:`)
    std::vector<std::pair<uint32_t, uint32_t>> fnRanges;
    for (const auto& fn : mod.functions) {
        if (fn.codeOffset >= 5 && code[fn.codeOffset - 5] == static_cast<uint8_t>(Op::JMP)) {
            size_t p = fn.codeOffset - 4;
            uint32_t endOff = BytecodeModule::readU32(code, n, p);
            fnRanges.push_back({fn.codeOffset, endOff});
        }
    }

    std::set<std::string> globalNames;
    std::set<uint32_t> labelTargets;
    for (size_t ip = 0; ip < n; ) {
        Op op = static_cast<Op>(BytecodeModule::readU8(code, n, ip));
        switch (op) {
            case Op::LOAD_GLOBAL: case Op::STORE_GLOBAL: {
                uint32_t idx = BytecodeModule::readU32(code, n, ip);
                if (idx < mod.stringPool.size()) globalNames.insert(mod.stringPool[idx]);
                break;
            }
            case Op::JMP: case Op::JMP_IF_FALSE: case Op::JMP_IF_TRUE: case Op::TRY_PUSH: {
                uint32_t tgt = BytecodeModule::readU32(code, n, ip);
                labelTargets.insert(tgt);
                break;
            }
            case Op::PUSH_INT: case Op::PUSH_FLOAT: ip += 8; break;
            case Op::CALL: case Op::CALL_METHOD: ip += 6; break;
            case Op::HW_MUTEX_OP: ip += 5; break;
            case Op::HW_ATOMIC_ADD: ip += (ip < n && code[ip] == 1) ? 5 : 1; break;
            case Op::PUSH_STR: case Op::PUSH_BYTES: case Op::MAKE_LIST: case Op::MAKE_MAP:
            case Op::PROP_GET: case Op::DEF_FORMAT: case Op::CONST_LOCK: case Op::FN_ADDR:
            case Op::MORPH_LOAD: case Op::MORPH_PATCH: ip += 4; break;
            case Op::LOAD_LOCAL: case Op::STORE_LOCAL: case Op::SCREEN_COLOR: case Op::PRINT: ip += 2; break;
            case Op::RAW_ASM: { uint16_t rl = BytecodeModule::readU16(code, n, ip); ip += rl; break; }
            case Op::PUSH_BOOL: case Op::LIST_REMOVE: case Op::BUF_PACK: case Op::BUF_PATCH:
            case Op::RAM_READ: case Op::RAM_WRITE: case Op::REG_GET: case Op::REG_SET:
            case Op::PORT_OUT: case Op::PORT_IN: case Op::SCREEN_CLEAR: case Op::CPU_INT:
            case Op::OS_OP: case Op::SANDBOX_OP: case Op::HW_CTRL: case Op::HW_DESC:
            case Op::HW_PAGE_MAP: case Op::HW_OS_MODE: case Op::HW_SIMD: case Op::HW_DISK_IO:
            case Op::NET_OP: case Op::CONC_OP: case Op::FILE_IO_OP: case Op::OS_GFX_OP: case Op::OS_DISK_FS:
            case Op::FFI_OP: case Op::HW_SMP_OP: case Op::HW_NIC_OP:
            case Op::IMMUNE_OP: case Op::CAPSULE_OP: case Op::VAULT_OP: case Op::CYCLE_OP: ip += 1; break;
            default: break;
        }
    }

    out << "\nsection .bss\n";
    out << "    zvan_stdout:  resq 1\n";
    out << "    zvan_bump:    resq 1\n";
    out << "    zvan_scratch: resb 64\n";
    for (const auto& g : globalNames) out << "    g_" << g << ": resq 1\n";
    out << "    zvan_arena:   resb 4194304 ; 4MB Zero-GC flat RAM\n";

    // Value type tags (0=INT64, 1=CSTR_PTR)
    std::vector<int> tagStack;
    std::map<std::string, int> globalTags;
    std::map<uint16_t, int> localTags;
    auto pushT = [&](int t) { tagStack.push_back(t); };
    auto popT  = [&]() -> int { if (tagStack.empty()) return 0; int t = tagStack.back(); tagStack.pop_back(); return t; };
    auto emitAlignedCall = [&](const std::string& sym) {
        out << "    push r15\n    mov r15, rsp\n    and rsp, -16\n    sub rsp, 32\n"
            << "    call " << sym << "\n"
            << "    mov rsp, r15\n    pop r15\n";
    };

    auto emitRange = [&](size_t startIp, size_t endIp, bool isFnBody) {
        size_t ip = startIp;
        while (ip < endIp && ip < n) {
            if (labelTargets.count(static_cast<uint32_t>(ip))) out << ".L_" << ip << ":\n";
            Op op = static_cast<Op>(BytecodeModule::readU8(code, n, ip));
            switch (op) {
                case Op::NOP: break;
                case Op::PUSH_NULL: out << "    xor eax, eax\n    push rax\n"; pushT(0); break;
                case Op::PUSH_BOOL: {
                    uint8_t b = BytecodeModule::readU8(code, n, ip);
                    out << "    mov rax, " << (b ? 1 : 0) << "\n    push rax\n"; pushT(0); break;
                }
                case Op::PUSH_INT: {
                    int64_t v = static_cast<int64_t>(BytecodeModule::readU64(code, n, ip));
                    out << "    mov rax, " << v << "\n    push rax\n"; pushT(0); break;
                }
                case Op::PUSH_FLOAT: {
                    uint64_t bits = BytecodeModule::readU64(code, n, ip);
                    double d = 0.0; std::memcpy(&d, &bits, 8);
                    out << "    mov rax, 0x" << std::hex << bits << std::dec << " ; f64 " << d << "\n    push rax\n"; pushT(0); break;
                }
                case Op::PUSH_STR: {
                    uint32_t idx = BytecodeModule::readU32(code, n, ip);
                    out << "    lea rax, [str_" << idx << "]\n    push rax\n"; pushT(1); break;
                }
                case Op::POP: popT(); out << "    add rsp, 8\n"; break;
                case Op::DUP: {
                    int t = tagStack.empty() ? 0 : tagStack.back();
                    out << "    mov rax, [rsp]\n    push rax\n"; pushT(t); break;
                }
                case Op::LOAD_GLOBAL: {
                    uint32_t idx = BytecodeModule::readU32(code, n, ip);
                    const std::string& gn = mod.stringPool.at(idx);
                    out << "    mov rax, [g_" << gn << "]\n    push rax\n";
                    pushT(globalTags.count(gn) ? globalTags[gn] : 0);
                    break;
                }
                case Op::STORE_GLOBAL: {
                    uint32_t idx = BytecodeModule::readU32(code, n, ip);
                    const std::string& gn = mod.stringPool.at(idx);
                    globalTags[gn] = popT();
                    out << "    pop rax\n    mov [g_" << gn << "], rax\n";
                    break;
                }
                case Op::LOAD_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, n, ip);
                    out << "    mov rax, [rbp - " << ((slot + 1) * 8) << "]\n    push rax\n";
                    pushT(localTags.count(slot) ? localTags[slot] : 0);
                    break;
                }
                case Op::STORE_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, n, ip);
                    localTags[slot] = popT();
                    out << "    pop rax\n    mov [rbp - " << ((slot + 1) * 8) << "], rax\n";
                    break;
                }
                case Op::ADD: {
                    int tR = popT(), tL = popT();
                    if (tL == 1 && tR == 1) {
                        out << "    pop rdx\n    pop rcx\n";
                        emitAlignedCall("zvan_str_concat");
                        out << "    push rax\n";
                        pushT(1);
                    } else {
                        out << "    pop rcx\n    pop rax\n    add rax, rcx\n    push rax\n";
                        pushT(0);
                    }
                    break;
                }
                case Op::SUB:     popT(); popT(); out << "    pop rcx\n    pop rax\n    sub rax, rcx\n    push rax\n"; pushT(0); break;
                case Op::MUL:     popT(); popT(); out << "    pop rcx\n    pop rax\n    imul rax, rcx\n    push rax\n"; pushT(0); break;
                case Op::DIV:     popT(); popT(); out << "    pop rcx\n    pop rax\n    cqo\n    idiv rcx\n    push rax\n"; pushT(0); break;
                case Op::MOD:     popT(); popT(); out << "    pop rcx\n    pop rax\n    cqo\n    idiv rcx\n    push rdx\n"; pushT(0); break;
                case Op::NEG:     popT(); out << "    pop rax\n    neg rax\n    push rax\n"; pushT(0); break;
                case Op::BIT_AND: popT(); popT(); out << "    pop rcx\n    pop rax\n    and rax, rcx\n    push rax\n"; pushT(0); break;
                case Op::BIT_OR:  popT(); popT(); out << "    pop rcx\n    pop rax\n    or rax, rcx\n    push rax\n"; pushT(0); break;
                case Op::BIT_XOR: popT(); popT(); out << "    pop rcx\n    pop rax\n    xor rax, rcx\n    push rax\n"; pushT(0); break;
                case Op::BIT_NOT: popT(); out << "    pop rax\n    not rax\n    push rax\n"; pushT(0); break;
                case Op::SHL:     popT(); popT(); out << "    pop rcx\n    pop rax\n    shl rax, cl\n    push rax\n"; pushT(0); break;
                case Op::SHR:     popT(); popT(); out << "    pop rcx\n    pop rax\n    sar rax, cl\n    push rax\n"; pushT(0); break;
                case Op::EQ:  popT(); popT(); out << "    pop rcx\n    pop rax\n    cmp rax, rcx\n    sete al\n    movzx rax, al\n    push rax\n"; pushT(0); break;
                case Op::NEQ: popT(); popT(); out << "    pop rcx\n    pop rax\n    cmp rax, rcx\n    setne al\n    movzx rax, al\n    push rax\n"; pushT(0); break;
                case Op::LT:  popT(); popT(); out << "    pop rcx\n    pop rax\n    cmp rax, rcx\n    setl al\n    movzx rax, al\n    push rax\n"; pushT(0); break;
                case Op::LTE: popT(); popT(); out << "    pop rcx\n    pop rax\n    cmp rax, rcx\n    setle al\n    movzx rax, al\n    push rax\n"; pushT(0); break;
                case Op::GT:  popT(); popT(); out << "    pop rcx\n    pop rax\n    cmp rax, rcx\n    setg al\n    movzx rax, al\n    push rax\n"; pushT(0); break;
                case Op::GTE: popT(); popT(); out << "    pop rcx\n    pop rax\n    cmp rax, rcx\n    setge al\n    movzx rax, al\n    push rax\n"; pushT(0); break;
                case Op::NOT: popT(); out << "    pop rax\n    test rax, rax\n    sete al\n    movzx rax, al\n    push rax\n"; pushT(0); break;
                case Op::JMP: {
                    uint32_t tgt = BytecodeModule::readU32(code, n, ip);
                    if (tgt != ip) out << "    jmp .L_" << tgt << "\n";
                    break;
                }
                case Op::JMP_IF_FALSE: {
                    uint32_t tgt = BytecodeModule::readU32(code, n, ip);
                    popT(); out << "    pop rax\n    test rax, rax\n    jz .L_" << tgt << "\n"; break;
                }
                case Op::JMP_IF_TRUE: {
                    uint32_t tgt = BytecodeModule::readU32(code, n, ip);
                    popT(); out << "    pop rax\n    test rax, rax\n    jnz .L_" << tgt << "\n"; break;
                }
                case Op::ALLOC_RAW: {
                    popT();
                    out << "    pop rcx\n    add rcx, 15\n    and rcx, -16\n"
                        << "    mov rax, [zvan_bump]\n    lea rdx, [rax + rcx]\n    mov [zvan_bump], rdx\n    push rax\n";
                    pushT(0);
                    break;
                }
                case Op::FREE_RAW: popT(); out << "    add rsp, 8 ; free\n"; break;
                case Op::FFI_OP:   BytecodeModule::readU8(code, n, ip); popT(); popT(); popT(); popT(); out << "    add rsp, 32\n"; break;
                case Op::RAM_READ: {
                    uint8_t w = BytecodeModule::readU8(code, n, ip);
                    popT();
                    out << "    pop rcx\n    lea rdx, [zvan_arena]\n";
                    if (w == 1)      out << "    movzx rax, byte [rdx + rcx]\n";
                    else if (w == 2) out << "    movzx rax, word [rdx + rcx]\n";
                    else if (w == 4) out << "    mov eax, dword [rdx + rcx]\n";
                    else             out << "    mov rax, qword [rdx + rcx]\n";
                    out << "    push rax\n";
                    pushT(0);
                    break;
                }
                case Op::RAM_WRITE: {
                    uint8_t w = BytecodeModule::readU8(code, n, ip);
                    popT(); popT();
                    out << "    pop rax\n    pop rcx\n    lea rdx, [zvan_arena]\n";
                    if (w == 1)      out << "    mov byte [rdx + rcx], al\n";
                    else if (w == 2) out << "    mov word [rdx + rcx], ax\n";
                    else if (w == 4) out << "    mov dword [rdx + rcx], eax\n";
                    else             out << "    mov qword [rdx + rcx], rax\n";
                    break;
                }
                case Op::RDTSC: out << "    rdtsc\n    shl rdx, 32\n    or rax, rdx\n    push rax\n"; pushT(0); break;
                case Op::RAW_ASM: {
                    uint16_t rl = BytecodeModule::readU16(code, n, ip);
                    out << "    db ";
                    for (uint16_t k = 0; k < rl && ip < n; ++k) {
                        if (k > 0) out << ", ";
                        out << "0x" << std::hex << static_cast<int>(code[ip++]) << std::dec;
                    }
                    out << "\n";
                    break;
                }
                case Op::PRINT: {
                    uint16_t argc = BytecodeModule::readU16(code, n, ip);
                    std::vector<int> aTags(argc, 0);
                    for (int ai = static_cast<int>(argc) - 1; ai >= 0; --ai) aTags[static_cast<size_t>(ai)] = popT();
                    for (uint16_t ai = 0; ai < argc; ++ai) {
                        if (ai > 0) emitAlignedCall("zvan_print_space");
                        out << "    mov rcx, [rsp + " << ((argc - 1 - ai) * 8) << "]\n";
                        emitAlignedCall(aTags[ai] == 1 ? "zvan_print_cstr" : "zvan_print_i64");
                    }
                    if (argc > 0) out << "    add rsp, " << (argc * 8) << "\n";
                    emitAlignedCall("zvan_print_nl");
                    break;
                }
                case Op::CALL: {
                    uint32_t idx = BytecodeModule::readU32(code, n, ip);
                    uint16_t argc = BytecodeModule::readU16(code, n, ip);
                    const std::string& fn = mod.stringPool.at(idx);
                    for (uint16_t ai = 0; ai < argc; ++ai) popT();
                    if (fn == "rdtsc" && argc == 0) {
                        out << "    rdtsc\n    shl rdx, 32\n    or rax, rdx\n    push rax\n";
                        pushT(0);
                    } else if (fn == "ram_str" && (argc == 1 || argc == 2)) {
                        if (argc == 2) out << "    add rsp, 8\n";
                        out << "    pop rax\n    lea rcx, [zvan_arena]\n    add rax, rcx\n    push rax\n";
                        pushT(1);
                    } else if (fn == "abs" && argc == 1) {
                        out << "    pop rax\n    mov rcx, rax\n    neg rcx\n    cmovg rax, rcx\n    push rax\n";
                        pushT(0);
                    } else if (externMap.count(fn)) {
                        // Real Win64 Microsoft ABI call to external DLL symbol!
                        if (argc >= 1) out << "    mov rcx, [rsp + " << ((argc - 1) * 8) << "]\n";
                        if (argc >= 2) out << "    mov rdx, [rsp + " << ((argc - 2) * 8) << "]\n";
                        if (argc >= 3) out << "    mov r8,  [rsp + " << ((argc - 3) * 8) << "]\n";
                        if (argc >= 4) out << "    mov r9,  [rsp + " << ((argc - 4) * 8) << "]\n";
                        if (argc > 0)  out << "    add rsp, " << (argc * 8) << "\n";
                        emitAlignedCall(externMap[fn].symbolName);
                        out << "    push rax\n";
                        pushT(0);
                    } else {
                        out << "    call fn_" << fn << "\n";
                        if (argc > 0) out << "    add rsp, " << (argc * 8) << "\n";
                        out << "    push rax\n";
                        pushT(0);
                    }
                    break;
                }
                case Op::RET: {
                    popT();
                    if (isFnBody) {
                        out << "    pop rax\n    mov rsp, rbp\n    pop rbp\n    ret\n";
                    } else {
                        out << "    pop rcx\n    and rsp, -16\n    sub rsp, 32\n    call ExitProcess\n";
                    }
                    break;
                }
                case Op::HALT:
                    out << "    xor ecx, ecx\n    and rsp, -16\n    sub rsp, 32\n    call ExitProcess\n";
                    break;
                default: {
                    if (op == Op::PUSH_BYTES || op == Op::MAKE_LIST || op == Op::MAKE_MAP || op == Op::PROP_GET ||
                        op == Op::TRY_PUSH || op == Op::DEF_FORMAT || op == Op::CONST_LOCK || op == Op::FN_ADDR ||
                        op == Op::MORPH_LOAD || op == Op::MORPH_PATCH) ip += 4;
                    else if (op == Op::CALL_METHOD) ip += 6;
                    else if (op == Op::HW_MUTEX_OP) ip += 5;
                    else if (op == Op::HW_ATOMIC_ADD) ip += (ip < n && code[ip] == 1) ? 5 : 1;
                    else if (op == Op::SCREEN_COLOR) ip += 2;
                    else if (op == Op::LIST_REMOVE || op == Op::BUF_PACK || op == Op::BUF_PATCH ||
                             op == Op::REG_GET || op == Op::REG_SET || op == Op::PORT_OUT || op == Op::PORT_IN ||
                             op == Op::SCREEN_CLEAR || op == Op::CPU_INT || op == Op::OS_OP || op == Op::SANDBOX_OP ||
                             op == Op::HW_CTRL || op == Op::HW_DESC || op == Op::HW_PAGE_MAP || op == Op::HW_OS_MODE ||
                             op == Op::HW_SIMD || op == Op::HW_DISK_IO || op == Op::NET_OP || op == Op::CONC_OP ||
                             op == Op::FILE_IO_OP || op == Op::OS_GFX_OP || op == Op::OS_DISK_FS ||
                             op == Op::HW_SMP_OP || op == Op::HW_NIC_OP ||
                             op == Op::IMMUNE_OP || op == Op::CAPSULE_OP || op == Op::VAULT_OP || op == Op::CYCLE_OP) ip += 1;
                    break;
                }
            }
        }
    };

    out << "\nsection .text\n";
    out << "global main\n\n";
    out << "main:\n";
    out << "    push rbp\n    mov rbp, rsp\n";
    out << "    mov rax, 0x200000\n    mov [zvan_bump], rax\n";
    out << "    sub rsp, 32\n    mov ecx, -11\n    call GetStdHandle\n    mov [zvan_stdout], rax\n    add rsp, 32\n";

    std::sort(fnRanges.begin(), fnRanges.end());
    size_t pos = 0;
    for (const auto& r : fnRanges) {
        if (pos < r.first) {
            // Skip the 5-byte `JMP afterFn` right before `r.first`
            size_t stopAt = (r.first >= 5 && code[r.first - 5] == static_cast<uint8_t>(Op::JMP)) ? (r.first - 5) : r.first;
            if (pos < stopAt) emitRange(pos, stopAt, false);
        }
        pos = r.second;
    }
    if (pos < n) emitRange(pos, n, false);
    out << "    xor ecx, ecx\n    and rsp, -16\n    sub rsp, 32\n    call ExitProcess\n";

    // Emit each user function cleanly AFTER main with proper frame allocation & argument copy!
    for (const auto& fn : mod.functions) {
        uint32_t fnEnd = static_cast<uint32_t>(n);
        for (const auto& r : fnRanges) if (r.first == fn.codeOffset) { fnEnd = r.second; break; }
        uint32_t frameBytes = ((static_cast<uint32_t>(std::max<uint16_t>(fn.localCount, fn.arity)) * 8U) + 15U) & ~15U;
        out << "\nfn_" << fn.name << ":\n";
        out << "    push rbp\n    mov rbp, rsp\n";
        if (frameBytes > 0) out << "    sub rsp, " << frameBytes << "\n";
        for (uint16_t i = 0; i < fn.arity; ++i) {
            uint32_t srcDisp = 16U + static_cast<uint32_t>((fn.arity - 1 - i) * 8U);
            uint32_t dstDisp = static_cast<uint32_t>((i + 1) * 8U);
            out << "    mov rax, [rbp + " << srcDisp << "]\n    mov [rbp - " << dstDisp << "], rax\n";
        }
        localTags.clear();
        tagStack.clear();
        emitRange(fn.codeOffset, fnEnd, true);
    }

    // Built-in Zero-CRT Win64 NASM Runtime Helpers (so NASM + linker works 100% standalone!)
    out << "\n; ==================== ZVAN ZERO-CRT x86-64 RUNTIME HELPERS ====================\n";
    out << "zvan_write_buf:\n"
        << "    sub rsp, 56\n"
        << "    mov r8, rdx\n"
        << "    mov rdx, rsi\n"
        << "    mov rcx, [zvan_stdout]\n"
        << "    lea r9, [rsp + 40]\n"
        << "    mov qword [rsp + 32], 0\n"
        << "    call WriteFile\n"
        << "    add rsp, 56\n"
        << "    ret\n\n";
    out << "zvan_print_cstr:\n"
        << "    mov rsi, rcx\n"
        << "    xor edx, edx\n"
        << ".len_lp:\n"
        << "    cmp byte [rsi + rdx], 0\n"
        << "    je .len_dn\n"
        << "    inc rdx\n"
        << "    jmp .len_lp\n"
        << ".len_dn:\n"
        << "    jmp zvan_write_buf\n\n";
    out << "zvan_print_i64:\n"
        << "    lea rdi, [zvan_scratch + 63]\n"
        << "    mov byte [rdi], 0\n"
        << "    mov rax, rcx\n"
        << "    xor r9d, r9d\n"
        << "    test rax, rax\n"
        << "    jge .pos\n"
        << "    neg rax\n"
        << "    mov r9d, 1\n"
        << ".pos:\n"
        << "    mov r10, 10\n"
        << ".dig:\n"
        << "    xor edx, edx\n"
        << "    div r10\n"
        << "    add dl, '0'\n"
        << "    dec rdi\n"
        << "    mov [rdi], dl\n"
        << "    test rax, rax\n"
        << "    jnz .dig\n"
        << "    test r9d, r9d\n"
        << "    jz .out\n"
        << "    dec rdi\n"
        << "    mov byte [rdi], '-'\n"
        << ".out:\n"
        << "    mov rcx, rdi\n"
        << "    jmp zvan_print_cstr\n\n";
    out << "zvan_print_space:\n"
        << "    lea rsi, [zvan_scratch]\n"
        << "    mov byte [rsi], ' '\n"
        << "    mov edx, 1\n"
        << "    jmp zvan_write_buf\n\n";
    out << "zvan_print_nl:\n"
        << "    lea rsi, [zvan_scratch]\n"
        << "    mov byte [rsi], 10\n"
        << "    mov edx, 1\n"
        << "    jmp zvan_write_buf\n\n";
    out << "zvan_str_concat:\n"
        << "    push rbx\n    push rsi\n    push rdi\n"
        << "    lea r8, [zvan_arena]\n"
        << "    mov rax, [zvan_bump]\n"
        << "    lea rbx, [r8 + rax]\n"
        << "    mov rdi, rbx\n"
        << "    mov rsi, rcx\n"
        << ".c1:\n"
        << "    mov al, [rsi]\n    test al, al\n    jz .c2\n    mov [rdi], al\n    inc rsi\n    inc rdi\n    jmp .c1\n"
        << ".c2:\n"
        << "    mov rsi, rdx\n"
        << ".c2_lp:\n"
        << "    mov al, [rsi]\n    mov [rdi], al\n    inc rsi\n    inc rdi\n    test al, al\n    jnz .c2_lp\n"
        << "    sub rdi, r8\n    add rdi, 7\n    and rdi, -8\n    mov [zvan_bump], rdi\n"
        << "    mov rax, rbx\n"
        << "    pop rdi\n    pop rsi\n    pop rbx\n    ret\n";

    std::string rawAsm = out.str();
    auto replaceAll = [](std::string& s, const std::string& from, const std::string& to) {
        size_t pos = 0;
        while ((pos = s.find(from, pos)) != std::string::npos) {
            s.replace(pos, from.size(), to);
            pos += to.size();
        }
    };
    replaceAll(rawAsm, "    push rax\n    pop rax\n", "");
    replaceAll(rawAsm, "    push rax\n    pop rcx\n", "    mov rcx, rax\n");
    return rawAsm;
}

// ============================================================================
// Zvan v13.0 — Zvan-to-Bit Pure Roman Urdu Assembly Emitter (`zavn -t bit`)
// Emits 100% Pure Roman Urdu `.bit` code assembled directly by our own `bit.exe`
// Zero NASM! Zero GCC! Zero External Assembler!
// ============================================================================
inline std::string generateBitRomanUrdu(const BytecodeModule& mod) {
    std::ostringstream out;
    out << "# ==========================================================================\n";
    out << "# Generated by Zvan Compiler (zavn -t bit) — Pure Roman Urdu Bit Assembly\n";
    out << "# Assemble directly with our own Bit Assembler: bit.exe <file>.bit -o <file>.exe\n";
    out << "# ==========================================================================\n\n";

    // Map global names to sequential 8-byte slots in [reg11 + idx*8]
    std::map<uint32_t, int> globalSlot;
    int nextGlobal = 0;
    auto getGlobalSlot = [&](uint32_t nameIdx) -> int {
        auto it = globalSlot.find(nameIdx);
        if (it != globalSlot.end()) return it->second;
        int s = nextGlobal++;
        globalSlot[nameIdx] = s;
        return s;
    };

    // Pre-scan globals & jump targets
    std::set<uint32_t> jumpTargets;
    using FnT = decltype(mod.functions)::value_type;
    std::map<uint32_t, const FnT*> fnByOffset;
    std::map<uint32_t, uint32_t> fnEndByStart;
    for (const auto& f : mod.functions) {
        fnByOffset[f.codeOffset] = &f;
        if (f.codeOffset >= 5 && mod.code[f.codeOffset - 5] == static_cast<uint8_t>(Op::JMP)) {
            size_t p = f.codeOffset - 4;
            fnEndByStart[f.codeOffset] = BytecodeModule::readU32(mod.code.data(), mod.code.size(), p);
        }
    }

    const uint8_t* code = mod.code.data();
    size_t codeSize = mod.code.size();
    {
        size_t ip = 0;
        while (ip < codeSize) {
            Op op = static_cast<Op>(code[ip++]);
            switch (op) {
                case Op::PUSH_INT: case Op::PUSH_FLOAT: ip += 8; break;
                case Op::PUSH_BOOL: ip += 1; break;
                case Op::LOAD_GLOBAL: case Op::STORE_GLOBAL: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    getGlobalSlot(idx);
                    break;
                }
                case Op::JMP: case Op::JMP_IF_FALSE: case Op::JMP_IF_TRUE: {
                    uint32_t tgt = BytecodeModule::readU32(code, codeSize, ip);
                    jumpTargets.insert(tgt);
                    break;
                }
                case Op::PUSH_STR: case Op::PUSH_BYTES: case Op::MAKE_LIST: case Op::MAKE_MAP:
                case Op::PROP_GET: case Op::TRY_PUSH: case Op::DEF_FORMAT: case Op::CONST_LOCK:
                case Op::FN_ADDR: case Op::MORPH_LOAD: case Op::MORPH_PATCH: ip += 4; break;
                case Op::LOAD_LOCAL: case Op::STORE_LOCAL: case Op::PRINT: case Op::SCREEN_COLOR: ip += 2; break;
                case Op::CALL: case Op::CALL_METHOD: ip += 6; break;
                case Op::RAW_ASM: { uint16_t rl = BytecodeModule::readU16(code, codeSize, ip); ip += rl; break; }
                case Op::HW_MUTEX_OP: ip += 5; break;
                case Op::HW_ATOMIC_ADD: ip += (ip < codeSize && code[ip] == 1) ? 5 : 1; break;
                case Op::LIST_REMOVE: case Op::BUF_PACK: case Op::BUF_PATCH:
                case Op::RAM_READ: case Op::RAM_WRITE: case Op::REG_GET: case Op::REG_SET:
                case Op::PORT_OUT: case Op::PORT_IN: case Op::SCREEN_CLEAR: case Op::CPU_INT:
                case Op::OS_OP: case Op::SANDBOX_OP: case Op::HW_CTRL: case Op::HW_DESC:
                case Op::HW_PAGE_MAP: case Op::HW_OS_MODE: case Op::HW_SIMD: case Op::HW_DISK_IO:
                case Op::NET_OP: case Op::CONC_OP: case Op::FILE_IO_OP: case Op::OS_GFX_OP: case Op::OS_DISK_FS:
                case Op::FFI_OP: case Op::HW_SMP_OP: case Op::HW_NIC_OP:
                case Op::IMMUNE_OP: case Op::CAPSULE_OP: case Op::VAULT_OP: case Op::CYCLE_OP:
                    ip += 1; break;
                default: break;
            }
        }
    }

    int globalsBytes = ((nextGlobal + 2) * 8 + 15) & ~15;
    if (globalsBytes < 16) globalsBytes = 16;

    // Top-level entry setup: allocate globals frame on stack, save base in reg11 (r12)
    out << "# --- Program Shuru (Globals Frame) ---\n";
    out << "stack par bp rakho\n";
    out << "bp ma sp rakho\n";
    out << "stack par reg11 rakho\n";
    out << "sp sa " << globalsBytes << " ghatao\n";
    out << "reg11 ma sp rakho\n\n";

    int cmpSeq = 0;
    bool inFunction = false;
    uint32_t curFnEnd = 0;
    // Track string-ness (1 = CSTR_PTR, 0 = INT64) on eval stack, globals, locals, and function returns
    std::vector<int> strStack;
    std::map<uint32_t, int> globalIsStr;
    std::map<uint16_t, int> localIsStr;
    std::map<std::string, int> fnIsStrRet;
    for (const auto& f : mod.functions) {
        uint32_t fEnd = fnEndByStart.count(f.codeOffset) ? fnEndByStart[f.codeOffset] : static_cast<uint32_t>(codeSize);
        std::vector<int> ts;
        auto tsPop = [&]() -> int { if (ts.empty()) return 0; int v = ts.back(); ts.pop_back(); return v; };
        int retStr = 0;
        for (size_t k = f.codeOffset; k < fEnd && k < codeSize; ) {
            Op op = static_cast<Op>(code[k]);
            if (op == Op::PUSH_STR) { ts.push_back(1); k += 5; }
            else if (op == Op::PUSH_INT || op == Op::PUSH_FLOAT) { ts.push_back(0); k += 9; }
            else if (op == Op::PUSH_BOOL) { ts.push_back(0); k += 2; }
            else if (op == Op::PUSH_NULL) { ts.push_back(0); k += 1; }
            else if (op == Op::ADD) { int r = tsPop(), l = tsPop(); ts.push_back((l || r) ? 1 : 0); k += 1; }
            else if (op == Op::SUB || op == Op::MUL || op == Op::DIV || op == Op::MOD ||
                     op == Op::EQ || op == Op::NEQ || op == Op::LT || op == Op::LTE || op == Op::GT || op == Op::GTE ||
                     op == Op::BIT_AND || op == Op::BIT_OR || op == Op::BIT_XOR || op == Op::SHL || op == Op::SHR) {
                tsPop(); tsPop(); ts.push_back(0); k += 1;
            } else if (op == Op::POP) { tsPop(); k += 1; }
            else if (op == Op::DUP) { ts.push_back(ts.empty() ? 0 : ts.back()); k += 1; }
            else if (op == Op::RET) { if (tsPop()) retStr = 1; k += 1; }
            else if (op == Op::LOAD_LOCAL || op == Op::LOAD_GLOBAL) { ts.push_back(0); k += (op == Op::LOAD_LOCAL) ? 3 : 5; }
            else if (op == Op::STORE_LOCAL || op == Op::STORE_GLOBAL) { tsPop(); k += (op == Op::STORE_LOCAL) ? 3 : 5; }
            else if (op == Op::PRINT) {
                if (k + 3 <= codeSize) { uint16_t cnt = static_cast<uint16_t>(code[k+1]) | (static_cast<uint16_t>(code[k+2]) << 8); for (uint16_t a=0; a<cnt; ++a) tsPop(); }
                k += 3;
            } else if (op == Op::CALL || op == Op::CALL_METHOD) {
                if (k + 7 <= codeSize) { uint16_t argc = static_cast<uint16_t>(code[k+5]) | (static_cast<uint16_t>(code[k+6]) << 8); for (uint16_t a=0; a<argc; ++a) tsPop(); }
                ts.push_back(0); k += 7;
            } else if (op == Op::RAW_ASM && k + 3 <= codeSize) {
                uint16_t rl = static_cast<uint16_t>(code[k+1]) | (static_cast<uint16_t>(code[k+2]) << 8); k += 3 + rl;
            } else if (op == Op::HW_MUTEX_OP) k += 6;
            else if (op == Op::HW_ATOMIC_ADD) k += (k + 1 < codeSize && code[k+1] == 1) ? 6 : 2;
            else if (op == Op::PUSH_BYTES || op == Op::JMP || op == Op::JMP_IF_FALSE || op == Op::JMP_IF_TRUE ||
                     op == Op::MAKE_LIST || op == Op::MAKE_MAP || op == Op::PROP_GET || op == Op::TRY_PUSH ||
                     op == Op::DEF_FORMAT || op == Op::CONST_LOCK || op == Op::FN_ADDR ||
                     op == Op::MORPH_LOAD || op == Op::MORPH_PATCH) k += 5;
            else if (op == Op::SCREEN_COLOR) k += 3;
            else if (op == Op::LIST_REMOVE || op == Op::BUF_PACK || op == Op::BUF_PATCH ||
                     op == Op::RAM_READ || op == Op::RAM_WRITE || op == Op::REG_GET || op == Op::REG_SET ||
                     op == Op::PORT_OUT || op == Op::PORT_IN || op == Op::SCREEN_CLEAR || op == Op::CPU_INT ||
                     op == Op::OS_OP || op == Op::SANDBOX_OP || op == Op::HW_CTRL || op == Op::HW_DESC ||
                     op == Op::HW_PAGE_MAP || op == Op::HW_OS_MODE || op == Op::HW_SIMD || op == Op::HW_DISK_IO ||
                     op == Op::NET_OP || op == Op::CONC_OP || op == Op::FILE_IO_OP || op == Op::OS_GFX_OP || op == Op::OS_DISK_FS ||
                     op == Op::FFI_OP || op == Op::HW_SMP_OP || op == Op::HW_NIC_OP ||
                     op == Op::IMMUNE_OP || op == Op::CAPSULE_OP || op == Op::VAULT_OP || op == Op::CYCLE_OP) k += 2;
            else k += 1;
        }
        fnIsStrRet[f.name] = retStr;
    }

    auto emitBitStrEsc = [](const std::string& s) {
        std::string r;
        for (char c : s) {
            if (c == '"') r += "'";
            else if (c == '\n') r += "\\n";
            else if (c == '\t') r += "\\t";
            else if (c == '\r') continue;
            else r += c;
        }
        return r;
    };

    auto emitCmp = [&](const char* condRoman) {
        int id = cmpSeq++;
        out << "    stack sa reg2 nikalo\n";
        out << "    stack sa reg1 nikalo\n";
        out << "    reg3 ma 0 rakho\n";
        out << "    reg1 aur reg2 ka muqabla karo\n";
        out << "    agar " << condRoman << " to jao bit_cmp_t_" << id << "\n";
        out << "    jao bit_cmp_d_" << id << "\n";
        out << "nishan bit_cmp_t_" << id << ":\n";
        out << "    reg3 ma 1 rakho\n";
        out << "nishan bit_cmp_d_" << id << ":\n";
        out << "    stack par reg3 rakho\n";
        if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
        strStack.push_back(0);
    };

    size_t ip = 0;
    while (ip < codeSize) {
        uint32_t curIp = static_cast<uint32_t>(ip);
        if (inFunction && curFnEnd > 0 && curIp >= curFnEnd) {
            inFunction = false;
            curFnEnd = 0;
            strStack.clear();
        }

        // Emit function prologue if a user function starts here
        auto fit = fnByOffset.find(curIp);
        if (fit != fnByOffset.end()) {
            const FnT* fn = fit->second;
            inFunction = true;
            curFnEnd = fnEndByStart.count(curIp) ? fnEndByStart[curIp] : 0;
            strStack.clear();
            int localBytes = ((static_cast<int>(fn->localCount) + 2) * 8 + 15) & ~15;
            if (localBytes < 16) localBytes = 16;
            out << "\n# --- Function: " << fn->name << " ---\n";
            out << "nishan fn_" << fn->name << ":\n";
            out << "    stack par bp rakho\n";
            out << "    bp ma sp rakho\n";
            out << "    sp sa " << localBytes << " ghatao\n";
            // Copy stack-passed args into local slots [bp - (i+1)*8]
            for (uint16_t a = 0; a < fn->arity; ++a) {
                int argOff = 16 + static_cast<int>(fn->arity - 1 - a) * 8;
                int locOff = (static_cast<int>(a) + 1) * 8;
                out << "    reg1 ma [bp + " << argOff << "] rakho\n";
                out << "    [bp - " << locOff << "] ma reg1 rakho\n";
            }
        }

        if (jumpTargets.count(curIp)) {
            out << "nishan bit_L_" << curIp << ":\n";
        }

        Op op = static_cast<Op>(code[ip++]);
        switch (op) {
            case Op::NOP:
                out << "    kuch nahi karo\n";
                break;
            case Op::PUSH_INT: {
                int64_t v = static_cast<int64_t>(BytecodeModule::readU64(code, codeSize, ip));
                out << "    reg1 ma " << v << " rakho\n";
                out << "    stack par reg1 rakho\n";
                strStack.push_back(0);
                break;
            }
            case Op::PUSH_BOOL: {
                uint8_t b = code[ip++];
                out << "    reg1 ma " << (b ? 1 : 0) << " rakho\n";
                out << "    stack par reg1 rakho\n";
                strStack.push_back(0);
                break;
            }
            case Op::PUSH_NULL:
                out << "    reg1 ma 0 rakho\n";
                out << "    stack par reg1 rakho\n";
                strStack.push_back(0);
                break;
            case Op::PUSH_STR: {
                uint32_t sidx = BytecodeModule::readU32(code, codeSize, ip);
                std::string lit = (sidx < mod.stringPool.size()) ? emitBitStrEsc(mod.stringPool[sidx]) : "";
                out << "    reg1 ma lafz \"" << lit << "\" rakho\n";
                out << "    stack par reg1 rakho\n";
                strStack.push_back(1);
                break;
            }
            case Op::POP:
                out << "    stack sa reg1 nikalo\n";
                if (!strStack.empty()) strStack.pop_back();
                break;
            case Op::DUP:
                out << "    reg1 ma [sp] rakho\n";
                out << "    stack par reg1 rakho\n";
                strStack.push_back(strStack.empty() ? 0 : strStack.back());
                break;
            case Op::LOAD_GLOBAL: {
                uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                int slot = getGlobalSlot(idx);
                out << "    reg1 ma [reg11 + " << (slot * 8) << "] rakho\n";
                out << "    stack par reg1 rakho\n";
                strStack.push_back(globalIsStr.count(idx) ? globalIsStr[idx] : 0);
                break;
            }
            case Op::STORE_GLOBAL: {
                uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                int slot = getGlobalSlot(idx);
                out << "    stack sa reg1 nikalo\n";
                out << "    [reg11 + " << (slot * 8) << "] ma reg1 rakho\n";
                int isS = 0;
                if (!strStack.empty()) { isS = strStack.back(); strStack.pop_back(); }
                globalIsStr[idx] = isS;
                break;
            }
            case Op::LOAD_LOCAL: {
                uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                int off = (static_cast<int>(slot) + 1) * 8;
                out << "    reg1 ma [bp - " << off << "] rakho\n";
                out << "    stack par reg1 rakho\n";
                strStack.push_back(localIsStr.count(slot) ? localIsStr[slot] : 0);
                break;
            }
            case Op::STORE_LOCAL: {
                uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                int off = (static_cast<int>(slot) + 1) * 8;
                out << "    stack sa reg1 nikalo\n";
                out << "    [bp - " << off << "] ma reg1 rakho\n";
                int isS = 0;
                if (!strStack.empty()) { isS = strStack.back(); strStack.pop_back(); }
                localIsStr[slot] = isS;
                break;
            }
            case Op::ADD: {
                int rS = 0, lS = 0;
                if (!strStack.empty()) { rS = strStack.back(); strStack.pop_back(); }
                if (!strStack.empty()) { lS = strStack.back(); strStack.pop_back(); }
                out << "    stack sa reg2 nikalo\n";
                out << "    stack sa reg1 nikalo\n";
                if (lS == 1 || rS == 1) {
                    out << "    lafz_joro reg1, reg1, reg2\n";
                    out << "    stack par reg1 rakho\n";
                    strStack.push_back(1);
                } else {
                    out << "    reg1 ma reg2 joro\n";
                    out << "    stack par reg1 rakho\n";
                    strStack.push_back(0);
                }
                break;
            }
            case Op::SUB:
                out << "    stack sa reg2 nikalo\n";
                out << "    stack sa reg1 nikalo\n";
                out << "    reg1 sa reg2 ghatao\n";
                out << "    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            case Op::MUL:
                out << "    stack sa reg2 nikalo\n";
                out << "    stack sa reg1 nikalo\n";
                out << "    reg1 ko reg2 sa zarb do\n";
                out << "    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            case Op::DIV:
                out << "    stack sa reg2 nikalo\n";
                out << "    stack sa reg1 nikalo\n";
                out << "    reg1 ko reg2 sa taqseem karo\n";
                out << "    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            case Op::MOD:
                out << "    stack sa reg2 nikalo\n";
                out << "    stack sa reg1 nikalo\n";
                out << "    reg1 ko reg2 sa baki nikalo\n";
                out << "    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            case Op::NEG:
                out << "    stack sa reg2 nikalo\n";
                out << "    reg1 ma 0 rakho\n";
                out << "    reg1 sa reg2 ghatao\n";
                out << "    stack par reg1 rakho\n";
                break;
            case Op::NOT: {
                int id = cmpSeq++;
                out << "    stack sa reg1 nikalo\n";
                out << "    reg3 ma 0 rakho\n";
                out << "    reg1 aur 0 ka muqabla karo\n";
                out << "    agar barabar to jao bit_not_t_" << id << "\n";
                out << "    jao bit_not_d_" << id << "\n";
                out << "nishan bit_not_t_" << id << ":\n";
                out << "    reg3 ma 1 rakho\n";
                out << "nishan bit_not_d_" << id << ":\n";
                out << "    stack par reg3 rakho\n";
                break;
            }
            case Op::BIT_AND:
                out << "    stack sa reg2 nikalo\n    stack sa reg1 nikalo\n    reg1 aur_bit reg2 karo\n    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            case Op::BIT_OR:
                out << "    stack sa reg2 nikalo\n    stack sa reg1 nikalo\n    reg1 ya_bit reg2 karo\n    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            case Op::BIT_XOR:
                out << "    stack sa reg2 nikalo\n    stack sa reg1 nikalo\n    reg1 xor_bit reg2 karo\n    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            case Op::SHL: {
                // Shift left by dynamic count in reg3 (rcx) using raw x86-64 `shl rax, cl` (48 D3 E0)
                out << "    stack sa reg3 nikalo\n    stack sa reg1 nikalo\n    byte 72\n    byte 211\n    byte 224\n    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            }
            case Op::SHR: {
                // Arithmetic shift right by dynamic count in reg3 (rcx): `sar rax, cl` (48 D3 F8)
                out << "    stack sa reg3 nikalo\n    stack sa reg1 nikalo\n    byte 72\n    byte 211\n    byte 248\n    stack par reg1 rakho\n";
                if (strStack.size() >= 2) { strStack.pop_back(); strStack.pop_back(); }
                strStack.push_back(0);
                break;
            }
            case Op::EQ:  emitCmp("barabar"); break;
            case Op::NEQ: emitCmp("barabar nahi"); break;
            case Op::LT:  emitCmp("chota"); break;
            case Op::LTE: emitCmp("chota ya barabar"); break;
            case Op::GT:  emitCmp("bara"); break;
            case Op::GTE: emitCmp("bara ya barabar"); break;
            case Op::JMP: {
                uint32_t tgt = BytecodeModule::readU32(code, codeSize, ip);
                out << "    jao bit_L_" << tgt << "\n";
                break;
            }
            case Op::JMP_IF_FALSE: {
                uint32_t tgt = BytecodeModule::readU32(code, codeSize, ip);
                out << "    stack sa reg1 nikalo\n";
                out << "    reg1 aur 0 ka muqabla karo\n";
                out << "    agar barabar to jao bit_L_" << tgt << "\n";
                if (!strStack.empty()) strStack.pop_back();
                break;
            }
            case Op::JMP_IF_TRUE: {
                uint32_t tgt = BytecodeModule::readU32(code, codeSize, ip);
                out << "    stack sa reg1 nikalo\n";
                out << "    reg1 aur 0 ka muqabla karo\n";
                out << "    agar barabar nahi to jao bit_L_" << tgt << "\n";
                if (!strStack.empty()) strStack.pop_back();
                break;
            }
            case Op::PRINT: {
                uint16_t cnt = BytecodeModule::readU16(code, codeSize, ip);
                std::vector<int> tags(cnt, 0);
                for (int k = static_cast<int>(cnt) - 1; k >= 0; --k) {
                    if (!strStack.empty()) { tags[k] = strStack.back(); strStack.pop_back(); }
                }
                for (int k = static_cast<int>(cnt) - 1; k >= 0; --k) {
                    out << "    stack sa reg" << (k < 6 ? (k + 1) : 1) << " nikalo\n";
                }
                for (uint16_t k = 0; k < cnt; ++k) {
                    int rNum = (k < 6) ? (k + 1) : 1;
                    if (tags[k] == 1) {
                        out << "    reg" << rNum << " lafz_dikhao\n";
                    } else {
                        out << "    reg" << rNum << " dikhao\n";
                    }
                }
                break;
            }
            case Op::CALL: {
                uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                uint16_t argc = BytecodeModule::readU16(code, codeSize, ip);
                const std::string& callee = mod.stringPool.at(nameIdx);
                out << "    bulao fn_" << callee << "\n";
                if (argc > 0) out << "    sp ma " << (argc * 8) << " joro\n";
                out << "    stack par reg1 rakho\n";
                for (uint16_t a = 0; a < argc; ++a) if (!strStack.empty()) strStack.pop_back();
                strStack.push_back(fnIsStrRet.count(callee) ? fnIsStrRet[callee] : 0);
                break;
            }
            case Op::RET:
                out << "    stack sa reg1 nikalo\n";
                if (inFunction) {
                    out << "    sp ma bp rakho\n";
                    out << "    stack sa bp nikalo\n";
                    out << "    wapas jao\n";
                } else {
                    out << "    jao bit_program_exit\n";
                }
                break;
            case Op::HALT:
                out << "    jao bit_program_exit\n";
                break;
            case Op::RAW_ASM: {
                uint16_t rlen = BytecodeModule::readU16(code, codeSize, ip);
                for (uint16_t r = 0; r < rlen; ++r) {
                    out << "    byte " << static_cast<int>(code[ip++]) << "\n";
                }
                break;
            }
            // Safely skip operands of non-Bit VM opcodes
            case Op::PUSH_FLOAT: ip += 8; break;
            case Op::PUSH_BYTES: case Op::MAKE_LIST: case Op::MAKE_MAP: case Op::PROP_GET:
            case Op::TRY_PUSH: case Op::DEF_FORMAT: case Op::CONST_LOCK: case Op::FN_ADDR:
            case Op::MORPH_LOAD: case Op::MORPH_PATCH:
                ip += 4; break;
            case Op::SCREEN_COLOR: ip += 2; break;
            case Op::CALL_METHOD: ip += 6; break;
            case Op::HW_MUTEX_OP: ip += 5; break;
            case Op::HW_ATOMIC_ADD: ip += (ip < codeSize && code[ip] == 1) ? 5 : 1; break;
            case Op::LIST_REMOVE: case Op::BUF_PACK: case Op::BUF_PATCH:
            case Op::RAM_READ: case Op::RAM_WRITE: case Op::REG_GET: case Op::REG_SET:
            case Op::PORT_OUT: case Op::PORT_IN: case Op::SCREEN_CLEAR: case Op::CPU_INT:
            case Op::OS_OP: case Op::SANDBOX_OP: case Op::HW_CTRL: case Op::HW_DESC:
            case Op::HW_PAGE_MAP: case Op::HW_OS_MODE: case Op::HW_SIMD: case Op::HW_DISK_IO:
            case Op::NET_OP: case Op::CONC_OP: case Op::FILE_IO_OP: case Op::OS_GFX_OP: case Op::OS_DISK_FS:
            case Op::FFI_OP: case Op::HW_SMP_OP: case Op::HW_NIC_OP:
            case Op::IMMUNE_OP: case Op::CAPSULE_OP: case Op::VAULT_OP: case Op::CYCLE_OP:
                ip += 1; break;
            default: break;
        }
    }

    out << "\nnishan bit_program_exit:\n";
    out << "    sp ma " << globalsBytes << " joro\n";
    out << "    stack sa reg11 nikalo\n";
    out << "    sp ma bp rakho\n";
    out << "    stack sa bp nikalo\n";
    out << "    wapas jao\n";
    std::string bitCode = out.str();
    auto repAll = [](std::string& s, const std::string& from, const std::string& to) {
        size_t pos = 0;
        while ((pos = s.find(from, pos)) != std::string::npos) {
            s.replace(pos, from.size(), to);
            pos += to.size();
        }
    };
    // v14.1 Peephole Optimizer: eliminate redundant push/pop pairs in generated Roman Urdu Bit assembly!
    repAll(bitCode, "    stack par reg1 rakho\n    stack sa reg1 nikalo\n", "");
    repAll(bitCode, "    stack par reg1 rakho\n    stack sa reg2 nikalo\n", "    reg2 ma reg1 rakho\n");
    repAll(bitCode, "    stack par reg3 rakho\n    stack sa reg1 nikalo\n", "    reg1 ma reg3 rakho\n");
    return bitCode;
}

} // namespace zvan

#endif // ZVAN_CODEGEN_TARGETS_HPP
