#ifndef ZVAN_NATIVE_AOT_HPP
#define ZVAN_NATIVE_AOT_HPP

#include "zvan_common.hpp"

namespace zvan {

// ============================================================================
// ZVAN PURE NATIVE AOT COMPILER (`import zavn.lowworkofHW.!VM.!GC;`)
// Zero VM! Zero Bytecode Capsule! Zero Garbage Collector! Zero C/C++ Runtime!
// Compiles Zvan IR directly into standalone native x86-64 machine code:
//   - Windows PE64 (.exe) (~2.5 KB standalone, imports only kernel32.dll!)
//   - Linux ELF64  (.elf) (~1.5 KB standalone, pure Linux kernel syscalls!)
//   - Flat Binary  (.bin) (raw x86-64 machine code!)
//   - 32-bit OS    (.img) (Stage-1 MBR + Stage-2 32-bit Protected-Mode Native Kernel!)
// ============================================================================

// Track compile-time type of values pushed on the expression stack so `PRINT` knows
// whether an argument is a string pointer (`PUSH_STR`) or a 64-bit integer!
enum class NativeValTag : uint8_t { INT64 = 0, CSTR_PTR = 1, FLOAT64 = 2 };

class NativeAotX64 {
public:
    enum class OsAbi { WIN64_PE, LINUX_ELF64, RAW_BIN, UEFI_PE64, OS64_KERNEL };

private:
    const BytecodeModule& mod;
    OsAbi abi;
    uint64_t imageBase = 0x400000;
    uint32_t textRva   = 0x1000;
    uint32_t rdataRva  = 0x3000; // Strings + PE Import Table
    uint32_t bssRva    = 0x4000; // Globals (256*8) + CPU Regs (16*8) + Arena Bump + 4MB Zero-GC Arena!

    // Layout inside .bss (virtual address = imageBase + bssRva):
    //   +0x0000 : uint64_t globals[256]      (2048 bytes)
    //   +0x0800 : uint64_t cpuRegs[16]       (128 bytes)
    //   +0x0880 : uint64_t arenaBumpOffset   (8 bytes, initialized to 0x200000)
    //   +0x0890 : uint64_t winStdoutHandle   (8 bytes)
    //   +0x08A0 : uint8_t  itoaScratch[64]   (64 bytes)
    //   +0x1000 : uint8_t  hwRam[4 * 1024 * 1024] (4MB flat zero-GC hardware RAM!)
    static constexpr uint32_t BSS_GLOBALS_OFF = 0x0000;
    static constexpr uint32_t BSS_REGS_OFF    = 0x0800; // 32 * 8 = 256 bytes (0x0800..0x08FF, rax..r15 + cr0..cr4 + cs..ss!)
    static constexpr uint32_t BSS_BUMP_OFF    = 0x0900;
    static constexpr uint32_t BSS_FREELIST_OFF= 0x0908; // Head of zero-GC intrusive free-list allocator!
    static constexpr uint32_t BSS_STDOUT_OFF  = 0x0910;
    static constexpr uint32_t BSS_SCRATCH_OFF = 0x0920;
    static constexpr uint32_t BSS_EFI_RBP_OFF = 0x0980; // Saved UEFI entry RBP for clean EFI_SUCCESS return
    static constexpr uint32_t BSS_UTF16_OFF   = 0x0A00; // 1.5KB UTF-16LE scratch buffer for UEFI ConOut->OutputString
    static constexpr uint32_t BSS_FILEBUF_OFF = 0x0B00; // 1.25KB native zero-CRT file read buffer
    static constexpr uint32_t BSS_HWRAM_OFF   = 0x1000;
    static constexpr uint32_t BSS_TOTAL_VSIZE = 0x402000; // ~4MB virtual .bss (0 bytes on disk!)

    // Fixed IAT slots in .rdata for Windows PE64 (at rdataRva + 0x0000):
    //   IAT[0] (+0x00): GetStdHandle
    //   IAT[1] (+0x08): WriteFile
    //   IAT[2] (+0x10): ExitProcess
    //   IAT[3] (+0x18): CreateFileA
    //   IAT[4] (+0x20): ReadFile
    //   IAT[5] (+0x28): CloseHandle
    //   IAT[6] (+0x30): NULL terminator
    // String pool starts at rdataRva + 0x0140!
    static constexpr uint32_t RDATA_STR_START = 0x0140;

    std::vector<uint8_t> text;
    std::map<std::string, uint32_t> globalSlots;
    std::map<uint32_t, NativeValTag> globalTags;
    std::map<uint16_t, NativeValTag> localTags;
    std::map<std::string, NativeValTag> fnReturnTags;
    std::map<std::string, std::vector<NativeValTag>> fnParamTags;
    std::map<std::string, uint32_t> externIatRvas;
    uint32_t dynamicRdataStrStart = RDATA_STR_START;
    uint32_t dynamicImpDirOff = 0x80;
    uint32_t dynamicImpDirSz  = 40;
    uint32_t dynamicIatTotalSz = 56;
    std::vector<uint8_t> dynamicRdataPrefix;
    std::vector<uint32_t> stringRvas;

    struct JmpFixup {
        size_t disp32Offset; // offset in `text` of int32_t rel32
        uint32_t targetBcIp; // target bytecode IP
    };
    struct HelperCallFixup {
        size_t disp32Offset;
        int helperId; // 1 = print_cstr, 2 = print_i64, 3 = print_space, 4 = print_nl
    };
    struct FuncCallFixup {
        size_t disp32Offset;
        std::string funcName;
    };
    struct MorphPatchFixup {
        size_t disp32Offset;
        std::string slotKey;
        size_t occIndex;
    };

    std::vector<JmpFixup> jmpFixups;
    std::vector<HelperCallFixup> helperFixups;
    std::vector<FuncCallFixup> funcCallFixups;
    std::vector<MorphPatchFixup> morphPatchFixups;
    std::map<std::string, std::vector<size_t>> morphSlotImmOffs;
    std::map<std::string, size_t> morphSlotCounts;
    bool hasMorph = false;
    std::map<uint32_t, size_t> bcIpToNativeOff;
    std::map<std::string, size_t> funcToNativeOff;

    void emit(std::initializer_list<uint8_t> b) { text.insert(text.end(), b); }
    void emitU8(uint8_t v) { text.push_back(v); }
    void emitU32(uint32_t v) { BytecodeModule::writeU32(text, v); }
    void emitU64(uint64_t v) { BytecodeModule::writeU64(text, v); }

    // Emit RIP-relative disp32 patchable reference to an RVA (`textRva + currentTextPos + 4` -> `targetRva`)
    void emitRipRelRva(uint32_t targetRva) {
        uint32_t nextRipRva = textRva + static_cast<uint32_t>(text.size()) + 4;
        int32_t disp = static_cast<int32_t>(targetRva) - static_cast<int32_t>(nextRipRva);
        emitU32(static_cast<uint32_t>(disp));
    }

    uint32_t getGlobalSlot(const std::string& name) {
        auto it = globalSlots.find(name);
        if (it != globalSlots.end()) return it->second;
        uint32_t slot = static_cast<uint32_t>(globalSlots.size());
        if (slot >= 256) throw std::runtime_error("[!VM.!GC Native AOT] Max 256 global variables exceeded");
        globalSlots[name] = slot;
        return slot;
    }

    // Expression value stack uses R12 as dedicated Fast Evaluation Stack Pointer (grows upward in scratch stack or uses hardware push/pop?
    // Wait: using hardware `push rax` / `pop rax` works everywhere EXCEPT across Win64 16-byte stack alignment if we align RSP right before `call`!
    // Even cleaner: align RSP right before `CALL` / `HelperCall` (`mov r15, rsp; and rsp, -16; sub rsp, 32; call ...; mov rsp, r15`)!
    // THINK ABOUT THAT 4-INSTRUCTION WRAPPER:
    //   `mov r15, rsp` (`49 89 E7`) -> wait: R15 is callee-saved in BOTH Win64 AND SystemV Linux x86-64 ABI!!
    //   So `push r15; mov r15, rsp; and rsp, -16; sub rsp, 32; call target; mov rsp, r15; pop r15`
    //   preserves ANY expression stack depth AND guarantees 100% Win64 + SysV 16-byte stack alignment + 32-byte Win64 shadow space!!
    void emitAlignedHelperCall(int helperId) {
        // push r15; mov r15, rsp; and rsp, -16; sub rsp, 32; call rel32; mov rsp, r15; pop r15
        emit({0x41, 0x57});                         // push r15
        emit({0x49, 0x89, 0xE7});                   // mov r15, rsp
        emit({0x48, 0x83, 0xE4, 0xF0});             // and rsp, -16
        emit({0x48, 0x83, 0xEC, 0x20});             // sub rsp, 32
        emitU8(0xE8);
        helperFixups.push_back({text.size(), helperId});
        emitU32(0);
        emit({0x4C, 0x89, 0xFC});                   // mov rsp, r15
        emit({0x41, 0x5F});                         // pop r15
    }

    void rejectManagedFeature(const std::string& feat) {
        throw std::runtime_error(
            "[!VM.!GC Pure Hardware Mode] Managed VM/GC feature '" + feat +
            "' is disabled after 'import zavn.lowworkofHW.!VM.!GC;' — use raw 'ram[...]', 'alloc', 'struct', registers, or normal Zvan mode!"
        );
    }

    void compileBytecodeRange(size_t startIp, size_t endIp, bool isFunctionBody, uint16_t localCount) {
        (void)isFunctionBody;
        (void)localCount;
        const uint8_t* code = mod.code.data();
        const size_t codeSize = mod.code.size();
        size_t ip = startIp;

        std::vector<NativeValTag> tagStack;
        auto pushTag = [&](NativeValTag t) { tagStack.push_back(t); };
        auto popTag = [&]() -> NativeValTag {
            if (tagStack.empty()) return NativeValTag::INT64;
            NativeValTag t = tagStack.back();
            tagStack.pop_back();
            return t;
        };

        while (ip < endIp && ip < codeSize) {
            bcIpToNativeOff.emplace(static_cast<uint32_t>(ip), text.size());
            Op op = static_cast<Op>(code[ip++]);

            switch (op) {
                case Op::NOP:
                    emitU8(0x90);
                    break;
                case Op::PUSH_NULL:
                    emit({0x48, 0x31, 0xC0, 0x50}); // xor rax, rax; push rax
                    pushTag(NativeValTag::INT64);
                    break;
                case Op::PUSH_BOOL: {
                    uint8_t b = BytecodeModule::readU8(code, codeSize, ip);
                    emit({0x48, 0xC7, 0xC0});
                    emitU32(b ? 1 : 0);
                    emitU8(0x50); // push rax
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::PUSH_INT: {
                    uint64_t v = BytecodeModule::readU64(code, codeSize, ip);
                    emit({0x48, 0xB8}); // movabs rax, imm64
                    emitU64(v);
                    emitU8(0x50);       // push rax
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::PUSH_FLOAT: {
                    uint64_t bits = BytecodeModule::readU64(code, codeSize, ip);
                    emit({0x48, 0xB8}); // movabs rax, IEEE-754 double bits
                    emitU64(bits);
                    emitU8(0x50);       // push rax
                    pushTag(NativeValTag::FLOAT64);
                    break;
                }
                case Op::PUSH_STR: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    // lea rax, [rip + strRva]
                    emit({0x48, 0x8D, 0x05});
                    emitRipRelRva(stringRvas.at(idx));
                    emitU8(0x50); // push rax
                    pushTag(NativeValTag::CSTR_PTR);
                    break;
                }
                case Op::POP:
                    emitU8(0x58); // pop rax
                    popTag();
                    break;
                case Op::DUP: {
                    emit({0x48, 0x8B, 0x04, 0x24, 0x50}); // mov rax, [rsp]; push rax
                    NativeValTag top = tagStack.empty() ? NativeValTag::INT64 : tagStack.back();
                    pushTag(top);
                    break;
                }
                case Op::LOAD_GLOBAL: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    uint32_t slot = getGlobalSlot(mod.stringPool.at(idx));
                    emit({0x48, 0x8B, 0x05});
                    emitRipRelRva(bssRva + BSS_GLOBALS_OFF + slot * 8);
                    emitU8(0x50);
                    auto git = globalTags.find(slot);
                    pushTag(git != globalTags.end() ? git->second : NativeValTag::INT64);
                    break;
                }
                case Op::STORE_GLOBAL: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    uint32_t slot = getGlobalSlot(mod.stringPool.at(idx));
                    emitU8(0x58);
                    emit({0x48, 0x89, 0x05});
                    emitRipRelRva(bssRva + BSS_GLOBALS_OFF + slot * 8);
                    globalTags[slot] = popTag();
                    break;
                }
                case Op::LOAD_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                    int32_t disp = -static_cast<int32_t>((slot + 1) * 8);
                    emit({0x48, 0x8B, 0x85});
                    emitU32(static_cast<uint32_t>(disp));
                    emitU8(0x50);
                    auto lit = localTags.find(slot);
                    pushTag(lit != localTags.end() ? lit->second : NativeValTag::INT64);
                    break;
                }
                case Op::STORE_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                    int32_t disp = -static_cast<int32_t>((slot + 1) * 8);
                    emitU8(0x58);
                    emit({0x48, 0x89, 0x85});
                    emitU32(static_cast<uint32_t>(disp));
                    localTags[slot] = popTag();
                    break;
                }
                case Op::ADD:
                case Op::SUB:
                case Op::MUL:
                case Op::DIV: {
                    NativeValTag tR = popTag();
                    NativeValTag tL = popTag();
                    if (op == Op::ADD && tL == NativeValTag::CSTR_PTR && tR == NativeValTag::CSTR_PTR) {
                        // pop rdx (right str); pop rcx (left str); call str_concat -> push rax (CSTR_PTR)
                        emit({0x5A, 0x59});
                        emitAlignedHelperCall(8);
                        emitU8(0x50);
                        pushTag(NativeValTag::CSTR_PTR);
                    } else if (tL == NativeValTag::FLOAT64 || tR == NativeValTag::FLOAT64) {
                        emit({0x59, 0x58}); // pop rcx (right); pop rax (left)
                        if (tL == NativeValTag::FLOAT64) emit({0x66, 0x48, 0x0F, 0x6E, 0xC0}); // movq xmm0, rax
                        else                             emit({0xF2, 0x48, 0x0F, 0x2A, 0xC0}); // cvtsi2sd xmm0, rax
                        if (tR == NativeValTag::FLOAT64) emit({0x66, 0x48, 0x0F, 0x6E, 0xC9}); // movq xmm1, rcx
                        else                             emit({0xF2, 0x48, 0x0F, 0x2A, 0xC9}); // cvtsi2sd xmm1, rcx
                        if (op == Op::ADD)      emit({0xF2, 0x0F, 0x58, 0xC1}); // addsd xmm0, xmm1
                        else if (op == Op::SUB) emit({0xF2, 0x0F, 0x5C, 0xC1}); // subsd xmm0, xmm1
                        else if (op == Op::MUL) emit({0xF2, 0x0F, 0x59, 0xC1}); // mulsd xmm0, xmm1
                        else                    emit({0xF2, 0x0F, 0x5E, 0xC1}); // divsd xmm0, xmm1
                        emit({0x66, 0x48, 0x0F, 0x7E, 0xC0, 0x50}); // movq rax, xmm0; push rax
                        pushTag(NativeValTag::FLOAT64);
                    } else if (op == Op::ADD) {
                        emit({0x59, 0x58, 0x48, 0x01, 0xC8, 0x50});
                        pushTag(NativeValTag::INT64);
                    } else if (op == Op::SUB) {
                        emit({0x59, 0x58, 0x48, 0x29, 0xC8, 0x50});
                        pushTag(NativeValTag::INT64);
                    } else if (op == Op::MUL) {
                        emit({0x59, 0x58, 0x48, 0x0F, 0xAF, 0xC1, 0x50});
                        pushTag(NativeValTag::INT64);
                    } else {
                        emit({0x59, 0x58, 0x48, 0x99, 0x48, 0xF7, 0xF9, 0x50});
                        pushTag(NativeValTag::INT64);
                    }
                    break;
                }
                case Op::MOD:
                    // pop rcx; pop rax; cqo; idiv rcx; push rdx
                    emit({0x59, 0x58, 0x48, 0x99, 0x48, 0xF7, 0xF9, 0x52});
                    popTag(); popTag(); pushTag(NativeValTag::INT64);
                    break;
                case Op::NEG: {
                    NativeValTag t = popTag();
                    if (t == NativeValTag::FLOAT64) {
                        emit({0x58, 0x48, 0xB9}); emitU64(0x8000000000000000ULL);
                        emit({0x48, 0x31, 0xC8, 0x50});
                        pushTag(NativeValTag::FLOAT64);
                    } else {
                        emit({0x58, 0x48, 0xF7, 0xD8, 0x50});
                        pushTag(NativeValTag::INT64);
                    }
                    break;
                }
                case Op::BIT_AND:
                    emit({0x59, 0x58, 0x48, 0x21, 0xC8, 0x50});
                    popTag(); popTag(); pushTag(NativeValTag::INT64);
                    break;
                case Op::BIT_OR:
                    emit({0x59, 0x58, 0x48, 0x09, 0xC8, 0x50});
                    popTag(); popTag(); pushTag(NativeValTag::INT64);
                    break;
                case Op::BIT_XOR:
                    emit({0x59, 0x58, 0x48, 0x31, 0xC8, 0x50});
                    popTag(); popTag(); pushTag(NativeValTag::INT64);
                    break;
                case Op::BIT_NOT:
                    emit({0x58, 0x48, 0xF7, 0xD0, 0x50});
                    popTag(); pushTag(NativeValTag::INT64);
                    break;
                case Op::SHL:
                    // pop rcx; pop rax; shl rax, cl; push rax
                    emit({0x59, 0x58, 0x48, 0xD3, 0xE0, 0x50});
                    popTag(); popTag(); pushTag(NativeValTag::INT64);
                    break;
                case Op::SHR:
                    // pop rcx; pop rax; sar rax, cl; push rax
                    emit({0x59, 0x58, 0x48, 0xD3, 0xF8, 0x50});
                    popTag(); popTag(); pushTag(NativeValTag::INT64);
                    break;
                case Op::EQ:
                case Op::NEQ:
                case Op::LT:
                case Op::LTE:
                case Op::GT:
                case Op::GTE: {
                    NativeValTag tR = popTag();
                    NativeValTag tL = popTag();
                    if (tL == NativeValTag::FLOAT64 || tR == NativeValTag::FLOAT64) {
                        emit({0x59, 0x58});
                        if (tL == NativeValTag::FLOAT64) emit({0x66, 0x48, 0x0F, 0x6E, 0xC0});
                        else                             emit({0xF2, 0x48, 0x0F, 0x2A, 0xC0});
                        if (tR == NativeValTag::FLOAT64) emit({0x66, 0x48, 0x0F, 0x6E, 0xC9});
                        else                             emit({0xF2, 0x48, 0x0F, 0x2A, 0xC9});
                        emit({0x66, 0x0F, 0x2E, 0xC1}); // ucomisd xmm0, xmm1
                        uint8_t setcc = 0x94;
                        if (op == Op::NEQ) setcc = 0x95;
                        else if (op == Op::LT)  setcc = 0x92;
                        else if (op == Op::LTE) setcc = 0x96;
                        else if (op == Op::GT)  setcc = 0x97;
                        else if (op == Op::GTE) setcc = 0x93;
                        emit({0x0F, setcc, 0xC0, 0x48, 0x0F, 0xB6, 0xC0, 0x50});
                    } else {
                        uint8_t setcc = 0x94;
                        if (op == Op::NEQ) setcc = 0x95;
                        else if (op == Op::LT)  setcc = 0x9C;
                        else if (op == Op::LTE) setcc = 0x9E;
                        else if (op == Op::GT)  setcc = 0x9F;
                        else if (op == Op::GTE) setcc = 0x9D;
                        emit({0x59, 0x58, 0x48, 0x39, 0xC8, 0x0F, setcc, 0xC0, 0x48, 0x0F, 0xB6, 0xC0, 0x50});
                    }
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::NOT:
                    // pop rax; test rax, rax; sete al; movzx rax, al; push rax
                    emit({0x58, 0x48, 0x85, 0xC0, 0x0F, 0x94, 0xC0, 0x48, 0x0F, 0xB6, 0xC0, 0x50});
                    popTag(); pushTag(NativeValTag::INT64);
                    break;

                case Op::JMP: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    emitU8(0xE9);
                    jmpFixups.push_back({text.size(), target});
                    emitU32(0);
                    break;
                }
                case Op::JMP_IF_FALSE: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    popTag();
                    // pop rax; test rax, rax; jz rel32
                    emit({0x58, 0x48, 0x85, 0xC0, 0x0F, 0x84});
                    jmpFixups.push_back({text.size(), target});
                    emitU32(0);
                    break;
                }
                case Op::JMP_IF_TRUE: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    popTag();
                    // pop rax; test rax, rax; jnz rel32
                    emit({0x58, 0x48, 0x85, 0xC0, 0x0F, 0x85});
                    jmpFixups.push_back({text.size(), target});
                    emitU32(0);
                    break;
                }

                // --- Direct Zero-GC 4MB Hardware RAM, Structs & Arena Allocation ---
                case Op::RAM_READ: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    popTag();
                    // pop rcx (addr); and ecx, 0x3FFFFF; lea rdx, [rip + hwRam]; read [rdx + rcx]
                    emit({0x59, 0x81, 0xE1, 0xFF, 0xFF, 0x3F, 0x00, 0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    if (w == 1)      emit({0x48, 0x0F, 0xB6, 0x04, 0x0A}); // movzx rax, byte [rdx+rcx]
                    else if (w == 2) emit({0x48, 0x0F, 0xB7, 0x04, 0x0A}); // movzx rax, word [rdx+rcx]
                    else if (w == 4) emit({0x8B, 0x04, 0x0A});             // mov eax, dword [rdx+rcx]
                    else             emit({0x48, 0x8B, 0x04, 0x0A});       // mov rax, qword [rdx+rcx]
                    emitU8(0x50); // push rax
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::RAM_WRITE: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag();
                    // pop rax (val); pop rcx (addr); and ecx, 0x3FFFFF; lea rdx, [rip + hwRam]
                    emit({0x58, 0x59, 0x81, 0xE1, 0xFF, 0xFF, 0x3F, 0x00, 0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    if (w == 1)      emit({0x88, 0x04, 0x0A});             // mov [rdx+rcx], al
                    else if (w == 2) emit({0x66, 0x89, 0x04, 0x0A});       // mov [rdx+rcx], ax
                    else if (w == 4) emit({0x89, 0x04, 0x0A});             // mov [rdx+rcx], eax
                    else             emit({0x48, 0x89, 0x04, 0x0A});       // mov [rdx+rcx], rax
                    break;
                }
                case Op::RAM_PUT: {
                    // pop rsi (cstr ptr); pop rdi (ram offset); lea rdx, [rip + hwRam]; add rdi, rdx; copy null-terminated!
                    popTag(); popTag();
                    emit({0x5E, 0x5F, 0x81, 0xE7, 0xFF, 0xFF, 0x3F, 0x00, 0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    emit({0x48, 0x01, 0xD7}); // add rdi, rdx
                    // .lp: lodsb (AC); stosb (AA); test al, al (84 C0); jnz .lp (75 F9)
                    emit({0xAC, 0xAA, 0x84, 0xC0, 0x75, 0xFA});
                    break;
                }
                case Op::RAM_FILL: {
                    // pop rax (byteVal); pop rcx (len); pop rdi (addr); lea rdx, [rip+hwRam]; add rdi, rdx; rep stosb
                    popTag(); popTag(); popTag();
                    emit({0x58, 0x59, 0x5F, 0x81, 0xE7, 0xFF, 0xFF, 0x3F, 0x00, 0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    emit({0x48, 0x01, 0xD7, 0xF3, 0xAA});
                    break;
                }
                case Op::RAM_COPY: {
                    // pop rcx (len); pop rdi (dst); pop rsi (src); lea rdx, [rip+hwRam]; add rdi,rdx; add rsi,rdx; rep movsb
                    popTag(); popTag(); popTag();
                    emit({0x59, 0x5F, 0x5E, 0x81, 0xE7, 0xFF, 0xFF, 0x3F, 0x00, 0x81, 0xE6, 0xFF, 0xFF, 0x3F, 0x00, 0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    emit({0x48, 0x01, 0xD7, 0x48, 0x01, 0xD6, 0xF3, 0xA4});
                    break;
                }
                case Op::ALLOC_RAW: {
                    // Real Zero-GC Free-List Block Allocator (first-fit reuse of freed blocks, then bump arena!)
                    popTag();
                    emitU8(0x59); // pop rcx (requested byte size)
                    emitAlignedHelperCall(9); // heap_alloc(rcx) -> rax
                    emitU8(0x50); // push rax
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::FREE_RAW: {
                    // Real Zero-GC Free-List Deallocator (`free ptr`)!
                    popTag();
                    emitU8(0x59); // pop rcx (payload offset)
                    emitAlignedHelperCall(10); // heap_free(rcx)
                    break;
                }
                case Op::FFI_OP: {
                    BytecodeModule::readU8(code, codeSize, ip);
                    // Pop the 4 compile-time registration args (NativeAotX64 reads mod.externFuncs directly!)
                    popTag(); popTag(); popTag(); popTag();
                    emit({0x48, 0x83, 0xC4, 0x20}); // add rsp, 32
                    break;
                }
                case Op::HW_SMP_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // cpu cores via CPUID(eax=1) -> (ebx >> 16) & 0xFF (fallback 1 if 0)
                        emit({0x53, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2, 0x89, 0xD8, 0xC1, 0xE8, 0x10, 0x25, 0xFF, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x75, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x5B, 0x50});
                        pushTag(NativeValTag::INT64);
                    } else if (sub == 2) { // cpu core_id via CPUID(eax=1) -> (ebx >> 24) & 0xFF
                        emit({0x53, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2, 0x89, 0xD8, 0xC1, 0xE8, 0x18, 0x5B, 0x50});
                        pushTag(NativeValTag::INT64);
                    } else if (sub == 3) { // start core id at fnAddr
                        popTag(); popTag();
                        emit({0x58, 0x59}); // pop fnAddr, coreId
                    }
                    break;
                }
                case Op::HW_NIC_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1 || sub == 3) { emit({0x6A, 0x00}); pushTag(NativeValTag::INT64); }
                    else if (sub == 2) { popTag(); emitU8(0x58); }
                    break;
                }
                case Op::REG_GET: {
                    uint8_t r = BytecodeModule::readU8(code, codeSize, ip);
                    emit({0x48, 0x8B, 0x05});
                    emitRipRelRva(bssRva + BSS_REGS_OFF + (r % 32) * 8);
                    emitU8(0x50);
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::REG_SET: {
                    uint8_t r = BytecodeModule::readU8(code, codeSize, ip);
                    popTag();
                    emitU8(0x58);
                    emit({0x48, 0x89, 0x05});
                    emitRipRelRva(bssRva + BSS_REGS_OFF + (r % 32) * 8);
                    break;
                }
                case Op::RDTSC: {
                    emit({0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0x50});
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::RAW_ASM: {
                    uint16_t len = BytecodeModule::readU16(code, codeSize, ip);
                    text.insert(text.end(), code + ip, code + ip + len);
                    ip += len;
                    break;
                }
                case Op::HW_CTRL: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        // Real x86-64 CPUID (leaf 0): push rbx; xor eax,eax; cpuid; mov eax, ebx; pop rbx; push rax
                        emit({0x53, 0x31, 0xC0, 0x0F, 0xA2, 0x89, 0xD8, 0x5B, 0x50});
                        pushTag(NativeValTag::INT64);
                    } else if (sub == 2) {
                        // Real x86-64 RFLAGS: pushfq; (value already on stack!)
                        emitU8(0x9C);
                        pushTag(NativeValTag::INT64);
                    } else if (sub == 3) {
                        // Real MFENCE memory barrier: 0F AE F0
                        emit({0x0F, 0xAE, 0xF0});
                    } else if (sub == 6) {
                        // Real PAUSE spin-wait hint: F3 90
                        emit({0xF3, 0x90});
                    }
                    break;
                }
                case Op::HW_ATOMIC_ADD: {
                    uint8_t isGlob = BytecodeModule::readU8(code, codeSize, ip);
                    if (isGlob) {
                        uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                        uint32_t slot = getGlobalSlot(mod.stringPool.at(nameIdx));
                        popTag();
                        emitU8(0x58); // pop rax
                        emit({0xF0, 0x48, 0x01, 0x05}); // lock add [rip + disp32], rax
                        emitRipRelRva(bssRva + BSS_GLOBALS_OFF + slot * 8);
                    } else {
                        popTag(); popTag();
                        emit({0x58, 0x59, 0x48, 0x8D, 0x15});
                        emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                        emit({0xF0, 0x48, 0x01, 0x04, 0x0A});
                    }
                    break;
                }
                case Op::HW_MUTEX_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                    uint32_t slot = getGlobalSlot(mod.stringPool.at(nameIdx));
                    if (sub == 1) {
                        size_t sp = text.size();
                        emit({0xB8, 0x01, 0x00, 0x00, 0x00, 0xF0, 0x48, 0x87, 0x05});
                        emitRipRelRva(bssRva + BSS_GLOBALS_OFF + slot * 8);
                        emit({0x48, 0x85, 0xC0, 0x74, 0x04, 0xF3, 0x90});
                        int8_t rel = static_cast<int8_t>(static_cast<int32_t>(sp) - static_cast<int32_t>(text.size() + 2));
                        emit({0xEB, static_cast<uint8_t>(rel)});
                    } else {
                        emit({0x48, 0x31, 0xC0, 0x48, 0x89, 0x05});
                        emitRipRelRva(bssRva + BSS_GLOBALS_OFF + slot * 8);
                    }
                    break;
                }
                case Op::HW_STACK_PUSH: { popTag(); break; }
                case Op::HW_STACK_POP:  { pushTag(NativeValTag::INT64); break; }
                case Op::FN_ADDR: {
                    uint32_t fnIdx = BytecodeModule::readU32(code, codeSize, ip);
                    // lea rax, [rip + disp32] (patched to function entry!); push rax
                    emit({0x48, 0x8D, 0x05});
                    funcCallFixups.push_back({text.size(), mod.stringPool.at(fnIdx)});
                    emitU32(0);
                    emitU8(0x50);
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::HW_SIMD: {
                    // REAL 128-bit x86-64 SSE2 Hardware Vector Math (movdqu xmm0/xmm1 + paddd/psubd/pxor)!
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag(); popTag();
                    // pop r8 (srcB); pop rcx (srcA); pop rax (dst); lea rdx, [rip + hwRam]
                    emit({0x41, 0x58, 0x59, 0x58, 0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    // movdqu xmm0, [rdx + rcx]; movdqu xmm1, [rdx + r8]
                    emit({0xF3, 0x0F, 0x6F, 0x04, 0x0A, 0xF3, 0x42, 0x0F, 0x6F, 0x0C, 0x02});
                    if (sub == 1)      emit({0x66, 0x0F, 0xFE, 0xC1}); // paddd xmm0, xmm1
                    else if (sub == 2) emit({0x66, 0x0F, 0xFA, 0xC1}); // psubd xmm0, xmm1
                    else               emit({0x66, 0x0F, 0xEF, 0xC1}); // pxor  xmm0, xmm1
                    // movdqu [rdx + rax], xmm0
                    emit({0xF3, 0x0F, 0x7F, 0x04, 0x02});
                    break;
                }
                case Op::PROP_GET: {
                    uint32_t pIdx = BytecodeModule::readU32(code, codeSize, ip);
                    const std::string& prop = mod.stringPool.at(pIdx);
                    // Support zero-overhead integer properties in !VM.!GC mode: `.even`, `.odd`, `.abs`
                    if (prop == "even") {
                        // pop rax; and eax, 1; xor eax, 1; push rax
                        emit({0x58, 0x83, 0xE0, 0x01, 0x83, 0xF0, 0x01, 0x50});
                    } else if (prop == "odd") {
                        // pop rax; and eax, 1; push rax
                        emit({0x58, 0x83, 0xE0, 0x01, 0x50});
                    } else if (prop == "abs") {
                        // pop rax; mov rcx, rax; neg rcx; cmovg rax, rcx; push rax
                        emit({0x58, 0x48, 0x89, 0xC1, 0x48, 0xF7, 0xD9, 0x48, 0x0F, 0x4F, 0xC1, 0x50});
                    } else if (prop == "count" || prop == "len" || prop == "size") {
                        // Dynamic RAM array length header at [hwRam + arrOffset]
                        // pop rax; lea rdx, [rip + hwRam]; mov rax, [rdx + rax]; push rax
                        emit({0x58, 0x48, 0x8D, 0x15});
                        emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                        emit({0x48, 0x8B, 0x04, 0x02, 0x50});
                    } else {
                        rejectManagedFeature("." + prop + " dynamic property");
                    }
                    break;
                }
                case Op::FILE_IO_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // save(text, path): stack has [text, path(top)]
                        popTag(); popTag();
                        emit({0x59, 0x5A}); // pop rcx (path); pop rdx (text)
                        emitAlignedHelperCall(6); // file_save(rcx=path, rdx=text)
                    } else if (sub == 2) { // load(path): stack has [path] -> [cstr_ptr]
                        popTag();
                        emit({0x59}); // pop rcx (path)
                        emitAlignedHelperCall(7); // file_load(rcx=path) -> rax=bufPtr
                        emit({0x50}); // push rax
                        pushTag(NativeValTag::CSTR_PTR);
                    }
                    break;
                }
                case Op::VAULT_OP: {
                    // v14.0 Hardware-Sealed Self-Shredding Silicon Memory (`vault key[64] ... end`)
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        popTag();
                        emit({0x59}); // pop rcx (size)
                        // Clamp size >= 64 bytes (min 1 cache line) and align up to 64B!
                        emit({0x48, 0x83, 0xF9, 0x40}); // cmp rcx, 64
                        size_t jgeSz = text.size(); emit({0x7D, 0x00});
                        emit({0xB9, 0x40, 0x00, 0x00, 0x00}); // mov ecx, 64
                        text[jgeSz + 1] = static_cast<uint8_t>(text.size() - (jgeSz + 2));
                        emit({0x48, 0x83, 0xC1, 0x3F, 0x48, 0x83, 0xE1, 0xC0}); // add rcx, 63; and rcx, -64
                        emit({0x48, 0x8B, 0x05}); emitRipRelRva(bssRva + BSS_BUMP_OFF);
                        emit({0x48, 0x83, 0xC0, 0x3F, 0x48, 0x83, 0xE0, 0xC0}); // align base to 64B cache line
                        emit({0x48, 0x8D, 0x14, 0x08}); // lea rdx, [rax + rcx]
                        emit({0x48, 0x89, 0x15}); emitRipRelRva(bssRva + BSS_BUMP_OFF);
                        // Zero vault RAM on entry (REP STOSB) so stale memory is never exposed
                        emit({0x50, 0x57}); // push rax (base); push rdi
                        emit({0x48, 0x8D, 0x3D}); emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                        emit({0x48, 0x01, 0xC7, 0x31, 0xC0, 0xFC, 0xF3, 0xAA}); // add rdi, rax; xor eax,eax; cld; rep stosb
                        emit({0x5F}); // pop rdi (base remains pushed on stack!)
                        pushTag(NativeValTag::INT64);
                    } else if (sub == 2) {
                        // vault_shred(base, size): un-optimizable `REP STOSB` zero-wipe + `CLFLUSH [rsi]` per 64B + `MFENCE`!
                        popTag(); popTag();
                        emit({0x59, 0x58}); // pop rcx (size); pop rax (base offset)
                        emit({0x57, 0x56}); // push rdi; push rsi
                        emit({0x48, 0x8D, 0x3D}); emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                        emit({0x48, 0x01, 0xC7}); // add rdi, rax
                        emit({0x48, 0x89, 0xFE}); // mov rsi, rdi
                        emit({0x48, 0x89, 0xCA}); // mov rdx, rcx
                        emit({0x31, 0xC0, 0xFC, 0xF3, 0xAA}); // xor eax, eax; cld; rep stosb
                        emit({0x4D, 0x31, 0xC0}); // xor r8, r8
                        size_t clLp = text.size();
                        emit({0x49, 0x39, 0xD0}); // cmp r8, rdx
                        size_t jgeDone = text.size(); emit({0x7D, 0x00});
                        emit({0x0F, 0xAE, 0x3E}); // clflush [rsi]
                        emit({0x48, 0x83, 0xC6, 0x40}); // add rsi, 64
                        emit({0x49, 0x83, 0xC0, 0x40}); // add r8, 64
                        emit({0xEB, static_cast<uint8_t>(static_cast<int8_t>(static_cast<int>(clLp) - static_cast<int>(text.size() + 2)))});
                        text[jgeDone + 1] = static_cast<uint8_t>(text.size() - (jgeDone + 2));
                        emit({0x0F, 0xAE, 0xF0}); // mfence
                        emit({0x5E, 0x5F}); // pop rsi; pop rdi
                    }
                    break;
                }
                case Op::CYCLE_OP: {
                    // v14.0 Serialized Hardware Cycle-Contract (`within N cycles ... on overrun(used) ... end`)
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        // LFENCE; RDTSC -> (rdx << 32) | rax -> push rax
                        emit({0x0F, 0xAE, 0xE8, 0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0x50});
                        pushTag(NativeValTag::INT64);
                    } else if (sub == 2) {
                        // RDTSCP; LFENCE -> (rdx << 32) | rax; pop rcx (t0); sub rax, rcx; push rax
                        popTag();
                        emit({0x0F, 0x01, 0xF9, 0x0F, 0xAE, 0xE8, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0x59, 0x48, 0x29, 0xC8, 0x50});
                        pushTag(NativeValTag::INT64);
                    }
                    break;
                }
                case Op::MORPH_LOAD: {
                    // v14.0 Live Self-Mutating Machine Code Slot (`@GAIN`, `@BIAS` inside `morph fn`)
                    uint32_t keyIdx = BytecodeModule::readU32(code, codeSize, ip);
                    std::string skey = mod.stringPool.at(keyIdx);
                    hasMorph = true;
                    emit({0x48, 0xB8}); // mov rax, imm64 (live-patched in RWX .text!)
                    morphSlotImmOffs[skey].push_back(text.size());
                    emitU64(1);
                    emitU8(0x50); // push rax
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::MORPH_PATCH: {
                    // v14.0 Live Runtime Instruction Rewrite (`patch fast_dsp @GAIN = 12`)
                    // Patches ALL occurrences of `@SLOT` inside the target `morph fn`!
                    uint32_t keyIdx = BytecodeModule::readU32(code, codeSize, ip);
                    std::string skey = mod.stringPool.at(keyIdx);
                    hasMorph = true;
                    popTag();
                    emitU8(0x58); // pop rax
                    size_t occCnt = morphSlotCounts.count(skey) ? morphSlotCounts[skey] : 1;
                    for (size_t oi = 0; oi < occCnt; ++oi) {
                        emit({0x48, 0x89, 0x05}); // mov [rip + disp32], rax
                        morphPatchFixups.push_back({text.size(), skey, oi});
                        emitU32(0);
                    }
                    emit({0x0F, 0xAE, 0xF0}); // mfence
                    break;
                }
                case Op::PRINT: {
                    uint16_t count = BytecodeModule::readU16(code, codeSize, ip);
                    // Arguments are on hardware stack [arg_0 (deepest) .. arg_{count-1} (top)]
                    std::vector<NativeValTag> argTags(count);
                    for (int i = static_cast<int>(count) - 1; i >= 0; --i) argTags[static_cast<size_t>(i)] = popTag();

                    for (uint16_t i = 0; i < count; ++i) {
                        if (i > 0) emitAlignedHelperCall(3); // print_space
                        uint32_t stackDisp = static_cast<uint32_t>((count - 1 - i) * 8);
                        // mov rcx, [rsp + stackDisp]
                        emit({0x48, 0x8B, 0x8C, 0x24});
                        emitU32(stackDisp);
                        if (argTags[i] == NativeValTag::CSTR_PTR)      emitAlignedHelperCall(1); // print_cstr(rcx)
                        else if (argTags[i] == NativeValTag::FLOAT64)  emitAlignedHelperCall(5); // print_f64(rcx)
                        else                                           emitAlignedHelperCall(2); // print_i64(rcx)
                    }
                    if (count > 0) {
                        // add rsp, count * 8
                        emit({0x48, 0x81, 0xC4});
                        emitU32(static_cast<uint32_t>(count * 8));
                    }
                    emitAlignedHelperCall(4); // print_nl
                    break;
                }
                case Op::CALL: {
                    uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                    uint16_t argc = BytecodeModule::readU16(code, codeSize, ip);
                    const std::string& fnName = mod.stringPool.at(nameIdx);

                    std::vector<NativeValTag> callArgTags(argc, NativeValTag::INT64);
                    for (int i = static_cast<int>(argc) - 1; i >= 0; --i) callArgTags[static_cast<size_t>(i)] = popTag();
                    if (!fnParamTags.count(fnName)) fnParamTags[fnName] = callArgTags;

                    // Built-in zero-GC hardware intrinsics in !VM.!GC mode:
                    if (fnName == "rdtsc" && argc == 0) {
                        emit({0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0x50});
                        pushTag(NativeValTag::INT64);
                        break;
                    }
                    if (fnName == "ram_str" && (argc == 1 || argc == 2)) {
                        if (argc == 2) emit({0x48, 0x83, 0xC4, 0x08}); // discard optional max_len
                        // pop rax (offset); lea rcx, [rip+hwRam]; add rax, rcx; push rax (CSTR_PTR!)
                        emit({0x58, 0x25, 0xFF, 0xFF, 0x3F, 0x00, 0x48, 0x8D, 0x0D});
                        emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                        emit({0x48, 0x01, 0xC8, 0x50});
                        pushTag(NativeValTag::CSTR_PTR);
                        break;
                    }
                    if (fnName == "bit" && argc == 2) {
                        // pop rcx (bitIdx); pop rax (val); shr rax, cl; and eax, 1; push rax
                        emit({0x59, 0x58, 0x48, 0xD3, 0xE8, 0x83, 0xE0, 0x01, 0x50});
                        pushTag(NativeValTag::INT64);
                        break;
                    }
                    if (fnName == "abs" && argc == 1) {
                        // pop rax; mov rcx, rax; neg rcx; cmovg rax, rcx; push rax
                        emit({0x58, 0x48, 0x89, 0xC1, 0x48, 0xF7, 0xD9, 0x48, 0x0F, 0x4F, 0xC1, 0x50});
                        pushTag(NativeValTag::INT64);
                        break;
                    }

                    // v11.0+ External C ABI / Windows DLL FFI Call (`extern fn Foo(...) from "any.dll"`)!
                    // Supports BOTH 0..4 register args (rcx, rdx, r8, r9) AND 5+ stack args ([rsp+0x20], [rsp+0x28], ...) per Win64 MS ABI!
                    auto extIt = externIatRvas.find(fnName);
                    if (extIt != externIatRvas.end() && abi == OsAbi::WIN64_PE) {
                        // Save original RSP (pointing at arg_{argc-1}) into r15, align RSP, allocate 32B shadow + extra stack args!
                        uint32_t extraArgs = (argc > 4) ? static_cast<uint32_t>(argc - 4) : 0;
                        uint32_t frameSz = ((32u + extraArgs * 8u) + 15u) & ~15u;
                        emit({0x41, 0x57, 0x49, 0x89, 0xE7}); // push r15; mov r15, rsp ([r15+8] = arg_{argc-1})
                        emit({0x48, 0x83, 0xE4, 0xF0});       // and rsp, -16
                        emit({0x48, 0x81, 0xEC}); emitU32(frameSz); // sub rsp, frameSz
                        // Copy stack args 4..argc-1 into [rsp + 0x20 + (a-4)*8]
                        for (uint16_t a = 4; a < argc; ++a) {
                            uint32_t srcDisp = 8u + static_cast<uint32_t>((argc - 1 - a) * 8);
                            uint32_t dstDisp = 32u + static_cast<uint32_t>((a - 4) * 8);
                            emit({0x49, 0x8B, 0x87}); emitU32(srcDisp);       // mov rax, [r15 + srcDisp]
                            emit({0x48, 0x89, 0x84, 0x24}); emitU32(dstDisp); // mov [rsp + dstDisp], rax
                        }
                        if (argc >= 1) { emit({0x49, 0x8B, 0x8F}); emitU32(8u + static_cast<uint32_t>((argc - 1) * 8)); } // mov rcx, arg0
                        if (argc >= 2) { emit({0x49, 0x8B, 0x97}); emitU32(8u + static_cast<uint32_t>((argc - 2) * 8)); } // mov rdx, arg1
                        if (argc >= 3) { emit({0x4D, 0x8B, 0x87}); emitU32(8u + static_cast<uint32_t>((argc - 3) * 8)); } // mov r8,  arg2
                        if (argc >= 4) { emit({0x4D, 0x8B, 0x8F}); emitU32(8u + static_cast<uint32_t>((argc - 4) * 8)); } // mov r9,  arg3
                        emit({0xFF, 0x15}); emitRipRelRva(extIt->second); // call [rip + iatRva]
                        emit({0x4C, 0x89, 0xFC, 0x41, 0x5F}); // mov rsp, r15; pop r15
                        if (argc > 0) { emit({0x48, 0x81, 0xC4}); emitU32(static_cast<uint32_t>(argc * 8)); }
                        emitU8(0x50); // push rax
                        pushTag(NativeValTag::INT64);
                        break;
                    }

                    // User-defined native function call!
                    // Args are already pushed left-to-right on stack: [arg0, arg1, ..., arg_{argc-1} (top)]
                    // Callee reads args from [rbp + 16 + (argc - 1 - i)*8], then caller cleans `argc * 8` and pushes RAX!
                    emitU8(0xE8);
                    funcCallFixups.push_back({text.size(), fnName});
                    emitU32(0);
                    if (argc > 0) {
                        emit({0x48, 0x81, 0xC4});
                        emitU32(static_cast<uint32_t>(argc * 8));
                    }
                    emitU8(0x50); // push return value (rax)
                    auto rtit = fnReturnTags.find(fnName);
                    pushTag(rtit != fnReturnTags.end() ? rtit->second : NativeValTag::INT64);
                    break;
                }
                case Op::RET: {
                    popTag();
                    emitU8(0x58); // pop rax
                    if (isFunctionBody) {
                        // mov rsp, rbp; pop rbp; ret
                        emit({0x48, 0x89, 0xEC, 0x5D, 0xC3});
                    } else {
                        emitExitFromRax();
                    }
                    break;
                }
                case Op::CPU_HALT:
                case Op::HALT: {
                    popTag();
                    emitU8(0x58); // pop rax (exit code)
                    emitExitFromRax();
                    break;
                }

                case Op::MAKE_LIST: {
                    // Allocate dynamic array in real RAM arena: [len (8B), elem0 (8B), elem1 (8B), ...]
                    uint32_t count = BytecodeModule::readU32(code, codeSize, ip);
                    for (uint32_t i = 0; i < count; ++i) popTag();
                    uint32_t totalBytes = (count + 1) * 8;
                    // mov rax, [rip + BSS_BUMP_OFF]
                    emit({0x48, 0x8B, 0x05});
                    emitRipRelRva(bssRva + BSS_BUMP_OFF);
                    // mov rcx, rax; add rcx, totalBytes; mov [rip + BSS_BUMP_OFF], rcx
                    emit({0x48, 0x89, 0xC1, 0x48, 0x81, 0xC1});
                    emitU32(totalBytes);
                    emit({0x48, 0x89, 0x0D});
                    emitRipRelRva(bssRva + BSS_BUMP_OFF);
                    // lea rdx, [rip + BSS_HWRAM_OFF]; add rdx, rax  (rdx = &hwRam[arrOff])
                    emit({0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    emit({0x48, 0x01, 0xC2});
                    // mov qword [rdx], count (length header!)
                    emit({0x48, 0xC7, 0x02});
                    emitU32(count);
                    // Pop count elements in reverse order into [rdx + 8 + i*8]
                    for (int64_t i = static_cast<int64_t>(count) - 1; i >= 0; --i) {
                        emitU8(0x59); // pop rcx
                        emit({0x48, 0x89, 0x8A}); // mov [rdx + disp32], rcx
                        emitU32(static_cast<uint32_t>((i + 1) * 8));
                    }
                    emitU8(0x50); // push arrOff
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::INDEX_GET: {
                    // stack: [arrOff, idx] -> *(int64_t*)(hwRam + arrOff + 8 + idx*8)
                    popTag(); popTag();
                    emit({0x59, 0x58}); // pop rcx (idx); pop rax (arrOff)
                    emit({0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    emit({0x48, 0x01, 0xC2}); // add rdx, rax
                    emit({0x48, 0x8B, 0x44, 0xCA, 0x08, 0x50}); // mov rax, [rdx + rcx*8 + 8]; push rax
                    pushTag(NativeValTag::INT64);
                    break;
                }
                case Op::INDEX_SET: {
                    // stack: [arrOff, idx, val] -> *(int64_t*)(hwRam + arrOff + 8 + idx*8) = val
                    popTag(); popTag(); popTag();
                    emit({0x5E, 0x59, 0x58}); // pop rsi (val); pop rcx (idx); pop rax (arrOff)
                    emit({0x48, 0x8D, 0x15});
                    emitRipRelRva(bssRva + BSS_HWRAM_OFF);
                    emit({0x48, 0x01, 0xC2}); // add rdx, rax
                    emit({0x48, 0x89, 0x74, 0xCA, 0x08}); // mov [rdx + rcx*8 + 8], rsi
                    break;
                }
                case Op::MAKE_MAP:
                case Op::MAKE_BUFFER:
                case Op::RANGE_LIST:
                case Op::DEF_FORMAT:
                    rejectManagedFeature("dynamic heap map/buffer");
                    break;

                default:
                    // Hardware/VGA/Port simulation no-ops or raw ops in user-mode PE/ELF
                    if (op == Op::PORT_OUT) { BytecodeModule::readU8(code, codeSize, ip); emit({0x58, 0x59}); popTag(); popTag(); }
                    else if (op == Op::PORT_IN) { BytecodeModule::readU8(code, codeSize, ip); emit({0x59, 0x48, 0x31, 0xC0, 0x50}); popTag(); pushTag(NativeValTag::INT64); }
                    else if (op == Op::SCREEN_CLEAR) { BytecodeModule::readU8(code, codeSize, ip); }
                    else if (op == Op::SCREEN_COLOR) { BytecodeModule::readU8(code, codeSize, ip); BytecodeModule::readU8(code, codeSize, ip); }
                    else if (op == Op::VGA_SET) {
                        // Write char into hwRam[0xB8000 + cell*2]!
                        popTag(); popTag();
                        emit({0x5E, 0x5F, 0x48, 0xD1, 0xE7, 0x48, 0x8D, 0x15});
                        emitRipRelRva(bssRva + BSS_HWRAM_OFF + 0xB8000);
                        emit({0x8A, 0x06, 0x88, 0x04, 0x3A}); // mov al,[rsi]; mov [rdx+rdi],al
                    } else {
                        rejectManagedFeature("VM opcode " + std::to_string(static_cast<int>(op)));
                    }
                    break;
            }
        }
        bcIpToNativeOff.emplace(static_cast<uint32_t>(ip), text.size());
    }

    void emitExitFromRax() {
        if (abi == OsAbi::WIN64_PE) {
            // and rsp, -16; sub rsp, 32; mov ecx, eax; call [rip + IAT_ExitProcess]
            emit({0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x20, 0x89, 0xC1, 0xFF, 0x15});
            emitRipRelRva(rdataRva + 0x10);
        } else if (abi == OsAbi::LINUX_ELF64) {
            // mov rdi, rax; mov eax, 60; syscall
            emit({0x48, 0x89, 0xC7, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05});
        } else if (abi == OsAbi::UEFI_PE64) {
            // Clean return to UEFI firmware with EFI_SUCCESS (0):
            // mov rsp, [rip + BSS_EFI_RBP_OFF]; pop rbp; xor eax, eax; ret
            emit({0x48, 0x8B, 0x25});
            emitRipRelRva(bssRva + BSS_EFI_RBP_OFF);
            emit({0x5D, 0x31, 0xC0, 0xC3});
        } else if (abi == OsAbi::OS64_KERNEL) {
            // True 64-bit Long-Mode Ring-0 Kernel halt: cli; hlt; jmp $-2
            emit({0xFA, 0xF4, 0xEB, 0xFD});
        } else {
            // Raw .bin: mov rsp, rbp; pop rbp; ret (returns RAX!)
            emit({0x48, 0x89, 0xEC, 0x5D, 0xC3});
        }
    }

    // Emit zero-libc OS write helper: `write_buf(rsi = ptr, rdx = len)`
    size_t emitOsWriteBufHelper() {
        size_t off = text.size();
        if (abi == OsAbi::OS64_KERNEL) {
            // True 64-Bit Long-Mode Ring-0 COM1 Serial 0x3F8 output:
            // mov rcx, rdx; test rcx, rcx; jz .done
            // .lp: mov dx, 0x3FD; .w: in al, dx; test al, 0x20; jz .w; mov dx, 0x3F8; mov al, [rsi]; out dx, al; inc rsi; dec rcx; jnz .lp; .done: ret
            emit({0x48, 0x89, 0xD1, 0x48, 0x85, 0xC9, 0x74, 0x18});
            emit({0x66, 0xBA, 0xFD, 0x03, 0xEC, 0xA8, 0x20, 0x74, 0xFB});
            emit({0x66, 0xBA, 0xF8, 0x03, 0x8A, 0x06, 0xEE, 0x48, 0xFF, 0xC6, 0x48, 0xFF, 0xC9, 0x75, 0xE8, 0xC3});
            return off;
        }
        if (abi == OsAbi::WIN64_PE) {
            // Win64 WriteFile(rcx=stdoutHandle, rdx=ptr(rsi), r8=len(rdx), r9=&written, [rsp+32]=0)
            // Entry RSP is 16n + 8 (from `call`), so `sub rsp, 56` (0x38) aligns RSP to 16n + 0!
            emit({0x48, 0x83, 0xEC, 0x38});
            emit({0x49, 0x89, 0xD0, 0x48, 0x89, 0xF2});
            emit({0x48, 0x8B, 0x0D});
            emitRipRelRva(bssRva + BSS_STDOUT_OFF);
            emit({0x4C, 0x8D, 0x4C, 0x24, 0x28});
            emit({0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00});
            emit({0xFF, 0x15});
            emitRipRelRva(rdataRva + 0x08);
            emit({0x48, 0x83, 0xC4, 0x38, 0xC3});
        } else if (abi == OsAbi::LINUX_ELF64) {
            // Linux x86-64: sys_write(rdi=1, rsi=ptr, rdx=len)
            emit({0xB8, 0x01, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3});
        } else if (abi == OsAbi::UEFI_PE64) {
            // UEFI MS x64 ABI: convert ASCII (rsi, len=rdx) -> UTF-16LE at [BSS_UTF16_OFF], call ConOut->OutputString(ConOut, utf16Buf)
            emit({0x57, 0x56, 0x48, 0x83, 0xEC, 0x28});
            emit({0x48, 0x8D, 0x3D}); emitRipRelRva(bssRva + BSS_UTF16_OFF);
            emit({0x48, 0x89, 0xD1, 0x48, 0x85, 0xC9, 0x74, 0x1F});
            emit({
                0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6,
                0x3C, 0x0A, 0x75, 0x09,
                0x66, 0xC7, 0x07, 0x0D, 0x00, 0x48, 0x83, 0xC7, 0x02,
                0x66, 0x89, 0x07, 0x48, 0x83, 0xC7, 0x02, 0x48, 0xFF, 0xC9, 0x75, 0xE1
            });
            emit({0x66, 0xC7, 0x07, 0x00, 0x00});
            emit({0x48, 0x8B, 0x0D}); emitRipRelRva(bssRva + BSS_STDOUT_OFF);
            emit({0x48, 0x8D, 0x15}); emitRipRelRva(bssRva + BSS_UTF16_OFF);
            emit({0xFF, 0x51, 0x08});
            emit({0x48, 0x83, 0xC4, 0x28, 0x5E, 0x5F, 0xC3});
        } else {
            emitU8(0xC3);
        }
        return off;
    }

public:
    NativeAotX64(const BytecodeModule& m, OsAbi targetAbi) : mod(m), abi(targetAbi) {}

    void compileAll() {
        // 1. Pre-assign string pool RVAs in .rdata
        uint32_t curStrOff = (abi == OsAbi::WIN64_PE) ? dynamicRdataStrStart : 0;
        stringRvas.resize(mod.stringPool.size());
        for (size_t i = 0; i < mod.stringPool.size(); ++i) {
            stringRvas[i] = rdataRva + curStrOff;
            curStrOff += static_cast<uint32_t>(mod.stringPool[i].size() + 1);
        }

        // 2. Entry point prologue
        emit({0x55, 0x48, 0x89, 0xE5}); // push rbp; mov rbp, rsp
        // Initialize zero-GC arena bump offset = 0x200000 (`mov eax, 0x200000; mov [rip + bump], rax`)
        emit({0xB8, 0x00, 0x00, 0x20, 0x00});
        emit({0x48, 0x89, 0x05});
        emitRipRelRva(bssRva + BSS_BUMP_OFF);

        if (abi == OsAbi::WIN64_PE) {
            // GetStdHandle(-11) -> store in [BSS_STDOUT_OFF]
            emit({0x48, 0x83, 0xEC, 0x20});             // sub rsp, 32
            emit({0xB9, 0xF5, 0xFF, 0xFF, 0xFF});       // mov ecx, -11 (STD_OUTPUT_HANDLE)
            emit({0xFF, 0x15});
            emitRipRelRva(rdataRva + 0x00);             // call [IAT_GetStdHandle]
            emit({0x48, 0x89, 0x05});
            emitRipRelRva(bssRva + BSS_STDOUT_OFF);
            emit({0x48, 0x83, 0xC4, 0x20});             // add rsp, 32
        } else if (abi == OsAbi::UEFI_PE64) {
            // UEFI EfiMain(rcx=ImageHandle, rdx=SystemTable):
            // Save entry RBP and SystemTable->ConOut ([rdx + 0x40])!
            emit({0x48, 0x89, 0x2D}); emitRipRelRva(bssRva + BSS_EFI_RBP_OFF);
            emit({0x48, 0x8B, 0x42, 0x40});             // mov rax, [rdx + 0x40] (ConOut)
            emit({0x48, 0x89, 0x05}); emitRipRelRva(bssRva + BSS_STDOUT_OFF);
        }

        // Map out function ranges in `mod.code` so we compile top-level code and functions cleanly
        // Remember in Compiler, each `fn` at top-level emitted `JMP afterFn; <fn body>; afterFn:`!
        // So compiling `0..mod.code.size()` for top-level (skipping function body ranges via `JMP`) AND emitting dedicated native functions for `mod.functions` works seamlessly!
        std::vector<std::pair<uint32_t, uint32_t>> fnRanges;
        for (const auto& fn : mod.functions) {
            // Look at the 5-byte `JMP afterFn` immediately before `fn.codeOffset`!
            if (fn.codeOffset >= 5 && mod.code[fn.codeOffset - 5] == static_cast<uint8_t>(Op::JMP)) {
                size_t p = fn.codeOffset - 4;
                uint32_t endOff = BytecodeModule::readU32(mod.code.data(), mod.code.size(), p);
                fnRanges.push_back({fn.codeOffset, endOff});
            }
        }

        // Pre-scan each function's bytecode with a lightweight tag stack to accurately infer
        // FLOAT64 / CSTR_PTR return tags (e.g. `return "Salam, " + name + "!"`) before compiling call sites!
        fnReturnTags.clear();
        fnParamTags.clear();
        morphSlotCounts.clear();
        morphSlotImmOffs.clear();
        morphPatchFixups.clear();
        for (const auto& fn : mod.functions) {
            uint32_t fEnd = static_cast<uint32_t>(mod.code.size());
            for (const auto& r : fnRanges) if (r.first == fn.codeOffset) { fEnd = r.second; break; }
            NativeValTag inferred = NativeValTag::INT64;
            std::vector<NativeValTag> ts;
            auto tsPop = [&]() -> NativeValTag {
                if (ts.empty()) return NativeValTag::INT64;
                NativeValTag v = ts.back(); ts.pop_back(); return v;
            };
            const uint8_t* c = mod.code.data();
            size_t cn = mod.code.size();
            for (size_t k = fn.codeOffset; k < fEnd && k < cn; ) {
                Op op = static_cast<Op>(c[k]);
                if (op == Op::PUSH_FLOAT) { ts.push_back(NativeValTag::FLOAT64); k += 9; }
                else if (op == Op::PUSH_INT) { ts.push_back(NativeValTag::INT64); k += 9; }
                else if (op == Op::PUSH_STR) { ts.push_back(NativeValTag::CSTR_PTR); k += 5; }
                else if (op == Op::PUSH_BOOL) { ts.push_back(NativeValTag::INT64); k += 2; }
                else if (op == Op::PUSH_NULL) { ts.push_back(NativeValTag::INT64); k += 1; }
                else if (op == Op::ADD) {
                    NativeValTag r = tsPop(), l = tsPop();
                    if (l == NativeValTag::CSTR_PTR || r == NativeValTag::CSTR_PTR) ts.push_back(NativeValTag::CSTR_PTR);
                    else if (l == NativeValTag::FLOAT64 || r == NativeValTag::FLOAT64) ts.push_back(NativeValTag::FLOAT64);
                    else ts.push_back(NativeValTag::INT64);
                    k += 1;
                } else if (op == Op::SUB || op == Op::MUL || op == Op::DIV) {
                    NativeValTag r = tsPop(), l = tsPop();
                    ts.push_back((l == NativeValTag::FLOAT64 || r == NativeValTag::FLOAT64) ? NativeValTag::FLOAT64 : NativeValTag::INT64);
                    k += 1;
                } else if (op == Op::MOD || op == Op::EQ || op == Op::NEQ || op == Op::LT || op == Op::LTE || op == Op::GT || op == Op::GTE ||
                           op == Op::BIT_AND || op == Op::BIT_OR || op == Op::BIT_XOR || op == Op::SHL || op == Op::SHR) {
                    tsPop(); tsPop(); ts.push_back(NativeValTag::INT64); k += 1;
                } else if (op == Op::POP) { tsPop(); k += 1; }
                else if (op == Op::DUP) { ts.push_back(ts.empty() ? NativeValTag::INT64 : ts.back()); k += 1; }
                else if (op == Op::RET) {
                    NativeValTag rt = tsPop();
                    if (rt != NativeValTag::INT64) inferred = rt;
                    k += 1;
                } else if (op == Op::CALL || op == Op::CALL_METHOD) {
                    if (k + 7 <= cn) {
                        uint16_t argc = static_cast<uint16_t>(c[k + 5]) | (static_cast<uint16_t>(c[k + 6]) << 8);
                        for (uint16_t a = 0; a < argc; ++a) tsPop();
                    }
                    ts.push_back(NativeValTag::INT64);
                    k += 7;
                } else if (op == Op::PRINT) {
                    if (k + 3 <= cn) {
                        uint16_t cnt = static_cast<uint16_t>(c[k + 1]) | (static_cast<uint16_t>(c[k + 2]) << 8);
                        for (uint16_t a = 0; a < cnt; ++a) tsPop();
                    }
                    k += 3;
                } else if (op == Op::LOAD_LOCAL || op == Op::LOAD_GLOBAL) {
                    ts.push_back(NativeValTag::INT64);
                    k += (op == Op::LOAD_LOCAL) ? 3 : 5;
                } else if (op == Op::STORE_LOCAL || op == Op::STORE_GLOBAL) {
                    tsPop();
                    k += (op == Op::STORE_LOCAL) ? 3 : 5;
                } else if (op == Op::HW_MUTEX_OP) k += 6;
                else if (op == Op::HW_ATOMIC_ADD) k += (k + 1 < cn && c[k + 1] == 1) ? 6 : 2;
                else if (op == Op::PUSH_BYTES || op == Op::JMP || op == Op::JMP_IF_FALSE || op == Op::JMP_IF_TRUE ||
                         op == Op::MAKE_LIST || op == Op::MAKE_MAP || op == Op::PROP_GET || op == Op::TRY_PUSH ||
                         op == Op::DEF_FORMAT || op == Op::CONST_LOCK || op == Op::FN_ADDR ||
                         op == Op::MORPH_LOAD || op == Op::MORPH_PATCH) {
                    if (op == Op::MORPH_LOAD) {
                        ts.push_back(NativeValTag::INT64);
                        if (k + 5 <= cn) {
                            size_t pk = k + 1;
                            uint32_t si = BytecodeModule::readU32(c, cn, pk);
                            if (si < mod.stringPool.size()) morphSlotCounts[mod.stringPool[si]]++;
                        }
                    }
                    if (op == Op::MORPH_PATCH) tsPop();
                    k += 5;
                }
                else if (op == Op::SCREEN_COLOR) k += 3;
                else if (op == Op::RAW_ASM && k + 3 <= cn) {
                    uint16_t rl = static_cast<uint16_t>(c[k + 1]) | (static_cast<uint16_t>(c[k + 2]) << 8);
                    k += 3 + rl;
                } else if (op == Op::LIST_REMOVE || op == Op::BUF_PACK || op == Op::BUF_PATCH ||
                           op == Op::RAM_READ || op == Op::RAM_WRITE || op == Op::REG_GET || op == Op::REG_SET ||
                           op == Op::PORT_OUT || op == Op::PORT_IN || op == Op::SCREEN_CLEAR || op == Op::CPU_INT ||
                           op == Op::OS_OP || op == Op::SANDBOX_OP || op == Op::HW_CTRL || op == Op::HW_DESC ||
                           op == Op::HW_PAGE_MAP || op == Op::HW_OS_MODE || op == Op::HW_SIMD || op == Op::HW_DISK_IO ||
                           op == Op::NET_OP || op == Op::CONC_OP || op == Op::FILE_IO_OP || op == Op::OS_GFX_OP || op == Op::OS_DISK_FS ||
                           op == Op::FFI_OP || op == Op::HW_SMP_OP || op == Op::HW_NIC_OP ||
                           op == Op::IMMUNE_OP || op == Op::CAPSULE_OP || op == Op::VAULT_OP || op == Op::CYCLE_OP) {
                    if (op == Op::FILE_IO_OP && k + 1 < cn && c[k + 1] == 2) ts.push_back(NativeValTag::CSTR_PTR);
                    if ((op == Op::VAULT_OP || op == Op::CYCLE_OP) && k + 1 < cn && c[k + 1] == 1) ts.push_back(NativeValTag::INT64);
                    k += 2;
                } else k += 1;
            }
            fnReturnTags[fn.name] = inferred;
        }

        // Compile top-level code (skipping inside fnRanges)
        size_t pos = 0;
        std::sort(fnRanges.begin(), fnRanges.end());
        for (const auto& r : fnRanges) {
            if (pos < r.first) compileBytecodeRange(pos, r.first, false, 0);
            pos = r.second;
        }
        if (pos < mod.code.size()) compileBytecodeRange(pos, mod.code.size(), false, 0);

        // Compile each user function with native RBP stack frame!
        for (size_t fi = 0; fi < mod.functions.size(); ++fi) {
            const auto& fn = mod.functions[fi];
            uint32_t fnEnd = static_cast<uint32_t>(mod.code.size());
            for (const auto& r : fnRanges) {
                if (r.first == fn.codeOffset) { fnEnd = r.second; break; }
            }
            funcToNativeOff[fn.name] = text.size();
            // Prologue: push rbp; mov rbp, rsp; sub rsp, localCount * 8 (aligned to 16)
            uint32_t frameBytes = ((static_cast<uint32_t>(std::max<uint16_t>(fn.localCount, fn.arity)) * 8U) + 15U) & ~15U;
            emit({0x55, 0x48, 0x89, 0xE5});
            if (frameBytes > 0) {
                emit({0x48, 0x81, 0xEC});
                emitU32(frameBytes);
            }
            // Copy caller stack arguments `[rbp + 16 + (arity - 1 - i)*8]` into local slots `[rbp - (i + 1)*8]`
            for (uint16_t i = 0; i < fn.arity; ++i) {
                int32_t srcDisp = 16 + static_cast<int32_t>((fn.arity - 1 - i) * 8);
                int32_t dstDisp = -static_cast<int32_t>((i + 1) * 8);
                emit({0x48, 0x8B, 0x85}); emitU32(static_cast<uint32_t>(srcDisp));
                emit({0x48, 0x89, 0x85}); emitU32(static_cast<uint32_t>(dstDisp));
            }

            localTags.clear();
            auto pit = fnParamTags.find(fn.name);
            if (pit != fnParamTags.end()) {
                for (uint16_t i = 0; i < fn.arity && i < pit->second.size(); ++i)
                    localTags[i] = pit->second[i];
            }
            compileBytecodeRange(fn.codeOffset, fnEnd, true, fn.localCount);
        }

        // Emit zero-dependency native OS I/O helpers!
        size_t writeBufOff = emitOsWriteBufHelper();

        // Helper 1: print_cstr(rcx = null-terminated string ptr)
        size_t hPrintCstr = text.size();
        // mov rsi, rcx; xor edx, edx; .lp: cmp byte [rsi+rdx], 0; je .dn; inc rdx; jmp .lp; .dn: jmp writeBuf
        emit({0x48, 0x89, 0xCE, 0x31, 0xD2, 0x80, 0x3C, 0x16, 0x00, 0x74, 0x05, 0x48, 0xFF, 0xC2, 0xEB, 0xF5, 0xE9});
        emitU32(static_cast<uint32_t>(static_cast<int32_t>(writeBufOff) - static_cast<int32_t>(text.size() + 4)));

        // Helper 2: print_i64(rcx = signed 64-bit integer)
        size_t hPrintI64 = text.size();
        // lea rdi, [rip + itoaScratch + 63]; mov byte [rdi], 0; mov rax, rcx; xor r9d, r9d; test rax, rax; jge .pos; neg rax; mov r9d, 1
        emit({0x48, 0x8D, 0x3D});
        emitRipRelRva(bssRva + BSS_SCRATCH_OFF + 63);
        emit({0xC6, 0x07, 0x00, 0x48, 0x89, 0xC8, 0x45, 0x31, 0xC9, 0x48, 0x85, 0xC0, 0x7D, 0x09, 0x48, 0xF7, 0xD8, 0x41, 0xB9, 0x01, 0x00, 0x00, 0x00});
        // mov r10, 10
        emit({0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00});
        // .dig: xor edx, edx; div r10; add dl, '0'; dec rdi; mov [rdi], dl; test rax, rax; jnz .dig
        emit({0x31, 0xD2, 0x49, 0xF7, 0xF2, 0x80, 0xC2, 0x30, 0x48, 0xFF, 0xCF, 0x88, 0x17, 0x48, 0x85, 0xC0, 0x75, 0xEE});
        // test r9d, r9d; jz .out; dec rdi; mov byte [rdi], '-'
        emit({0x45, 0x85, 0xC9, 0x74, 0x06, 0x48, 0xFF, 0xCF, 0xC6, 0x07, 0x2D});
        // .out: mov rcx, rdi; jmp hPrintCstr
        emit({0x48, 0x89, 0xF9, 0xE9});
        emitU32(static_cast<uint32_t>(static_cast<int32_t>(hPrintCstr) - static_cast<int32_t>(text.size() + 4)));

        // Helper 3: print_space
        size_t hPrintSpace = text.size();
        emit({0x48, 0x8D, 0x35});
        emitRipRelRva(bssRva + BSS_SCRATCH_OFF);
        emit({0xC6, 0x06, 0x20, 0xBA, 0x01, 0x00, 0x00, 0x00, 0xE9});
        emitU32(static_cast<uint32_t>(static_cast<int32_t>(writeBufOff) - static_cast<int32_t>(text.size() + 4)));

        // Helper 4: print_nl
        size_t hPrintNl = text.size();
        emit({0x48, 0x8D, 0x35});
        emitRipRelRva(bssRva + BSS_SCRATCH_OFF);
        emit({0xC6, 0x06, 0x0A, 0xBA, 0x01, 0x00, 0x00, 0x00, 0xE9});
        emitU32(static_cast<uint32_t>(static_cast<int32_t>(writeBufOff) - static_cast<int32_t>(text.size() + 4)));

        // Helper 5: print_f64(rcx = IEEE-754 double bits) — Pure Native SSE2 Zero-CRT!
        size_t hPrintF64 = text.size();
        emit({0x53, 0x41, 0x54, 0x41, 0x55, 0x48, 0x83, 0xEC, 0x20}); // push rbx,r12,r13; sub rsp, 32
        emit({0x48, 0x89, 0xCB, 0x48, 0x85, 0xDB});                   // mov rbx, rcx; test rbx, rbx
        size_t jnsPatch = text.size();
        emit({0x79, 0x00});                                           // jns .pos
        emit({0x48, 0xB8}); emitU64(0x8000000000000000ULL);
        emit({0x48, 0x31, 0xC3});
        emit({0x48, 0x8D, 0x35}); emitRipRelRva(bssRva + BSS_SCRATCH_OFF);
        emit({0xC6, 0x06, 0x2D, 0xBA, 0x01, 0x00, 0x00, 0x00, 0xE8});
        emitU32(static_cast<uint32_t>(static_cast<int32_t>(writeBufOff) - static_cast<int32_t>(text.size() + 4)));
        text[jnsPatch + 1] = static_cast<uint8_t>(text.size() - (jnsPatch + 2));
        emit({0x66, 0x48, 0x0F, 0x6E, 0xC3});                         // movq xmm0, rbx
        emit({0xF2, 0x4C, 0x0F, 0x2C, 0xE0});                         // cvttsd2si r12, xmm0
        emit({0xF2, 0x49, 0x0F, 0x2A, 0xCC});                         // cvtsi2sd xmm1, r12
        emit({0xF2, 0x0F, 0x5C, 0xC1});                               // subsd xmm0, xmm1
        emit({0x48, 0xB8}); emitU64(0x40C3880000000000ULL);           // 10000.0
        emit({0x66, 0x48, 0x0F, 0x6E, 0xC8, 0xF2, 0x0F, 0x59, 0xC1});
        emit({0x48, 0xB8}); emitU64(0x3FE0000000000000ULL);           // 0.5
        emit({0x66, 0x48, 0x0F, 0x6E, 0xC8, 0xF2, 0x0F, 0x58, 0xC1});
        emit({0xF2, 0x4C, 0x0F, 0x2C, 0xE8});                         // cvttsd2si r13, xmm0
        emit({0x49, 0x81, 0xFD, 0x10, 0x27, 0x00, 0x00, 0x7C, 0x0A}); // cmp r13, 10000; jl +10
        emit({0x49, 0x81, 0xED, 0x10, 0x27, 0x00, 0x00, 0x49, 0xFF, 0xC4});
        emit({0x4C, 0x89, 0xE1, 0xE8});
        emitU32(static_cast<uint32_t>(static_cast<int32_t>(hPrintI64) - static_cast<int32_t>(text.size() + 4)));
        emit({0x48, 0x8D, 0x35}); emitRipRelRva(bssRva + BSS_SCRATCH_OFF);
        emit({0xC6, 0x06, 0x2E, 0x4C, 0x89, 0xE8, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00});
        for (int dig = 4; dig >= 1; --dig) {
            emit({0x31, 0xD2, 0x49, 0xF7, 0xF2, 0x80, 0xC2, 0x30, 0x88, 0x56, static_cast<uint8_t>(dig)});
        }
        emit({0xBA, 0x05, 0x00, 0x00, 0x00, 0xE8});
        emitU32(static_cast<uint32_t>(static_cast<int32_t>(writeBufOff) - static_cast<int32_t>(text.size() + 4)));
        emit({0x48, 0x83, 0xC4, 0x20, 0x41, 0x5D, 0x41, 0x5C, 0x5B, 0xC3});

        // Helper 6: file_save(rcx = pathPtr, rdx = textPtr) — Native Zero-CRT Win64/Linux File Write!
        size_t hFileSave = text.size();
        if (abi == OsAbi::WIN64_PE) {
            emit({0x53, 0x41, 0x54, 0x41, 0x55, 0x48, 0x83, 0xEC, 0x40});
            emit({0x49, 0x89, 0xCC, 0x49, 0x89, 0xD5});
            emit({0x31, 0xDB, 0x41, 0x80, 0x7C, 0x1D, 0x00, 0x00, 0x74, 0x05, 0x48, 0xFF, 0xC3, 0xEB, 0xF3});
            emit({0x4C, 0x89, 0xE1, 0xBA, 0x00, 0x00, 0x00, 0x40, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9});
            emit({0x48, 0xC7, 0x44, 0x24, 0x20, 0x02, 0x00, 0x00, 0x00});
            emit({0x48, 0xC7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00, 0x00});
            emit({0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00});
            emit({0xFF, 0x15}); emitRipRelRva(rdataRva + 0x18);
            emit({0x48, 0x83, 0xF8, 0xFF});
            size_t jeFail = text.size(); emit({0x74, 0x00});
            emit({0x49, 0x89, 0xC4});
            emit({0x4C, 0x89, 0xE1, 0x4C, 0x89, 0xEA, 0x41, 0x89, 0xD8, 0x4C, 0x8D, 0x4C, 0x24, 0x38});
            emit({0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00});
            emit({0xFF, 0x15}); emitRipRelRva(rdataRva + 0x08);
            emit({0x4C, 0x89, 0xE1, 0xFF, 0x15}); emitRipRelRva(rdataRva + 0x28);
            text[jeFail + 1] = static_cast<uint8_t>(text.size() - (jeFail + 2));
            emit({0x48, 0x83, 0xC4, 0x40, 0x41, 0x5D, 0x41, 0x5C, 0x5B, 0xC3});
        } else if (abi == OsAbi::LINUX_ELF64) {
            emit({0x53, 0x41, 0x54, 0x49, 0x89, 0xD4});
            emit({0x48, 0x89, 0xCF, 0xBE, 0x41, 0x02, 0x00, 0x00, 0xBA, 0xA4, 0x01, 0x00, 0x00, 0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05});
            emit({0x48, 0x85, 0xC0});
            size_t jsFail = text.size(); emit({0x78, 0x00});
            emit({0x48, 0x89, 0xC3});
            emit({0x31, 0xD2, 0x41, 0x80, 0x3C, 0x14, 0x00, 0x74, 0x05, 0x48, 0xFF, 0xC2, 0xEB, 0xF4});
            emit({0x48, 0x89, 0xDF, 0x4C, 0x89, 0xE6, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05});
            emit({0x48, 0x89, 0xDF, 0xB8, 0x03, 0x00, 0x00, 0x00, 0x0F, 0x05});
            text[jsFail + 1] = static_cast<uint8_t>(text.size() - (jsFail + 2));
            emit({0x41, 0x5C, 0x5B, 0xC3});
        } else {
            emitU8(0xC3);
        }

        // Helper 7: file_load(rcx = pathPtr) -> rax = BSS_FILEBUF_OFF ptr
        size_t hFileLoad = text.size();
        if (abi == OsAbi::WIN64_PE) {
            emit({0x53, 0x41, 0x54, 0x48, 0x83, 0xEC, 0x48});
            emit({0x4C, 0x8D, 0x25}); emitRipRelRva(bssRva + BSS_FILEBUF_OFF);
            emit({0x41, 0xC6, 0x04, 0x24, 0x00});
            emit({0xBA, 0x00, 0x00, 0x00, 0x80, 0x41, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x45, 0x31, 0xC9});
            emit({0x48, 0xC7, 0x44, 0x24, 0x20, 0x03, 0x00, 0x00, 0x00});
            emit({0x48, 0xC7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00, 0x00});
            emit({0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00});
            emit({0xFF, 0x15}); emitRipRelRva(rdataRva + 0x18);
            emit({0x48, 0x83, 0xF8, 0xFF});
            size_t jeDone = text.size(); emit({0x74, 0x00});
            emit({0x48, 0x89, 0xC3});
            emit({0xC7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x00});
            emit({0x48, 0x89, 0xD9, 0x4C, 0x89, 0xE2, 0x41, 0xB8, 0xB0, 0x04, 0x00, 0x00, 0x4C, 0x8D, 0x4C, 0x24, 0x38});
            emit({0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00});
            emit({0xFF, 0x15}); emitRipRelRva(rdataRva + 0x20);
            emit({0x8B, 0x44, 0x24, 0x38, 0x41, 0xC6, 0x04, 0x04, 0x00});
            emit({0x48, 0x89, 0xD9, 0xFF, 0x15}); emitRipRelRva(rdataRva + 0x28);
            text[jeDone + 1] = static_cast<uint8_t>(text.size() - (jeDone + 2));
            emit({0x4C, 0x89, 0xE0, 0x48, 0x83, 0xC4, 0x48, 0x41, 0x5C, 0x5B, 0xC3});
        } else if (abi == OsAbi::LINUX_ELF64) {
            emit({0x53, 0x41, 0x54});
            emit({0x4C, 0x8D, 0x25}); emitRipRelRva(bssRva + BSS_FILEBUF_OFF);
            emit({0x41, 0xC6, 0x04, 0x24, 0x00});
            emit({0x48, 0x89, 0xCF, 0x31, 0xF6, 0x31, 0xD2, 0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05});
            emit({0x48, 0x85, 0xC0});
            size_t jsDone = text.size(); emit({0x78, 0x00});
            emit({0x48, 0x89, 0xC3, 0x48, 0x89, 0xC7, 0x4C, 0x89, 0xE6, 0xBA, 0xB0, 0x04, 0x00, 0x00, 0x31, 0xC0, 0x0F, 0x05});
            emit({0x48, 0x85, 0xC0, 0x78, 0x05, 0x41, 0xC6, 0x04, 0x04, 0x00});
            emit({0x48, 0x89, 0xDF, 0xB8, 0x03, 0x00, 0x00, 0x00, 0x0F, 0x05});
            text[jsDone + 1] = static_cast<uint8_t>(text.size() - (jsDone + 2));
            emit({0x4C, 0x89, 0xE0, 0x41, 0x5C, 0x5B, 0xC3});
        } else {
            emit({0x48, 0x8D, 0x05}); emitRipRelRva(bssRva + BSS_FILEBUF_OFF);
            emitU8(0xC3);
        }

        // Helper 8: str_concat(rcx = s1, rdx = s2) -> rax = newly allocated C-string in zero-GC bump arena!
        size_t hStrConcat = text.size();
        // Save rbx, rsi, rdi; r8 = &hwRam; rax = [bump]; rbx = r8 + rax (startPtr); rdi = rbx
        emit({0x53, 0x56, 0x57});                                     // push rbx; push rsi; push rdi
        emit({0x4C, 0x8D, 0x05}); emitRipRelRva(bssRva + BSS_HWRAM_OFF); // lea r8, [rip+hwRam]
        emit({0x48, 0x8B, 0x05}); emitRipRelRva(bssRva + BSS_BUMP_OFF);  // mov rax, [rip+bump]
        emit({0x4A, 0x8D, 0x1C, 0x00});                               // lea rbx, [rax + r8] (startPtr)
        emit({0x48, 0x89, 0xDF});                                     // mov rdi, rbx
        // Copy s1 (rsi = rcx) until NUL: .c1: mov al, [rsi]; test al, al; jz .c2; mov [rdi], al; inc rsi; inc rdi; jmp .c1
        emit({0x48, 0x89, 0xCE});                                     // mov rsi, rcx
        emit({0x8A, 0x06, 0x84, 0xC0, 0x74, 0x0A, 0x88, 0x07, 0x48, 0xFF, 0xC6, 0x48, 0xFF, 0xC7, 0xEB, 0xF0});
        // Copy s2 (rsi = rdx) including NUL: .c2: mov al, [rsi]; mov [rdi], al; inc rsi; inc rdi; test al, al; jnz .c2
        emit({0x48, 0x89, 0xD6});                                     // mov rsi, rdx
        emit({0x8A, 0x06, 0x88, 0x07, 0x48, 0xFF, 0xC6, 0x48, 0xFF, 0xC7, 0x84, 0xC0, 0x75, 0xF2});
        // Update bump = (rdi - r8 + 7) & ~7
        emit({0x4C, 0x29, 0xC7, 0x48, 0x83, 0xC7, 0x07, 0x48, 0x83, 0xE7, 0xF8});
        emit({0x48, 0x89, 0x3D}); emitRipRelRva(bssRva + BSS_BUMP_OFF);
        emit({0x48, 0x89, 0xD8, 0x5F, 0x5E, 0x5B, 0xC3});             // mov rax, rbx; pop rdi,rsi,rbx; ret

        // Helper 9: heap_alloc(rcx = requestedSize) -> rax = payloadOffset (real zero-GC first-fit free-list!)
        size_t hHeapAlloc = text.size();
        emit({0x56});                                                 // push rsi
        emit({0x48, 0x83, 0xC1, 0x0F, 0x48, 0x83, 0xE1, 0xF0});       // rcx = (rcx + 15) & ~15
        emit({0x48, 0x85, 0xC9, 0x75, 0x04, 0x48, 0x83, 0xC1, 0x10}); // if (rcx == 0) rcx = 16
        emit({0x4C, 0x8D, 0x05}); emitRipRelRva(bssRva + BSS_HWRAM_OFF); // lea r8, [rip+hwRam]
        emit({0x48, 0x8B, 0x35}); emitRipRelRva(bssRva + BSS_FREELIST_OFF); // mov rsi, [rip+freelist]
        emit({0x45, 0x31, 0xC9});                                     // xor r9d, r9d (prev = 0)
        // .walk:
        size_t walkOff = text.size();
        emit({0x48, 0x85, 0xF6});                                     // test rsi, rsi
        size_t jzBump = text.size(); emit({0x74, 0x00});              // jz .bump
        emit({0x49, 0x8B, 0x44, 0x30, 0xF0});                         // mov rax, [r8 + rsi - 16] (blockSize)
        emit({0x48, 0x39, 0xC8});                                     // cmp rax, rcx
        size_t jbNext = text.size(); emit({0x72, 0x00});              // jb .next
        // Found fit! rdx = [r8 + rsi - 8] (nextFree)
        emit({0x49, 0x8B, 0x54, 0x30, 0xF8});                         // mov rdx, [r8 + rsi - 8]
        emit({0x4D, 0x85, 0xC9});                                     // test r9, r9
        size_t jnzPrev = text.size(); emit({0x75, 0x00});             // jnz .unlink_prev
        emit({0x48, 0x89, 0x15}); emitRipRelRva(bssRva + BSS_FREELIST_OFF); // mov [rip+freelist], rdx
        size_t jmpRetFit = text.size(); emit({0xEB, 0x00});
        text[jnzPrev + 1] = static_cast<uint8_t>(text.size() - (jnzPrev + 2));
        emit({0x4B, 0x89, 0x54, 0x08, 0xF8});                         // mov [r8 + r9 - 8], rdx
        text[jmpRetFit + 1] = static_cast<uint8_t>(text.size() - (jmpRetFit + 2));
        emit({0x48, 0x89, 0xF0, 0x5E, 0xC3});                         // mov rax, rsi; pop rsi; ret
        // .next: prev = rsi; rsi = [r8 + rsi - 8]; jmp .walk
        text[jbNext + 1] = static_cast<uint8_t>(text.size() - (jbNext + 2));
        emit({0x49, 0x89, 0xF1, 0x49, 0x8B, 0x74, 0x30, 0xF8, 0xEB});
        emitU8(static_cast<uint8_t>(static_cast<int8_t>(static_cast<int>(walkOff) - static_cast<int>(text.size() + 1))));
        // .bump:
        text[jzBump + 1] = static_cast<uint8_t>(text.size() - (jzBump + 2));
        emit({0x48, 0x8B, 0x05}); emitRipRelRva(bssRva + BSS_BUMP_OFF); // mov rax, [rip+bump]
        emit({0x49, 0x89, 0x0C, 0x00});                               // mov [r8 + rax], rcx (blockSize)
        emit({0x49, 0xC7, 0x44, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00}); // mov qword [r8 + rax + 8], 0
        emit({0x48, 0x8D, 0x54, 0x08, 0x10});                         // lea rdx, [rax + rcx + 16]
        emit({0x48, 0x89, 0x15}); emitRipRelRva(bssRva + BSS_BUMP_OFF);
        emit({0x48, 0x83, 0xC0, 0x10, 0x5E, 0xC3});                   // add rax, 16; pop rsi; ret

        // Helper 10: heap_free(rcx = payloadOffset) -> pushes block onto free-list head!
        size_t hHeapFree = text.size();
        emit({0x48, 0x83, 0xF9, 0x10});                               // cmp rcx, 16
        size_t jbRetFree = text.size(); emit({0x72, 0x00});           // jb .ret
        emit({0x4C, 0x8D, 0x05}); emitRipRelRva(bssRva + BSS_HWRAM_OFF);
        emit({0x48, 0x8B, 0x05}); emitRipRelRva(bssRva + BSS_FREELIST_OFF);
        emit({0x49, 0x89, 0x44, 0x08, 0xF8});                         // mov [r8 + rcx - 8], rax
        emit({0x48, 0x89, 0x0D}); emitRipRelRva(bssRva + BSS_FREELIST_OFF);
        text[jbRetFree + 1] = static_cast<uint8_t>(text.size() - (jbRetFree + 2));
        emitU8(0xC3);

        // Patch bytecode jumps
        for (const auto& jf : jmpFixups) {
            auto it = bcIpToNativeOff.find(jf.targetBcIp);
            if (it == bcIpToNativeOff.end())
                throw std::runtime_error("[!VM.!GC Native AOT] Unresolved jump target IP " + std::to_string(jf.targetBcIp));
            int32_t rel = static_cast<int32_t>(it->second) - static_cast<int32_t>(jf.disp32Offset + 4);
            for (int i = 0; i < 4; ++i) text[jf.disp32Offset + i] = static_cast<uint8_t>((rel >> (i * 8)) & 0xFF);
        }
        // Patch live self-mutating `morph fn` instruction immediate targets (ALL occurrences)!
        for (const auto& mf : morphPatchFixups) {
            auto it = morphSlotImmOffs.find(mf.slotKey);
            if (it == morphSlotImmOffs.end() || mf.occIndex >= it->second.size())
                throw std::runtime_error("[!VM.!GC Native AOT] Unresolved morph slot '" + mf.slotKey + "' in 'patch'");
            int32_t rel = static_cast<int32_t>(it->second[mf.occIndex]) - static_cast<int32_t>(mf.disp32Offset + 4);
            for (int i = 0; i < 4; ++i) text[mf.disp32Offset + i] = static_cast<uint8_t>((rel >> (i * 8)) & 0xFF);
        }

        // Patch helper calls
        for (const auto& hf : helperFixups) {
            size_t t = hPrintNl;
            if (hf.helperId == 1) t = hPrintCstr;
            else if (hf.helperId == 2) t = hPrintI64;
            else if (hf.helperId == 3) t = hPrintSpace;
            else if (hf.helperId == 4) t = hPrintNl;
            else if (hf.helperId == 5) t = hPrintF64;
            else if (hf.helperId == 6) t = hFileSave;
            else if (hf.helperId == 7) t = hFileLoad;
            else if (hf.helperId == 8) t = hStrConcat;
            else if (hf.helperId == 9) t = hHeapAlloc;
            else if (hf.helperId == 10) t = hHeapFree;
            int32_t rel = static_cast<int32_t>(t) - static_cast<int32_t>(hf.disp32Offset + 4);
            for (int i = 0; i < 4; ++i) text[hf.disp32Offset + i] = static_cast<uint8_t>((rel >> (i * 8)) & 0xFF);
        }

        // Patch user function calls
        for (const auto& ff : funcCallFixups) {
            auto it = funcToNativeOff.find(ff.funcName);
            if (it == funcToNativeOff.end())
                throw std::runtime_error("[!VM.!GC Native AOT] Unknown native function: " + ff.funcName);
            int32_t rel = static_cast<int32_t>(it->second) - static_cast<int32_t>(ff.disp32Offset + 4);
            for (int i = 0; i < 4; ++i) text[ff.disp32Offset + i] = static_cast<uint8_t>((rel >> (i * 8)) & 0xFF);
        }
    }

    // Build Tiny (~2.5 KB!) Standalone Native Windows PE64 (.exe) — Zero VM, Zero GC, Zero CRT!
    std::vector<uint8_t> buildPe64Exe() {
        auto alignUp = [](uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); };
        const uint32_t FILE_ALIGN = 0x200;
        const uint32_t SEC_ALIGN  = 0x1000;

        // Helper to build dynamic multi-DLL PE64 Import Table + populate `externIatRvas` for a given `rdataRva`
        auto buildImportRdata = [&](uint32_t baseRdataRva) {
            struct DllGroup {
                std::string dllName;
                std::vector<std::pair<std::string, std::string>> syms; // (zvanName, exportSym)
            };
            std::vector<DllGroup> groups;
            DllGroup k32;
            k32.dllName = "kernel32.dll";
            k32.syms = {
                {"__k32_GetStdHandle", "GetStdHandle"},
                {"__k32_WriteFile",    "WriteFile"},
                {"__k32_ExitProcess",  "ExitProcess"},
                {"__k32_CreateFileA",  "CreateFileA"},
                {"__k32_ReadFile",     "ReadFile"},
                {"__k32_CloseHandle",  "CloseHandle"}
            };
            groups.push_back(std::move(k32));
            for (const auto& ef : mod.externFuncs) {
                std::string dLow = toLower(ef.dllName);
                int found = -1;
                for (size_t gi = 0; gi < groups.size(); ++gi) {
                    if (toLower(groups[gi].dllName) == dLow) { found = static_cast<int>(gi); break; }
                }
                if (found < 0) {
                    DllGroup g; g.dllName = ef.dllName;
                    groups.push_back(std::move(g));
                    found = static_cast<int>(groups.size() - 1);
                }
                groups[static_cast<size_t>(found)].syms.push_back({ef.name, ef.symbolName});
            }

            uint32_t totalSlots = 0;
            for (const auto& g : groups) totalSlots += static_cast<uint32_t>(g.syms.size() + 1);
            dynamicIatTotalSz = totalSlots * 8U;
            uint32_t iltOff = alignUp(dynamicIatTotalSz, 16);
            dynamicImpDirOff = alignUp(iltOff + dynamicIatTotalSz, 16);
            dynamicImpDirSz  = static_cast<uint32_t>((groups.size() + 1) * 20U);
            uint32_t namesOff = alignUp(dynamicImpDirOff + dynamicImpDirSz, 16);

            std::vector<uint8_t> rd(namesOff, 0);
            auto wr32 = [&](size_t off, uint32_t v) { for (int i = 0; i < 4; ++i) rd[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF); };
            auto wr64 = [&](size_t off, uint64_t v) { for (int i = 0; i < 8; ++i) rd[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF); };
            auto appendCStr = [&](const std::string& s) -> uint32_t {
                uint32_t off = static_cast<uint32_t>(rd.size());
                rd.insert(rd.end(), s.begin(), s.end());
                rd.push_back(0);
                if (rd.size() & 1) rd.push_back(0);
                return off;
            };

            externIatRvas.clear();
            uint32_t curSlot = 0;
            for (size_t gi = 0; gi < groups.size(); ++gi) {
                uint32_t dllIatOff = curSlot * 8U;
                uint32_t dllIltOff = iltOff + curSlot * 8U;
                uint32_t dllNameOff = appendCStr(groups[gi].dllName);
                size_t descOff = dynamicImpDirOff + gi * 20U;
                wr32(descOff + 0,  baseRdataRva + dllIltOff);
                wr32(descOff + 12, baseRdataRva + dllNameOff);
                wr32(descOff + 16, baseRdataRva + dllIatOff);

                for (const auto& sp : groups[gi].syms) {
                    uint32_t hnOff = static_cast<uint32_t>(rd.size());
                    rd.push_back(0); rd.push_back(0); // 2-byte hint
                    rd.insert(rd.end(), sp.second.begin(), sp.second.end());
                    rd.push_back(0);
                    if (rd.size() & 1) rd.push_back(0);
                    wr64(curSlot * 8U, baseRdataRva + hnOff);
                    wr64(iltOff + curSlot * 8U, baseRdataRva + hnOff);
                    if (sp.first.rfind("__k32_", 0) != 0) externIatRvas[sp.first] = baseRdataRva + curSlot * 8U;
                    curSlot++;
                }
                wr64(curSlot * 8U, 0);
                wr64(iltOff + curSlot * 8U, 0);
                curSlot++;
            }
            while (rd.size() & 15) rd.push_back(0);
            dynamicRdataStrStart = static_cast<uint32_t>(rd.size());
            dynamicRdataPrefix = std::move(rd);
        };

        // Pass 1: estimate sizes & build dynamic import prefix
        buildImportRdata(0x3000);
        text.clear(); globalSlots.clear(); globalTags.clear(); localTags.clear(); stringRvas.clear();
        jmpFixups.clear(); helperFixups.clear(); funcCallFixups.clear();
        bcIpToNativeOff.clear(); funcToNativeOff.clear();
        compileAll();

        uint32_t strBytes = 0;
        for (const auto& s : mod.stringPool) strBytes += static_cast<uint32_t>(s.size() + 1);
        uint32_t exactRdataVirtSz = dynamicRdataStrStart + strBytes;

        textRva  = 0x1000;
        rdataRva = textRva + alignUp(std::max<uint32_t>(1, static_cast<uint32_t>(text.size())), SEC_ALIGN);
        bssRva   = rdataRva + alignUp(std::max<uint32_t>(1, exactRdataVirtSz), SEC_ALIGN);

        // Pass 2: rebuild import prefix & .text with exact contiguous RVAs
        buildImportRdata(rdataRva);
        text.clear(); globalSlots.clear(); globalTags.clear(); localTags.clear(); stringRvas.clear();
        jmpFixups.clear(); helperFixups.clear(); funcCallFixups.clear();
        bcIpToNativeOff.clear(); funcToNativeOff.clear();
        compileAll();
        uint32_t textVirtSz = static_cast<uint32_t>(text.size());

        std::vector<uint8_t> rdata = dynamicRdataPrefix;
        for (const auto& s : mod.stringPool) {
            rdata.insert(rdata.end(), s.begin(), s.end());
            rdata.push_back(0);
        }

        uint32_t hdrRawSz   = FILE_ALIGN; // 512 bytes for DOS + PE64 + 3 Section Headers
        uint32_t textRawSz  = alignUp(static_cast<uint32_t>(text.size()), FILE_ALIGN);
        uint32_t rdataVirtSz = static_cast<uint32_t>(rdata.size());
        uint32_t rdataRawSz = alignUp(rdataVirtSz, FILE_ALIGN);

        uint32_t textRawPtr  = hdrRawSz;
        uint32_t rdataRawPtr = textRawPtr + textRawSz;
        uint32_t sizeOfImage = bssRva + alignUp(BSS_TOTAL_VSIZE, SEC_ALIGN);

        std::vector<uint8_t> pe(hdrRawSz, 0);
        // DOS Header ('MZ') + e_lfanew = 0x40
        pe[0] = 'M'; pe[1] = 'Z';
        pe[0x3C] = 0x40;

        // PE Signature at 0x40
        size_t p = 0x40;
        auto p8  = [&](uint8_t v)  { pe[p++] = v; };
        auto p16 = [&](uint16_t v) { pe[p++] = v & 0xFF; pe[p++] = (v >> 8) & 0xFF; };
        auto p32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) pe[p++] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF); };
        auto p64 = [&](uint64_t v) { for (int i = 0; i < 8; ++i) pe[p++] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF); };

        p8('P'); p8('E'); p8(0); p8(0);
        // COFF File Header (20 bytes)
        p16(0x8664); // AMD64
        p16(3);      // 3 sections: .text, .rdata, .bss
        p32(0); p32(0); p32(0);
        p16(240);    // SizeOfOptionalHeader (PE32+)
        p16(0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        // Optional Header PE32+ (240 bytes)
        p16(0x020B); // PE32+ magic
        p8(14); p8(0);
        p32(textRawSz);
        p32(rdataRawSz);
        p32(alignUp(BSS_TOTAL_VSIZE, SEC_ALIGN));
        p32(textRva); // AddressOfEntryPoint
        p32(textRva); // BaseOfCode
        p64(imageBase);
        p32(SEC_ALIGN);
        p32(FILE_ALIGN);
        p16(6); p16(0); p16(0); p16(0); p16(6); p16(0);
        p32(0);
        p32(sizeOfImage);
        p32(hdrRawSz);
        p32(0);
        p16(3);      // Subsystem = WINDOWS_CUI (Console)
        p16(0);      // Fixed base (no reloc needed, fast startup)
        p64(0x100000); p64(0x10000); p64(0x100000); p64(0x1000);
        p32(0);
        p32(16);     // NumberOfRvaAndSizes

        // Data Directories [0..15] (each 8 bytes): [1] = Import Table, [12] = IAT
        for (int dd = 0; dd < 16; ++dd) {
            if (dd == 1)      { p32(rdataRva + dynamicImpDirOff); p32(dynamicImpDirSz); }
            else if (dd == 12){ p32(rdataRva + 0x00);             p32(dynamicIatTotalSz); }
            else              { p32(0); p32(0); }
        }

        // Section Headers (3 * 40 bytes)
        auto emitSec = [&](const char* name, uint32_t vsz, uint32_t rva, uint32_t rsz, uint32_t rptr, uint32_t ch) {
            for (int i = 0; i < 8; ++i) p8(i < static_cast<int>(std::strlen(name)) ? static_cast<uint8_t>(name[i]) : 0);
            p32(vsz); p32(rva); p32(rsz); p32(rptr);
            p32(0); p32(0); p16(0); p16(0);
            p32(ch);
        };
        emitSec(".text",  textVirtSz,      textRva,  textRawSz,  textRawPtr,  hasMorph ? 0xE0000020U : 0x60000020U); // CODE | EXEC | READ [| WRITE for morph fn]
        emitSec(".rdata", rdataVirtSz,     rdataRva, rdataRawSz, rdataRawPtr, 0xC0000040U); // INITIALIZED_DATA | READ | WRITE (IAT)
        emitSec(".bss",   BSS_TOTAL_VSIZE, bssRva,   0,          0,           0xC0000080U); // UNINIT_DATA | READ | WRITE

        // Append padded .text and .rdata (Notice: NO ZVANCAP1 VM capsule, NO zvan_rt.bin!)
        pe.insert(pe.end(), text.begin(), text.end());
        pe.resize(hdrRawSz + textRawSz, 0);
        pe.insert(pe.end(), rdata.begin(), rdata.end());
        pe.resize(hdrRawSz + textRawSz + rdataRawSz, 0);
        return pe;
    }

    // Build Full Compiled 64-Bit UEFI PE32+ EFI Application (`-t uefi` -> Subsystem=10, full functions/loops/vars/print!)
    std::vector<uint8_t> buildUefiPe64(bool embedCapsule = false) {
        auto alignUp = [](uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); };
        const uint32_t FILE_ALIGN = 0x200;
        const uint32_t SEC_ALIGN  = 0x1000;

        uint32_t strBytes = 0;
        for (const auto& s : mod.stringPool) strBytes += static_cast<uint32_t>(s.size() + 1);
        if (strBytes == 0) strBytes = 16;

        textRva = 0x1000; rdataRva = 0x8000; bssRva = 0x10000;
        compileAll();
        textRva  = 0x1000;
        rdataRva = textRva + alignUp(std::max<uint32_t>(1, static_cast<uint32_t>(text.size())), SEC_ALIGN);
        bssRva   = rdataRva + alignUp(strBytes, SEC_ALIGN);

        text.clear(); globalSlots.clear(); globalTags.clear(); localTags.clear(); stringRvas.clear();
        jmpFixups.clear(); helperFixups.clear(); funcCallFixups.clear();
        bcIpToNativeOff.clear(); funcToNativeOff.clear();
        compileAll();

        uint32_t textVirtSz  = static_cast<uint32_t>(text.size());
        uint32_t textRawSz   = alignUp(textVirtSz, FILE_ALIGN);
        std::vector<uint8_t> rdata;
        for (const auto& s : mod.stringPool) {
            rdata.insert(rdata.end(), s.begin(), s.end());
            rdata.push_back(0);
        }
        if (rdata.empty()) rdata.resize(16, 0);
        uint32_t rdataVirtSz = static_cast<uint32_t>(rdata.size());
        uint32_t rdataRawSz  = alignUp(rdataVirtSz, FILE_ALIGN);

        uint32_t hdrSz       = 0x200;
        uint32_t textRawOff  = hdrSz;
        uint32_t rdataRawOff = textRawOff + textRawSz;
        uint32_t sizeOfImage = bssRva + alignUp(BSS_TOTAL_VSIZE, SEC_ALIGN);

        std::vector<uint8_t> pe(rdataRawOff + rdataRawSz, 0);
        auto w16 = [&](size_t o, uint16_t v) { pe[o]=v&0xFF; pe[o+1]=(v>>8)&0xFF; };
        auto w32 = [&](size_t o, uint32_t v) { for (int i=0;i<4;++i) pe[o+i]=(v>>(i*8))&0xFF; };
        auto w64 = [&](size_t o, uint64_t v) { for (int i=0;i<8;++i) pe[o+i]=(v>>(i*8))&0xFF; };

        pe[0]='M'; pe[1]='Z';
        w32(0x3C, 0x80);
        pe[0x80]='P'; pe[0x81]='E';
        w16(0x84, 0x8664); // AMD64
        w16(0x86, 3);      // 3 sections: .text, .rdata, .bss
        w16(0x94, 0xF0);   // SizeOfOptionalHeader
        w16(0x96, 0x022E); // Executable + LargeAddressAware
        size_t opt = 0x98;
        w16(opt + 0, 0x020B);       // PE32+
        w32(opt + 4, textRawSz);
        w32(opt + 16, textRva);     // AddressOfEntryPoint
        w32(opt + 20, textRva);     // BaseOfCode
        w64(opt + 24, 0x140000000ULL);
        w32(opt + 32, SEC_ALIGN);
        w32(opt + 36, FILE_ALIGN);
        w32(opt + 56, sizeOfImage);
        w32(opt + 60, hdrSz);
        w16(opt + 68, 10);          // Subsystem = 10 (IMAGE_SUBSYSTEM_EFI_APPLICATION!)
        w32(opt + 108, 16);

        auto writeSec = [&](size_t idx, const char* nm, uint32_t vSz, uint32_t vAddr, uint32_t rSz, uint32_t rOff, uint32_t ch) {
            size_t s = opt + 0xF0 + idx * 40;
            std::memcpy(pe.data() + s, nm, std::min<size_t>(8, std::strlen(nm)));
            w32(s + 8, vSz); w32(s + 12, vAddr); w32(s + 16, rSz); w32(s + 20, rOff); w32(s + 36, ch);
        };
        writeSec(0, ".text",  textVirtSz,     textRva,  textRawSz,  textRawOff,  0x60000020U);
        writeSec(1, ".rdata", rdataVirtSz,    rdataRva, rdataRawSz, rdataRawOff, 0x40000040U);
        writeSec(2, ".bss",   BSS_TOTAL_VSIZE, bssRva,  0,          0,           0xC0000080U);

        std::memcpy(pe.data() + textRawOff,  text.data(),  text.size());
        std::memcpy(pe.data() + rdataRawOff, rdata.data(), rdata.size());
        if (embedCapsule) appendUniversalCapsule(pe, mod);
        return pe;
    }

    // Build Tiny (~1.5 KB!) Standalone Native Linux x86-64 ELF64 — Zero VM, Zero GC, Zero libc!
    std::vector<uint8_t> buildElf64() {
        std::vector<uint8_t> rodata;
        for (const auto& s : mod.stringPool) {
            rodata.insert(rodata.end(), s.begin(), s.end());
            rodata.push_back(0);
        }
        uint32_t rdataAlign = ((static_cast<uint32_t>(rodata.size()) + 0xFFFU) & ~0xFFFU);
        if (rdataAlign == 0) rdataAlign = 0x1000;

        // Pass 1: measure true .text size
        textRva  = 0x1000;
        rdataRva = 0x2000;
        bssRva   = rdataRva + rdataAlign;
        text.clear(); globalSlots.clear(); stringRvas.clear();
        jmpFixups.clear(); helperFixups.clear(); funcCallFixups.clear();
        bcIpToNativeOff.clear(); funcToNativeOff.clear();
        compileAll();

        // Pass 2: compute exact page-aligned RVAs so large .text / .rodata never truncate or overlap!
        uint32_t textAlign = ((static_cast<uint32_t>(text.size()) + 0xFFFU) & ~0xFFFU);
        if (textAlign == 0) textAlign = 0x1000;
        rdataRva = textRva + textAlign;
        bssRva   = rdataRva + rdataAlign;

        text.clear(); globalSlots.clear(); stringRvas.clear();
        jmpFixups.clear(); helperFixups.clear(); funcCallFixups.clear();
        bcIpToNativeOff.clear(); funcToNativeOff.clear();
        compileAll();

        // Single clean file layout mapped at 0x400000:
        //   0x0000..0x0FFF: ELF64 Header + 2 PT_LOAD Program Headers
        //   textRva..     : .text
        //   rdataRva..    : .rodata
        //   bssRva..      : .bss (memsz only, 0 file bytes!)
        std::vector<uint8_t> elf(0x1000, 0);
        size_t p = 0;
        auto e8  = [&](uint8_t v)  { elf[p++] = v; };
        auto e16 = [&](uint16_t v) { elf[p++] = v & 0xFF; elf[p++] = (v >> 8) & 0xFF; };
        auto e32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) elf[p++] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF); };
        auto e64 = [&](uint64_t v) { for (int i = 0; i < 8; ++i) elf[p++] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF); };

        e8(0x7F); e8('E'); e8('L'); e8('F'); e8(2); e8(1); e8(1); e8(0);
        p = 16;
        e16(2); e16(0x3E); e32(1);
        e64(imageBase + textRva); // e_entry
        e64(64);                  // e_phoff
        e64(0); e32(0); e16(64); e16(56); e16(2); e16(64); e16(0); e16(0);

        uint32_t fileImgSz = rdataRva + static_cast<uint32_t>(rodata.size());
        // PHDR 0: RX/RO segment (or RWX = 7 ONLY when `morph fn` / `patch` live instruction rewriting is used!)
        e32(1); e32(hasMorph ? 7u : 5u); e64(0); e64(imageBase); e64(imageBase); e64(fileImgSz); e64(fileImgSz); e64(0x1000);
        // PHDR 1: RW .bss segment at imageBase + bssRva (0 bytes in file, 4MB in RAM!)
        e32(1); e32(6); e64(0); e64(imageBase + bssRva); e64(imageBase + bssRva); e64(0); e64(BSS_TOTAL_VSIZE); e64(0x1000);

        elf.resize(textRva, 0);
        elf.insert(elf.end(), text.begin(), text.end());
        elf.resize(rdataRva, 0);
        elf.insert(elf.end(), rodata.begin(), rodata.end());
        return elf;
    }

    std::vector<uint8_t> buildRawBin() {
        compileAll();
        return text;
    }

    // v11.0 True 64-Bit Long-Mode Ring-0 Native AOT OS Kernel (`-t os64` / `target os64`)!
    // Layout:
    //   File 0x000..0x1FF: Stage-1 16-bit BIOS MBR @ 0x7C00 (loads Stage-2 to 0x8000, ends with 0x55AA)
    //   File 0x200..0x3FF: Stage-2 Bootstrap @ 0x8000 ("ZVANOS64" magic + 64-bit GDT + PML4/PDPT/PD @ 0x70000
    //                      + CR4.PAE + EFER.LME via WRMSR 0xC0000080 + CR0.PG + Far Jump 0x08:0x8200!)
    //   File 0x400+      : True 64-Bit Long-Mode Kernel Entry @ 0x8200 (NativeAotX64 `.text` + `.rdata`, `.bss` @ 0x100000!)
    std::vector<uint8_t> buildOs64Image(bool embedVmCapsule) {
        abi = OsAbi::OS64_KERNEL;
        imageBase = 0;
        textRva   = 0x8200;
        rdataRva  = 0xA000;
        bssRva    = 0x100000;
        text.clear(); globalSlots.clear(); globalTags.clear(); localTags.clear(); stringRvas.clear();
        jmpFixups.clear(); helperFixups.clear(); funcCallFixups.clear();
        bcIpToNativeOff.clear(); funcToNativeOff.clear();
        compileAll();

        uint32_t textAligned = (static_cast<uint32_t>(text.size()) + 0xFFU) & ~0xFFU;
        rdataRva = textRva + std::max<uint32_t>(0x200, textAligned);
        text.clear(); globalSlots.clear(); globalTags.clear(); localTags.clear(); stringRvas.clear();
        jmpFixups.clear(); helperFixups.clear(); funcCallFixups.clear();
        bcIpToNativeOff.clear(); funcToNativeOff.clear();
        // Prepend 64-bit Ring-0 kernel stack & segment init (`mov ax, 0x10; mov ds/es/ss, ax; mov rsp, 0x90000`)
        // Keep entry at textRva = 0x8200!
        compileAll();

        std::vector<uint8_t> rdata;
        for (const auto& s : mod.stringPool) {
            rdata.insert(rdata.end(), s.begin(), s.end());
            rdata.push_back(0);
        }

        // Stage-2 Bootstrap (512 bytes @ 0x8000..0x81FF)
        std::vector<uint8_t> boot2(512, 0);
        // +0x00: jmp short +0x3E (to 0x8040)
        boot2[0] = 0xEB; boot2[1] = 0x3E;
        std::memcpy(boot2.data() + 2, "ZVANOS64", 8);
        // +0x10: 64-bit GDT (4 entries: null, 64-bit CS 0x08 [L=1], DS 0x10, 32-bit CS 0x18)
        uint8_t gdt64[32] = {
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, // 0x00 null
            0x00,0x00,0x00,0x00,0x00,0x9A,0x20,0x00, // 0x08 64-bit Code (L=1, D=0)
            0xFF,0xFF,0x00,0x00,0x00,0x92,0xCF,0x00, // 0x10 Data
            0xFF,0xFF,0x00,0x00,0x00,0x9A,0xCF,0x00  // 0x18 32-bit Protected-Mode Code
        };
        std::memcpy(boot2.data() + 0x10, gdt64, 32);
        // +0x30: GDTR (limit=31, base=0x8010)
        boot2[0x30] = 31; boot2[0x31] = 0;
        boot2[0x32] = 0x10; boot2[0x33] = 0x80; boot2[0x34] = 0; boot2[0x35] = 0;

        // +0x40 (0x8040): 16-bit Real Mode -> A20 -> LGDT -> CR0.PE -> Far Jump 0x18:0x8060 (32-bit PM)
        uint8_t rm16[] = {
            0xFA,                               // cli
            0xE4, 0x92, 0x0C, 0x02, 0xE6, 0x92, // Fast A20
            0x0F, 0x01, 0x16, 0x30, 0x80,       // lgdt [0x8030]
            0x0F, 0x20, 0xC0, 0x66, 0x83, 0xC8, 0x01, 0x0F, 0x22, 0xC0, // cr0 |= 1
            0x66, 0xEA, 0x60, 0x80, 0x00, 0x00, 0x18, 0x00              // jmp far 0x18:0x8060
        };
        std::memcpy(boot2.data() + 0x40, rm16, sizeof(rm16));

        // +0x60 (0x8060): 32-bit Protected Mode -> Setup 4-level identity page tables @ 0x70000 -> PAE -> EFER.LME -> PG -> Far Jump 0x08:0x8200 (64-bit Long Mode!)
        std::vector<uint8_t> pm32 = {
            0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, // ds/es/ss = 0x10
            0xBC, 0x00, 0x00, 0x09, 0x00,                               // mov esp, 0x90000
            // Clear 12KB @ 0x70000..0x72FFF (PML4, PDPT, PD)
            0xFC, 0xBF, 0x00, 0x00, 0x07, 0x00, 0x31, 0xC0, 0xB9, 0x00, 0x0C, 0x00, 0x00, 0xF3, 0xAB,
            // PML4[0] = 0x71003, PDPT[0] = 0x72003
            0xC7, 0x05, 0x00, 0x00, 0x07, 0x00, 0x03, 0x10, 0x07, 0x00,
            0xC7, 0x05, 0x00, 0x10, 0x07, 0x00, 0x03, 0x20, 0x07, 0x00,
            // Fill 512 2MB huge-page entries in PD @ 0x72000 (0..1GB identity mapped!)
            0xBF, 0x00, 0x20, 0x07, 0x00, 0xB8, 0x83, 0x00, 0x00, 0x00, 0xB9, 0x00, 0x02, 0x00, 0x00,
            // .pd: mov [edi], eax; add eax, 0x200000; add edi, 8; loop .pd
            0x89, 0x07, 0x05, 0x00, 0x00, 0x20, 0x00, 0x83, 0xC7, 0x08, 0xE2, 0xF4,
            // CR4.PAE = 1
            0x0F, 0x20, 0xE0, 0x83, 0xC8, 0x20, 0x0F, 0x22, 0xE0,
            // CR3 = 0x70000
            0xB8, 0x00, 0x00, 0x07, 0x00, 0x0F, 0x22, 0xD8,
            // EFER MSR 0xC0000080 |= LME (0x100)
            0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32, 0x0D, 0x00, 0x01, 0x00, 0x00, 0x0F, 0x30,
            // CR0.PG = 1 (0x80000000) -> IA-32e Long Mode Active!
            0x0F, 0x20, 0xC0, 0x0D, 0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0,
            // Far Jump to 64-bit Long Mode CS (0x08) @ 0x8200!
            0xEA, 0x00, 0x82, 0x00, 0x00, 0x08, 0x00
        };
        std::memcpy(boot2.data() + 0x60, pm32.data(), pm32.size());

        // Assemble Stage-2 = boot2 (512B @ 0x8000) + text (@ 0x8200) + padding + rdata (@ rdataRva)
        std::vector<uint8_t> stage2 = boot2;
        stage2.insert(stage2.end(), text.begin(), text.end());
        size_t rdataFileOff = static_cast<size_t>(rdataRva - 0x8000);
        if (stage2.size() < rdataFileOff) stage2.resize(rdataFileOff, 0);
        stage2.insert(stage2.end(), rdata.begin(), rdata.end());
        while (stage2.size() % 512 != 0) stage2.push_back(0);
        uint8_t loadSectors = static_cast<uint8_t>(std::min<size_t>(60, std::max<size_t>(1, stage2.size() / 512)));

        // Stage-1 512-byte 16-bit BIOS MBR @ 0x7C00
        std::vector<uint8_t> mbr(512, 0);
        uint8_t mbrCode[] = {
            0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB,
            0xB4, 0x02, 0xB0, loadSectors, 0xB5, 0x00, 0xB1, 0x02, 0xB6, 0x00,
            0xBB, 0x00, 0x80, 0xCD, 0x13,
            0xEA, 0x00, 0x80, 0x00, 0x00 // jmp 0x0000:0x8000
        };
        std::memcpy(mbr.data(), mbrCode, sizeof(mbrCode));
        mbr[510] = 0x55; mbr[511] = 0xAA;

        std::vector<uint8_t> img = mbr;
        img.insert(img.end(), stage2.begin(), stage2.end());
        if (embedVmCapsule) appendUniversalCapsule(img, mod, 512);
        return img;
    }
};

} // namespace zvan

#endif // ZVAN_NATIVE_AOT_HPP
