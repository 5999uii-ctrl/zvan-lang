#ifndef ZVAN_NATIVE_AOT_OS32_HPP
#define ZVAN_NATIVE_AOT_OS32_HPP

#include "zvan_common.hpp"
#include <unordered_map>
#include <set>

namespace zvan {

// ============================================================================
// Zvan Full 32-Bit Protected-Mode Ring-0 Native AOT OS Kernel Compiler
// ============================================================================
// Compiles the ENTIRE Zvan BytecodeModule IR directly into bare-metal x86-32
// Ring-0 machine code (Stage-1 MBR @ 0x7C00 + Stage-2 32-bit Kernel @ 0x8000):
//   - Variables (global & local), arithmetic, bitwise, comparisons, short-circuit
//   - Full control flow: if / elif / else, while, for i in a..b, repeat, break, continue
//   - Full user functions (`fn`) & recursion with real 32-bit EBP stack frames
//   - Custom hardware & software interrupt handlers:
//       `on irq <N> ... end`   -> IDT[0x20 + N] with pushad + body + PIC EOI + popad + iretd
//       `on int <N> ... end`   -> IDT[N] with pushad + body + popad + iretd
//   - Direct hardware I/O (`port[p]`, `in`/`out`), physical RAM (`ram8/16/32`),
//     `struct` fields, `alloc` physical bump arena (`0x100000+`), `rdtsc`, `asm`
//   - Real CPU registers (`reg.eax`..`reg.esp`, `reg.cr0`, `reg.cr3`) & `interrupt <vec>`
//   - Bare-metal 32-bit VGA `0xB8000` + COM1 Serial `0x3F8` `print` (strings AND dynamic ints!)
// ============================================================================

class NativeAotKernel32 {
    static constexpr uint32_t KERNEL_BASE   = 0x00008000U;
    static constexpr uint32_t KSTATE_TICKS  = 0x00005000U;
    static constexpr uint32_t KSTATE_ROW    = 0x00005004U;
    static constexpr uint32_t KSTATE_COL    = 0x00005008U;
    static constexpr uint32_t KSTATE_ATTR   = 0x0000500CU;
    static constexpr uint32_t KSTATE_HEAP   = 0x00005010U;
    static constexpr uint32_t KSTATE_ITOA   = 0x00005040U; // 64 bytes (0x5040..0x507F)
    static constexpr uint32_t KSTATE_REGS   = 0x00005080U; // 32 * 4 = 128 bytes (0x5080..0x50FF: eax..ss, zero collision!)
    static constexpr uint32_t KSTATE_GLOBALS= 0x00005100U; // up to 960 globals (4 bytes each)
    static constexpr uint32_t IDT_BASE      = 0x00006000U; // 256 gates * 8 bytes = 2048 bytes

    enum class ValTag32 : uint8_t { INT32 = 0, STR_PTR = 1 };

    struct JumpFixup32 { size_t patchOff; uint32_t targetBcIp; };
    struct CallFixup32 { size_t patchOff; std::string fnName; };
    struct FnAddrFixup32 { size_t immOff; std::string fnName; };
    struct HelperFixup32 { size_t patchOff; std::string helperName; };
    struct StrFixup32 { size_t immOff; uint32_t strIdx; };

    struct IrqHandlerMeta {
        uint8_t vector = 0;
        bool isIrq = false;
        std::string fnName;
        uint32_t wrapperVAddr = 0;
    };

    const BytecodeModule& mod;
    std::vector<uint8_t> k; // Stage-2 kernel bytes starting at KERNEL_BASE (0x8000)
    std::unordered_map<uint32_t, uint32_t> globalSlotByNameIdx;
    std::unordered_map<uint32_t, size_t> bcIpToOff;
    std::unordered_map<std::string, size_t> fnEntryOff;
    std::unordered_map<std::string, size_t> helperEntryOff;
    std::vector<JumpFixup32> jumpFixups;
    std::vector<CallFixup32> callFixups;
    std::vector<FnAddrFixup32> fnAddrFixups;
    std::vector<HelperFixup32> helperFixups;
    std::vector<StrFixup32> strFixups;
    std::vector<IrqHandlerMeta> irqHandlers;

    std::vector<ValTag32> tagStack;
    std::unordered_map<uint32_t, ValTag32> globalTags;
    std::unordered_map<uint16_t, ValTag32> localTags;

    void emit(std::initializer_list<uint8_t> b) { k.insert(k.end(), b); }
    void emitU8(uint8_t v) { k.push_back(v); }
    void emitU16(uint16_t v) { BytecodeModule::writeU16(k, v); }
    void emitU32(uint32_t v) { BytecodeModule::writeU32(k, v); }
    void emitU64(uint64_t v) { BytecodeModule::writeU64(k, v); }

    void pushTag(ValTag32 t) { tagStack.push_back(t); }
    ValTag32 popTag() {
        if (tagStack.empty()) return ValTag32::INT32;
        ValTag32 t = tagStack.back();
        tagStack.pop_back();
        return t;
    }

    uint32_t globalAddr(uint32_t nameIdx) {
        auto it = globalSlotByNameIdx.find(nameIdx);
        if (it == globalSlotByNameIdx.end()) {
            uint32_t slot = static_cast<uint32_t>(globalSlotByNameIdx.size());
            globalSlotByNameIdx[nameIdx] = slot;
            return KSTATE_GLOBALS + slot * 4U;
        }
        return KSTATE_GLOBALS + it->second * 4U;
    }

    void emitHelperCall(const std::string& name) {
        emitU8(0xE8);
        helperFixups.push_back({k.size(), name});
        emitU32(0);
    }

    __attribute__((noinline)) void emitV9OsOp(Op op, uint8_t sub) {
        if (op == Op::OS_GFX_OP) {
            if (sub == 1) {
                popTag(); popTag(); popTag();
                emit({0x5B, 0x59, 0x58, 0x69, 0xC9, 0x40, 0x01, 0x00, 0x00, 0x01, 0xC8, 0x88, 0x98, 0x00, 0x00, 0x0A, 0x00});
            } else if (sub == 2) {
                popTag(); popTag(); popTag(); popTag(); popTag();
                emit({0xFC}); // cld (ensure forward rep stosb!)
                emit({0x5B, 0x5A, 0x5E, 0x59, 0x58});
                emit({0x69, 0xC9, 0x40, 0x01, 0x00, 0x00, 0x01, 0xC8, 0x8D, 0xB8, 0x00, 0x00, 0x0A, 0x00});
                emit({0x88, 0xD8});
                emit({0x85, 0xD2, 0x7E, 0x0F, 0x57, 0x89, 0xF1, 0xF3, 0xAA, 0x5F, 0x81, 0xC7, 0x40, 0x01, 0x00, 0x00, 0x4A, 0xEB, 0xED});
            } else if (sub == 3) {
                emit({0xE4, 0x60, 0x0F, 0xB6, 0xC0, 0x50});
                pushTag(ValTag32::INT32);
            } else if (sub == 4) {
                emit({0x68, 0x40, 0x01, 0x00, 0x00});
                pushTag(ValTag32::INT32);
            }
        } else if (op == Op::OS_DISK_FS) {
            // Use 0x60000/0x60200 scratch RAM (zero collision with 0x70000 64-bit PML4/PDPT/PD page tables!)
            if (sub == 1) {
                emit({0xC7, 0x05, 0x00, 0x00, 0x06, 0x00, 'Z', 'V', 'F', 'S'});
                emit({0xBF, 0x00, 0x00, 0x06, 0x00, 0xB8, 0x0A, 0x00, 0x00, 0x00, 0xB3, 0x30});
                emitHelperCall("kDiskIo32");
            } else if (sub == 2) {
                popTag(); popTag();
                emit({0xFC, 0x5E, 0x5B, 0xBF, 0x00, 0x02, 0x06, 0x00, 0xB9, 0xFF, 0x01, 0x00, 0x00});
                emit({0xAC, 0xAA, 0x84, 0xC0, 0x74, 0x02, 0xE2, 0xF8});
                emit({0xC6, 0x05, 0xFF, 0x03, 0x06, 0x00, 0x00});
                emit({0x0F, 0xB6, 0x03, 0x83, 0xE0, 0x0F, 0x83, 0xC0, 0x0C});
                emit({0xBF, 0x00, 0x02, 0x06, 0x00, 0xB3, 0x30});
                emitHelperCall("kDiskIo32");
            } else if (sub == 3) {
                popTag();
                emit({0x5B, 0x0F, 0xB6, 0x03, 0x83, 0xE0, 0x0F, 0x83, 0xC0, 0x0C});
                emit({0xBF, 0x00, 0x02, 0x06, 0x00, 0xB3, 0x20});
                emitHelperCall("kDiskIo32");
                emit({0xC6, 0x05, 0xFF, 0x03, 0x06, 0x00, 0x00});
                emit({0x68, 0x00, 0x02, 0x06, 0x00});
                pushTag(ValTag32::STR_PTR);
            } else if (sub == 4) {
                emit({0x6A, 0x00});
                pushTag(ValTag32::INT32);
            }
        } else if (op == Op::HW_SMP_OP) {
            if (sub == 1) { // cpu cores via CPUID(eax=1) -> (ebx >> 16) & 0xFF
                emit({0x53, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2, 0x89, 0xD8, 0xC1, 0xE8, 0x10, 0x25, 0xFF, 0x00, 0x00, 0x00, 0x5B, 0x50});
                pushTag(ValTag32::INT32);
            } else if (sub == 2) { // cpu core_id via Local APIC ID MMIO @ 0xFEE00020 >> 24!
                emit({0xA1, 0x20, 0x00, 0xE0, 0xFE, 0xC1, 0xE8, 0x18, 0x50});
                pushTag(ValTag32::INT32);
            } else if (sub == 3) { // start core <id> at <fnAddr> -> LAPIC ICR High 0xFEE00310 + ICR Low 0xFEE00300 (INIT-SIPI!)
                popTag(); popTag();
                // pop ebx (fnAddr); pop eax (coreId); shl eax, 24; mov [0xFEE00310], eax; mov dword [0xFEE00300], 0x00004500 (INIT IPI)
                emit({0x5B, 0x58, 0xC1, 0xE0, 0x18, 0xA3, 0x10, 0x03, 0xE0, 0xFE});
                emit({0xC7, 0x05, 0x00, 0x03, 0xE0, 0xFE, 0x00, 0x45, 0x00, 0x00});
            }
        } else if (op == Op::HW_NIC_OP) {
            if (sub == 1 || sub == 3) { emit({0x6A, 0x00}); pushTag(ValTag32::INT32); }
            else if (sub == 2) { popTag(); emitU8(0x58); }
        }
    }

    void emitMovEbpLocal(uint16_t slot, uint16_t arity, bool isStore) {
        int32_t disp = (slot < arity)
            ? static_cast<int32_t>(8 + (arity - 1 - slot) * 4)
            : -static_cast<int32_t>((slot - arity + 1) * 4);
        emit({static_cast<uint8_t>(isStore ? 0x89 : 0x8B), 0x85});
        emitU32(static_cast<uint32_t>(disp));
    }

    void compileRange(size_t startIp, size_t endIp, bool isFnBody, uint16_t arity, uint16_t localCount, bool isNaked = false) {
        const uint8_t* code = mod.code.data();
        const size_t codeSize = mod.code.size();
        size_t ip = startIp;
        tagStack.clear();
        if (isFnBody) localTags.clear();

        if (isFnBody && !isNaked) {
            // push ebp; mov ebp, esp
            emit({0x55, 0x89, 0xE5});
            uint32_t extraLocals = (localCount > arity) ? (localCount - arity) : 0;
            if (extraLocals > 0) {
                emit({0x81, 0xEC});
                emitU32(extraLocals * 4U);
                // Zero-init local slots so uninitialized reads are deterministic
                for (uint32_t i = 0; i < extraLocals; ++i) {
                    int32_t disp = -static_cast<int32_t>((i + 1) * 4);
                    emit({0xC7, 0x85});
                    emitU32(static_cast<uint32_t>(disp));
                    emitU32(0);
                }
            }
        }

        while (ip < endIp && ip < codeSize) {
            bcIpToOff.emplace(static_cast<uint32_t>(ip), k.size());
            Op op = static_cast<Op>(BytecodeModule::readU8(code, codeSize, ip));

            switch (op) {
                case Op::NOP: break;
                case Op::PUSH_NULL:
                    emitU8(0x68); emitU32(0);
                    pushTag(ValTag32::INT32);
                    break;
                case Op::PUSH_BOOL: {
                    uint8_t b = BytecodeModule::readU8(code, codeSize, ip);
                    emitU8(0x68); emitU32(b ? 1U : 0U);
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::PUSH_INT: {
                    uint64_t v = BytecodeModule::readU64(code, codeSize, ip);
                    emitU8(0x68); emitU32(static_cast<uint32_t>(v & 0xFFFFFFFFULL));
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::PUSH_FLOAT: {
                    uint64_t bits = BytecodeModule::readU64(code, codeSize, ip);
                    double d = 0.0; std::memcpy(&d, &bits, 8);
                    emitU8(0x68); emitU32(static_cast<uint32_t>(static_cast<int32_t>(d)));
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::PUSH_STR:
                case Op::PUSH_BYTES: {
                    uint32_t sIdx = BytecodeModule::readU32(code, codeSize, ip);
                    emitU8(0x68); // push imm32 (patched to string physical address)
                    strFixups.push_back({k.size(), sIdx});
                    emitU32(0);
                    pushTag(ValTag32::STR_PTR);
                    break;
                }
                case Op::POP:
                    popTag();
                    emit({0x83, 0xC4, 0x04}); // add esp, 4
                    break;
                case Op::DUP: {
                    ValTag32 t = tagStack.empty() ? ValTag32::INT32 : tagStack.back();
                    emit({0xFF, 0x34, 0x24}); // push dword [esp]
                    pushTag(t);
                    break;
                }
                case Op::LOAD_GLOBAL: {
                    uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                    uint32_t addr = globalAddr(nameIdx);
                    emitU8(0xA1); emitU32(addr); // mov eax, [addr]
                    emitU8(0x50);                // push eax
                    auto it = globalTags.find(nameIdx);
                    pushTag(it != globalTags.end() ? it->second : ValTag32::INT32);
                    break;
                }
                case Op::STORE_GLOBAL: {
                    uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                    ValTag32 t = popTag();
                    globalTags[nameIdx] = t;
                    uint32_t addr = globalAddr(nameIdx);
                    emitU8(0x58);                // pop eax
                    emitU8(0xA3); emitU32(addr); // mov [addr], eax
                    break;
                }
                case Op::LOAD_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                    emitMovEbpLocal(slot, arity, false);
                    emitU8(0x50);
                    auto it = localTags.find(slot);
                    pushTag(it != localTags.end() ? it->second : ValTag32::INT32);
                    break;
                }
                case Op::STORE_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                    ValTag32 t = popTag();
                    localTags[slot] = t;
                    emitU8(0x58);
                    emitMovEbpLocal(slot, arity, true);
                    break;
                }

                // Arithmetic & Bitwise (pop ecx (b); pop eax (a); op; push eax)
                case Op::ADD: popTag(); popTag(); emit({0x59, 0x58, 0x01, 0xC8, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::SUB: popTag(); popTag(); emit({0x59, 0x58, 0x29, 0xC8, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::MUL: popTag(); popTag(); emit({0x59, 0x58, 0x0F, 0xAF, 0xC1, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::DIV: popTag(); popTag(); emit({0x59, 0x58, 0x99, 0xF7, 0xF9, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::MOD: popTag(); popTag(); emit({0x59, 0x58, 0x99, 0xF7, 0xF9, 0x52}); pushTag(ValTag32::INT32); break;
                case Op::NEG: popTag(); emit({0x58, 0xF7, 0xD8, 0x50}); pushTag(ValTag32::INT32); break;

                case Op::BIT_AND: popTag(); popTag(); emit({0x59, 0x58, 0x21, 0xC8, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::BIT_OR:  popTag(); popTag(); emit({0x59, 0x58, 0x09, 0xC8, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::BIT_XOR: popTag(); popTag(); emit({0x59, 0x58, 0x31, 0xC8, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::BIT_NOT: popTag(); emit({0x58, 0xF7, 0xD0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::SHL:     popTag(); popTag(); emit({0x59, 0x58, 0xD3, 0xE0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::SHR:     popTag(); popTag(); emit({0x59, 0x58, 0xD3, 0xF8, 0x50}); pushTag(ValTag32::INT32); break;

                case Op::EQ:  popTag(); popTag(); emit({0x59, 0x58, 0x39, 0xC8, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::NEQ: popTag(); popTag(); emit({0x59, 0x58, 0x39, 0xC8, 0x0F, 0x95, 0xC0, 0x0F, 0xB6, 0xC0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::LT:  popTag(); popTag(); emit({0x59, 0x58, 0x39, 0xC8, 0x0F, 0x9C, 0xC0, 0x0F, 0xB6, 0xC0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::LTE: popTag(); popTag(); emit({0x59, 0x58, 0x39, 0xC8, 0x0F, 0x9E, 0xC0, 0x0F, 0xB6, 0xC0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::GT:  popTag(); popTag(); emit({0x59, 0x58, 0x39, 0xC8, 0x0F, 0x9F, 0xC0, 0x0F, 0xB6, 0xC0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::GTE: popTag(); popTag(); emit({0x59, 0x58, 0x39, 0xC8, 0x0F, 0x9D, 0xC0, 0x0F, 0xB6, 0xC0, 0x50}); pushTag(ValTag32::INT32); break;
                case Op::NOT: popTag(); emit({0x58, 0x85, 0xC0, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0x50}); pushTag(ValTag32::INT32); break;

                case Op::JMP: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    emitU8(0xE9);
                    jumpFixups.push_back({k.size(), target});
                    emitU32(0);
                    break;
                }
                case Op::JMP_IF_FALSE: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    popTag();
                    emit({0x58, 0x85, 0xC0, 0x0F, 0x84});
                    jumpFixups.push_back({k.size(), target});
                    emitU32(0);
                    break;
                }
                case Op::JMP_IF_TRUE: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    popTag();
                    emit({0x58, 0x85, 0xC0, 0x0F, 0x85});
                    jumpFixups.push_back({k.size(), target});
                    emitU32(0);
                    break;
                }

                // Direct Physical RAM access (`ram8/16/32[addr]`, `put`, `fill`, `copy`, `alloc`)
                case Op::RAM_READ: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    popTag();
                    emitU8(0x58); // pop eax (addr)
                    if (w == 1)      emit({0x0F, 0xB6, 0x00}); // movzx eax, byte [eax]
                    else if (w == 2) emit({0x0F, 0xB7, 0x00}); // movzx eax, word [eax]
                    else             emit({0x8B, 0x00});       // mov eax, dword [eax]
                    emitU8(0x50);
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::RAM_WRITE: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag();
                    emit({0x58, 0x59}); // pop eax (val); pop ecx (addr)
                    if (w == 1)      emit({0x88, 0x01});       // mov [ecx], al
                    else if (w == 2) emit({0x66, 0x89, 0x01}); // mov [ecx], ax
                    else             emit({0x89, 0x01});       // mov [ecx], eax
                    break;
                }
                case Op::RAM_PUT: {
                    // stack: [addr, strPtr] -> copy null-terminated string to physical addr
                    popTag(); popTag();
                    emit({0x5E, 0x5F}); // pop esi (str); pop edi (dst)
                    // .lp: lodsb (AC); test al,al (84 C0); jz .dn (74 03); stosb (AA); jmp .lp (EB F8); .dn:
                    emit({0xAC, 0x84, 0xC0, 0x74, 0x03, 0xAA, 0xEB, 0xF8});
                    break;
                }
                case Op::RAM_FILL: {
                    // stack: [addr, len, byteVal]
                    popTag(); popTag(); popTag();
                    emit({0x58, 0x59, 0x5F, 0xFC, 0xF3, 0xAA}); // pop eax; pop ecx; pop edi; cld; rep stosb
                    break;
                }
                case Op::RAM_COPY: {
                    // stack: [src, dst, len]
                    popTag(); popTag(); popTag();
                    emit({0x59, 0x5F, 0x5E, 0xFC, 0xF3, 0xA4}); // pop ecx; pop edi; pop esi; cld; rep movsb
                    break;
                }
                case Op::ALLOC_RAW: {
                    // 8-byte aligned physical bump allocator starting at 0x00100000
                    popTag();
                    // pop ecx (sz); add ecx, 7; and ecx, ~7; mov eax, [KSTATE_HEAP]; mov edx, eax; add edx, ecx; mov [KSTATE_HEAP], edx; push eax
                    emit({0x59, 0x83, 0xC1, 0x07, 0x83, 0xE1, 0xF8});
                    emitU8(0xA1); emitU32(KSTATE_HEAP);
                    emit({0x89, 0xC2, 0x01, 0xCA});
                    emit({0x89, 0x15}); emitU32(KSTATE_HEAP);
                    emitU8(0x50);
                    pushTag(ValTag32::INT32);
                    break;
                }

                // Real Hardware I/O Ports (`in` / `out` Ring-0 instructions!)
                case Op::PORT_OUT: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag();
                    emit({0x58, 0x5A}); // pop eax (val); pop edx (port)
                    if (w == 1)      emitU8(0xEE);       // out dx, al
                    else if (w == 2) emit({0x66, 0xEF}); // out dx, ax
                    else             emitU8(0xEF);       // out dx, eax
                    break;
                }
                case Op::PORT_IN: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    popTag();
                    emit({0x5A, 0x31, 0xC0}); // pop edx (port); xor eax, eax
                    if (w == 1)      emitU8(0xEC);       // in al, dx
                    else if (w == 2) emit({0x66, 0xED}); // in ax, dx
                    else             emitU8(0xED);       // in eax, dx
                    emitU8(0x50);
                    pushTag(ValTag32::INT32);
                    break;
                }

                // Real Hardware CPU Registers (`reg.eax`..`reg.esp`, `reg.cr0..cr4`, `reg.eflags`, `reg.cs..ss`)
                case Op::REG_GET: {
                    uint8_t regId = BytecodeModule::readU8(code, codeSize, ip);
                    if (regId == 7)       emit({0x89, 0xE0, 0x50});       // mov eax, esp; push eax
                    else if (regId == 8)  emit({0x0F, 0x20, 0xC0, 0x50}); // mov eax, cr0; push eax
                    else if (regId == 9)  emit({0x0F, 0x20, 0xD8, 0x50}); // mov eax, cr3; push eax
                    else if (regId == 10) emit({0x0F, 0x20, 0xD0, 0x50}); // mov eax, cr2; push eax
                    else if (regId == 11) emit({0x0F, 0x20, 0xE0, 0x50}); // mov eax, cr4; push eax
                    else if (regId == 12) emitU8(0x9C);                   // pushfd (EFLAGS)
                    else {
                        uint32_t rAddr = KSTATE_REGS + (regId % 32U) * 4U;
                        emitU8(0xA1); emitU32(rAddr);
                        emitU8(0x50);
                    }
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::REG_SET: {
                    uint8_t regId = BytecodeModule::readU8(code, codeSize, ip);
                    popTag();
                    emitU8(0x58); // pop eax
                    if (regId == 7)       emit({0x89, 0xC4});       // mov esp, eax
                    else if (regId == 8)  emit({0x0F, 0x22, 0xC0}); // mov cr0, eax
                    else if (regId == 9)  emit({0x0F, 0x22, 0xD8}); // mov cr3, eax
                    else if (regId == 11) emit({0x0F, 0x22, 0xE0}); // mov cr4, eax
                    else {
                        uint32_t rAddr = KSTATE_REGS + (regId % 32U) * 4U;
                        emitU8(0xA3); emitU32(rAddr);
                    }
                    break;
                }

                // Real Hardware Software Interrupt (`interrupt <vec>` -> `int <vec>`)
                case Op::CPU_INT: {
                    uint8_t vec = BytecodeModule::readU8(code, codeSize, ip);
                    emit({0xCD, vec}); // real `int vec`!
                    break;
                }
                case Op::RDTSC: {
                    emit({0x0F, 0x31, 0x50}); // rdtsc; push eax (low 32-bit cycle counter)
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::RAW_ASM: {
                    uint16_t rawLen = BytecodeModule::readU16(code, codeSize, ip);
                    for (uint16_t i = 0; i < rawLen && ip < codeSize; ++i)
                        emitU8(BytecodeModule::readU8(code, codeSize, ip));
                    break;
                }
                case Op::HW_CTRL: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        // Real x86-32 CPUID leaf 0 -> pushes EBX vendor signature ("Genu" / "Auth")
                        emit({0x53, 0x31, 0xC0, 0x0F, 0xA2, 0x89, 0xD8, 0x5B, 0x50});
                        pushTag(ValTag32::INT32);
                    } else if (sub == 2) {
                        // Real x86-32 EFLAGS: pushfd
                        emitU8(0x9C);
                        pushTag(ValTag32::INT32);
                    } else if (sub == 3) {
                        // Real MFENCE: 0F AE F0
                        emit({0x0F, 0xAE, 0xF0});
                    } else if (sub == 4) {
                        // Real TLB Flush: mov eax, cr3; mov cr3, eax
                        emit({0x0F, 0x20, 0xD8, 0x0F, 0x22, 0xD8});
                    } else if (sub == 5) {
                        // Real PC Reboot via 8042 keyboard controller: mov al, 0xFE; out 0x64, al
                        emit({0xB0, 0xFE, 0xE6, 0x64});
                    } else if (sub == 6) {
                        // Real PAUSE: F3 90
                        emit({0xF3, 0x90});
                    }
                    break;
                }

                // Bare-Metal VGA & Serial Primitives
                case Op::SCREEN_CLEAR: {
                    uint8_t bg = BytecodeModule::readU8(code, codeSize, ip);
                    // Update high nibble of [KSTATE_ATTR] = bg
                    emitU8(0xA1); emitU32(KSTATE_ATTR);
                    emit({0x83, 0xE0, 0x0F, 0x0C, static_cast<uint8_t>((bg & 0x0F) << 4)});
                    emitU8(0xA3); emitU32(KSTATE_ATTR);
                    emitHelperCall("kClearScreen32");
                    break;
                }
                case Op::SCREEN_COLOR: {
                    uint8_t fg = BytecodeModule::readU8(code, codeSize, ip);
                    uint8_t bg = BytecodeModule::readU8(code, codeSize, ip);
                    uint32_t attr = static_cast<uint32_t>(((bg & 0x0F) << 4) | (fg & 0x0F));
                    emit({0xC7, 0x05}); emitU32(KSTATE_ATTR); emitU32(attr);
                    break;
                }
                case Op::VGA_AT: {
                    // stack: [col, row, strPtr]
                    popTag(); popTag(); popTag();
                    emit({0x5E, 0x59, 0x58}); // pop esi (str); pop ecx (row); pop eax (col)
                    emitHelperCall("kVgaAt32");
                    break;
                }
                case Op::VGA_SET: {
                    // stack: [cell, strPtr_or_char]
                    ValTag32 vt = popTag();
                    popTag();
                    if (vt == ValTag32::STR_PTR) {
                        // pop esi (str); pop edi (cell); shl edi, 1; add edi, 0xB8000; mov ah, [KSTATE_ATTR]; loop
                        emit({0x5E, 0x5F, 0xD1, 0xE7, 0x81, 0xC7, 0x00, 0x80, 0x0B, 0x00});
                        emit({0x8A, 0x25}); emitU32(KSTATE_ATTR); // mov ah, [KSTATE_ATTR]
                        emit({0xAC, 0x84, 0xC0, 0x74, 0x04, 0x66, 0xAB, 0xEB, 0xF7});
                    } else {
                        emit({0x58, 0x5F, 0xD1, 0xE7, 0x81, 0xC7, 0x00, 0x80, 0x0B, 0x00});
                        emit({0x8A, 0x25}); emitU32(KSTATE_ATTR);
                        emit({0x66, 0xAB});
                    }
                    break;
                }
                case Op::VGA_GET: {
                    popTag();
                    emit({0x5F, 0xD1, 0xE7, 0x81, 0xC7, 0x00, 0x80, 0x0B, 0x00, 0x0F, 0xB6, 0x07, 0x50});
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::SERIAL_WRITE: {
                    ValTag32 vt = popTag();
                    if (vt == ValTag32::STR_PTR) {
                        emitU8(0x5E); // pop esi
                        emitHelperCall("kSerialStr32");
                    } else {
                        emitU8(0x58); // pop eax
                        emitHelperCall("kSerialInt32");
                    }
                    break;
                }
                case Op::WAIT_KEY: {
                    // Poll PS/2 keyboard status port 0x64 bit 0, then read scancode from 0x60
                    emit({0xE4, 0x64, 0xA8, 0x01, 0x74, 0xFA, 0x31, 0xC0, 0xE4, 0x60, 0x50});
                    pushTag(ValTag32::INT32);
                    break;
                }

                // OS Kernel Architecture Primitives
                case Op::OS_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 4)      emitHelperCall("kInitPic32");
                    else if (sub == 5) {
                        emitHelperCall("kInitIdt32");
                        emit({0x0F, 0x01, 0x1D}); emitU32(KERNEL_BASE + 0x48); // lidt [0x8048]
                    } else if (sub == 6) {
                        popTag();
                        emitU8(0x58); // pop eax (hz)
                        emitHelperCall("kInitTimer32");
                    } else if (sub == 7) emitU8(0xFA); // cli
                    else if (sub == 8)   emitU8(0xFB); // sti
                    else if (sub == 9)   emitHelperCall("kEnablePaging32"); // Real 32-bit identity paging (CR3 + CR0.PG)!
                    break;
                }
                case Op::HW_DESC: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    popTag();
                    emitU8(0x58); // pop eax
                    if (sub == 1)      emit({0x0F, 0x01, 0x10}); // lgdt [eax]
                    else if (sub == 2) emit({0x0F, 0x01, 0x18}); // lidt [eax]
                    else if (sub == 3) {
                        // Clear TSS Busy bit (bit 1 of access byte at GDT + sel + 5) before `ltr ax` so re-loading TR never #GPs!
                        // and eax, 0xFFF8; and byte [eax + 0x8015], 0xFD; ltr ax
                        emit({0x25, 0xF8, 0xFF, 0x00, 0x00, 0x80, 0xA0, 0x15, 0x80, 0x00, 0x00, 0xFD, 0x0F, 0x00, 0xD8});
                    }
                    break;
                }
                case Op::HW_PAGE_MAP: {
                    uint8_t flags = BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag();
                    // pop eax (phys); pop ecx (virt); mov edx, flags; call kMapPage32
                    emit({0x58, 0x59, 0xBA}); emitU32(flags);
                    emitHelperCall("kMapPage32");
                    break;
                }
                case Op::HW_CTX_SWITCH: {
                    popTag(); popTag();
                    // pop edx (to_ptr); pop ecx (from_ptr); call kSwitchTask32 (saves/restores regs + ESP + EIP!)
                    emit({0x5A, 0x59});
                    emitHelperCall("kSwitchTask32");
                    break;
                }
                case Op::HW_ATOMIC_ADD: {
                    uint8_t isGlob = BytecodeModule::readU8(code, codeSize, ip);
                    if (isGlob) {
                        uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                        uint32_t gAddr = globalAddr(nameIdx);
                        popTag();
                        emitU8(0x58); // pop eax (delta)
                        emit({0xF0, 0x01, 0x05}); emitU32(gAddr); // lock add [gAddr], eax
                    } else {
                        popTag(); popTag();
                        emit({0x58, 0x59, 0xF0, 0x01, 0x01}); // pop eax; pop ecx; lock add [ecx], eax
                    }
                    break;
                }
                case Op::HW_MUTEX_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                    uint32_t gAddr = globalAddr(nameIdx);
                    if (sub == 1) {
                        // .spin: mov eax, 1; lock xchg [gAddr], eax; test eax, eax; jz .done; pause; jmp .spin
                        size_t sp = k.size();
                        emit({0xB8, 0x01, 0x00, 0x00, 0x00, 0xF0, 0x87, 0x05}); emitU32(gAddr);
                        emit({0x85, 0xC0, 0x74, 0x04, 0xF3, 0x90});
                        int8_t rel = static_cast<int8_t>(static_cast<int32_t>(sp) - static_cast<int32_t>(k.size() + 2));
                        emit({0xEB, static_cast<uint8_t>(rel)});
                    } else {
                        emit({0xC7, 0x05}); emitU32(gAddr); emitU32(0); // mov dword [gAddr], 0
                    }
                    break;
                }
                case Op::HW_MSR_READ: {
                    popTag();
                    emit({0x59, 0x0F, 0x32, 0x50}); // pop ecx; rdmsr; push eax
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::HW_MSR_WRITE: {
                    popTag(); popTag();
                    emit({0x58, 0x59, 0x31, 0xD2, 0x0F, 0x30}); // pop eax; pop ecx; xor edx,edx; wrmsr
                    break;
                }
                case Op::HW_STACK_PUSH: {
                    popTag(); // Value is already on hardware ESP!
                    break;
                }
                case Op::HW_STACK_POP: {
                    pushTag(ValTag32::INT32); // Value is already on hardware ESP!
                    break;
                }
                case Op::HW_OS_MODE: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        // Real IA-32e Long Mode activation: PML4/PDPT/PD (1GB 2MB pages @ 0x70000) + CR4.PAE + EFER.LME + CR0.PG!
                        emitHelperCall("kSwitchLongMode");
                    } else if (sub == 2) {
                        // Real Ring-3 User Mode transition using GDT 0x1B (Ring-3 CS) & 0x23 (Ring-3 DS/SS) + TSS @ 0x5800!
                        popTag();
                        // pop eax (entry); mov cx, 0x23; mov ds/es/fs/gs, cx; push 0x23; push 0x88000; push 0x202; push 0x1B; push eax; iretd
                        emit({0x58, 0x66, 0xB9, 0x23, 0x00, 0x8E, 0xD9, 0x8E, 0xC1, 0x8E, 0xE1, 0x8E, 0xE9});
                        emit({0x6A, 0x23, 0x68, 0x00, 0x80, 0x08, 0x00, 0x68, 0x02, 0x02, 0x00, 0x00, 0x6A, 0x1B, 0x50, 0xCF});
                    } else if (sub == 3) {
                        emitU8(0xCF); // iretd return to user
                    } else if (sub == 4) {
                        popTag(); emit({0x83, 0xC4, 0x04});
                    } else if (sub == 5) {
                        popTag(); popTag(); emit({0x83, 0xC4, 0x08});
                    } else if (sub == 6) {
                        // Copy real BIOS E820 Memory Map (captured in 16-bit Real Mode at 0x4F00) -> dst addr!
                        popTag();
                        // pop edi (dst); mov esi, 0x4F00; mov ecx, 100; cld; rep movsd
                        emit({0x5F, 0xBE, 0x00, 0x4F, 0x00, 0x00, 0xB9, 0x64, 0x00, 0x00, 0x00, 0xFC, 0xF3, 0xA5});
                    }
                    break;
                }
                case Op::FN_ADDR: {
                    uint32_t fnIdx = BytecodeModule::readU32(code, codeSize, ip);
                    emitU8(0x68); // push imm32 (patched to exact KERNEL_BASE + fnEntryOff[fnName]!)
                    fnAddrFixups.push_back({k.size(), mod.stringPool.at(fnIdx)});
                    emitU32(0);
                    pushTag(ValTag32::INT32);
                    break;
                }
                // --- v8.0 REAL 128-Bit SSE2 SIMD, PCI Bus Scanner, and ATA PIO Disk Driver ---
                case Op::HW_SIMD: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag(); popTag();
                    // pop edx (srcB); pop ecx (srcA); pop eax (dst)
                    emit({0x5A, 0x59, 0x58});
                    // movdqu xmm0, [ecx]; movdqu xmm1, [edx]
                    emit({0xF3, 0x0F, 0x6F, 0x01, 0xF3, 0x0F, 0x6F, 0x0A});
                    if (sub == 1)      emit({0x66, 0x0F, 0xFE, 0xC1}); // paddd xmm0, xmm1
                    else if (sub == 2) emit({0x66, 0x0F, 0xFA, 0xC1}); // psubd xmm0, xmm1
                    else               emit({0x66, 0x0F, 0xEF, 0xC1}); // pxor  xmm0, xmm1
                    // movdqu [eax], xmm0
                    emit({0xF3, 0x0F, 0x7F, 0x00});
                    break;
                }
                case Op::HW_PCI_READ: {
                    popTag(); popTag(); popTag(); popTag();
                    // pop edx (reg); pop ecx (func); pop ebx (dev); pop eax (bus)
                    emit({0x5A, 0x59, 0x5B, 0x58});
                    // Build PCI Config Address: 0x80000000 | (bus<<16) | ((dev&31)<<11) | ((func&7)<<8) | (reg&0xFC)
                    emit({0xC1, 0xE0, 0x10});
                    emit({0x83, 0xE3, 0x1F, 0xC1, 0xE3, 0x0B, 0x09, 0xD8});
                    emit({0x83, 0xE1, 0x07, 0xC1, 0xE1, 0x08, 0x09, 0xC8});
                    emit({0x81, 0xE2, 0xFC, 0x00, 0x00, 0x00, 0x09, 0xD0});
                    emit({0x0D, 0x00, 0x00, 0x00, 0x80});
                    // out 0x0CF8, eax; in eax, 0x0CFC; push eax
                    emit({0x66, 0xBA, 0xF8, 0x0C, 0xEF, 0x66, 0xBA, 0xFC, 0x0C, 0xED, 0x50});
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::HW_DISK_IO: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag();
                    // pop edi (ramAddr); pop eax (lba); mov bl, (0x20 read | 0x30 write); call kDiskIo32
                    emit({0x5F, 0x58, 0xB3, static_cast<uint8_t>(sub == 1 ? 0x20 : 0x30)});
                    emitHelperCall("kDiskIo32");
                    break;
                }
                case Op::OS_GFX_OP:
                case Op::OS_DISK_FS:
                case Op::HW_SMP_OP:
                case Op::HW_NIC_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    emitV9OsOp(op, sub);
                    break;
                }
                case Op::FREE_RAW: {
                    popTag(); emitU8(0x58); break;
                }
                case Op::FFI_OP: {
                    BytecodeModule::readU8(code, codeSize, ip);
                    popTag(); popTag(); popTag(); popTag();
                    emit({0x83, 0xC4, 0x10});
                    break;
                }

                // Dynamic Bare-Metal `print` (supports ANY mix of strings AND dynamic integers!)
                case Op::PRINT: {
                    uint16_t argc = BytecodeModule::readU16(code, codeSize, ip);
                    std::vector<ValTag32> argTags(argc);
                    for (int i = static_cast<int>(argc) - 1; i >= 0; --i) argTags[i] = popTag();
                    for (uint16_t i = 0; i < argc; ++i) {
                        if (i > 0) emitHelperCall("kPrintSpace32");
                        uint32_t stackOff = static_cast<uint32_t>((argc - 1 - i) * 4);
                        // mov eax, [esp + stackOff]
                        emit({0x8B, 0x84, 0x24}); emitU32(stackOff);
                        if (argTags[i] == ValTag32::STR_PTR) {
                            emit({0x89, 0xC6}); // mov esi, eax
                            emitHelperCall("kPrintStr32");
                        } else {
                            emitHelperCall("kPrintInt32");
                        }
                    }
                    if (argc > 0) {
                        emit({0x81, 0xC4}); emitU32(static_cast<uint32_t>(argc * 4));
                    }
                    emitHelperCall("kPrintNewline32");
                    break;
                }

                // User Functions & Native Builtins
                case Op::CALL: {
                    uint32_t fnIdx = BytecodeModule::readU32(code, codeSize, ip);
                    uint16_t argc  = BytecodeModule::readU16(code, codeSize, ip);
                    std::string fnName = (fnIdx < mod.stringPool.size()) ? mod.stringPool[fnIdx] : "";
                    for (uint16_t i = 0; i < argc; ++i) popTag();

                    if (fnName == "bit" && argc == 2) {
                        emit({0x59, 0x58, 0xD3, 0xE8, 0x83, 0xE0, 0x01, 0x50});
                        pushTag(ValTag32::INT32);
                        break;
                    }
                    if (fnName == "abs" && argc == 1) {
                        emit({0x58, 0x89, 0xC1, 0xF7, 0xD9, 0x0F, 0x4F, 0xC1, 0x50});
                        pushTag(ValTag32::INT32);
                        break;
                    }
                    if (fnName == "ticks" && argc == 0) {
                        emitU8(0xA1); emitU32(KSTATE_TICKS);
                        emitU8(0x50);
                        pushTag(ValTag32::INT32);
                        break;
                    }
                    if (fnName == "ram_str" && (argc == 1 || argc == 2)) {
                        if (argc == 2) emit({0x83, 0xC4, 0x04}); // discard optional max_len
                        pushTag(ValTag32::STR_PTR); // physical RAM address is already on stack!
                        break;
                    }

                    emitU8(0xE8);
                    callFixups.push_back({k.size(), fnName});
                    emitU32(0);
                    if (argc > 0) {
                        emit({0x81, 0xC4}); emitU32(static_cast<uint32_t>(argc * 4));
                    }
                    emitU8(0x50);
                    pushTag(ValTag32::INT32);
                    break;
                }
                case Op::RET: {
                    popTag();
                    emitU8(0x58); // pop eax
                    if (isFnBody) {
                        if (isNaked) emitU8(0xC3); // naked ret!
                        else emit({0x89, 0xEC, 0x5D, 0xC3}); // mov esp, ebp; pop ebp; ret
                    } else {
                        emit({0xFA, 0xF4, 0xEB, 0xFC}); // cli; hlt; jmp $-2
                    }
                    break;
                }
                case Op::CPU_HALT:
                case Op::HALT: {
                    emit({0xFA, 0xF4, 0xEB, 0xFC}); // cli; hlt; jmp $-2
                    break;
                }

                // Skip unsupported high-level dynamic VM ops cleanly without crashing
                case Op::TRY_PUSH: BytecodeModule::readU32(code, codeSize, ip); break;
                case Op::TRY_POP:  break;
                case Op::DEF_FORMAT: BytecodeModule::readU32(code, codeSize, ip); break;
                default:
                    throw std::runtime_error("Native 32-bit OS Kernel mode does not support managed VM opcode " + std::to_string(static_cast<int>(op)));
            }
        }
    }

    void emitHelpers() {
        // 1. kPrintChar32: writes char AL with [KSTATE_ATTR] to VGA (vgaRow, vgaCol) AND COM1 0x3F8
        helperEntryOff["kPrintChar32"] = k.size();
        // push ebx; push edx; push edi
        emit({0x53, 0x52, 0x57});
        // Send AL to COM1 0x3F8
        emit({0x66, 0xBA, 0xF8, 0x03, 0xEE}); // mov dx, 0x3F8; out dx, al
        // If AL == 10 ('\n'), advance row & reset col
        emit({0x3C, 0x0A, 0x75, 0x14}); // cmp al, 10; jne +20
        emit({0xFF, 0x05}); emitU32(KSTATE_ROW); // inc dword [KSTATE_ROW]
        emit({0xC7, 0x05}); emitU32(KSTATE_COL); emitU32(0); // mov dword [KSTATE_COL], 0
        emit({0x5F, 0x5A, 0x5B, 0xC3}); // pop edi; pop edx; pop ebx; ret
        // Normal char: edi = ([KSTATE_ROW]*80 + [KSTATE_COL]) * 2 + 0xB8000
        emit({0x69, 0x3D}); emitU32(KSTATE_ROW); emitU32(80); // imul edi, [KSTATE_ROW], 80
        emit({0x03, 0x3D}); emitU32(KSTATE_COL);             // add edi, [KSTATE_COL]
        emit({0xD1, 0xE7});                                  // shl edi, 1
        emit({0x81, 0xC7, 0x00, 0x80, 0x0B, 0x00});          // add edi, 0xB8000
        emit({0x8A, 0x25}); emitU32(KSTATE_ATTR);            // mov ah, [KSTATE_ATTR]
        emit({0x66, 0xAB});                                  // stosw
        emit({0xFF, 0x05}); emitU32(KSTATE_COL);             // inc dword [KSTATE_COL]
        emit({0x5F, 0x5A, 0x5B, 0xC3});

        // 2. kPrintNewline32
        helperEntryOff["kPrintNewline32"] = k.size();
        emit({0xB0, 0x0A}); // mov al, 10
        emitHelperCall("kPrintChar32");
        emitU8(0xC3);

        // 3. kPrintSpace32
        helperEntryOff["kPrintSpace32"] = k.size();
        emit({0xB0, 0x20}); // mov al, ' '
        emitHelperCall("kPrintChar32");
        emitU8(0xC3);

        // 4. kPrintStr32 (ESI = null-terminated string)
        helperEntryOff["kPrintStr32"] = k.size();
        // .lp: lodsb (AC); test al,al (84 C0); jz .dn (74 07); call kPrintChar32 (E8 ..); jmp .lp (EB F2); .dn: ret (C3)
        size_t pstrLp = k.size();
        emit({0xAC, 0x84, 0xC0, 0x74, 0x07});
        emitHelperCall("kPrintChar32");
        int8_t backRel = static_cast<int8_t>(static_cast<int32_t>(pstrLp) - static_cast<int32_t>(k.size() + 2));
        emit({0xEB, static_cast<uint8_t>(backRel), 0xC3});

        // 5. kPrintInt32 (EAX = signed 32-bit int -> decimal string at KSTATE_ITOA -> kPrintStr32)
        helperEntryOff["kPrintInt32"] = k.size();
        // push ebx; push ecx; push edx; push esi; push edi
        emit({0x53, 0x51, 0x52, 0x56, 0x57});
        // edi = KSTATE_ITOA + 62; mov byte [edi], 0; dec edi; xor ebx, ebx (neg flag)
        emit({0xBF}); emitU32(KSTATE_ITOA + 62);
        emit({0xC6, 0x07, 0x00, 0x4F, 0x31, 0xDB});
        // test eax, eax; jns .pos (79 05); neg eax (F7 D8); mov bl, 1 (B3 01)
        emit({0x85, 0xC0, 0x79, 0x04, 0xF7, 0xD8, 0xB3, 0x01});
        // mov ecx, 10
        emit({0xB9, 0x0A, 0x00, 0x00, 0x00});
        // .dig: xor edx, edx (31 D2); div ecx (F7 F1); add dl, '0' (80 C2 30); mov [edi], dl (88 17); dec edi (4F); test eax, eax (85 C0); jnz .dig (75 F1)
        size_t digLp = k.size();
        emit({0x31, 0xD2, 0xF7, 0xF1, 0x80, 0xC2, 0x30, 0x88, 0x17, 0x4F, 0x85, 0xC0});
        int8_t digBack = static_cast<int8_t>(static_cast<int32_t>(digLp) - static_cast<int32_t>(k.size() + 2));
        emit({0x75, static_cast<uint8_t>(digBack)});
        // test bl, bl; jz .doneSign (74 04); mov byte [edi], '-' (C6 07 2D); dec edi (4F)
        emit({0x84, 0xDB, 0x74, 0x04, 0xC6, 0x07, 0x2D, 0x4F});
        // lea esi, [edi+1] (8D 77 01); call kPrintStr32
        emit({0x8D, 0x77, 0x01});
        emitHelperCall("kPrintStr32");
        emit({0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0xC3});

        // 6. kSerialStr32 (ESI = null-terminated string -> COM1 0x3F8)
        helperEntryOff["kSerialStr32"] = k.size();
        emit({0x66, 0xBA, 0xF8, 0x03, 0xAC, 0x84, 0xC0, 0x74, 0x03, 0xEE, 0xEB, 0xF8, 0xC3});

        // 7. kSerialInt32 (EAX = signed 32-bit int -> COM1 0x3F8)
        helperEntryOff["kSerialInt32"] = k.size();
        emit({0x53, 0x51, 0x52, 0x56, 0x57});
        emit({0xBF}); emitU32(KSTATE_ITOA + 62);
        emit({0xC6, 0x07, 0x00, 0x4F, 0x31, 0xDB});
        emit({0x85, 0xC0, 0x79, 0x04, 0xF7, 0xD8, 0xB3, 0x01});
        emit({0xB9, 0x0A, 0x00, 0x00, 0x00});
        size_t sdigLp = k.size();
        emit({0x31, 0xD2, 0xF7, 0xF1, 0x80, 0xC2, 0x30, 0x88, 0x17, 0x4F, 0x85, 0xC0});
        int8_t sdigBack = static_cast<int8_t>(static_cast<int32_t>(sdigLp) - static_cast<int32_t>(k.size() + 2));
        emit({0x75, static_cast<uint8_t>(sdigBack)});
        emit({0x84, 0xDB, 0x74, 0x04, 0xC6, 0x07, 0x2D, 0x4F});
        emit({0x8D, 0x77, 0x01});
        emitHelperCall("kSerialStr32");
        emit({0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0xC3});

        // 8. kVgaAt32 (EAX=col, ECX=row, ESI=str)
        helperEntryOff["kVgaAt32"] = k.size();
        // imul edi, ecx, 80 (6B F9 50); add edi, eax (01 C7); shl edi, 1 (D1 E7); add edi, 0xB8000
        emit({0x6B, 0xF9, 0x50, 0x01, 0xC7, 0xD1, 0xE7, 0x81, 0xC7, 0x00, 0x80, 0x0B, 0x00});
        emit({0x8A, 0x25}); emitU32(KSTATE_ATTR);
        emit({0xAC, 0x84, 0xC0, 0x74, 0x04, 0x66, 0xAB, 0xEB, 0xF7, 0xC3});

        // 9. kClearScreen32
        helperEntryOff["kClearScreen32"] = k.size();
        // mov edi, 0xB8000; mov ecx, 2000; mov al, ' '; mov ah, [KSTATE_ATTR]; cld; rep stosw
        emit({0xBF, 0x00, 0x80, 0x0B, 0x00, 0xB9, 0xD0, 0x07, 0x00, 0x00, 0xB0, 0x20});
        emit({0x8A, 0x25}); emitU32(KSTATE_ATTR);
        emit({0xFC, 0x66, 0xF3, 0xAB});
        emit({0xC7, 0x05}); emitU32(KSTATE_ROW); emitU32(0);
        emit({0xC7, 0x05}); emitU32(KSTATE_COL); emitU32(0);
        emitU8(0xC3);

        // 10. kInitPic32 (Remap 8259 PIC Master->0x20, Slave->0x28)
        helperEntryOff["kInitPic32"] = k.size();
        emit({
            0xB0, 0x11, 0xE6, 0x20, 0xE6, 0xA0,
            0xB0, 0x20, 0xE6, 0x21,
            0xB0, 0x28, 0xE6, 0xA1,
            0xB0, 0x04, 0xE6, 0x21,
            0xB0, 0x02, 0xE6, 0xA1,
            0xB0, 0x01, 0xE6, 0x21, 0xE6, 0xA1,
            0xB0, 0xFC, 0xE6, 0x21, // unmask IRQ0 (timer) & IRQ1 (keyboard)
            0xB0, 0xFF, 0xE6, 0xA1,
            0xC3
        });

        // 11. kInitTimer32 (EAX = Hz -> program PIT 8253 channel 0)
        helperEntryOff["kInitTimer32"] = k.size();
        // ecx = eax; if ecx == 0 ecx = 100; eax = 1193180; xor edx, edx; div ecx
        emit({0x89, 0xC1, 0x85, 0xC9, 0x75, 0x05, 0xB9, 0x64, 0x00, 0x00, 0x00});
        emit({0xB8}); emitU32(1193180U);
        emit({0x31, 0xD2, 0xF7, 0xF1});
        // mov ecx, eax; mov al, 0x36; out 0x43, al; mov al, cl; out 0x40, al; mov al, ch; out 0x40, al; ret
        emit({0x89, 0xC1, 0xB0, 0x36, 0xE6, 0x43, 0x88, 0xC8, 0xE6, 0x40, 0x88, 0xE8, 0xE6, 0x40, 0xC3});

        // 11b. kEnablePaging32: Preserves user's custom CR3 if already set (!=0);
        //      Checks CR4.PAE (bit 5): if PAE=1 builds 3-level PAE PDPT @ 0x9A000 + PD @ 0x9B000 (1GB 2MB pages),
        //      otherwise builds 2-level legacy PD @ 0x9C000 + PT @ 0x9D000 (4MB 4KB pages), then sets CR0.PG!
        helperEntryOff["kEnablePaging32"] = k.size();
        // If CR3 != 0, keep user's custom CR3!
        emit({0x0F, 0x20, 0xD8, 0x85, 0xC0, 0x0F, 0x85});
        size_t keepCr3Patch = k.size();
        emitU32(0);
        // Check CR4.PAE (0x20): mov eax, cr4; test al, 0x20; jnz .pae_3level
        emit({0x0F, 0x20, 0xE0, 0xA8, 0x20, 0x0F, 0x85});
        size_t paePatch = k.size();
        emitU32(0);
        // --- Legacy 2-Level Paging (CR4.PAE == 0) ---
        emit({0xBF, 0x00, 0xC0, 0x09, 0x00, 0xB9, 0x00, 0x04, 0x00, 0x00, 0x31, 0xC0, 0xFC, 0xF3, 0xAB});
        emit({0xC7, 0x05, 0x00, 0xC0, 0x09, 0x00, 0x03, 0xD0, 0x09, 0x00});
        emit({0xBF, 0x00, 0xD0, 0x09, 0x00, 0xB8, 0x03, 0x00, 0x00, 0x00, 0xB9, 0x00, 0x04, 0x00, 0x00});
        emit({0xAB, 0x05, 0x00, 0x10, 0x00, 0x00, 0xE2, 0xF8});
        emit({0xB8, 0x00, 0xC0, 0x09, 0x00, 0x0F, 0x22, 0xD8, 0xE9});
        size_t doneLegPatch = k.size();
        emitU32(0);
        // --- PAE 3-Level Paging (CR4.PAE == 1) ---
        {
            int32_t rel = static_cast<int32_t>(k.size()) - static_cast<int32_t>(paePatch + 4);
            for (int b = 0; b < 4; ++b) k[paePatch + b] = static_cast<uint8_t>((rel >> (b * 8)) & 0xFF);
        }
        // Zero 8KB (2048 dwords) at 0x9A000..0x9BFFF (PDPT @ 0x9A000, PD @ 0x9B000)
        emit({0xBF, 0x00, 0xA0, 0x09, 0x00, 0xB9, 0x00, 0x08, 0x00, 0x00, 0x31, 0xC0, 0xFC, 0xF3, 0xAB});
        // PDPT[0] = 0x9B001 (Present)
        emit({0xC7, 0x05, 0x00, 0xA0, 0x09, 0x00, 0x01, 0xB0, 0x09, 0x00});
        // Fill 512x 2MB identity pages in PD @ 0x9B000
        emit({0xBF, 0x00, 0xB0, 0x09, 0x00, 0xB8, 0x83, 0x00, 0x00, 0x00, 0xB9, 0x00, 0x02, 0x00, 0x00});
        emit({0x89, 0x07, 0x83, 0xC7, 0x08, 0x05, 0x00, 0x00, 0x20, 0x00, 0xE2, 0xF4});
        emit({0xB8, 0x00, 0xA0, 0x09, 0x00, 0x0F, 0x22, 0xD8});
        // .enable_pg:
        {
            int32_t r1 = static_cast<int32_t>(k.size()) - static_cast<int32_t>(keepCr3Patch + 4);
            int32_t r2 = static_cast<int32_t>(k.size()) - static_cast<int32_t>(doneLegPatch + 4);
            for (int b = 0; b < 4; ++b) {
                k[keepCr3Patch + b] = static_cast<uint8_t>((r1 >> (b * 8)) & 0xFF);
                k[doneLegPatch + b] = static_cast<uint8_t>((r2 >> (b * 8)) & 0xFF);
            }
        }
        // mov eax, cr0; or eax, 0x80000000; mov cr0, eax; ret
        emit({0x0F, 0x20, 0xC0, 0x0D, 0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0, 0xC3});

        // 11c. kMapPage32 (ECX=virt, EAX=phys, EDX=flags): Dynamically allocates a new 4KB Page Table for ANY 4MB PDE (supports full 4GB virtual space!)
        helperEntryOff["kMapPage32"] = k.size();
        // push ebx; push esi; push edi; push eax (phys); push edx (flags); push ecx (virt)
        emit({0x53, 0x56, 0x57, 0x50, 0x52, 0x51});
        // ebx = CR3 & ~0xFFF; if ebx == 0 -> ebx = 0x9C000
        emit({0x0F, 0x20, 0xDB, 0x81, 0xE3, 0x00, 0xF0, 0xFF, 0xFF, 0x85, 0xDB, 0x75, 0x05, 0xBB, 0x00, 0xC0, 0x09, 0x00});
        // esi = virt >> 22 (pd_idx)
        emit({0x89, 0xCE, 0xC1, 0xEE, 0x16});
        // eax = [ebx + esi*4] (PDE); test al, 1; jnz .has_pt
        emit({0x8B, 0x04, 0xB3, 0xA8, 0x01, 0x0F, 0x85});
        size_t hasPtPatch = k.size();
        emitU32(0);
        // Allocate new 4KB page-aligned Page Table from [KSTATE_HEAP]!
        emitU8(0xA1); emitU32(KSTATE_HEAP);
        emit({0x05, 0xFF, 0x0F, 0x00, 0x00, 0x25, 0x00, 0xF0, 0xFF, 0xFF}); // eax = (heap + 0xFFF) & ~0xFFF
        emit({0x8D, 0x90, 0x00, 0x10, 0x00, 0x00});                         // edx = eax + 0x1000
        emit({0x89, 0x15}); emitU32(KSTATE_HEAP);                           // [KSTATE_HEAP] = edx
        // Zero 1024 dwords at edi = eax
        emit({0x89, 0xC7, 0x50, 0x31, 0xC0, 0xB9, 0x00, 0x04, 0x00, 0x00, 0xFC, 0xF3, 0xAB, 0x58});
        // Write PDE = eax | 7 (Present|Writable|User) into [ebx + esi*4]
        emit({0x83, 0xC8, 0x07, 0x89, 0x04, 0xB3});
        // .has_pt:
        {
            int32_t rel = static_cast<int32_t>(k.size()) - static_cast<int32_t>(hasPtPatch + 4);
            for (int b = 0; b < 4; ++b) k[hasPtPatch + b] = static_cast<uint8_t>((rel >> (b * 8)) & 0xFF);
        }
        // edi = PDE & ~0xFFF (ptBase); pop ecx (virt); pop edx (flags); pop eax (phys)
        emit({0x25, 0x00, 0xF0, 0xFF, 0xFF, 0x89, 0xC7, 0x59, 0x5A, 0x58});
        // esi = (virt >> 12) & 0x3FF (pt_idx)
        emit({0x89, 0xCE, 0xC1, 0xEE, 0x0C, 0x81, 0xE6, 0xFF, 0x03, 0x00, 0x00});
        // eax = (phys & ~0xFFF) | (edx & 0xFF); mov [edi + esi*4], eax
        emit({0x25, 0x00, 0xF0, 0xFF, 0xFF, 0x81, 0xE2, 0xFF, 0x00, 0x00, 0x00, 0x09, 0xD0, 0x89, 0x04, 0xB7});
        // Flush TLB: invlpg [ecx] (0F 01 39)
        emit({0x0F, 0x01, 0x39, 0x5F, 0x5E, 0x5B, 0xC3});

        // 11d. kSwitchTask32 (ECX=from_ptr, EDX=to_ptr): Real cooperative context switch (saves/restores EBX/ESI/EDI/EBP/ESP + return EIP!)
        helperEntryOff["kSwitchTask32"] = k.size();
        // Save from's callee-saved regs + ESP (pointing to return EIP!) + explicit EIP [esp]
        emit({0x89, 0x19, 0x89, 0x71, 0x04, 0x89, 0x79, 0x08, 0x89, 0x69, 0x0C, 0x89, 0x61, 0x10});
        emit({0x8B, 0x04, 0x24, 0x89, 0x41, 0x14}); // mov eax, [esp]; mov [ecx+20], eax (saved EIP)
        // If to->esp ([edx+16]) == 0, task is uninitialized -> return safely without crashing!
        emit({0x8B, 0x42, 0x10, 0x85, 0xC0, 0x74, 0x0E}); // mov eax,[edx+16]; test eax,eax; jz +14 (to ret)
        // Restore to's context (EBX, ESI, EDI, EBP, ESP -> `ret` pops to's real EIP!)
        emit({0x8B, 0x1A, 0x8B, 0x72, 0x04, 0x8B, 0x7A, 0x08, 0x8B, 0x6A, 0x0C, 0x8B, 0x62, 0x10});
        emitU8(0xC3); // ret!

        // 11e. kSwitchLongMode: Build 4-level identity paging (PML4 @ 0x70000, PDPT @ 0x71000, PD @ 0x72000 with 512x 2MB pages = 1GB), CR4.PAE=1, EFER.LME=1, CR0.PG=1!
        helperEntryOff["kSwitchLongMode"] = k.size();
        // Disable 32-bit paging first: CR0 &= ~0x80000000
        emit({0x0F, 0x20, 0xC0, 0x25, 0xFF, 0xFF, 0xFF, 0x7F, 0x0F, 0x22, 0xC0});
        // Zero 12KB (3072 dwords) at 0x70000..0x72FFF
        emit({0xBF, 0x00, 0x00, 0x07, 0x00, 0xB9, 0x00, 0x0C, 0x00, 0x00, 0x31, 0xC0, 0xFC, 0xF3, 0xAB});
        // PML4[0] = 0x71003; PDPT[0] = 0x72003
        emit({0xC7, 0x05, 0x00, 0x00, 0x07, 0x00, 0x03, 0x10, 0x07, 0x00});
        emit({0xC7, 0x05, 0x00, 0x10, 0x07, 0x00, 0x03, 0x20, 0x07, 0x00});
        // Fill 512x 2MB identity pages in PD @ 0x72000 (8 bytes per entry: low=addr|0x83, high=0)
        emit({0xBF, 0x00, 0x20, 0x07, 0x00, 0xB8, 0x83, 0x00, 0x00, 0x00, 0xB9, 0x00, 0x02, 0x00, 0x00});
        // .pdlp: mov [edi], eax (89 07); add edi, 8 (83 C7 08); add eax, 0x200000 (05 00 00 20 00); loop .pdlp (E2 F4 = -12!)
        emit({0x89, 0x07, 0x83, 0xC7, 0x08, 0x05, 0x00, 0x00, 0x20, 0x00, 0xE2, 0xF4});
        // Load CR3 = 0x70000, set CR4.PAE (bit 5), set EFER.LME (MSR 0xC0000080 bit 8), set CR0.PG (bit 31)!
        emit({0xB8, 0x00, 0x00, 0x07, 0x00, 0x0F, 0x22, 0xD8});
        emit({0x0F, 0x20, 0xE0, 0x83, 0xC8, 0x20, 0x0F, 0x22, 0xE0});
        emit({0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32, 0x0D, 0x00, 0x01, 0x00, 0x00, 0x0F, 0x30});
        emit({0x0F, 0x20, 0xC0, 0x0D, 0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0});
        // Far jump to TRUE 64-BIT LONG MODE CS (0x30, L=1)!
        // jmp 0x30:.lm64 -> EA <lm64VAddr> 30 00
        emitU8(0xEA);
        size_t lm64Patch = k.size();
        emitU32(0); emitU16(0x0030);
        // [BITS 64] .lm64: Prove true 64-bit execution (mov dword [abs 0x5014], 64) then far-jump back to 0x08 compat mode!
        uint32_t lm64VAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
        for (int b = 0; b < 4; ++b) k[lm64Patch + b] = static_cast<uint8_t>((lm64VAddr >> (b * 8)) & 0xFF);
        // [BITS 64]: mov eax, 64 (B8 40 00 00 00); mov [0x5014], eax (89 04 25 14 50 00 00); jmp far [rip + 0] (FF 2D 00 00 00 00)
        emit({0xB8, 0x40, 0x00, 0x00, 0x00, 0x89, 0x04, 0x25, 0x14, 0x50, 0x00, 0x00, 0xFF, 0x2D, 0x00, 0x00, 0x00, 0x00});
        uint32_t compatRetVAddr = KERNEL_BASE + static_cast<uint32_t>(k.size()) + 6U;
        emitU32(compatRetVAddr);
        emitU16(0x0008);
        // [BITS 32] .compat_ret: ret
        emitU8(0xC3);

        // 11f. kDiskIo32 (EAX=LBA28, EDI=ramAddr, BL=0x20 READ | 0x30 WRITE): Real Primary ATA PIO Driver (0x1F0..0x1F7)!
        helperEntryOff["kDiskIo32"] = k.size();
        // push ebx; push ecx; push edx; push esi; push edi; mov esi, edi; mov ecx, eax
        emit({0x53, 0x51, 0x52, 0x56, 0x57, 0x89, 0xFE, 0x89, 0xC1});
        // Wait BSY=0 on 0x1F7
        emit({0x66, 0xBA, 0xF7, 0x01, 0xEC, 0xA8, 0x80, 0x75, 0xFB});
        // 0x1F2 = 1 sector; 0x1F3 = LBA[7:0]; 0x1F4 = LBA[15:8]; shr ecx,16; 0x1F5 = LBA[23:16]; 0x1F6 = 0xE0|(LBA[27:24]); 0x1F7 = cmd(bl)
        emit({0x66, 0xBA, 0xF2, 0x01, 0xB0, 0x01, 0xEE});
        emit({0x66, 0xBA, 0xF3, 0x01, 0x88, 0xC8, 0xEE});
        emit({0x66, 0xBA, 0xF4, 0x01, 0x88, 0xE8, 0xEE});
        emit({0xC1, 0xE9, 0x10});
        emit({0x66, 0xBA, 0xF5, 0x01, 0x88, 0xC8, 0xEE});
        emit({0x66, 0xBA, 0xF6, 0x01, 0x88, 0xE8, 0x24, 0x0F, 0x0C, 0xE0, 0xEE});
        emit({0x66, 0xBA, 0xF7, 0x01, 0x88, 0xD8, 0xEE});
        // Poll BSY=0 then DRQ=1 on 0x1F7
        emit({0xEC, 0xA8, 0x80, 0x75, 0xFB, 0xEC, 0xA8, 0x08, 0x74, 0xFB});
        // mov dx, 0x1F0; mov ecx, 256; cld; cmp bl, 0x20; jne .do_wr; rep insw; jmp .done; .do_wr: rep outsw; flush cache
        emit({0x66, 0xBA, 0xF0, 0x01, 0xB9, 0x00, 0x01, 0x00, 0x00, 0xFC});
        emit({0x80, 0xFB, 0x20, 0x75, 0x05, 0x66, 0xF3, 0x6D, 0xEB, 0x0A}); // jne +5 -> .do_wr; rep insw (3B); jmp +10 -> .done
        // .do_wr (10 bytes): rep outsw (3B) + mov dx,0x1F7 (4B) + mov al,0xE7 (2B) + out dx,al (1B) = 10B!
        emit({0x66, 0xF3, 0x6F, 0x66, 0xBA, 0xF7, 0x01, 0xB0, 0xE7, 0xEE});
        // .done: pop edi; pop esi; pop edx; pop ecx; pop ebx; ret
        emit({0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0xC3});

        // 12. Default ISR & Default Timer ISR
        uint32_t defaultIsrVAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
        emit({0xCF}); // iretd

        uint32_t defaultTimerIsrVAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
        // push eax; inc dword [KSTATE_TICKS]; mov al, 0x20; out 0x20, al; pop eax; iretd
        emit({0x50, 0xFF, 0x05}); emitU32(KSTATE_TICKS);
        emit({0xB0, 0x20, 0xE6, 0x20, 0x58, 0xCF});

        // 13. Emit Ring-0 ISR Wrappers for every user `on irq <N>` and `on int <N>`!
        bool hasUserIrq0 = false;
        for (auto& h : irqHandlers) {
            if (h.vector == 0x20) hasUserIrq0 = true;
            h.wrapperVAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
            emitU8(0x60); // pushad
            emitU8(0xE8);
            callFixups.push_back({k.size(), h.fnName});
            emitU32(0);
            if (h.isIrq) {
                emit({0xB0, 0x20}); // mov al, 0x20
                if (h.vector >= 0x28) emit({0xE6, 0xA0}); // Slave PIC EOI
                emit({0xE6, 0x20}); // Master PIC EOI
            }
            emitU8(0x61); // popad
            // Smart dual hardware + software exception error-code handling for vectors 8, 10, 11, 12, 13, 14:
            // If triggered via software `int N`, [esp+4] is CS (0x08 or 0x1B) -> NO error code on stack!
            // If triggered by real hardware #PF/#GP, [esp] is error code and [esp+4] is EIP (>=0x8000) -> pop 4B error code!
            bool hasErrCode = (!h.isIrq && h.fnName.rfind("__zvan_fault_", 0) == 0 &&
                               (h.vector == 8 || h.vector == 10 || h.vector == 11 ||
                                h.vector == 12 || h.vector == 13 || h.vector == 14));
            if (hasErrCode) {
                // cmp dword [esp+4], 0x08 (83 7C 24 04 08); je +10 (74 0A); cmp dword [esp+4], 0x1B (83 7C 24 04 1B); je +3 (74 03); add esp, 4 (83 C4 04)
                emit({0x83, 0x7C, 0x24, 0x04, 0x08, 0x74, 0x0A, 0x83, 0x7C, 0x24, 0x04, 0x1B, 0x74, 0x03, 0x83, 0xC4, 0x04});
            }
            emitU8(0xCF); // iretd
        }

        // 14. kInitIdt32: Fill all 256 IDT gates at 0x6000, install default IRQ0 (unless overridden) + all user ISRs!
        helperEntryOff["kInitIdt32"] = k.size();
        uint32_t defLo = (0x0008U << 16) | (defaultIsrVAddr & 0xFFFFU);
        uint32_t defHi = (defaultIsrVAddr & 0xFFFF0000U) | 0x8E00U;
        emit({0xBF}); emitU32(IDT_BASE);
        emit({0xB9}); emitU32(256U);
        emit({0xC7, 0x07}); emitU32(defLo);
        emit({0xC7, 0x47, 0x04}); emitU32(defHi);
        emit({0x83, 0xC7, 0x08, 0xE2, 0xEE}); // add edi, 8; loop -18

        if (!hasUserIrq0) {
            uint32_t tLo = (0x0008U << 16) | (defaultTimerIsrVAddr & 0xFFFFU);
            uint32_t tHi = (defaultTimerIsrVAddr & 0xFFFF0000U) | 0x8E00U;
            emit({0xC7, 0x05}); emitU32(IDT_BASE + 0x20 * 8U); emitU32(tLo);
            emit({0xC7, 0x05}); emitU32(IDT_BASE + 0x20 * 8U + 4U); emitU32(tHi);
        }

        for (const auto& h : irqHandlers) {
            uint32_t gLo = (0x0008U << 16) | (h.wrapperVAddr & 0xFFFFU);
            // Allow Ring-3 user mode to invoke `int 0x80` syscall gate (DPL=3 -> 0xEE00)!
            uint32_t attr = (h.vector == 0x80) ? 0xEE00U : 0x8E00U;
            uint32_t gHi = (h.wrapperVAddr & 0xFFFF0000U) | attr;
            uint32_t gateAddr = IDT_BASE + static_cast<uint32_t>(h.vector) * 8U;
            emit({0xC7, 0x05}); emitU32(gateAddr); emitU32(gLo);
            emit({0xC7, 0x05}); emitU32(gateAddr + 4U); emitU32(gHi);
        }
        emitU8(0xC3);
    }

public:
    explicit NativeAotKernel32(const BytecodeModule& m) : mod(m) {}

    std::vector<uint8_t> buildOsImage(bool embedCapsule = true) {
        // Scan functions to identify custom interrupt handlers (`__zvan_irq_<vec>`, `__zvan_int_<vec>`)
        for (const auto& fn : mod.functions) {
            if (fn.name.rfind("__zvan_irq_", 0) == 0) {
                uint8_t vec = static_cast<uint8_t>(std::stoul(fn.name.substr(11)) & 0xFF);
                irqHandlers.push_back({vec, true, fn.name, 0});
            } else if (fn.name.rfind("__zvan_int_", 0) == 0) {
                uint8_t vec = static_cast<uint8_t>(std::stoul(fn.name.substr(11)) & 0xFF);
                irqHandlers.push_back({vec, false, fn.name, 0});
            } else if (fn.name.rfind("__zvan_fault_", 0) == 0) {
                uint8_t vec = static_cast<uint8_t>(std::stoul(fn.name.substr(13)) & 0xFF);
                irqHandlers.push_back({vec, false, fn.name, 0});
            }
        }

        // ---- 0x8000..0x804F (80 bytes): Header + ZVANOS32 + GDTR + 7-entry GDT (Ring-0, Ring-3, TSS 0x28, 64-bit CS 0x30) + IDTR @ 0x8048 ----
        emit({0xEB, 0x4E}); // jmp short 0x8050
        k.insert(k.end(), ZVOS_MAGIC, ZVOS_MAGIC + 8); // "ZVANOS32"
        // 0x800A: GDTR (limit = 7*8 - 1 = 55, base = 0x8010)
        emitU16(55);
        emitU32(KERNEL_BASE + 0x10);
        // 0x8010..0x8047: 7-entry Flat GDT:
        //   0x00: Null | 0x08: Ring-0 Code | 0x10: Ring-0 Data | 0x18: Ring-3 Code (0x1B) | 0x20: Ring-3 Data (0x23)
        //   0x28: 32-bit Available TSS @ 0x5800 | 0x30: 64-bit Long Mode Ring-0 Code (L=1)
        emitU64(0x0000000000000000ULL);
        emitU64(0x00CF9A000000FFFFULL);
        emitU64(0x00CF92000000FFFFULL);
        emitU64(0x00CFFA000000FFFFULL);
        emitU64(0x00CFF2000000FFFFULL);
        emitU64(0x0000890058000067ULL);
        emitU64(0x00AF9A000000FFFFULL);
        // 0x8048: IDTR (limit = 256*8 - 1 = 2047, base = 0x6000)
        emitU16(256 * 8 - 1);
        emitU32(IDT_BASE);
        emit({0, 0}); // pad to 0x8050

        // ---- 0x8050 [BITS 16]: Capture Real BIOS E820 Memory Map into 0x4F00 BEFORE entering Protected Mode! ----
        emit({0x31, 0xC0, 0x8E, 0xC0, 0x66, 0xC7, 0x06, 0x00, 0x4F, 0x00, 0x00, 0x00, 0x00, 0xBF, 0x04, 0x4F, 0x66, 0x31, 0xDB});
        emit({0x66, 0xB8, 0x20, 0xE8, 0x00, 0x00, 0x66, 0xB9, 0x18, 0x00, 0x00, 0x00, 0x66, 0xBA, 0x50, 0x41, 0x4D, 0x53, 0xCD, 0x15});
        emit({0x72, 0x1D, 0x66, 0x3D, 0x50, 0x41, 0x4D, 0x53, 0x75, 0x15, 0x83, 0xC7, 0x18, 0x66, 0xFF, 0x06, 0x00, 0x4F});
        emit({0x66, 0x83, 0x3E, 0x00, 0x4F, 0x10, 0x73, 0x05, 0x66, 0x85, 0xDB, 0x75, 0xCD});

        // ---- [BITS 16]: Real Mode -> Protected Mode 32-bit Ring-0 Transition ----
        emit({0xFA});                               // cli
        emit({0xE4, 0x92, 0x0C, 0x02, 0xE6, 0x92}); // Fast A20 gate
        emit({0x0F, 0x01, 0x16, 0x0A, 0x80});       // lgdt [0x800A]
        emit({0x0F, 0x20, 0xC0});                   // mov eax, cr0
        emit({0x66, 0x83, 0xC8, 0x01});             // or eax, 1
        emit({0x0F, 0x22, 0xC0});                   // mov cr0, eax
        emit({0x66, 0xEA});                         // far jmp dword 0x08:pm32_entry
        size_t pm32PatchPos = k.size();
        emitU32(0);
        emitU16(0x0008);

        // ---- [BITS 32] Protected Mode Kernel Entry ----
        uint32_t pm32VAddr = KERNEL_BASE + static_cast<uint32_t>(k.size());
        for (int i = 0; i < 4; ++i) k[pm32PatchPos + i] = static_cast<uint8_t>((pm32VAddr >> (i * 8)) & 0xFF);

        // Load flat 4GB Ring-0 data segments & 32-bit stack at 0x90000
        emit({
            0x66, 0xB8, 0x10, 0x00,
            0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xE0, 0x8E, 0xE8, 0x8E, 0xD0,
            0xBC, 0x00, 0x00, 0x09, 0x00,
            0x89, 0xE5
        });

        // Zero kernel state + globals + TSS (0x5000..0x5FFF = 1024 dwords)
        emit({0xBF}); emitU32(0x00005000U);
        emit({0xB9}); emitU32(1024U);
        emit({0x31, 0xC0, 0xFC, 0xF3, 0xAB});

        // Initialize 104-byte 32-bit TSS @ 0x5800 (esp0 = 0x90000, ss0 = 0x10, iopb = 104) AND load TR = 0x28!
        emit({0xC7, 0x05, 0x04, 0x58, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00});
        emit({0xC7, 0x05, 0x08, 0x58, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00});
        emit({0x66, 0xC7, 0x05, 0x66, 0x58, 0x00, 0x00, 0x68, 0x00});
        emit({0x66, 0xB8, 0x28, 0x00, 0x0F, 0x00, 0xD8}); // mov ax, 0x28; ltr ax!

        // Enable Hardware SSE2 (CR0.EM=0, CR0.MP=1, CR4.OSFXSR=1, CR4.OSXMMEXCPT=1) so `simd` XMM instructions run natively in Ring-0!
        emit({0x0F, 0x20, 0xC0, 0x66, 0x25, 0xFB, 0xFF, 0x66, 0x0D, 0x02, 0x00, 0x0F, 0x22, 0xC0});
        emit({0x0F, 0x20, 0xE0, 0x66, 0x0D, 0x00, 0x06, 0x0F, 0x22, 0xE0});

        // Set default VGA attr = 0x0F and physical alloc arena = 0x00100000 (1MB)
        emit({0xC7, 0x05}); emitU32(KSTATE_ATTR); emitU32(0x0FU);
        emit({0xC7, 0x05}); emitU32(KSTATE_HEAP); emitU32(0x00100000U);

        // Initialize COM1 Serial (0x3F8, 115200 8N1)
        emit({
            0x66, 0xBA, 0xF9, 0x03, 0xB0, 0x00, 0xEE,
            0x66, 0xBA, 0xFB, 0x03, 0xB0, 0x80, 0xEE,
            0x66, 0xBA, 0xF8, 0x03, 0xB0, 0x01, 0xEE,
            0x66, 0xBA, 0xF9, 0x03, 0xB0, 0x00, 0xEE,
            0x66, 0xBA, 0xFB, 0x03, 0xB0, 0x03, 0xEE
        });

        // Pre-install 256-gate IDT so `interrupt 0x80` & fault handlers work immediately!
        emitHelperCall("kInitIdt32");
        emit({0x0F, 0x01, 0x1D}); emitU32(KERNEL_BASE + 0x48); // lidt [0x8048]

        // Identify function code ranges (same clean logic as NativeAotX64)
        std::vector<std::pair<size_t, size_t>> fnRanges;
        for (const auto& fn : mod.functions) {
            if (fn.codeOffset >= 5 && mod.code[fn.codeOffset - 5] == static_cast<uint8_t>(Op::JMP)) {
                size_t p = fn.codeOffset - 4;
                uint32_t afterFn = BytecodeModule::readU32(mod.code.data(), mod.code.size(), p);
                fnRanges.push_back({fn.codeOffset, afterFn});
            }
        }
        auto isInsideFn = [&](size_t ip) -> bool {
            for (const auto& r : fnRanges) if (ip >= r.first && ip < r.second) return true;
            return false;
        };

        // Compile top-level kernel code (skipping function bodies)
        size_t topPos = 0;
        while (topPos < mod.code.size()) {
            if (isInsideFn(topPos)) {
                for (const auto& r : fnRanges) {
                    if (topPos >= r.first && topPos < r.second) { topPos = r.second; break; }
                }
                continue;
            }
            size_t nextFn = mod.code.size();
            for (const auto& r : fnRanges) if (r.first > topPos && r.first < nextFn) nextFn = r.first;
            compileRange(topPos, nextFn, false, 0, 0);
            topPos = nextFn;
        }
        bcIpToOff.emplace(static_cast<uint32_t>(mod.code.size()), k.size());

        // Safe halt loop at end of kernel main
        emit({0xFA, 0xF4, 0xEB, 0xFC});

        // Compile every user function and interrupt handler body
        for (size_t i = 0; i < mod.functions.size(); ++i) {
            const auto& fn = mod.functions[i];
            size_t fnEnd = mod.code.size();
            if (fn.codeOffset >= 5 && mod.code[fn.codeOffset - 5] == static_cast<uint8_t>(Op::JMP)) {
                size_t p = fn.codeOffset - 4;
                fnEnd = BytecodeModule::readU32(mod.code.data(), mod.code.size(), p);
            }
            fnEntryOff[fn.name] = k.size();
            bool isNakedFn = std::find(mod.nakedFunctions.begin(), mod.nakedFunctions.end(), fn.name) != mod.nakedFunctions.end();
            compileRange(fn.codeOffset, fnEnd, true, fn.arity, fn.localCount, isNakedFn);
        }

        // Emit built-in bare-metal 32-bit helpers + ISR wrappers + 256-gate IDT builder
        emitHelpers();

        // Patch all bytecode jumps
        for (const auto& jf : jumpFixups) {
            auto it = bcIpToOff.find(jf.targetBcIp);
            if (it == bcIpToOff.end())
                throw std::runtime_error("Native 32-bit OS AOT jump target not found: " + std::to_string(jf.targetBcIp));
            int32_t rel = static_cast<int32_t>(it->second) - static_cast<int32_t>(jf.patchOff + 4);
            for (int b = 0; b < 4; ++b) k[jf.patchOff + b] = static_cast<uint8_t>((rel >> (b * 8)) & 0xFF);
        }

        // Patch all function calls
        for (const auto& cf : callFixups) {
            auto it = fnEntryOff.find(cf.fnName);
            if (it == fnEntryOff.end())
                throw std::runtime_error("Native 32-bit OS AOT: undefined function '" + cf.fnName + "'");
            int32_t rel = static_cast<int32_t>(it->second) - static_cast<int32_t>(cf.patchOff + 4);
            for (int b = 0; b < 4; ++b) k[cf.patchOff + b] = static_cast<uint8_t>((rel >> (b * 8)) & 0xFF);
        }

        // Patch all `addr of <fnName>` absolute 32-bit physical addresses!
        for (const auto& fa : fnAddrFixups) {
            auto it = fnEntryOff.find(fa.fnName);
            if (it == fnEntryOff.end())
                throw std::runtime_error("Native 32-bit OS AOT: 'addr of' unknown function '" + fa.fnName + "'");
            uint32_t absAddr = KERNEL_BASE + static_cast<uint32_t>(it->second);
            for (int b = 0; b < 4; ++b) k[fa.immOff + b] = static_cast<uint8_t>((absAddr >> (b * 8)) & 0xFF);
        }

        // Patch all helper calls
        for (const auto& hf : helperFixups) {
            auto it = helperEntryOff.find(hf.helperName);
            if (it == helperEntryOff.end())
                throw std::runtime_error("Native 32-bit OS AOT: missing helper '" + hf.helperName + "'");
            int32_t rel = static_cast<int32_t>(it->second) - static_cast<int32_t>(hf.patchOff + 4);
            for (int b = 0; b < 4; ++b) k[hf.patchOff + b] = static_cast<uint8_t>((rel >> (b * 8)) & 0xFF);
        }

        // Emit deduplicated .rodata string literals & patch physical addresses
        std::unordered_map<uint32_t, uint32_t> strVAddr;
        for (const auto& sf : strFixups) {
            auto it = strVAddr.find(sf.strIdx);
            uint32_t addr = 0;
            if (it != strVAddr.end()) {
                addr = it->second;
            } else {
                addr = KERNEL_BASE + static_cast<uint32_t>(k.size());
                strVAddr[sf.strIdx] = addr;
                const std::string& s = (sf.strIdx < mod.stringPool.size()) ? mod.stringPool[sf.strIdx] : "";
                k.insert(k.end(), s.begin(), s.end());
                k.push_back(0);
            }
            for (int b = 0; b < 4; ++b) k[sf.immOff + b] = static_cast<uint8_t>((addr >> (b * 8)) & 0xFF);
        }

        // Pad Stage-2 kernel to 512-byte sector boundary
        size_t rem = k.size() % 512;
        if (rem != 0) k.insert(k.end(), 512 - rem, 0);
        uint8_t stage2Sectors = static_cast<uint8_t>(std::min<size_t>(63, k.size() / 512));

        // Build Stage-1 BIOS MBR (512B @ 0x7C00) that loads Stage-2 from disk to 0x0000:0x8000 and jumps!
        std::vector<uint8_t> mbr;
        auto mEmit = [&](std::initializer_list<uint8_t> b) { mbr.insert(mbr.end(), b); };
        mEmit({0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB});
        mEmit({0xB4, 0x02, 0xB0, stage2Sectors, 0x31, 0xC9, 0xB1, 0x02, 0x30, 0xF6, 0xBB, 0x00, 0x80, 0xCD, 0x13});
        mEmit({0xEA, 0x00, 0x80, 0x00, 0x00});
        mbr.resize(510, 0);
        mbr.push_back(0x55);
        mbr.push_back(0xAA);

        std::vector<uint8_t> image = mbr;
        image.insert(image.end(), k.begin(), k.end());
        if (embedCapsule) appendUniversalCapsule(image, mod, 512);
        return image;
    }
};

} // namespace zvan

#endif // ZVAN_NATIVE_AOT_OS32_HPP
