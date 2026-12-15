#ifndef ZVAN_NATIVE_PORTABLE_HPP
#define ZVAN_NATIVE_PORTABLE_HPP

#include "zvan_common.hpp"
#include <functional>

namespace zvan {

// ============================================================================
// ZVAN PORTABLE NATIVE BACKEND  (hardware independent code generation)
//
//   Zvan bytecode  ->  PortableAot (ONE walker, written once)
//                          |
//                          v   ZPA = "Zvan Portable Assembler" (tiny RISC-like virtual ISA)
//                +---------+----------+
//                |                    |
//           A64Backend           Rv64Backend        (real machine-code encoders)
//          (AArch64 / ARM64)     (RISC-V 64-bit)
//
// Output: bare-metal ELF64 for the QEMU `virt` machine (UART serial output,
// clean power-off).  No OS, no VM, no GC, no C runtime.
//
// Supported subset (honest list): ints, bools, strings (print / concat), globals,
// locals, functions + recursion, if/while/for, arithmetic, bit ops, comparisons,
// flat RAM (ram8/16/32/64), alloc, rdtsc/cycle counter.
// NOT supported yet (reported as a clear compile error): f64, extern/DLL FFI,
// file I/O, lists/maps, hardware ops that only exist on x86 (ports, PCI, ...).
// ============================================================================

enum VReg : int { R0 = 0, R1, R2, R3, R4, R5, R6, R7, VSP = 8, FPR = 9, GB = 10 };
enum class ZAlu  { ADD, SUB, MUL, SDIV, SREM, AND, OR, XOR, SHL, SAR };
enum class ZCond { EQ, NE, LT, LE, GT, GE };
enum class ZW    { W8, W16, W32, W64 };

class ZpaBackend {
public:
    virtual ~ZpaBackend() = default;

    std::vector<uint32_t> code;
    std::vector<int64_t>  labelPos;

    int newLabel() { labelPos.push_back(-1); return static_cast<int>(labelPos.size()) - 1; }
    void bind(int l) { labelPos.at(static_cast<size_t>(l)) = static_cast<int64_t>(code.size()); }
    bool isBound(int l) const { return labelPos.at(static_cast<size_t>(l)) >= 0; }

    // 4-byte aligned, NUL-terminated string/data block bound to `label`
    void dataBlock(int label, const std::string& s) {
        bind(label);
        std::vector<uint8_t> b(s.begin(), s.end());
        b.push_back(0);
        while (b.size() % 4) b.push_back(0);
        for (size_t i = 0; i < b.size(); i += 4)
            code.push_back(static_cast<uint32_t>(b[i]) | (static_cast<uint32_t>(b[i + 1]) << 8) |
                           (static_cast<uint32_t>(b[i + 2]) << 16) | (static_cast<uint32_t>(b[i + 3]) << 24));
    }

    virtual const char* archName() const = 0;
    virtual uint16_t    elfMachine() const = 0;
    virtual uint64_t    ramBase() const = 0;

    virtual void movi(int rd, int64_t v) = 0;
    virtual void mov(int rd, int rs) = 0;
    virtual void alu(ZAlu op, int rd, int ra, int rb) = 0;
    virtual void addi(int rd, int ra, int64_t imm) = 0;
    virtual void cmpset(ZCond c, int rd, int ra, int rb) = 0;
    virtual void neg(int rd, int rs) = 0;
    virtual void bnot(int rd, int rs) = 0;
    virtual void load(ZW w, bool sgn, int rd, int rbase, int64_t imm) = 0;
    virtual void store(ZW w, int rs, int rbase, int64_t imm) = 0;
    virtual void br(int l) = 0;
    virtual void bz(int r, int l) = 0;
    virtual void bnz(int r, int l) = 0;
    virtual void call(int l) = 0;
    virtual void ret() = 0;
    virtual void adr(int rd, int l) = 0;
    virtual void enter(uint32_t frameBytes) = 0;
    virtual void leaveRet() = 0;
    virtual void setSp(int rs) = 0;
    virtual void putc(int rs) = 0;
    virtual void cycles(int rd) = 0;
    virtual void poweroff() = 0;
    virtual void finalize() = 0;

    std::vector<uint8_t> bytes() const {
        std::vector<uint8_t> out;
        out.reserve(code.size() * 4);
        for (uint32_t w : code)
            for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((w >> (8 * i)) & 0xFF));
        return out;
    }
};

// ----------------------------------------------------------------------------
// AArch64 (ARM64) backend   -- QEMU `virt`, PL011 UART @ 0x09000000, RAM @ 0x40000000
// ----------------------------------------------------------------------------
class A64Backend : public ZpaBackend {
    struct Fix { size_t idx; int label; int kind; }; // 0=B/BL 1=CBZ/CBNZ 2=ADR
    std::vector<Fix> fixes;

    static int phys(int vr) {
        if (vr <= 7) return vr;
        if (vr == VSP) return 28;
        if (vr == FPR) return 29;
        return 27; // GB
    }
    void e(uint32_t w) { code.push_back(w); }

    void moviPhys(int r, int64_t v) {
        uint64_t u = static_cast<uint64_t>(v);
        if (u == 0) { e(0xD2800000u | r); return; }
        uint64_t inv = ~u;
        if ((inv >> 16) == 0) { e(0x92800000u | (static_cast<uint32_t>(inv & 0xFFFF) << 5) | r); return; }
        bool first = true;
        for (int hw = 0; hw < 4; ++hw) {
            uint32_t chunk = static_cast<uint32_t>((u >> (16 * hw)) & 0xFFFF);
            if (chunk == 0) continue;
            if (first) { e(0xD2800000u | (hw << 21) | (chunk << 5) | r); first = false; }
            else       { e(0xF2800000u | (hw << 21) | (chunk << 5) | r); }
        }
    }

public:
    const char* archName() const override { return "aarch64"; }
    uint16_t elfMachine() const override { return 183; }
    uint64_t ramBase() const override { return 0x40000000ULL; }

    void movi(int rd, int64_t v) override { moviPhys(phys(rd), v); }
    void mov(int rd, int rs) override { e(0xAA0003E0u | (phys(rs) << 16) | phys(rd)); }

    void alu(ZAlu op, int rd, int ra, int rb) override {
        int d = phys(rd), a = phys(ra), b = phys(rb);
        uint32_t base = 0;
        switch (op) {
            case ZAlu::ADD: base = 0x8B000000u; break;
            case ZAlu::SUB: base = 0xCB000000u; break;
            case ZAlu::AND: base = 0x8A000000u; break;
            case ZAlu::OR:  base = 0xAA000000u; break;
            case ZAlu::XOR: base = 0xCA000000u; break;
            case ZAlu::MUL: e(0x9B007C00u | (b << 16) | (a << 5) | d); return;
            case ZAlu::SDIV: e(0x9AC00C00u | (b << 16) | (a << 5) | d); return;
            case ZAlu::SHL: e(0x9AC02000u | (b << 16) | (a << 5) | d); return;
            case ZAlu::SAR: e(0x9AC02800u | (b << 16) | (a << 5) | d); return;
            case ZAlu::SREM:
                e(0x9AC00C00u | (b << 16) | (a << 5) | 17);                 // sdiv x17, a, b
                e(0x9B008000u | (b << 16) | (a << 10) | (17 << 5) | d);     // msub d, x17, b, a
                return;
        }
        e(base | (b << 16) | (a << 5) | d);
    }

    void addi(int rd, int ra, int64_t imm) override {
        int d = phys(rd), a = phys(ra);
        if (imm >= 0 && imm <= 4095)        e(0x91000000u | (static_cast<uint32_t>(imm) << 10) | (a << 5) | d);
        else if (imm < 0 && imm >= -4095)   e(0xD1000000u | (static_cast<uint32_t>(-imm) << 10) | (a << 5) | d);
        else { moviPhys(17, imm); e(0x8B000000u | (17 << 16) | (a << 5) | d); }
    }

    void cmpset(ZCond c, int rd, int ra, int rb) override {
        int d = phys(rd), a = phys(ra), b = phys(rb);
        e(0xEB00001Fu | (b << 16) | (a << 5)); // cmp a, b
        uint32_t cc = 0;
        switch (c) { case ZCond::EQ: cc = 0; break; case ZCond::NE: cc = 1; break; case ZCond::LT: cc = 11; break;
                     case ZCond::LE: cc = 13; break; case ZCond::GT: cc = 12; break; case ZCond::GE: cc = 10; break; }
        e(0x9A9F07E0u | ((cc ^ 1u) << 12) | d); // cset d, cc
    }
    void neg(int rd, int rs) override  { e(0xCB0003E0u | (phys(rs) << 16) | phys(rd)); }
    void bnot(int rd, int rs) override { e(0xAA2003E0u | (phys(rs) << 16) | phys(rd)); }

    void load(ZW w, bool sgn, int rd, int rbase, int64_t imm) override {
        int d = phys(rd), b = phys(rbase);
        int scale = (w == ZW::W8) ? 1 : (w == ZW::W16) ? 2 : (w == ZW::W32) ? 4 : 8;
        uint32_t opc;
        if (!sgn) opc = (w == ZW::W8) ? 0x39400000u : (w == ZW::W16) ? 0x79400000u : (w == ZW::W32) ? 0xB9400000u : 0xF9400000u;
        else      opc = (w == ZW::W8) ? 0x39800000u : (w == ZW::W16) ? 0x79800000u : (w == ZW::W32) ? 0xB9800000u : 0xF9400000u;
        if (imm >= 0 && imm % scale == 0 && imm / scale <= 4095) { e(opc | (static_cast<uint32_t>(imm / scale) << 10) | (b << 5) | d); return; }
        if (imm >= -256 && imm <= 255) { // LDUR* (unscaled signed 9-bit offset) -> one instruction for frame slots
            uint32_t uopc = (opc & 0xFFC00000u) & ~0x01000000u; // clear the 'unsigned offset' bit
            e(uopc | ((static_cast<uint32_t>(imm) & 0x1FFu) << 12) | (b << 5) | d);
            return;
        }
        moviPhys(17, imm);
        e(0x8B000000u | (17 << 16) | (b << 5) | 17);
        e(opc | (17 << 5) | d);
    }
    void store(ZW w, int rs, int rbase, int64_t imm) override {
        int s = phys(rs), b = phys(rbase);
        int scale = (w == ZW::W8) ? 1 : (w == ZW::W16) ? 2 : (w == ZW::W32) ? 4 : 8;
        uint32_t opc = (w == ZW::W8) ? 0x39000000u : (w == ZW::W16) ? 0x79000000u : (w == ZW::W32) ? 0xB9000000u : 0xF9000000u;
        if (imm >= 0 && imm % scale == 0 && imm / scale <= 4095) { e(opc | (static_cast<uint32_t>(imm / scale) << 10) | (b << 5) | s); return; }
        if (imm >= -256 && imm <= 255) { // STUR*
            uint32_t uopc = (opc & 0xFFC00000u) & ~0x01000000u;
            e(uopc | ((static_cast<uint32_t>(imm) & 0x1FFu) << 12) | (b << 5) | s);
            return;
        }
        moviPhys(17, imm);
        e(0x8B000000u | (17 << 16) | (b << 5) | 17);
        e(opc | (17 << 5) | s);
    }

    void br(int l) override   { fixes.push_back({code.size(), l, 0}); e(0x14000000u); }
    void bz(int r, int l) override  { fixes.push_back({code.size(), l, 1}); e(0xB4000000u | phys(r)); }
    void bnz(int r, int l) override { fixes.push_back({code.size(), l, 1}); e(0xB5000000u | phys(r)); }
    void call(int l) override { fixes.push_back({code.size(), l, 0}); e(0x94000000u); }
    void ret() override { e(0xD65F03C0u); }
    void adr(int rd, int l) override { fixes.push_back({code.size(), l, 2}); e(0x10000000u | phys(rd)); }

    void enter(uint32_t frameBytes) override {
        frameBytes = (frameBytes + 15u) & ~15u;
        e(0xA9BF7BFDu);       // stp x29, x30, [sp, #-16]!
        e(0x910003FDu);       // mov x29, sp
        if (frameBytes == 0) return;
        if (frameBytes <= 4095) e(0xD10003FFu | (frameBytes << 10));
        else { moviPhys(17, frameBytes); e(0xCB3163FFu); } // sub sp, sp, x17
    }
    void leaveRet() override {
        e(0x910003BFu);       // mov sp, x29
        e(0xA8C17BFDu);       // ldp x29, x30, [sp], #16
        e(0xD65F03C0u);       // ret
    }
    void setSp(int rs) override { e(0x9100001Fu | (phys(rs) << 5)); }
    void putc(int rs) override {
        moviPhys(16, 0x09000000);                    // PL011 UARTDR
        e(0x39000000u | (16 << 5) | phys(rs));       // strb w, [x16]
    }
    void cycles(int rd) override { e(0xD53BE040u | phys(rd)); } // mrs xd, cntvct_el0
    void poweroff() override {
        moviPhys(0, 0x84000008);  // PSCI SYSTEM_OFF
        e(0xD4000002u);           // hvc #0
        e(0x14000000u);           // b .
    }

    void finalize() override {
        for (const auto& f : fixes) {
            int64_t target = labelPos.at(static_cast<size_t>(f.label));
            if (target < 0) throw std::runtime_error("[portable aarch64] unresolved label");
            int64_t off = target - static_cast<int64_t>(f.idx);
            uint32_t& w = code[f.idx];
            if (f.kind == 0) {
                if (off < -(1 << 25) || off >= (1 << 25)) throw std::runtime_error("[portable aarch64] branch out of range");
                w |= static_cast<uint32_t>(off) & 0x03FFFFFFu;
            } else if (f.kind == 1) {
                if (off < -(1 << 18) || off >= (1 << 18)) throw std::runtime_error("[portable aarch64] cbz out of range (program > 1MB)");
                w |= (static_cast<uint32_t>(off) & 0x7FFFFu) << 5;
            } else {
                int64_t bo = off * 4;
                if (bo < -(1 << 20) || bo >= (1 << 20)) throw std::runtime_error("[portable aarch64] adr out of range (program > 1MB)");
                uint32_t u = static_cast<uint32_t>(bo) & 0x1FFFFFu;
                w |= ((u & 3u) << 29) | (((u >> 2) & 0x7FFFFu) << 5);
            }
        }
    }
};

// ----------------------------------------------------------------------------
// RISC-V 64 backend  -- QEMU `virt`, NS16550 UART @ 0x10000000, RAM @ 0x80000000
// ----------------------------------------------------------------------------
class Rv64Backend : public ZpaBackend {
    struct Fix { size_t idx; int label; int kind; }; // 0=JAL 1=AUIPC+ADDI pair
    std::vector<Fix> fixes;

    static int phys(int vr) {
        if (vr <= 7) return 10 + vr;     // a0..a7
        if (vr == VSP) return 27;        // s11
        if (vr == FPR) return 8;         // s0
        return 26;                       // GB = s10
    }
    static constexpr int T5 = 30, T6 = 31, SP = 2, RA = 1;
    void e(uint32_t w) { code.push_back(w); }
    static uint32_t Rf(uint32_t op, int rd, int f3, int rs1, int rs2, int f7) {
        return op | (rd << 7) | (f3 << 12) | (rs1 << 15) | (rs2 << 20) | (f7 << 25);
    }
    static uint32_t If(uint32_t op, int rd, int f3, int rs1, int64_t imm) {
        return op | (rd << 7) | (f3 << 12) | (rs1 << 15) | ((static_cast<uint32_t>(imm) & 0xFFFu) << 20);
    }
    static uint32_t Sf(uint32_t op, int f3, int rs1, int rs2, int64_t imm) {
        uint32_t u = static_cast<uint32_t>(imm) & 0xFFFu;
        return op | ((u & 0x1Fu) << 7) | (f3 << 12) | (rs1 << 15) | (rs2 << 20) | ((u >> 5) << 25);
    }
    static uint32_t Bf(int f3, int rs1, int rs2, int64_t off) {
        uint32_t u = static_cast<uint32_t>(off);
        return 0x63u | (((u >> 11) & 1u) << 7) | (((u >> 1) & 0xFu) << 8) | (f3 << 12) | (rs1 << 15) | (rs2 << 20) |
               (((u >> 5) & 0x3Fu) << 25) | (((u >> 12) & 1u) << 31);
    }
    static uint32_t Jf(int rd, int64_t off) {
        uint32_t u = static_cast<uint32_t>(off);
        return 0x6Fu | (rd << 7) | (((u >> 12) & 0xFFu) << 12) | (((u >> 11) & 1u) << 20) |
               (((u >> 1) & 0x3FFu) << 21) | (((u >> 20) & 1u) << 31);
    }
    void li(int r, int64_t v) {
        if (v >= -2048 && v <= 2047) { e(If(0x13, r, 0, 0, v)); return; }
        int64_t lo = ((v & 0xFFF) ^ 0x800) - 0x800;
        if (v >= INT32_MIN && v <= INT32_MAX) {
            int64_t hi = (v - lo) >> 12;
            e(0x37u | (r << 7) | ((static_cast<uint32_t>(hi) & 0xFFFFFu) << 12)); // lui
            if (lo) e(If(0x1B, r, 0, r, lo));                                       // addiw
            return;
        }
        int64_t hi = static_cast<int64_t>(static_cast<uint64_t>(v) - static_cast<uint64_t>(lo)) >> 12;
        li(r, hi);
        e(If(0x13, r, 1, r, 12));          // slli r, r, 12
        if (lo) e(If(0x13, r, 0, r, lo));  // addi
    }

public:
    const char* archName() const override { return "riscv64"; }
    uint16_t elfMachine() const override { return 243; }
    uint64_t ramBase() const override { return 0x80000000ULL; }

    void movi(int rd, int64_t v) override { li(phys(rd), v); }
    void mov(int rd, int rs) override { e(If(0x13, phys(rd), 0, phys(rs), 0)); }

    void alu(ZAlu op, int rd, int ra, int rb) override {
        int d = phys(rd), a = phys(ra), b = phys(rb);
        switch (op) {
            case ZAlu::ADD:  e(Rf(0x33, d, 0, a, b, 0)); break;
            case ZAlu::SUB:  e(Rf(0x33, d, 0, a, b, 0x20)); break;
            case ZAlu::MUL:  e(Rf(0x33, d, 0, a, b, 1)); break;
            case ZAlu::SDIV: e(Rf(0x33, d, 4, a, b, 1)); break;
            case ZAlu::SREM: e(Rf(0x33, d, 6, a, b, 1)); break;
            case ZAlu::AND:  e(Rf(0x33, d, 7, a, b, 0)); break;
            case ZAlu::OR:   e(Rf(0x33, d, 6, a, b, 0)); break;
            case ZAlu::XOR:  e(Rf(0x33, d, 4, a, b, 0)); break;
            case ZAlu::SHL:  e(Rf(0x33, d, 1, a, b, 0)); break;
            case ZAlu::SAR:  e(Rf(0x33, d, 5, a, b, 0x20)); break;
        }
    }
    void addi(int rd, int ra, int64_t imm) override {
        int d = phys(rd), a = phys(ra);
        if (imm >= -2048 && imm <= 2047) e(If(0x13, d, 0, a, imm));
        else { li(T6, imm); e(Rf(0x33, d, 0, a, T6, 0)); }
    }
    void cmpset(ZCond c, int rd, int ra, int rb) override {
        int d = phys(rd), a = phys(ra), b = phys(rb);
        switch (c) {
            case ZCond::EQ: e(Rf(0x33, d, 0, a, b, 0x20)); e(If(0x13, d, 3, d, 1)); break;
            case ZCond::NE: e(Rf(0x33, d, 0, a, b, 0x20)); e(Rf(0x33, d, 3, 0, d, 0)); break;
            case ZCond::LT: e(Rf(0x33, d, 2, a, b, 0)); break;
            case ZCond::GT: e(Rf(0x33, d, 2, b, a, 0)); break;
            case ZCond::LE: e(Rf(0x33, d, 2, b, a, 0)); e(If(0x13, d, 4, d, 1)); break;
            case ZCond::GE: e(Rf(0x33, d, 2, a, b, 0)); e(If(0x13, d, 4, d, 1)); break;
        }
    }
    void neg(int rd, int rs) override  { e(Rf(0x33, phys(rd), 0, 0, phys(rs), 0x20)); }
    void bnot(int rd, int rs) override { e(If(0x13, phys(rd), 4, phys(rs), -1)); }

    void load(ZW w, bool sgn, int rd, int rbase, int64_t imm) override {
        int d = phys(rd), b = phys(rbase);
        int f3 = (w == ZW::W8) ? (sgn ? 0 : 4) : (w == ZW::W16) ? (sgn ? 1 : 5) : (w == ZW::W32) ? (sgn ? 2 : 6) : 3;
        if (imm >= -2048 && imm <= 2047) { e(If(0x03, d, f3, b, imm)); return; }
        li(T6, imm); e(Rf(0x33, T6, 0, T6, b, 0)); e(If(0x03, d, f3, T6, 0));
    }
    void store(ZW w, int rs, int rbase, int64_t imm) override {
        int s = phys(rs), b = phys(rbase);
        int f3 = (w == ZW::W8) ? 0 : (w == ZW::W16) ? 1 : (w == ZW::W32) ? 2 : 3;
        if (imm >= -2048 && imm <= 2047) { e(Sf(0x23, f3, b, s, imm)); return; }
        li(T6, imm); e(Rf(0x33, T6, 0, T6, b, 0)); e(Sf(0x23, f3, T6, s, 0));
    }

    void br(int l) override { fixes.push_back({code.size(), l, 0}); e(Jf(0, 0)); }
    void bz(int r, int l) override  { e(Bf(1, phys(r), 0, 8)); fixes.push_back({code.size(), l, 0}); e(Jf(0, 0)); } // bne r,x0,+8 ; jal x0,l
    void bnz(int r, int l) override { e(Bf(0, phys(r), 0, 8)); fixes.push_back({code.size(), l, 0}); e(Jf(0, 0)); } // beq r,x0,+8 ; jal x0,l
    void call(int l) override { fixes.push_back({code.size(), l, 0}); e(Jf(RA, 0)); }
    void ret() override { e(If(0x67, 0, 0, RA, 0)); }
    void adr(int rd, int l) override {
        int d = phys(rd);
        fixes.push_back({code.size(), l, 1});
        e(0x17u | (d << 7));          // auipc
        e(If(0x13, d, 0, d, 0));      // addi
    }

    void enter(uint32_t frameBytes) override {
        frameBytes = (frameBytes + 15u) & ~15u;
        e(If(0x13, SP, 0, SP, -16));
        e(Sf(0x23, 3, SP, RA, 8));
        e(Sf(0x23, 3, SP, 8, 0));
        e(If(0x13, 8, 0, SP, 0));     // s0 = sp
        if (frameBytes == 0) return;
        if (frameBytes <= 2047) e(If(0x13, SP, 0, SP, -static_cast<int64_t>(frameBytes)));
        else { li(T6, frameBytes); e(Rf(0x33, SP, 0, SP, T6, 0x20)); }
    }
    void leaveRet() override {
        e(If(0x13, SP, 0, 8, 0));     // sp = s0
        e(If(0x03, RA, 3, SP, 8));
        e(If(0x03, 8, 3, SP, 0));
        e(If(0x13, SP, 0, SP, 16));
        ret();
    }
    void setSp(int rs) override { e(If(0x13, SP, 0, phys(rs), 0)); }
    void putc(int rs) override {
        li(T5, 0x10000000);
        e(Sf(0x23, 0, T5, phys(rs), 0)); // sb
    }
    void cycles(int rd) override { e(0xC0002073u | (phys(rd) << 7)); } // csrr rd, cycle
    void poweroff() override {
        li(T5, 0x100000);
        li(T6, 0x5555);
        e(Sf(0x23, 2, T5, T6, 0));  // sw -> sifive_test FINISHER_PASS
        e(Jf(0, 0));                // j .
    }

    void finalize() override {
        for (const auto& f : fixes) {
            int64_t target = labelPos.at(static_cast<size_t>(f.label));
            if (target < 0) throw std::runtime_error("[portable riscv64] unresolved label");
            int64_t off = (target - static_cast<int64_t>(f.idx)) * 4;
            if (f.kind == 0) {
                if (off < -(1 << 20) || off >= (1 << 20)) throw std::runtime_error("[portable riscv64] jal out of range (program > 1MB)");
                int rd = static_cast<int>((code[f.idx] >> 7) & 0x1F);
                code[f.idx] = Jf(rd, off);
            } else {
                int64_t hi = (off + 0x800) >> 12;
                int64_t lo = off - (hi << 12);
                code[f.idx]     |= (static_cast<uint32_t>(hi) & 0xFFFFFu) << 12;
                code[f.idx + 1] |= (static_cast<uint32_t>(lo) & 0xFFFu) << 20;
            }
        }
    }
};

// ----------------------------------------------------------------------------
// ELF64 wrapper for bare-metal QEMU `virt` boot
// ----------------------------------------------------------------------------
// The ELF headers are NOT part of the loaded segment: the very first loaded byte at `base` is the first
// instruction, and e_entry == base.  (QEMU riscv64 `-bios none` starts executing at the DRAM base.)
inline std::vector<uint8_t> buildBareMetalElf(uint16_t machine, uint64_t base, const std::vector<uint8_t>& image) {
    const uint64_t codeOff = 0x1000;
    std::vector<uint8_t> f(codeOff, 0);
    auto w16 = [&](size_t p, uint16_t v) { f[p] = v & 0xFF; f[p + 1] = v >> 8; };
    auto w32 = [&](size_t p, uint32_t v) { for (int i = 0; i < 4; ++i) f[p + i] = (v >> (8 * i)) & 0xFF; };
    auto w64 = [&](size_t p, uint64_t v) { for (int i = 0; i < 8; ++i) f[p + i] = (v >> (8 * i)) & 0xFF; };
    f[0] = 0x7F; f[1] = 'E'; f[2] = 'L'; f[3] = 'F'; f[4] = 2; f[5] = 1; f[6] = 1;
    w16(16, 2); w16(18, machine); w32(20, 1);
    w64(24, base);             // e_entry = first loaded byte
    w64(32, 64);               // e_phoff
    w16(52, 64); w16(54, 56); w16(56, 1); w16(58, 64);
    w32(64, 1); w32(68, 7);            // PT_LOAD, RWX
    w64(72, codeOff);                  // p_offset (code starts after the header page)
    w64(80, base); w64(88, base);      // p_vaddr, p_paddr
    w64(96, image.size()); w64(104, image.size()); w64(112, 0x1000);
    f.insert(f.end(), image.begin(), image.end());
    return f;
}

// ----------------------------------------------------------------------------
// PortableAot: the ONE bytecode walker, shared by every architecture
// ----------------------------------------------------------------------------
class PortableAot {
public:
    using BackendFactory = std::function<std::unique_ptr<ZpaBackend>()>;

private:
    enum class Tag : uint8_t { INT = 0, STR = 1 };

    // Memory layout, relative to the machine RAM base (see header comment)
    static constexpr int64_t GB_OFF    = 0x100000;  // globals / scratch / arena
    static constexpr int64_t VSTK_OFF  = 0x600000;  // expression stack (grows up)
    static constexpr int64_t SP_OFF    = 0x800000;  // call stack top (grows down)
    static constexpr int64_t SCRATCH   = 0x800;     // itoa scratch (inside GB)
    static constexpr int64_t BUMP      = 0x900;     // bump pointer slot (inside GB)
    static constexpr int64_t ARENA     = 0x1000;    // flat RAM arena (inside GB)
    static constexpr int64_t BUMP_INIT = 0x200000;

    const BytecodeModule& mod;
    ZpaBackend* be = nullptr;

    // learned across passes
    std::map<std::string, std::vector<Tag>> fnParamTags;
    std::map<std::string, Tag> fnReturnTags;

    // per pass
    std::map<uint32_t, int> ipLabel;
    std::map<std::string, int> fnLabel;
    std::vector<int> strLabel;
    std::map<std::string, uint32_t> globalSlots;
    std::map<uint32_t, Tag> globalTags;
    std::map<uint16_t, Tag> localTags;
    std::vector<Tag> tagStack;
    int hPrintCstr = 0, hPrintI64 = 0, hSpace = 0, hNl = 0, hConcat = 0;
    uint16_t curHidden = 0;
    bool inFunction = false;
    std::string curFn;
    std::vector<std::pair<uint32_t, uint32_t>> fnRanges;

    void unsupported(const std::string& what) const {
        throw std::runtime_error(std::string("[portable ") + be->archName() + "] '" + what +
            "' is not supported by the hardware-independent backend yet "
            "(supported: ints, strings, print, functions, loops, globals, ram8/16/32/64, alloc, rdtsc). "
            "Use the default x86-64 target for this feature.");
    }

    int labelFor(uint32_t ip) {
        auto it = ipLabel.find(ip);
        if (it != ipLabel.end()) return it->second;
        int l = be->newLabel();
        ipLabel[ip] = l;
        return l;
    }
    int fnLabelFor(const std::string& n) {
        auto it = fnLabel.find(n);
        if (it != fnLabel.end()) return it->second;
        int l = be->newLabel();
        fnLabel[n] = l;
        return l;
    }
    uint32_t globalSlot(const std::string& n) {
        auto it = globalSlots.find(n);
        if (it != globalSlots.end()) return it->second;
        uint32_t s = static_cast<uint32_t>(globalSlots.size());
        if (s >= 256) throw std::runtime_error("[portable] max 256 global variables exceeded");
        globalSlots[n] = s;
        return s;
    }

    // value stack helpers
    void pushR(int r) { be->store(ZW::W64, r, VSP, 0); be->addi(VSP, VSP, 8); }
    void popR(int r)  { be->addi(VSP, VSP, -8); be->load(ZW::W64, false, r, VSP, 0); }
    void pushT(Tag t) { tagStack.push_back(t); }
    Tag  popT() { if (tagStack.empty()) return Tag::INT; Tag t = tagStack.back(); tagStack.pop_back(); return t; }

    void emitHelpers() {
        // print_cstr(R0 = ptr)
        be->bind(hPrintCstr);
        {
            int lp = be->newLabel(), dn = be->newLabel();
            be->bind(lp);
            be->load(ZW::W8, false, R1, R0, 0);
            be->bz(R1, dn);
            be->putc(R1);
            be->addi(R0, R0, 1);
            be->br(lp);
            be->bind(dn);
            be->ret();
        }
        // print_i64(R0 = value)
        be->bind(hPrintI64);
        {
            int pos = be->newLabel(), dig = be->newLabel(), pl = be->newLabel(), pd = be->newLabel();
            be->mov(R1, R0);
            be->movi(R7, 0);
            be->cmpset(ZCond::LT, R3, R1, R7);
            be->bz(R3, pos);
            be->movi(R6, '-');
            be->putc(R6);
            be->neg(R1, R1);
            be->bind(pos);
            be->addi(R4, GB, SCRATCH + 32);   // end of buffer
            be->movi(R5, 10);
            be->bind(dig);
            be->alu(ZAlu::SREM, R6, R1, R5);
            be->alu(ZAlu::SDIV, R1, R1, R5);
            be->addi(R6, R6, '0');
            be->addi(R4, R4, -1);
            be->store(ZW::W8, R6, R4, 0);
            be->bnz(R1, dig);
            be->addi(R7, GB, SCRATCH + 32);
            be->bind(pl);
            be->cmpset(ZCond::EQ, R3, R4, R7);
            be->bnz(R3, pd);
            be->load(ZW::W8, false, R6, R4, 0);
            be->putc(R6);
            be->addi(R4, R4, 1);
            be->br(pl);
            be->bind(pd);
            be->ret();
        }
        // print_space / print_nl
        be->bind(hSpace); be->movi(R0, ' '); be->putc(R0); be->ret();
        be->bind(hNl);    be->movi(R0, '\n'); be->putc(R0); be->ret();
        // str_concat(R0 = s1, R1 = s2) -> R0 (new string in the bump arena)
        be->bind(hConcat);
        {
            int c1 = be->newLabel(), d1 = be->newLabel(), c2 = be->newLabel();
            be->load(ZW::W64, false, R2, GB, BUMP);
            be->addi(R3, GB, ARENA);
            be->alu(ZAlu::ADD, R3, R3, R2);      // R3 = start pointer
            be->mov(R4, R3);                      // R4 = write cursor
            be->bind(c1);
            be->load(ZW::W8, false, R5, R0, 0);
            be->bz(R5, d1);
            be->store(ZW::W8, R5, R4, 0);
            be->addi(R0, R0, 1);
            be->addi(R4, R4, 1);
            be->br(c1);
            be->bind(d1);
            be->bind(c2);
            be->load(ZW::W8, false, R5, R1, 0);
            be->store(ZW::W8, R5, R4, 0);
            be->addi(R1, R1, 1);
            be->addi(R4, R4, 1);
            be->bnz(R5, c2);
            be->addi(R6, GB, ARENA);
            be->alu(ZAlu::SUB, R4, R4, R6);
            be->addi(R4, R4, 7);
            be->movi(R7, -8);
            be->alu(ZAlu::AND, R4, R4, R7);
            be->store(ZW::W64, R4, GB, BUMP);
            be->mov(R0, R3);
            be->ret();
        }
    }

    void compileRange(size_t startIp, size_t endIp) {
        const uint8_t* code = mod.code.data();
        const size_t n = mod.code.size();
        size_t ip = startIp;
        while (ip < endIp && ip < n) {
            be->bind(labelFor(static_cast<uint32_t>(ip)));
            Op op = static_cast<Op>(BytecodeModule::readU8(code, n, ip));
            switch (op) {
                case Op::NOP: break;
                case Op::PUSH_NULL: be->movi(R0, 0); pushR(R0); pushT(Tag::INT); break;
                case Op::PUSH_BOOL: { uint8_t b = BytecodeModule::readU8(code, n, ip); be->movi(R0, b ? 1 : 0); pushR(R0); pushT(Tag::INT); break; }
                case Op::PUSH_INT:  { int64_t v = static_cast<int64_t>(BytecodeModule::readU64(code, n, ip)); be->movi(R0, v); pushR(R0); pushT(Tag::INT); break; }
                case Op::PUSH_STR:  { uint32_t i = BytecodeModule::readU32(code, n, ip); be->adr(R0, strLabel.at(i)); pushR(R0); pushT(Tag::STR); break; }
                case Op::POP: be->addi(VSP, VSP, -8); popT(); break;
                case Op::DUP: { Tag t = tagStack.empty() ? Tag::INT : tagStack.back(); be->load(ZW::W64, false, R0, VSP, -8); pushR(R0); pushT(t); break; }
                case Op::LOAD_GLOBAL: {
                    uint32_t i = BytecodeModule::readU32(code, n, ip);
                    uint32_t s = globalSlot(mod.stringPool.at(i));
                    be->load(ZW::W64, false, R0, GB, s * 8); pushR(R0);
                    auto it = globalTags.find(s); pushT(it != globalTags.end() ? it->second : Tag::INT);
                    break;
                }
                case Op::STORE_GLOBAL: {
                    uint32_t i = BytecodeModule::readU32(code, n, ip);
                    uint32_t s = globalSlot(mod.stringPool.at(i));
                    popR(R0); be->store(ZW::W64, R0, GB, s * 8); globalTags[s] = popT();
                    break;
                }
                case Op::LOAD_LOCAL: {
                    uint16_t s = BytecodeModule::readU16(code, n, ip);
                    be->load(ZW::W64, false, R0, FPR, -static_cast<int64_t>(s + 1) * 8); pushR(R0);
                    auto it = localTags.find(s); pushT(it != localTags.end() ? it->second : Tag::INT);
                    break;
                }
                case Op::STORE_LOCAL: {
                    uint16_t s = BytecodeModule::readU16(code, n, ip);
                    popR(R0); be->store(ZW::W64, R0, FPR, -static_cast<int64_t>(s + 1) * 8); localTags[s] = popT();
                    break;
                }
                case Op::ADD: {
                    Tag tR = popT(), tL = popT();
                    popR(R1); popR(R0);
                    if (tL == Tag::STR && tR == Tag::STR) { be->call(hConcat); pushR(R0); pushT(Tag::STR); }
                    else { be->alu(ZAlu::ADD, R0, R0, R1); pushR(R0); pushT(Tag::INT); }
                    break;
                }
                case Op::SUB: case Op::MUL: case Op::DIV: case Op::MOD:
                case Op::BIT_AND: case Op::BIT_OR: case Op::BIT_XOR: case Op::SHL: case Op::SHR: {
                    popT(); popT(); popR(R1); popR(R0);
                    ZAlu a = ZAlu::SUB;
                    switch (op) {
                        case Op::SUB: a = ZAlu::SUB; break;    case Op::MUL: a = ZAlu::MUL; break;
                        case Op::DIV: a = ZAlu::SDIV; break;   case Op::MOD: a = ZAlu::SREM; break;
                        case Op::BIT_AND: a = ZAlu::AND; break; case Op::BIT_OR: a = ZAlu::OR; break;
                        case Op::BIT_XOR: a = ZAlu::XOR; break; case Op::SHL: a = ZAlu::SHL; break;
                        default: a = ZAlu::SAR; break;
                    }
                    be->alu(a, R0, R0, R1); pushR(R0); pushT(Tag::INT);
                    break;
                }
                case Op::NEG:     popT(); popR(R0); be->neg(R0, R0);  pushR(R0); pushT(Tag::INT); break;
                case Op::BIT_NOT: popT(); popR(R0); be->bnot(R0, R0); pushR(R0); pushT(Tag::INT); break;
                case Op::NOT:     popT(); popR(R0); be->movi(R1, 0); be->cmpset(ZCond::EQ, R0, R0, R1); pushR(R0); pushT(Tag::INT); break;
                case Op::EQ: case Op::NEQ: case Op::LT: case Op::LTE: case Op::GT: case Op::GTE: {
                    popT(); popT(); popR(R1); popR(R0);
                    ZCond c = ZCond::EQ;
                    switch (op) { case Op::EQ: c = ZCond::EQ; break; case Op::NEQ: c = ZCond::NE; break; case Op::LT: c = ZCond::LT; break;
                                  case Op::LTE: c = ZCond::LE; break; case Op::GT: c = ZCond::GT; break; default: c = ZCond::GE; break; }
                    be->cmpset(c, R0, R0, R1); pushR(R0); pushT(Tag::INT);
                    break;
                }
                case Op::JMP: { uint32_t t = BytecodeModule::readU32(code, n, ip); be->br(labelFor(t)); break; }
                case Op::JMP_IF_FALSE: { uint32_t t = BytecodeModule::readU32(code, n, ip); popT(); popR(R0); be->bz(R0, labelFor(t)); break; }
                case Op::JMP_IF_TRUE:  { uint32_t t = BytecodeModule::readU32(code, n, ip); popT(); popR(R0); be->bnz(R0, labelFor(t)); break; }
                case Op::ALLOC_RAW: {
                    popT(); popR(R0);
                    be->addi(R0, R0, 15); be->movi(R2, -16); be->alu(ZAlu::AND, R0, R0, R2);
                    be->load(ZW::W64, false, R1, GB, BUMP);
                    be->alu(ZAlu::ADD, R2, R1, R0);
                    be->store(ZW::W64, R2, GB, BUMP);
                    pushR(R1); pushT(Tag::INT);
                    break;
                }
                case Op::FREE_RAW: popT(); be->addi(VSP, VSP, -8); break; // bump allocator: free is a no-op here
                case Op::RAM_READ: {
                    uint8_t w = BytecodeModule::readU8(code, n, ip);
                    popT(); popR(R0);
                    be->addi(R1, GB, ARENA); be->alu(ZAlu::ADD, R1, R1, R0);
                    ZW zw = (w == 1) ? ZW::W8 : (w == 2) ? ZW::W16 : (w == 4) ? ZW::W32 : ZW::W64;
                    be->load(zw, false, R0, R1, 0); pushR(R0); pushT(Tag::INT);
                    break;
                }
                case Op::RAM_WRITE: {
                    uint8_t w = BytecodeModule::readU8(code, n, ip);
                    popT(); popT(); popR(R1); popR(R0);
                    be->addi(R2, GB, ARENA); be->alu(ZAlu::ADD, R2, R2, R0);
                    ZW zw = (w == 1) ? ZW::W8 : (w == 2) ? ZW::W16 : (w == 4) ? ZW::W32 : ZW::W64;
                    be->store(zw, R1, R2, 0);
                    break;
                }
                case Op::RDTSC: be->cycles(R0); pushR(R0); pushT(Tag::INT); break;
                case Op::PRINT: {
                    uint16_t argc = BytecodeModule::readU16(code, n, ip);
                    std::vector<Tag> tags(argc, Tag::INT);
                    for (int i = static_cast<int>(argc) - 1; i >= 0; --i) tags[static_cast<size_t>(i)] = popT();
                    for (uint16_t i = 0; i < argc; ++i) {
                        if (i > 0) be->call(hSpace);
                        be->load(ZW::W64, false, R0, VSP, -static_cast<int64_t>(argc - i) * 8);
                        be->call(tags[i] == Tag::STR ? hPrintCstr : hPrintI64);
                    }
                    if (argc) be->addi(VSP, VSP, -static_cast<int64_t>(argc) * 8);
                    be->call(hNl);
                    break;
                }
                case Op::CALL: {
                    uint32_t ni = BytecodeModule::readU32(code, n, ip);
                    uint16_t argc = BytecodeModule::readU16(code, n, ip);
                    const std::string& fn = mod.stringPool.at(ni);
                    std::vector<Tag> at(argc, Tag::INT);
                    for (int i = static_cast<int>(argc) - 1; i >= 0; --i) at[static_cast<size_t>(i)] = popT();
                    if (fn == "rdtsc" && argc == 0) { be->cycles(R0); pushR(R0); pushT(Tag::INT); break; }
                    if (fn == "abs" && argc == 1) {
                        int pl = be->newLabel();
                        popR(R0); be->movi(R1, 0); be->cmpset(ZCond::LT, R2, R0, R1); be->bz(R2, pl); be->neg(R0, R0);
                        be->bind(pl); pushR(R0); pushT(Tag::INT);
                        break;
                    }
                    if (fn == "ram_str" && (argc == 1 || argc == 2)) {
                        if (argc == 2) be->addi(VSP, VSP, -8);
                        popR(R0); be->addi(R1, GB, ARENA); be->alu(ZAlu::ADD, R0, R0, R1); pushR(R0); pushT(Tag::STR);
                        break;
                    }
                    bool known = false;
                    for (const auto& f : mod.functions) if (f.name == fn) { known = true; break; }
                    if (!known) unsupported("call to '" + fn + "' (extern / builtin)");
                    if (!fnParamTags.count(fn)) fnParamTags[fn] = at;
                    be->call(fnLabelFor(fn));
                    pushR(R0);
                    auto rt = fnReturnTags.find(fn);
                    pushT(rt != fnReturnTags.end() ? rt->second : Tag::INT);
                    break;
                }
                case Op::RET: {
                    Tag t = popT(); popR(R0);
                    if (inFunction) {
                        fnReturnTags[curFn] = t;
                        be->load(ZW::W64, false, VSP, FPR, -static_cast<int64_t>(curHidden + 1) * 8);
                        be->leaveRet();
                    } else be->poweroff();
                    break;
                }
                case Op::HALT: case Op::CPU_HALT: popT(); be->addi(VSP, VSP, -8); be->poweroff(); break;
                case Op::PUSH_FLOAT: unsupported("floating-point (f64)"); break;
                case Op::PUSH_BYTES: case Op::MAKE_LIST: case Op::MAKE_MAP: case Op::MAKE_BUFFER:
                case Op::INDEX_GET: case Op::INDEX_SET: case Op::SLICE_GET: case Op::PROP_GET:
                case Op::RANGE_LIST: case Op::LIST_ADD: case Op::LIST_REMOVE: case Op::LIST_POP:
                    unsupported("lists / maps / buffers"); break;
                case Op::FFI_OP: unsupported("extern fn (DLL FFI)"); break;
                case Op::FILE_IO_OP: unsupported("file I/O (save/load)"); break;
                default: unsupported("opcode #" + std::to_string(static_cast<int>(op))); break;
            }
        }
        be->bind(labelFor(static_cast<uint32_t>(ip)));
    }

    void runPass() {
        ipLabel.clear(); fnLabel.clear(); strLabel.clear(); globalSlots.clear(); globalTags.clear();
        localTags.clear(); tagStack.clear(); fnRanges.clear();
        inFunction = false;

        for (size_t i = 0; i < mod.stringPool.size(); ++i) strLabel.push_back(be->newLabel());
        hPrintCstr = be->newLabel(); hPrintI64 = be->newLabel(); hSpace = be->newLabel(); hNl = be->newLabel(); hConcat = be->newLabel();
        int mainL = be->newLabel();

        const uint64_t base = be->ramBase();
        // ---- entry: stack, globals base, value stack, bump arena ----
        be->movi(R0, static_cast<int64_t>(base + SP_OFF));   be->setSp(R0);
        be->movi(GB,  static_cast<int64_t>(base + GB_OFF));
        be->movi(VSP, static_cast<int64_t>(base + VSTK_OFF));
        be->movi(R0, BUMP_INIT); be->store(ZW::W64, R0, GB, BUMP);
        be->enter(2048);                                    // top-level frame (locals)
        be->br(mainL);

        emitHelpers();

        for (const auto& fn : mod.functions) {
            if (fn.codeOffset >= 5 && mod.code[fn.codeOffset - 5] == static_cast<uint8_t>(Op::JMP)) {
                size_t p = fn.codeOffset - 4;
                uint32_t endOff = BytecodeModule::readU32(mod.code.data(), mod.code.size(), p);
                fnRanges.push_back({fn.codeOffset, endOff});
            }
        }
        std::sort(fnRanges.begin(), fnRanges.end());

        // ---- user functions ----
        for (const auto& fn : mod.functions) {
            uint32_t fEnd = static_cast<uint32_t>(mod.code.size());
            for (const auto& r : fnRanges) if (r.first == fn.codeOffset) { fEnd = r.second; break; }
            uint16_t H = std::max<uint16_t>(fn.localCount, fn.arity);
            be->bind(fnLabelFor(fn.name));
            be->enter(static_cast<uint32_t>(H + 1) * 8u);
            be->addi(R1, VSP, -static_cast<int64_t>(fn.arity) * 8);
            be->store(ZW::W64, R1, FPR, -static_cast<int64_t>(H + 1) * 8);   // hidden slot: VSP to restore on return
            for (uint16_t i = 0; i < fn.arity; ++i) {
                be->load(ZW::W64, false, R0, VSP, -static_cast<int64_t>(fn.arity - i) * 8);
                be->store(ZW::W64, R0, FPR, -static_cast<int64_t>(i + 1) * 8);
            }
            localTags.clear(); tagStack.clear();
            auto pt = fnParamTags.find(fn.name);
            if (pt != fnParamTags.end())
                for (uint16_t i = 0; i < fn.arity && i < pt->second.size(); ++i) localTags[i] = pt->second[i];
            inFunction = true; curFn = fn.name; curHidden = H;
            compileRange(fn.codeOffset, fEnd);
            // safety net: fall-through return 0
            be->movi(R0, 0);
            be->load(ZW::W64, false, VSP, FPR, -static_cast<int64_t>(H + 1) * 8);
            be->leaveRet();
            inFunction = false;
        }

        // ---- top-level program ----
        be->bind(mainL);
        localTags.clear(); tagStack.clear();
        size_t pos = 0;
        for (const auto& r : fnRanges) {
            if (pos < r.first) compileRange(pos, r.first);
            pos = r.second;
        }
        if (pos < mod.code.size()) compileRange(pos, mod.code.size());
        else be->bind(labelFor(static_cast<uint32_t>(mod.code.size())));
        be->poweroff();

        // ---- read-only data (string pool) ----
        for (size_t i = 0; i < mod.stringPool.size(); ++i) be->dataBlock(strLabel[i], mod.stringPool[i]);
    }

public:
    explicit PortableAot(const BytecodeModule& m) : mod(m) {}

    // Learns string/int tags over a few dry-run passes, then emits the final image.
    std::vector<uint8_t> build(const BackendFactory& factory) {
        for (int iter = 0; iter < 3; ++iter) {
            auto dry = factory();
            be = dry.get();
            runPass();
        }
        auto real = factory();
        be = real.get();
        runPass();
        real->finalize();
        std::vector<uint8_t> image = real->bytes();
        if (image.size() > 0xE0000) throw std::runtime_error("[portable] program too large (> 896 KB)");
        return buildBareMetalElf(real->elfMachine(), real->ramBase(), image);
    }
};

inline std::vector<uint8_t> buildPortableElf(const BytecodeModule& mod, const std::string& arch) {
    PortableAot aot(mod);
    if (arch == "aarch64" || arch == "arm64")
        return aot.build([] { return std::unique_ptr<ZpaBackend>(new A64Backend()); });
    if (arch == "riscv64" || arch == "rv64")
        return aot.build([] { return std::unique_ptr<ZpaBackend>(new Rv64Backend()); });
    throw std::runtime_error("Unknown --arch '" + arch + "' (use x86_64, aarch64, or riscv64)");
}

} // namespace zvan

#endif // ZVAN_NATIVE_PORTABLE_HPP
