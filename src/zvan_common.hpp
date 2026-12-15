#ifndef ZVAN_COMMON_HPP
#define ZVAN_COMMON_HPP

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <iostream>
#include <sstream>
#include <fstream>
#include <iomanip>
#include <algorithm>
#include <cmath>

namespace zvan {

static constexpr char ZBC_MAGIC[8]    = {'Z','V','A','N','B','C','0','2'};
static constexpr char ZBC_MAGIC_V1[8] = {'Z','V','A','N','B','C','0','1'};
static constexpr char ZVNC_MAGIC[8]   = {'Z','V','A','N','C','A','P','1'};
static constexpr char ZVOS_MAGIC[8]   = {'Z','V','A','N','O','S','3','2'}; // Marker inside OS kernel image

enum class Op : uint8_t {
    NOP = 0,
    PUSH_NULL,
    PUSH_BOOL,      // u8 (0 or 1)
    PUSH_INT,       // i64
    PUSH_FLOAT,     // double
    PUSH_STR,       // u32 string pool index
    PUSH_BYTES,     // u32 string pool index

    POP,
    DUP,

    LOAD_GLOBAL,    // u32 name index
    STORE_GLOBAL,   // u32 name index
    LOAD_LOCAL,     // u16 slot
    STORE_LOCAL,    // u16 slot

    ADD,
    SUB,
    MUL,
    DIV,
    MOD,
    NEG,

    BIT_AND,
    BIT_OR,
    BIT_XOR,
    BIT_NOT,
    SHL,
    SHR,

    EQ,
    NEQ,
    LT,
    LTE,
    GT,
    GTE,
    NOT,
    HAS,

    JMP,            // u32 absolute instruction byte offset
    JMP_IF_FALSE,   // u32 absolute instruction byte offset
    JMP_IF_TRUE,    // u32 absolute instruction byte offset

    MAKE_LIST,      // u32 count
    MAKE_MAP,       // u32 key-value pair count
    MAKE_BUFFER,    // creates empty mutable byte buffer (`buf = buffer`)
    INDEX_GET,      // target, index -> val
    INDEX_SET,      // target, index, val -> val
    SLICE_GET,      // target, start, end -> sliced string/list/bytes
    PROP_GET,       // target, u32 propNameIdx -> smart property
    RANGE_LIST,     // start, end -> list [start..end]
    LIST_ADD,       // list, item
    LIST_REMOVE,    // u8 mode (0=val, 1=last, 2=first)

    // Ultra-Easy Binary Buffer Packing & Patching (makes writing compilers/kernels 10x easier than Python!)
    BUF_PACK,       // u8 mode: 1=u8, 2=u16, 4=u32, 8=u64, 10=raw_str/bytes, 11=len_prefixed_str; stack: [buf, val]
    BUF_PATCH,      // u8 width (1,2,4,8); stack: [buf, offset, val]

    // Ultra-Easy Low-Level Hardware, RAM, Ports, Registers, VGA, Bootloader & 32-bit OS Kernel Ops
    RAM_READ,       // u8 width (1,2,4,8); stack: [addr] -> [int]
    RAM_WRITE,      // u8 width (1,2,4,8); stack: [addr, val] -> []
    RAM_PUT,        // stack: [addr, str_or_bytes]
    RAM_FILL,       // stack: [addr, len, byteVal]
    RAM_COPY,       // stack: [srcAddr, dstAddr, len]
    REG_GET,        // u8 regId
    REG_SET,        // u8 regId; stack: [val]
    PORT_OUT,       // u8 width (1,2,4); stack: [port, val]
    PORT_IN,        // u8 width (1,2,4); stack: [port] -> [val]
    VGA_SET,        // stack: [cellIndex, str_or_byte]
    VGA_GET,        // stack: [cellIndex]
    VGA_AT,         // stack: [col, row, str] -> writes string at (col, row) on 80x25 VGA screen!
    SERIAL_WRITE,   // stack: [str] -> writes entire string to COM1 0x3F8!
    SCREEN_CLEAR,   // u8 bgColor (0..15)
    SCREEN_COLOR,   // u8 fgColor, u8 bgColor
    WAIT_KEY,
    CPU_INT,        // u8 interrupt vector
    CPU_HALT,

    // OS Kernel Architecture Primitives (`enable a20`, `setup gdt`, `enter 32bit`, `setup pic`, `setup idt`, `enable timer`, `cli`, `sti`)
    OS_OP,          // u8 subop: 1=A20, 2=GDT, 3=PM32, 4=PIC, 5=IDT, 6=TIMER(stack hz), 7=CLI, 8=STI, 9=PAGING

    // v4.0 High-Level & Low-Level Additions
    TRY_PUSH,       // u32 catchIpOffset
    TRY_POP,        // pops active try handler
    ALLOC_RAW,      // stack: [byteCount] -> [arenaAddr]
    RDTSC,          // -> pushes 64-bit CPU cycle timestamp counter
    RAW_ASM,        // u16 byteLen + raw machine code bytes

    PRINT,          // u16 arg count
    CALL,           // u32 func name index, u16 arg count
    RET,

    DEF_FORMAT,     // u32 format descriptor index
    HALT,

    // v5.0 Security Sandbox, Immutability & OOP Method Dispatch (appended after HALT to preserve self-hosting opcode IDs!)
    CONST_LOCK,     // u32 global name index -> marks global immutable
    SANDBOX_OP,     // u8 subop: 1=on, 2=strict, 3=off, 4=limit_steps(pop), 5=limit_mem(pop), 6=lock
    CALL_METHOD,    // u32 method name index, u16 arg count (receiver is below args on stack)

    // v6.0 VM/GC Authoring & Direct Hardware Control Ops
    LIST_POP,       // stack: [list] -> [popped_last_item] (for `pop from stack`)
    HW_CTRL,        // u8 subop: 1=CPUID, 2=EFLAGS, 3=MFENCE, 4=FLUSH_TLB, 5=REBOOT, 6=CPU_PAUSE

    // v7.0 Full OS/Assembly Control Ops (Descriptor Tables, Paging, Context Switch, Atomics, MSR, Stack, Long/User/BIOS)
    HW_DESC,        // u8 sub: 1=lgdt(pop addr), 2=lidt(pop addr), 3=ltr(pop sel)
    HW_PAGE_MAP,    // u8 flags (bit0=P, bit1=RW, bit2=U); stack: [virt, phys]
    HW_CTX_SWITCH,  // stack: [from_ptr, to_ptr]
    HW_ATOMIC_ADD,  // u8 isGlobal (1: u32 nameIdx, pop delta -> old; 0: pop delta, pop addr -> old)
    HW_MUTEX_OP,    // u8 sub (1=lock, 2=unlock), u32 globalNameIdx
    HW_MSR_READ,    // stack: [msr_id] -> [val]
    HW_MSR_WRITE,   // stack: [msr_id, val]
    HW_STACK_PUSH,  // stack: [val] -> hardware stack
    HW_STACK_POP,   // -> [val] from hardware stack
    HW_OS_MODE,     // u8 sub: 1=long_mode, 2=enter_user(pop addr), 3=ret_user, 4=bios_video(pop mode), 5=bios_disk(pop addr, pop sec), 6=bios_mmap(pop addr)
    FN_ADDR,        // u32 fnNameIdx -> pushes exact native function address (for multitasking & callbacks!)

    // v8.0 World-Class Hardware Features: 128-bit SSE2 SIMD, PCI Bus Config Space, ATA PIO Disk Driver
    HW_SIMD,        // u8 sub: 1=add4i(paddd), 2=sub4i(psubd), 3=xor16b(pxor); stack: [dst, srcA, srcB]
    HW_PCI_READ,    // stack: [bus, dev, func, reg] -> [u32 config dword from 0xCF8/0xCFC]
    HW_DISK_IO,     // u8 sub: 1=read_sector(LBA28), 2=write_sector(LBA28); stack: [lba, ramAddr]

    // v9.0 Ultra-Easy Networking, Concurrency, Native File I/O, OS Graphics Framebuffer & Disk FS (all 2 bytes: op + u8 sub!)
    NET_OP,         // u8 sub: 1=route_add(path,fn), 2=serve_start(port,bg), 3=serve_stop, 4=fetch(url)->str, 5=post(url,body)->str, 6=reply(body)
    CONC_OP,        // u8 sub: 1=make_channel->id, 2=send(id,val), 3=take(id)->val, 4=spawn_fn(fnName), 5=wait_all
    FILE_IO_OP,     // u8 sub: 1=save(text,path), 2=load(path)->str
    OS_GFX_OP,      // u8 sub: 1=draw_pixel(x,y,col), 2=draw_box(x,y,w,h,col), 3=read_key->int, 4=fb_info->map
    OS_DISK_FS,     // u8 sub: 1=format, 2=save(name,text), 3=load(name)->str, 4=list->list

    // v11.0 100% Low-Level Systems Parity: Real Free-List Heap, External C DLL FFI, SMP APIC & NIC Driver
    FREE_RAW,       // 1 byte: stack [ptr] -> frees block into zero-GC free-list
    FFI_OP,         // 2 bytes: u8 sub: 1=register_extern(name, dll, sym, arity)
    HW_SMP_OP,      // 2 bytes: u8 sub: 1=cpu_cores->int, 2=core_id->int, 3=start_core(id, fnAddr)
    HW_NIC_OP,      // 2 bytes: u8 sub: 1=net_mac->str, 2=net_send(payload), 3=net_stats->map

    // v14.0 World-First High-Level & Silicon Low-Level Primitives:
    IMMUNE_OP,      // 2 bytes: u8 sub: 1=div_zero(pop val), 2=bad_index(clamp), 3=overflow(sat), 4=null_access(pop val), 5=heal_report()->list
    CAPSULE_OP,     // 2 bytes: u8 sub: 1=freeze(path,key), 2=revive(path,key)
    VAULT_OP,       // 2 bytes: u8 sub: 1=vault_enter(pop size)->base, 2=vault_shred(pop size, pop base) [REP STOSB + CLFLUSH + MFENCE]
    CYCLE_OP,       // 2 bytes: u8 sub: 1=cycle_start()->t0 [LFENCE;RDTSC], 2=cycle_end(pop t0)->elapsed [RDTSCP;LFENCE]
    MORPH_LOAD,     // 5 bytes: u32 slotKeyIdx -> live-patched mov rax, imm64 inside RWX .text!
    MORPH_PATCH     // 5 bytes: u32 slotKeyIdx -> pop val, rewrite live RWX .text imm64 + MFENCE!
};

// Hardware action record for Bare-Metal Bootloader (`boot`) & 32-bit Protected-Mode OS Kernel (`os` / `kernel`)
enum class BootActKind : uint8_t {
    CLEAR_SCREEN = 1,
    SET_COLOR,
    PRINT_LINE,
    PORT_OUT_IMM,
    VGA_PUT_CHAR,
    VGA_AT_POS,
    SERIAL_STR,
    RAM_POKE8,
    RAM_POKE16,
    RAM_POKE32,
    WAIT_KEY,
    HALT_CPU,
    // OS Kernel 32-bit actions:
    OS_ENABLE_A20,
    OS_SETUP_GDT,
    OS_ENTER_32BIT,
    OS_SETUP_PIC,
    OS_SETUP_IDT,
    OS_ENABLE_TIMER,
    OS_CLI,
    OS_STI,
    REG_SET_IMM,
    CPU_INT_IMM,
    RAW_ASM_BYTES
};

struct BootAction {
    BootActKind kind;
    uint8_t fg = 7;
    uint8_t bg = 0;
    uint32_t portOrAddr = 0;
    uint32_t value = 0;
    std::string text;
    std::vector<uint8_t> rawBytes;
};

enum class FieldKind : uint8_t {
    MAGIC = 1,
    U8,
    U16,
    U32,
    U64,
    I32,
    STR_FIXED,
    STR_Z,
    BYTES_FIXED,
    BYTES_REST
};

struct FormatField {
    FieldKind kind;
    std::string name;
    std::string magicValue;
    uint32_t length = 0;
};

struct CustomFormatDef {
    std::string name;
    std::vector<FormatField> fields;
};

struct FunctionInfo {
    std::string name;
    uint16_t arity = 0;
    uint16_t localCount = 0;
    uint32_t codeOffset = 0;
};

struct ExternFuncDef {
    std::string name;
    std::string dllName;
    std::string symbolName;
    uint16_t arity = 0;
};

struct BytecodeModule {
    bool hasVmGenerateImport = false;
    bool lowWorkNoVmNoGc = false; // `import zavn.lowworkofHW.!VM.!GC;` -> Pure Native Zero-VM Zero-GC mode!
    std::string targetFormat = "zbc";
    std::vector<std::string> stringPool;
    std::vector<FunctionInfo> functions;
    std::vector<CustomFormatDef> formats;
    std::vector<uint8_t> customHeaderPrefix;
    std::vector<BootAction> bootActions;
    std::vector<uint8_t> code;
    std::vector<std::pair<uint32_t, uint32_t>> lineTable; // {bytecodeIp, sourceLine} (optional trailing ZLIN section)
    std::vector<std::string> nakedFunctions; // In-memory naked function names for native AOT
    std::vector<ExternFuncDef> externFuncs;  // v11.0 External C ABI / DLL FFI declarations!

    uint32_t lookupLine(uint32_t ip) const {
        if (lineTable.empty()) return 0;
        size_t lo = 0, hi = lineTable.size();
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (lineTable[mid].first <= ip) lo = mid + 1;
            else hi = mid;
        }
        return (lo == 0) ? lineTable[0].second : lineTable[lo - 1].second;
    }

    uint32_t addString(const std::string& s) {
        for (size_t i = 0; i < stringPool.size(); ++i) {
            if (stringPool[i] == s) return static_cast<uint32_t>(i);
        }
        stringPool.push_back(s);
        return static_cast<uint32_t>(stringPool.size() - 1);
    }

    static void writeU8(std::vector<uint8_t>& out, uint8_t v) { out.push_back(v); }
    static void writeU16(std::vector<uint8_t>& out, uint16_t v) {
        out.push_back(v & 0xFF);
        out.push_back((v >> 8) & 0xFF);
    }
    static void writeU32(std::vector<uint8_t>& out, uint32_t v) {
        for (int i = 0; i < 4; ++i) out.push_back((v >> (i * 8)) & 0xFF);
    }
    static void writeU64(std::vector<uint8_t>& out, uint64_t v) {
        for (int i = 0; i < 8; ++i) out.push_back((v >> (i * 8)) & 0xFF);
    }
    static void writeStr(std::vector<uint8_t>& out, const std::string& s) {
        writeU32(out, static_cast<uint32_t>(s.size()));
        out.insert(out.end(), s.begin(), s.end());
    }

    static inline uint8_t readU8(const uint8_t* data, size_t size, size_t& pos) {
        if (__builtin_expect(pos >= size, 0)) throw std::runtime_error("Corrupt Zvan bytecode (u8)");
        return data[pos++];
    }
    static inline uint16_t readU16(const uint8_t* data, size_t size, size_t& pos) {
        if (__builtin_expect(size - pos < 2, 0)) throw std::runtime_error("Corrupt Zvan bytecode (u16)");
        uint16_t v = 0;
        std::memcpy(&v, data + pos, 2);
        pos += 2;
        return v;
    }
    static inline uint32_t readU32(const uint8_t* data, size_t size, size_t& pos) {
        if (__builtin_expect(size - pos < 4, 0)) throw std::runtime_error("Corrupt Zvan bytecode (u32)");
        uint32_t v = 0;
        std::memcpy(&v, data + pos, 4);
        pos += 4;
        return v;
    }
    static inline uint64_t readU64(const uint8_t* data, size_t size, size_t& pos) {
        if (__builtin_expect(size - pos < 8, 0)) throw std::runtime_error("Corrupt Zvan bytecode (u64)");
        uint64_t v = 0;
        std::memcpy(&v, data + pos, 8);
        pos += 8;
        return v;
    }
    static std::string readStr(const uint8_t* data, size_t size, size_t& pos) {
        uint32_t len = readU32(data, size, pos);
        if (pos + len > size) throw std::runtime_error("Corrupt Zvan bytecode (str)");
        std::string s(reinterpret_cast<const char*>(data + pos), len);
        pos += len;
        return s;
    }

    std::vector<uint8_t> serialize() const {
        std::vector<uint8_t> out;
        out.insert(out.end(), ZBC_MAGIC, ZBC_MAGIC + 8);
        writeU8(out, hasVmGenerateImport ? 1 : 0);
        writeStr(out, targetFormat);

        writeU32(out, static_cast<uint32_t>(stringPool.size()));
        for (const auto& s : stringPool) writeStr(out, s);

        writeU32(out, static_cast<uint32_t>(functions.size()));
        for (const auto& fn : functions) {
            writeStr(out, fn.name);
            writeU16(out, fn.arity);
            writeU16(out, fn.localCount);
            writeU32(out, fn.codeOffset);
        }

        writeU32(out, static_cast<uint32_t>(formats.size()));
        for (const auto& fmt : formats) {
            writeStr(out, fmt.name);
            writeU32(out, static_cast<uint32_t>(fmt.fields.size()));
            for (const auto& f : fmt.fields) {
                writeU8(out, static_cast<uint8_t>(f.kind));
                writeStr(out, f.name);
                writeStr(out, f.magicValue);
                writeU32(out, f.length);
            }
        }

        writeU32(out, static_cast<uint32_t>(customHeaderPrefix.size()));
        out.insert(out.end(), customHeaderPrefix.begin(), customHeaderPrefix.end());

        writeU32(out, static_cast<uint32_t>(code.size()));
        out.insert(out.end(), code.begin(), code.end());

        if (!lineTable.empty()) {
            static const uint8_t ZLIN_MAGIC[4] = {'Z', 'L', 'I', 'N'};
            out.insert(out.end(), ZLIN_MAGIC, ZLIN_MAGIC + 4);
            writeU32(out, static_cast<uint32_t>(lineTable.size()));
            for (const auto& entry : lineTable) {
                writeU32(out, entry.first);
                writeU32(out, entry.second);
            }
        }
        return out;
    }

    static bool isZbcHeader(const uint8_t* data, size_t size) {
        return size >= 8 && (std::memcmp(data, ZBC_MAGIC, 8) == 0 || std::memcmp(data, ZBC_MAGIC_V1, 8) == 0);
    }

    static BytecodeModule deserialize(const uint8_t* data, size_t size) {
        if (!isZbcHeader(data, size)) throw std::runtime_error("Invalid Zvan bytecode header");
        size_t pos = 8;
        BytecodeModule m;
        m.hasVmGenerateImport = (readU8(data, size, pos) != 0);
        m.targetFormat = readStr(data, size, pos);

        uint32_t strCount = readU32(data, size, pos);
        if (strCount > (size - pos) / 4) throw std::runtime_error("Corrupt Zvan stringPool count");
        m.stringPool.reserve(strCount);
        for (uint32_t i = 0; i < strCount; ++i) m.stringPool.push_back(readStr(data, size, pos));

        uint32_t fnCount = readU32(data, size, pos);
        if (fnCount > (size - pos) / 12) throw std::runtime_error("Corrupt Zvan function count");
        m.functions.reserve(fnCount);
        for (uint32_t i = 0; i < fnCount; ++i) {
            FunctionInfo fi;
            fi.name = readStr(data, size, pos);
            fi.arity = readU16(data, size, pos);
            fi.localCount = readU16(data, size, pos);
            fi.codeOffset = readU32(data, size, pos);
            m.functions.push_back(std::move(fi));
        }

        uint32_t fmtCount = readU32(data, size, pos);
        if (fmtCount > (size - pos) / 8) throw std::runtime_error("Corrupt Zvan format count");
        m.formats.reserve(fmtCount);
        for (uint32_t i = 0; i < fmtCount; ++i) {
            CustomFormatDef cfd;
            cfd.name = readStr(data, size, pos);
            uint32_t fldCount = readU32(data, size, pos);
            if (fldCount > (size - pos) / 13) throw std::runtime_error("Corrupt Zvan field count");
            cfd.fields.reserve(fldCount);
            for (uint32_t j = 0; j < fldCount; ++j) {
                FormatField ff;
                ff.kind = static_cast<FieldKind>(readU8(data, size, pos));
                ff.name = readStr(data, size, pos);
                ff.magicValue = readStr(data, size, pos);
                ff.length = readU32(data, size, pos);
                cfd.fields.push_back(std::move(ff));
            }
            m.formats.push_back(std::move(cfd));
        }

        uint32_t prefixLen = readU32(data, size, pos);
        if (prefixLen > size - pos) throw std::runtime_error("Corrupt Zvan prefix");
        m.customHeaderPrefix.assign(data + pos, data + pos + prefixLen);
        pos += prefixLen;

        uint32_t codeLen = readU32(data, size, pos);
        if (codeLen > size - pos) throw std::runtime_error("Corrupt Zvan code section");
        m.code.assign(data + pos, data + pos + codeLen);
        pos += codeLen;

        if (pos <= size && size - pos >= 8 && std::memcmp(data + pos, "ZLIN", 4) == 0) {
            pos += 4;
            uint32_t lineCount = readU32(data, size, pos);
            if (lineCount <= (size - pos) / 8) {
                m.lineTable.reserve(lineCount);
                for (uint32_t i = 0; i < lineCount; ++i) {
                    uint32_t ipOff = readU32(data, size, pos);
                    uint32_t srcLine = readU32(data, size, pos);
                    m.lineTable.emplace_back(ipOff, srcLine);
                }
            }
        }
        return m;
    }
};

inline void appendUniversalCapsule(std::vector<uint8_t>& fileBytes, const BytecodeModule& mod, size_t sectorAlign = 0) {
    std::vector<uint8_t> zbc = mod.serialize();
    if (sectorAlign > 0) {
        size_t totalUnpadded = fileBytes.size() + zbc.size() + 16;
        size_t rem = totalUnpadded % sectorAlign;
        if (rem != 0) fileBytes.insert(fileBytes.end(), sectorAlign - rem, 0);
    }
    uint64_t zbcSize = static_cast<uint64_t>(zbc.size());
    fileBytes.insert(fileBytes.end(), zbc.begin(), zbc.end());
    BytecodeModule::writeU64(fileBytes, zbcSize);
    fileBytes.insert(fileBytes.end(), ZVNC_MAGIC, ZVNC_MAGIC + 8);
}

inline bool extractUniversalCapsule(const std::vector<uint8_t>& fileBytes, BytecodeModule& outMod) {
    if (fileBytes.size() < 16) return false;
    size_t n = fileBytes.size();
    if (std::memcmp(fileBytes.data() + (n - 8), ZVNC_MAGIC, 8) != 0) return false;
    size_t pos = n - 16;
    uint64_t zbcSize = BytecodeModule::readU64(fileBytes.data(), n, pos);
    if (zbcSize > n - 16) return false;
    size_t start = n - 16 - static_cast<size_t>(zbcSize);
    outMod = BytecodeModule::deserialize(fileBytes.data() + start, static_cast<size_t>(zbcSize));
    return true;
}

inline std::vector<uint8_t> readAllBytes(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open file: " + path);
    f.seekg(0, std::ios::end);
    std::streamsize sz = f.tellg();
    f.seekg(0, std::ios::beg);
    if (sz < 0) sz = 0;
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (sz > 0) f.read(reinterpret_cast<char*>(buf.data()), sz);
    return buf;
}

inline void writeAllBytes(const std::string& path, const std::vector<uint8_t>& bytes) {
    std::ofstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot write file: " + path);
    if (!bytes.empty())
        f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

inline std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    return s;
}

inline int parseBiosColor(const std::string& name) {
    std::string c = toLower(name);
    if (c == "black") return 0;
    if (c == "blue") return 1;
    if (c == "green") return 2;
    if (c == "cyan" || c == "aqua") return 3;
    if (c == "red") return 4;
    if (c == "magenta" || c == "purple") return 5;
    if (c == "brown" || c == "orange") return 6;
    if (c == "silver" || c == "lightgray") return 7;
    if (c == "gray" || c == "darkgray") return 8;
    if (c == "lightblue") return 9;
    if (c == "lightgreen" || c == "lime") return 10;
    if (c == "lightcyan") return 11;
    if (c == "lightred" || c == "pink") return 12;
    if (c == "lightmagenta") return 13;
    if (c == "yellow" || c == "gold") return 14;
    if (c == "white") return 15;
    return -1;
}

inline int parseCpuRegId(const std::string& name) {
    std::string r = toLower(name);
    if (r == "ax" || r == "eax" || r == "rax") return 0;
    if (r == "bx" || r == "ebx" || r == "rbx") return 1;
    if (r == "cx" || r == "ecx" || r == "rcx") return 2;
    if (r == "dx" || r == "edx" || r == "rdx") return 3;
    if (r == "si" || r == "esi" || r == "rsi") return 4;
    if (r == "di" || r == "edi" || r == "rdi") return 5;
    if (r == "bp" || r == "ebp" || r == "rbp") return 6;
    if (r == "sp" || r == "esp" || r == "rsp") return 7;
    if (r == "cr0") return 8;
    if (r == "cr3") return 9;
    if (r == "cr2") return 10;
    if (r == "cr4") return 11;
    if (r == "eflags" || r == "rflags" || r == "flags") return 12;
    if (r == "r8")  return 13;
    if (r == "r9")  return 14;
    if (r == "r10") return 15;
    if (r == "r11") return 16;
    if (r == "r12") return 17;
    if (r == "r13") return 18;
    if (r == "r14") return 19;
    if (r == "r15") return 20;
    if (r == "cs")  return 21;
    if (r == "ds")  return 22;
    if (r == "es")  return 23;
    if (r == "fs")  return 24;
    if (r == "gs")  return 25;
    if (r == "ss")  return 26;
    return -1;
}

} // namespace zvan

#endif // ZVAN_COMMON_HPP
