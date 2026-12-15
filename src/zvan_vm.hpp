#ifndef ZVAN_VM_HPP
#define ZVAN_VM_HPP

#include "zvan_common.hpp"
#include "zvan_formats.hpp"
#include "codegen_targets.hpp"
#include "zvan_crypto.hpp"
#include <chrono>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <atomic>
#include <random>
#include <unordered_set>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <winhttp.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#endif
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#include <x86intrin.h>
#endif

namespace zvan {

struct Value;
using ListPtr = std::shared_ptr<std::vector<Value>>;
using MapPtr  = std::shared_ptr<std::map<std::string, Value>>;
using BytePtr = std::shared_ptr<std::vector<uint8_t>>;

enum class ValKind {
    V_NULL,
    V_BOOL,
    V_INT,
    V_FLOAT,
    V_STR,
    V_BYTES,
    V_LIST,
    V_MAP
};

struct Value {
    ValKind kind = ValKind::V_NULL;
    bool bVal = false;
    int64_t iVal = 0;
    double fVal = 0.0;
    std::string sVal;
    BytePtr bytesVal;
    ListPtr listVal;
    MapPtr mapVal;

    inline void clearHeap() {
        if (kind == ValKind::V_STR) sVal.clear();
        else if (kind == ValKind::V_BYTES) bytesVal.reset();
        else if (kind == ValKind::V_LIST) listVal.reset();
        else if (kind == ValKind::V_MAP) mapVal.reset();
    }

    inline void assignFast(const Value& src) {
        if (__builtin_expect(src.kind <= ValKind::V_FLOAT, 1)) {
            if (__builtin_expect(kind >= ValKind::V_STR, 0)) clearHeap();
            kind = src.kind;
            if (kind == ValKind::V_INT) iVal = src.iVal;
            else if (kind == ValKind::V_BOOL) bVal = src.bVal;
            else if (kind == ValKind::V_FLOAT) fVal = src.fVal;
        } else {
            *this = src;
        }
    }

    static Value makeNull() { return Value{}; }
    static Value makeBool(bool b) { Value v; v.kind = ValKind::V_BOOL; v.bVal = b; return v; }
    static Value makeInt(int64_t i) { Value v; v.kind = ValKind::V_INT; v.iVal = i; return v; }
    static Value makeFloat(double f) { Value v; v.kind = ValKind::V_FLOAT; v.fVal = f; return v; }
    static Value makeStr(const std::string& s) { Value v; v.kind = ValKind::V_STR; v.sVal = s; return v; }
    static Value makeBytes(const std::vector<uint8_t>& b = {}) {
        Value v; v.kind = ValKind::V_BYTES; v.bytesVal = std::make_shared<std::vector<uint8_t>>(b); return v;
    }
    static Value makeList(const std::vector<Value>& items = {}) {
        Value v; v.kind = ValKind::V_LIST; v.listVal = std::make_shared<std::vector<Value>>(items); return v;
    }
    static Value makeMap() {
        Value v; v.kind = ValKind::V_MAP; v.mapVal = std::make_shared<std::map<std::string, Value>>(); return v;
    }

    bool isTruthy() const {
        switch (kind) {
            case ValKind::V_NULL: return false;
            case ValKind::V_BOOL: return bVal;
            case ValKind::V_INT: return iVal != 0;
            case ValKind::V_FLOAT: return fVal != 0.0;
            case ValKind::V_STR: return !sVal.empty();
            case ValKind::V_BYTES: return bytesVal && !bytesVal->empty();
            case ValKind::V_LIST: return listVal && !listVal->empty();
            case ValKind::V_MAP: return mapVal && !mapVal->empty();
        }
        return false;
    }

    double asNumber() const {
        if (kind == ValKind::V_INT) return static_cast<double>(iVal);
        if (kind == ValKind::V_FLOAT) return fVal;
        if (kind == ValKind::V_BOOL) return bVal ? 1.0 : 0.0;
        throw std::runtime_error("Expected numeric value, got " + typeName());
    }

    int64_t asInt() const {
        if (kind == ValKind::V_INT) return iVal;
        if (kind == ValKind::V_FLOAT) return static_cast<int64_t>(fVal);
        if (kind == ValKind::V_BOOL) return bVal ? 1 : 0;
        if (kind == ValKind::V_STR) {
            if (!sVal.empty()) {
                try { return std::stoll(sVal, nullptr, 0); } catch (...) { return static_cast<uint8_t>(sVal[0]); }
            }
            return 0;
        }
        throw std::runtime_error("Expected integer value, got " + typeName());
    }

    std::string typeName() const {
        switch (kind) {
            case ValKind::V_NULL: return "null";
            case ValKind::V_BOOL: return "bool";
            case ValKind::V_INT: return "int";
            case ValKind::V_FLOAT: return "float";
            case ValKind::V_STR: return "string";
            case ValKind::V_BYTES: return "bytes";
            case ValKind::V_LIST: return "list";
            case ValKind::V_MAP: return "map";
        }
        return "unknown";
    }

    std::string toString() const {
        switch (kind) {
            case ValKind::V_NULL: return "null";
            case ValKind::V_BOOL: return bVal ? "true" : "false";
            case ValKind::V_INT: return std::to_string(iVal);
            case ValKind::V_FLOAT: {
                std::ostringstream oss;
                oss << fVal;
                return oss.str();
            }
            case ValKind::V_STR: return sVal;
            case ValKind::V_BYTES: {
                std::ostringstream oss;
                oss << "<bytes:" << (bytesVal ? bytesVal->size() : 0) << ">";
                return oss.str();
            }
            case ValKind::V_LIST: {
                std::ostringstream oss;
                oss << "[";
                if (listVal) {
                    for (size_t i = 0; i < listVal->size(); ++i) {
                        if (i > 0) oss << ", ";
                        if ((*listVal)[i].kind == ValKind::V_STR) oss << "\"" << (*listVal)[i].sVal << "\"";
                        else oss << (*listVal)[i].toString();
                    }
                }
                oss << "]";
                return oss.str();
            }
            case ValKind::V_MAP: {
                std::ostringstream oss;
                oss << "{";
                if (mapVal) {
                    bool first = true;
                    for (const auto& kv : *mapVal) {
                        if (!first) oss << ", ";
                        first = false;
                        oss << "\"" << kv.first << "\": ";
                        if (kv.second.kind == ValKind::V_STR) oss << "\"" << kv.second.sVal << "\"";
                        else oss << kv.second.toString();
                    }
                }
                oss << "}";
                return oss.str();
            }
        }
        return "";
    }

    bool equals(const Value& o) const {
        if ((kind == ValKind::V_INT || kind == ValKind::V_FLOAT) &&
            (o.kind == ValKind::V_INT || o.kind == ValKind::V_FLOAT)) {
            if (kind == ValKind::V_INT && o.kind == ValKind::V_INT) return iVal == o.iVal;
            return asNumber() == o.asNumber();
        }
        if (kind != o.kind) return false;
        switch (kind) {
            case ValKind::V_NULL: return true;
            case ValKind::V_BOOL: return bVal == o.bVal;
            case ValKind::V_STR: return sVal == o.sVal;
            case ValKind::V_BYTES: return *bytesVal == *o.bytesVal;
            case ValKind::V_LIST: {
                if (listVal->size() != o.listVal->size()) return false;
                for (size_t i = 0; i < listVal->size(); ++i)
                    if (!(*listVal)[i].equals((*o.listVal)[i])) return false;
                return true;
            }
            case ValKind::V_MAP: {
                if (mapVal->size() != o.mapVal->size()) return false;
                for (const auto& kv : *mapVal) {
                    auto it = o.mapVal->find(kv.first);
                    if (it == o.mapVal->end() || !kv.second.equals(it->second)) return false;
                }
                return true;
            }
            default: return false;
        }
    }
};

struct CallFrame {
    size_t returnIp = 0;
    size_t localsBase = 0;
    size_t localsCount = 0;
    const char* fnName = nullptr;
};

// v9.0 Thread-Safe Deep Clone (prevents cross-thread data races on shared ListPtr/MapPtr/BytePtr!)
inline Value deepCloneValue(const Value& v, std::unordered_set<const void*>& visiting) {
    switch (v.kind) {
        case ValKind::V_NULL:
        case ValKind::V_BOOL:
        case ValKind::V_INT:
        case ValKind::V_FLOAT:
        case ValKind::V_STR:
            return v;
        case ValKind::V_BYTES:
            return Value::makeBytes(v.bytesVal ? *v.bytesVal : std::vector<uint8_t>{});
        case ValKind::V_LIST: {
            if (!v.listVal || !visiting.insert(v.listVal.get()).second) return Value::makeList();
            Value out = Value::makeList();
            out.listVal->reserve(v.listVal->size());
            for (const auto& el : *v.listVal) out.listVal->push_back(deepCloneValue(el, visiting));
            visiting.erase(v.listVal.get());
            return out;
        }
        case ValKind::V_MAP: {
            if (!v.mapVal || !visiting.insert(v.mapVal.get()).second) return Value::makeMap();
            Value out = Value::makeMap();
            for (const auto& kv : *v.mapVal) (*out.mapVal)[kv.first] = deepCloneValue(kv.second, visiting);
            visiting.erase(v.mapVal.get());
            return out;
        }
    }
    return Value::makeNull();
}

inline Value deepCloneValue(const Value& v) {
    std::unordered_set<const void*> visiting;
    return deepCloneValue(v, visiting);
}

inline std::map<std::string, Value> deepCloneGlobals(const std::map<std::string, Value>& src) {
    std::map<std::string, Value> dst;
    for (const auto& kv : src) dst[kv.first] = deepCloneValue(kv.second);
    return dst;
}

// v9.0 Thread-Safe Concurrency Channel & Shared State
struct ZvanChannel {
    std::mutex mtx;
    std::condition_variable cv;
    std::queue<Value> q;
};

struct ZvanConcState {
    std::mutex regMtx;
    std::mutex ioMtx;
    int64_t nextChanId = 1;
    std::map<int64_t, std::shared_ptr<ZvanChannel>> channels;

    int64_t createChannel() {
        std::lock_guard<std::mutex> lk(regMtx);
        int64_t id = nextChanId++;
        channels[id] = std::make_shared<ZvanChannel>();
        return id;
    }

    void send(int64_t id, const Value& v) {
        std::shared_ptr<ZvanChannel> ch;
        {
            std::lock_guard<std::mutex> lk(regMtx);
            auto it = channels.find(id);
            if (it == channels.end()) throw std::runtime_error("Invalid channel id: " + std::to_string(id));
            ch = it->second;
        }
        Value safeCopy = deepCloneValue(v);
        {
            std::lock_guard<std::mutex> lk(ch->mtx);
            ch->q.push(std::move(safeCopy));
        }
        ch->cv.notify_one();
    }

    Value take(int64_t id) {
        std::shared_ptr<ZvanChannel> ch;
        {
            std::lock_guard<std::mutex> lk(regMtx);
            auto it = channels.find(id);
            if (it == channels.end()) throw std::runtime_error("Invalid channel id: " + std::to_string(id));
            ch = it->second;
        }
        std::unique_lock<std::mutex> lk(ch->mtx);
        ch->cv.wait(lk, [&]{ return !ch->q.empty(); });
        Value v = std::move(ch->q.front());
        ch->q.pop();
        return v;
    }
};

inline void zvanEnsureSocketsInit() {
#ifdef _WIN32
    static bool inited = false;
    static std::mutex wsaMtx;
    std::lock_guard<std::mutex> lk(wsaMtx);
    if (!inited) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        inited = true;
    }
#endif
}

#ifdef _WIN32
using ZvanSock = SOCKET;
static constexpr ZvanSock ZVAN_INVALID_SOCK = INVALID_SOCKET;
inline void zvanCloseSock(ZvanSock s) { if (s != INVALID_SOCKET) closesocket(s); }
#else
using ZvanSock = int;
static constexpr ZvanSock ZVAN_INVALID_SOCK = -1;
inline void zvanCloseSock(ZvanSock s) { if (s >= 0) { shutdown(s, SHUT_RDWR); close(s); } }
#endif

inline void zvanSetSockTimeout(ZvanSock s, int ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

inline bool zvanSendAll(ZvanSock s, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - sent, 65536));
        int n = send(s, data + sent, chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

inline std::string zvanHttpsRequest(const std::string& method, const std::string& url, const std::string& body) {
#ifdef _WIN32
    std::string rest = url.substr(8); // after "https://"
    std::string hostPort = rest;
    std::string path = "/";
    size_t slash = rest.find('/');
    if (slash != std::string::npos) {
        hostPort = rest.substr(0, slash);
        path = rest.substr(slash);
    }
    std::string host = hostPort;
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    size_t colon = hostPort.find(':');
    if (colon != std::string::npos) {
        host = hostPort.substr(0, colon);
        try {
            int p = std::stoi(hostPort.substr(colon + 1));
            if (p <= 0 || p > 65535) throw std::runtime_error("bad port");
            port = static_cast<INTERNET_PORT>(p);
        } catch (...) {
            throw std::runtime_error("Network Error: Invalid HTTPS port in URL '" + url + "'");
        }
    }
    auto toWide = [](const std::string& s) { return std::wstring(s.begin(), s.end()); };
    std::wstring wHost = toWide(host);
    std::wstring wPath = toWide(path);
    std::wstring wMeth = toWide(method);

    HINTERNET hSess = WinHttpOpen(L"Zvan/10.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) throw std::runtime_error("HTTPS Error: WinHttpOpen failed");
    WinHttpSetTimeouts(hSess, 5000, 5000, 5000, 5000);

    HINTERNET hConn = WinHttpConnect(hSess, wHost.c_str(), port, 0);
    if (!hConn) { WinHttpCloseHandle(hSess); throw std::runtime_error("HTTPS Error: Cannot connect to " + host); }

    HINTERNET hReq = WinHttpOpenRequest(hConn, wMeth.c_str(), wPath.c_str(), NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hReq) { WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess); throw std::runtime_error("HTTPS Error: WinHttpOpenRequest failed"); }

    LPCWSTR hdrs = (!body.empty() || method == "POST") ? L"Content-Type: text/plain\r\n" : WINHTTP_NO_ADDITIONAL_HEADERS;
    DWORD hdrLen = (!body.empty() || method == "POST") ? static_cast<DWORD>(-1) : 0;
    BOOL ok = WinHttpSendRequest(hReq, hdrs, hdrLen,
                                 body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
                                 static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0);
    if (ok) ok = WinHttpReceiveResponse(hReq, NULL);
    if (!ok) {
        DWORD err = GetLastError();
        WinHttpCloseHandle(hReq); WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess);
        throw std::runtime_error("HTTPS Error: TLS request failed (WinHTTP code " + std::to_string(err) + ")");
    }
    std::string resp;
    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0 && resp.size() < 4 * 1024 * 1024) {
        std::vector<char> chunk(avail);
        DWORD readN = 0;
        if (WinHttpReadData(hReq, chunk.data(), avail, &readN) && readN > 0) {
            resp.append(chunk.data(), readN);
        } else break;
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    return resp;
#else
    (void)method; (void)url; (void)body;
    throw std::runtime_error("HTTPS Error: Native TLS WinHTTP is available on Windows builds");
#endif
}

inline std::string zvanHttpRequest(const std::string& method, const std::string& url, const std::string& body) {
    if (url.size() >= 8 && toLower(url.substr(0, 8)) == "https://") {
        return zvanHttpsRequest(method, url, body);
    }
    zvanEnsureSocketsInit();
    std::string rest = url;
    if (rest.size() >= 7 && toLower(rest.substr(0, 7)) == "http://") rest = rest.substr(7);
    std::string hostPort = rest;
    std::string path = "/";
    size_t slash = rest.find('/');
    if (slash != std::string::npos) {
        hostPort = rest.substr(0, slash);
        path = rest.substr(slash);
    }
    std::string host = hostPort;
    int port = 80;
    size_t colon = hostPort.find(':');
    if (colon != std::string::npos) {
        host = hostPort.substr(0, colon);
        try { port = std::stoi(hostPort.substr(colon + 1)); }
        catch (...) { throw std::runtime_error("Network Error: Invalid port in URL '" + url + "'"); }
    }
    if (port <= 0 || port > 65535) throw std::runtime_error("Network Error: Port out of range (1..65535): " + std::to_string(port));
    if (host == "localhost") host = "127.0.0.1";

    ZvanSock s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == ZVAN_INVALID_SOCK) throw std::runtime_error("Network Error: Could not create TCP socket");
    zvanSetSockTimeout(s, 5000);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    addr.sin_addr.s_addr = inet_addr(host.c_str());
    if (addr.sin_addr.s_addr == INADDR_NONE) {
        hostent* he = gethostbyname(host.c_str());
        if (!he || !he->h_addr_list[0]) {
            zvanCloseSock(s);
            throw std::runtime_error("Network Error: Cannot resolve host '" + host + "'");
        }
        std::memcpy(&addr.sin_addr, he->h_addr_list[0], 4);
    }
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        zvanCloseSock(s);
        throw std::runtime_error("Network Error: Cannot connect to " + host + ":" + std::to_string(port));
    }

    std::ostringstream req;
    req << method << " " << path << " HTTP/1.1\r\n"
        << "Host: " << hostPort << "\r\n"
        << "Connection: close\r\n";
    if (!body.empty() || method == "POST") {
        req << "Content-Type: text/plain\r\n"
            << "Content-Length: " << body.size() << "\r\n";
    }
    req << "\r\n" << body;
    std::string reqStr = req.str();
    if (!zvanSendAll(s, reqStr.data(), reqStr.size())) {
        zvanCloseSock(s);
        throw std::runtime_error("Network Error: Failed sending HTTP request");
    }

    std::string resp;
    char buf[4096];
    while (resp.size() < 4 * 1024 * 1024) {
        int n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
    }
    zvanCloseSock(s);

    size_t hdrEnd = resp.find("\r\n\r\n");
    if (hdrEnd != std::string::npos) return resp.substr(hdrEnd + 4);
    return resp;
}

class ZvanVM {
public:
    static constexpr size_t HW_RAM_SIZE = 4 * 1024 * 1024; // 4MB Physical RAM (covers Real Mode + VGA 0xB8000 + 1MB+ Protected Mode Kernel)
    static constexpr size_t VGA_BASE    = 0xB8000;

    std::map<std::string, Value> globals;
    std::map<std::string, CustomFormatDef> registeredFormats;
    std::vector<uint8_t> hwRam;
    int64_t cpuRegs[32] = {0}; // 0..7=rax..rsp, 8=cr0, 9=cr3, 10=cr2, 11=cr4, 12=eflags, 13..20=r8..r15, 21..26=cs..ss
    std::map<uint16_t, uint32_t> ioPorts;
    std::map<uint32_t, uint64_t> cpuMsrs;
    std::map<uint64_t, uint64_t> pageTable;
    std::vector<int64_t> hwCpuStack;
    uint64_t gdtBaseAddr = 0, idtBaseAddr = 0;
    uint16_t taskRegSel = 0;
    int cpuRing = 0;         // 0 = Kernel Ring-0, 3 = User Ring-3
    bool osLongMode64 = false;
    std::map<uint32_t, std::vector<uint8_t>> virtualAtaDisk; // 512-byte sectors for ATA PIO disk simulation
    std::string serialCom1Log;
    uint8_t currentVgaAttr = 0x07;
    std::string hostExeDir = "./";
    size_t rawArenaBump = 0x200000; // Raw zero-GC arena inside hwRam (2MB..4MB)

    // Simulated x86 Protected-Mode OS Kernel Hardware Flags
    bool osA20 = false;
    bool osGdt = false;
    bool osPm32 = false;
    bool osPic = false;
    bool osIdt = false;
    bool osPaging = false;
    bool osInterrupts = true;
    int64_t osTimerHz = 0;

    // v5.0 Security Sandbox, Immutability & Resource Guards
    std::unordered_set<std::string> constGlobals;
    int sandboxLevel = 0;          // 0=normal, 1=sandbox (no disk write/traversal), 2=strict (+no read/hw poke)
    bool sandboxLocked = false;    // `sandbox lock` -> irreversible! Prevents sandbox escape!
    uint64_t vmSteps = 0;
    uint64_t maxVmSteps = 0;       // 0 = unlimited
    size_t maxCallDepth = 8192;
    size_t maxHeapObjects = 0;     // 0 = unlimited

    // v14.0 Self-Healing Immune System, Live State Capsules, Silicon Vault & Morph Slots
    bool immuneDivZero = false;
    Value immuneDivZeroVal = Value::makeInt(0);
    bool immuneClampIndex = false;
    bool immuneSaturate = false;
    bool immuneNull = false;
    Value immuneNullVal = Value::makeStr("");
    std::vector<std::string> healLog;
    std::map<std::string, int64_t> morphSlots;
    uint64_t vaultShreds = 0;

    static void serializeCapsuleVal(std::vector<uint8_t>& out, const Value& v) {
        out.push_back(static_cast<uint8_t>(v.kind));
        switch (v.kind) {
            case ValKind::V_NULL: break;
            case ValKind::V_BOOL: out.push_back(v.bVal ? 1 : 0); break;
            case ValKind::V_INT:  BytecodeModule::writeU64(out, static_cast<uint64_t>(v.iVal)); break;
            case ValKind::V_FLOAT: {
                uint64_t bits = 0; std::memcpy(&bits, &v.fVal, 8);
                BytecodeModule::writeU64(out, bits);
                break;
            }
            case ValKind::V_STR:
                BytecodeModule::writeU32(out, static_cast<uint32_t>(v.sVal.size()));
                out.insert(out.end(), v.sVal.begin(), v.sVal.end());
                break;
            case ValKind::V_BYTES: {
                size_t n = v.bytesVal ? v.bytesVal->size() : 0;
                BytecodeModule::writeU32(out, static_cast<uint32_t>(n));
                if (n) out.insert(out.end(), v.bytesVal->begin(), v.bytesVal->end());
                break;
            }
            case ValKind::V_LIST: {
                size_t n = v.listVal ? v.listVal->size() : 0;
                BytecodeModule::writeU32(out, static_cast<uint32_t>(n));
                if (v.listVal) for (const auto& el : *v.listVal) serializeCapsuleVal(out, el);
                break;
            }
            case ValKind::V_MAP: {
                size_t n = v.mapVal ? v.mapVal->size() : 0;
                BytecodeModule::writeU32(out, static_cast<uint32_t>(n));
                if (v.mapVal) {
                    for (const auto& kv : *v.mapVal) {
                        BytecodeModule::writeU32(out, static_cast<uint32_t>(kv.first.size()));
                        out.insert(out.end(), kv.first.begin(), kv.first.end());
                        serializeCapsuleVal(out, kv.second);
                    }
                }
                break;
            }
        }
    }

    Value deserializeCapsuleVal(const uint8_t* data, size_t sz, size_t& pos) {
        ValKind k = static_cast<ValKind>(BytecodeModule::readU8(data, sz, pos));
        switch (k) {
            case ValKind::V_NULL: return Value::makeNull();
            case ValKind::V_BOOL: return Value::makeBool(BytecodeModule::readU8(data, sz, pos) != 0);
            case ValKind::V_INT:  return Value::makeInt(static_cast<int64_t>(BytecodeModule::readU64(data, sz, pos)));
            case ValKind::V_FLOAT: {
                uint64_t bits = BytecodeModule::readU64(data, sz, pos);
                double d = 0.0; std::memcpy(&d, &bits, 8);
                return Value::makeFloat(d);
            }
            case ValKind::V_STR: {
                uint32_t len = BytecodeModule::readU32(data, sz, pos);
                if (pos + len > sz) throw std::runtime_error("Corrupt capsule string");
                std::string s(reinterpret_cast<const char*>(data + pos), len);
                pos += len;
                return Value::makeStr(std::move(s));
            }
            case ValKind::V_BYTES: {
                uint32_t len = BytecodeModule::readU32(data, sz, pos);
                if (pos + len > sz) throw std::runtime_error("Corrupt capsule bytes");
                std::vector<uint8_t> b(data + pos, data + pos + len);
                pos += len;
                return Value::makeBytes(std::move(b));
            }
            case ValKind::V_LIST: {
                uint32_t cnt = BytecodeModule::readU32(data, sz, pos);
                Value lst = Value::makeList();
                for (uint32_t i = 0; i < cnt; ++i) lst.listVal->push_back(deserializeCapsuleVal(data, sz, pos));
                return lst;
            }
            case ValKind::V_MAP: {
                uint32_t cnt = BytecodeModule::readU32(data, sz, pos);
                Value mp = Value::makeMap();
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint32_t klen = BytecodeModule::readU32(data, sz, pos);
                    if (klen > sz - pos) throw std::runtime_error("Corrupt capsule map key");
                    std::string key(reinterpret_cast<const char*>(data + pos), klen);
                    pos += klen;
                    (*mp.mapVal)[key] = deserializeCapsuleVal(data, sz, pos);
                }
                return mp;
            }
        }
        return Value::makeNull();
    }

    // v5.0 Real Mark-and-Sweep Cycle-Breaking Garbage Collector
    std::vector<std::weak_ptr<std::vector<Value>>> gcLists;
    std::vector<std::weak_ptr<std::map<std::string, Value>>> gcMaps;
    size_t gcThreshold = 1024;
    size_t gcCollections = 0;
    size_t gcTotalFreed = 0;
    size_t gcCyclesBroken = 0;
    const std::vector<Value>* activeStackPtr = nullptr;
    const size_t* activeStackLen = nullptr;
    const std::vector<Value>* activeLocalsPtr = nullptr;
    const size_t* activeLocalsLen = nullptr;

    void markValue(const Value& v, std::unordered_set<const void*>& marked) const {
        if (v.kind == ValKind::V_LIST && v.listVal) {
            const void* p = v.listVal.get();
            if (marked.insert(p).second) {
                for (const auto& el : *v.listVal) markValue(el, marked);
            }
        } else if (v.kind == ValKind::V_MAP && v.mapVal) {
            const void* p = v.mapVal.get();
            if (marked.insert(p).second) {
                for (const auto& kv : *v.mapVal) markValue(kv.second, marked);
            }
        }
    }

    size_t runMarkAndSweepGC() {
        gcCollections++;
        std::unordered_set<const void*> marked;
        for (const auto& kv : globals) markValue(kv.second, marked);
        if (activeStackPtr && activeStackLen) {
            size_t n = std::min(*activeStackLen, activeStackPtr->size());
            for (size_t i = 0; i < n; ++i) markValue((*activeStackPtr)[i], marked);
        }
        if (activeLocalsPtr && activeLocalsLen) {
            size_t n = std::min(*activeLocalsLen, activeLocalsPtr->size());
            for (size_t i = 0; i < n; ++i) markValue((*activeLocalsPtr)[i], marked);
        }

        size_t freedNow = 0;
        std::vector<std::weak_ptr<std::vector<Value>>> nextLists;
        nextLists.reserve(gcLists.size());
        for (auto& wp : gcLists) {
            auto sp = wp.lock();
            if (!sp) { freedNow++; continue; }
            if (marked.find(sp.get()) == marked.end()) {
                sp->clear(); // Break any reference cycle!
                gcCyclesBroken++;
                freedNow++;
                continue;
            }
            nextLists.push_back(wp);
        }
        gcLists.swap(nextLists);

        std::vector<std::weak_ptr<std::map<std::string, Value>>> nextMaps;
        nextMaps.reserve(gcMaps.size());
        for (auto& wp : gcMaps) {
            auto sp = wp.lock();
            if (!sp) { freedNow++; continue; }
            if (marked.find(sp.get()) == marked.end()) {
                sp->clear(); // Break any reference cycle!
                gcCyclesBroken++;
                freedNow++;
                continue;
            }
            nextMaps.push_back(wp);
        }
        gcMaps.swap(nextMaps);

        gcTotalFreed += freedNow;
        size_t live = gcLists.size() + gcMaps.size();
        gcThreshold = std::max<size_t>(1024, live * 2);
        return freedNow;
    }

    void trackHeapObject(const Value& v) {
        if (v.kind == ValKind::V_LIST && v.listVal) gcLists.push_back(v.listVal);
        else if (v.kind == ValKind::V_MAP && v.mapVal) gcMaps.push_back(v.mapVal);
        size_t tracked = gcLists.size() + gcMaps.size();
        if (tracked >= gcThreshold || (maxHeapObjects > 0 && tracked > maxHeapObjects)) {
            runMarkAndSweepGC();
            if (maxHeapObjects > 0 && (gcLists.size() + gcMaps.size()) > maxHeapObjects) {
                throw std::runtime_error("Security Error: Heap memory limit exceeded (" + std::to_string(maxHeapObjects) + " live objects)");
            }
        }
    }

    static std::string jsonEncodeValue(const Value& v) {
        switch (v.kind) {
            case ValKind::V_NULL:  return "null";
            case ValKind::V_BOOL:  return v.bVal ? "true" : "false";
            case ValKind::V_INT:   return std::to_string(v.iVal);
            case ValKind::V_FLOAT: return v.toString();
            case ValKind::V_STR: {
                std::string out = "\"";
                for (char c : v.sVal) {
                    if (c == '"') out += "\\\"";
                    else if (c == '\\') out += "\\\\";
                    else if (c == '\n') out += "\\n";
                    else if (c == '\t') out += "\\t";
                    else out.push_back(c);
                }
                return out + "\"";
            }
            case ValKind::V_LIST: {
                std::string out = "[";
                if (v.listVal) {
                    for (size_t i = 0; i < v.listVal->size(); ++i) {
                        if (i > 0) out += ",";
                        out += jsonEncodeValue((*v.listVal)[i]);
                    }
                }
                return out + "]";
            }
            case ValKind::V_MAP: {
                std::string out = "{";
                if (v.mapVal) {
                    bool first = true;
                    for (const auto& kv : *v.mapVal) {
                        if (!first) out += ",";
                        first = false;
                        out += jsonEncodeValue(Value::makeStr(kv.first)) + ":" + jsonEncodeValue(kv.second);
                    }
                }
                return out + "}";
            }
            default: return "\"" + v.toString() + "\"";
        }
    }

    static Value jsonDecodeStr(const std::string& s, size_t& p, int depth = 0) {
        if (depth > 128) throw std::runtime_error("Security Error: JSON nesting depth limit (128) exceeded!");
        auto skipWs = [&]() { while (p < s.size() && std::isspace(static_cast<unsigned char>(s[p]))) p++; };
        skipWs();
        if (p >= s.size()) throw std::runtime_error("Invalid JSON: unexpected end");
        char c = s[p];
        if (c == '"') {
            p++;
            std::string out;
            while (p < s.size() && s[p] != '"') {
                if (s[p] == '\\' && p + 1 < s.size()) {
                    p++;
                    char e = s[p++];
                    if (e == 'n') out.push_back('\n');
                    else if (e == 't') out.push_back('\t');
                    else out.push_back(e);
                } else out.push_back(s[p++]);
            }
            if (p < s.size()) p++;
            return Value::makeStr(out);
        }
        if (c == '[') {
            p++;
            std::vector<Value> items;
            skipWs();
            if (p < s.size() && s[p] == ']') { p++; return Value::makeList(items); }
            while (p < s.size()) {
                items.push_back(jsonDecodeStr(s, p, depth + 1));
                skipWs();
                if (p < s.size() && s[p] == ',') { p++; continue; }
                if (p < s.size() && s[p] == ']') { p++; break; }
                throw std::runtime_error("Invalid JSON array");
            }
            return Value::makeList(items);
        }
        if (c == '{') {
            p++;
            Value mp = Value::makeMap();
            skipWs();
            if (p < s.size() && s[p] == '}') { p++; return mp; }
            while (p < s.size()) {
                Value k = jsonDecodeStr(s, p, depth + 1);
                skipWs();
                if (p >= s.size() || s[p] != ':') throw std::runtime_error("Invalid JSON object: expected ':'");
                p++;
                (*mp.mapVal)[k.toString()] = jsonDecodeStr(s, p, depth + 1);
                skipWs();
                if (p < s.size() && s[p] == ',') { p++; continue; }
                if (p < s.size() && s[p] == '}') { p++; break; }
                throw std::runtime_error("Invalid JSON object");
            }
            return mp;
        }
        if (s.compare(p, 4, "true") == 0)  { p += 4; return Value::makeBool(true); }
        if (s.compare(p, 5, "false") == 0) { p += 5; return Value::makeBool(false); }
        if (s.compare(p, 4, "null") == 0)  { p += 4; return Value::makeNull(); }
        size_t start = p;
        bool isFloat = false;
        if (s[p] == '-') p++;
        while (p < s.size() && (std::isdigit(static_cast<unsigned char>(s[p])) || s[p] == '.')) {
            if (s[p] == '.') isFloat = true;
            p++;
        }
        std::string num = s.substr(start, p - start);
        if (num.empty()) throw std::runtime_error("Invalid JSON token");
        return isFloat ? Value::makeFloat(std::stod(num)) : Value::makeInt(std::stoll(num));
    }

    std::ostream& outStream;

    // v9.0 Concurrency, Real HTTP Web Server, Graphics Framebuffer & Disk FS
    std::shared_ptr<ZvanConcState> concState = std::make_shared<ZvanConcState>();
    std::vector<std::thread> bgThreads;
    std::map<std::string, std::string> webRoutes;
    std::string activeReplyBody;
    std::atomic<bool> webRunning{false};
    ZvanSock webListenSock = ZVAN_INVALID_SOCK;
    std::thread webThread;
    uint32_t fbWidth = 320, fbHeight = 200;
    std::map<uint64_t, uint32_t> fbPixels;
    size_t fbBoxesDrawn = 0;

    // v11.0 Real Free-List Allocator, Dynamic DLL FFI, SMP Multi-Core & NIC Driver State
    std::map<size_t, size_t> rawAllocSizes;
    std::vector<std::pair<size_t, size_t>> rawFreeList; // (addr, size)
    std::map<std::string, ExternFuncDef> vmExternFuncs;
    std::vector<int64_t> smpStartedCores;
    std::string nicMacAddr = "52:54:00:12:34:56";
    std::vector<std::string> nicTxPackets;

    explicit ZvanVM(std::ostream& out = std::cout, bool lightweight = false)
        : hwRam(lightweight ? 4096 : HW_RAM_SIZE, 0), outStream(out) {
        cpuRegs[7] = 0x7C00;
    }

    ~ZvanVM() {
        stopWebServer();
        waitAllThreads();
    }

    void waitAllThreads() {
        for (auto& t : bgThreads) {
            if (t.joinable()) t.join();
        }
        bgThreads.clear();
    }

    void stopWebServer() {
        webRunning.store(false);
        if (webListenSock != ZVAN_INVALID_SOCK) {
            zvanCloseSock(webListenSock);
            webListenSock = ZVAN_INVALID_SOCK;
        }
        if (webThread.joinable()) webThread.join();
    }

    static constexpr size_t MAX_HW_RAM_SIZE = 64 * 1024 * 1024; // 64 MB dynamic growth ceiling

    void checkSafePath(const std::string& p, bool isWrite) const {
        if (p.empty() || p.find('\0') != std::string::npos)
            throw std::runtime_error("Security Error: Invalid file path (empty or contains null byte)");
        if (sandboxLevel >= 1 && p.find("..") != std::string::npos)
            throw std::runtime_error("Security Error: Path traversal ('..') blocked by Zvan Sandbox!");
        if (isWrite && sandboxLevel >= 1)
            throw std::runtime_error("Security Error: File write blocked by Zvan Sandbox!");
        if (!isWrite && sandboxLevel >= 2)
            throw std::runtime_error("Security Error: File read blocked by Strict Zvan Sandbox!");
    }

    size_t checkRamAddr(int64_t addr, size_t width) {
        if (addr < 0)
            throw std::runtime_error("Security Error: Negative RAM address: " + std::to_string(addr));
        size_t uaddr = static_cast<size_t>(addr);
        if (width > MAX_HW_RAM_SIZE || uaddr > MAX_HW_RAM_SIZE - width)
            throw std::runtime_error("Security Error: RAM access exceeds 64MB safety ceiling");
        size_t needed = uaddr + width;
        if (needed > hwRam.size()) {
            size_t newSz = hwRam.size();
            while (newSz < needed) newSz = std::min(MAX_HW_RAM_SIZE, newSz * 2);
            hwRam.resize(newSz, 0); // Dynamically expand real VM RAM on demand!
        }
        return uaddr;
    }

    Value evalProperty(const Value& target, const std::string& prop) {
        if (target.kind == ValKind::V_LIST && target.listVal) {
            const auto& lst = *target.listVal;
            if (prop == "count" || prop == "size" || prop == "len") return Value::makeInt(static_cast<int64_t>(lst.size()));
            if (prop == "empty") return Value::makeBool(lst.empty());
            if (prop == "first") return lst.empty() ? Value::makeNull() : lst.front();
            if (prop == "last")  return lst.empty() ? Value::makeNull() : lst.back();
            if (prop == "sum") {
                double s = 0; bool anyFloat = false;
                for (const auto& v : lst) {
                    if (v.kind == ValKind::V_FLOAT) anyFloat = true;
                    s += v.asNumber();
                }
                return anyFloat ? Value::makeFloat(s) : Value::makeInt(static_cast<int64_t>(s));
            }
            if (prop == "avg") {
                if (lst.empty()) return Value::makeFloat(0.0);
                double s = 0;
                for (const auto& v : lst) s += v.asNumber();
                return Value::makeFloat(s / static_cast<double>(lst.size()));
            }
            if (prop == "unique") {
                std::vector<Value> u;
                for (const auto& v : lst) {
                    bool seen = false;
                    for (const auto& e : u) { if (e.equals(v)) { seen = true; break; } }
                    if (!seen) u.push_back(v);
                }
                return Value::makeList(u);
            }
            if (prop == "min" || prop == "max") {
                if (lst.empty()) return Value::makeNull();
                Value best = lst[0];
                for (size_t i = 1; i < lst.size(); ++i) {
                    bool take = (prop == "min") ? (lst[i].asNumber() < best.asNumber()) : (lst[i].asNumber() > best.asNumber());
                    if (take) best = lst[i];
                }
                return best;
            }
            if (prop == "reversed") {
                std::vector<Value> cp(lst.rbegin(), lst.rend());
                return Value::makeList(cp);
            }
            if (prop == "sorted") {
                std::vector<Value> cp = lst;
                std::sort(cp.begin(), cp.end(), [](const Value& a, const Value& b) {
                    if (a.kind == ValKind::V_STR && b.kind == ValKind::V_STR) return a.sVal < b.sVal;
                    return a.asNumber() < b.asNumber();
                });
                return Value::makeList(cp);
            }
        }
        if (target.kind == ValKind::V_STR) {
            const std::string& s = target.sVal;
            if (prop == "count" || prop == "size" || prop == "len") return Value::makeInt(static_cast<int64_t>(s.size()));
            if (prop == "empty") return Value::makeBool(s.empty());
            if (prop == "first") return s.empty() ? Value::makeStr("") : Value::makeStr(std::string(1, s.front()));
            if (prop == "last")  return s.empty() ? Value::makeStr("") : Value::makeStr(std::string(1, s.back()));
            if (prop == "code" || prop == "ascii") return Value::makeInt(s.empty() ? 0 : static_cast<uint8_t>(s[0]));
            if (prop == "alpha") {
                if (s.empty()) return Value::makeBool(false);
                unsigned char c = static_cast<unsigned char>(s[0]);
                return Value::makeBool(std::isalpha(c) || c == '_');
            }
            if (prop == "digit") {
                if (s.empty()) return Value::makeBool(false);
                return Value::makeBool(std::isdigit(static_cast<unsigned char>(s[0])) != 0);
            }
            if (prop == "alnum") {
                if (s.empty()) return Value::makeBool(false);
                unsigned char c = static_cast<unsigned char>(s[0]);
                return Value::makeBool(std::isalnum(c) || c == '_');
            }
            if (prop == "hex_digit") {
                if (s.empty()) return Value::makeBool(false);
                return Value::makeBool(std::isxdigit(static_cast<unsigned char>(s[0])) != 0);
            }
            if (prop == "space") {
                if (s.empty()) return Value::makeBool(false);
                unsigned char c = static_cast<unsigned char>(s[0]);
                return Value::makeBool(c == ' ' || c == '\t' || c == '\r' || c == '\n');
            }
            if (prop == "trim") {
                size_t a = 0, b = s.size();
                while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) a++;
                while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) b--;
                return Value::makeStr(s.substr(a, b - a));
            }
            if (prop == "lines") {
                Value lst = Value::makeList();
                std::istringstream iss(s);
                std::string ln;
                while (std::getline(iss, ln)) {
                    if (!ln.empty() && ln.back() == '\r') ln.pop_back();
                    lst.listVal->push_back(Value::makeStr(ln));
                }
                return lst;
            }
            if (prop == "words") {
                Value lst = Value::makeList();
                std::istringstream iss(s);
                std::string w;
                while (iss >> w) lst.listVal->push_back(Value::makeStr(w));
                return lst;
            }
            if (prop == "upper") {
                std::string u = s;
                std::transform(u.begin(), u.end(), u.begin(), [](unsigned char c){ return static_cast<char>(std::toupper(c)); });
                return Value::makeStr(u);
            }
            if (prop == "lower") return Value::makeStr(toLower(s));
            if (prop == "reversed") {
                std::string r(s.rbegin(), s.rend());
                return Value::makeStr(r);
            }
            if (prop == "bytes") return Value::makeBytes(std::vector<uint8_t>(s.begin(), s.end()));
        }
        if (target.kind == ValKind::V_BYTES && target.bytesVal) {
            if (prop == "count" || prop == "size" || prop == "len") return Value::makeInt(static_cast<int64_t>(target.bytesVal->size()));
            if (prop == "empty") return Value::makeBool(target.bytesVal->empty());
            if (prop == "first") return target.bytesVal->empty() ? Value::makeNull() : Value::makeInt(target.bytesVal->front());
            if (prop == "last")  return target.bytesVal->empty() ? Value::makeNull() : Value::makeInt(target.bytesVal->back());
            if (prop == "hex") {
                std::ostringstream oss;
                oss << std::hex << std::uppercase << std::setfill('0');
                for (size_t i = 0; i < target.bytesVal->size(); ++i) {
                    if (i > 0) oss << " ";
                    oss << std::setw(2) << static_cast<int>((*target.bytesVal)[i]);
                }
                return Value::makeStr(oss.str());
            }
        }
        if (target.kind == ValKind::V_INT) {
            if (prop == "hex") {
                std::ostringstream oss;
                oss << "0x" << std::hex << std::uppercase << target.iVal;
                return Value::makeStr(oss.str());
            }
            if (prop == "bin") {
                if (target.iVal == 0) return Value::makeStr("0b0");
                uint64_t u = static_cast<uint64_t>(target.iVal);
                std::string bits;
                while (u > 0) { bits.push_back((u & 1) ? '1' : '0'); u >>= 1; }
                std::reverse(bits.begin(), bits.end());
                return Value::makeStr("0b" + bits);
            }
            if (prop == "even") return Value::makeBool((target.iVal % 2) == 0);
            if (prop == "odd")  return Value::makeBool((target.iVal % 2) != 0);
            if (prop == "abs")  return Value::makeInt(std::abs(target.iVal));
            if (prop == "char") return Value::makeStr(std::string(1, static_cast<char>(target.iVal & 0xFF)));
        }
        if (target.kind == ValKind::V_MAP && target.mapVal) {
            auto it = target.mapVal->find(prop);
            if (it != target.mapVal->end()) return it->second;
            if (prop == "count" || prop == "size" || prop == "len") return Value::makeInt(static_cast<int64_t>(target.mapVal->size()));
            if (prop == "keys") {
                Value k = Value::makeList();
                for (const auto& kv : *target.mapVal) k.listVal->push_back(Value::makeStr(kv.first));
                return k;
            }
            return Value::makeNull();
        }
        throw std::runtime_error("Unknown property '." + prop + "' on " + target.typeName());
    }

    std::vector<uint8_t> packCustomFormat(const CustomFormatDef& fmt, const Value& mapVal) {
        if (mapVal.kind != ValKind::V_MAP || !mapVal.mapVal)
            throw std::runtime_error("pack_format expects a map of field values");
        const auto& mp = *mapVal.mapVal;
        std::vector<uint8_t> buf;

        for (const auto& f : fmt.fields) {
            if (f.kind == FieldKind::MAGIC) {
                buf.insert(buf.end(), f.magicValue.begin(), f.magicValue.end());
                continue;
            }
            auto it = mp.find(f.name);
            Value v = (it != mp.end()) ? it->second : Value::makeInt(0);

            switch (f.kind) {
                case FieldKind::U8:  BytecodeModule::writeU8(buf, static_cast<uint8_t>(v.asInt() & 0xFF)); break;
                case FieldKind::U16: BytecodeModule::writeU16(buf, static_cast<uint16_t>(v.asInt() & 0xFFFF)); break;
                case FieldKind::U32:
                case FieldKind::I32: BytecodeModule::writeU32(buf, static_cast<uint32_t>(v.asInt() & 0xFFFFFFFFULL)); break;
                case FieldKind::U64: BytecodeModule::writeU64(buf, static_cast<uint64_t>(v.asInt())); break;
                case FieldKind::STR_FIXED: {
                    std::string s = (it != mp.end()) ? v.toString() : "";
                    for (uint32_t i = 0; i < f.length; ++i)
                        buf.push_back(i < s.size() ? static_cast<uint8_t>(s[i]) : 0);
                    break;
                }
                case FieldKind::STR_Z: {
                    std::string s = (it != mp.end()) ? v.toString() : "";
                    buf.insert(buf.end(), s.begin(), s.end());
                    buf.push_back(0);
                    break;
                }
                case FieldKind::BYTES_FIXED: {
                    std::vector<uint8_t> raw;
                    if (v.kind == ValKind::V_BYTES && v.bytesVal) raw = *v.bytesVal;
                    else if (v.kind == ValKind::V_STR) raw.assign(v.sVal.begin(), v.sVal.end());
                    for (uint32_t i = 0; i < f.length; ++i)
                        buf.push_back(i < raw.size() ? raw[i] : 0);
                    break;
                }
                case FieldKind::BYTES_REST: {
                    if (v.kind == ValKind::V_BYTES && v.bytesVal)
                        buf.insert(buf.end(), v.bytesVal->begin(), v.bytesVal->end());
                    else if (v.kind == ValKind::V_STR)
                        buf.insert(buf.end(), v.sVal.begin(), v.sVal.end());
                    break;
                }
                default: break;
            }
        }
        return buf;
    }

    bool tryUnpackCustomFormat(const CustomFormatDef& fmt, const std::vector<uint8_t>& bytes, Value& outMap) {
        size_t pos = 0;
        size_t limit = bytes.size();
        if (limit >= 16 && std::memcmp(bytes.data() + limit - 8, ZVNC_MAGIC, 8) == 0) {
            size_t p = limit - 16;
            uint64_t zsz = BytecodeModule::readU64(bytes.data(), limit, p);
            if (zsz <= limit - 16) limit -= (static_cast<size_t>(zsz) + 16);
        }

        Value mp = Value::makeMap();
        for (const auto& f : fmt.fields) {
            switch (f.kind) {
                case FieldKind::MAGIC: {
                    if (pos + f.magicValue.size() > limit) return false;
                    if (std::memcmp(bytes.data() + pos, f.magicValue.data(), f.magicValue.size()) != 0) return false;
                    (*mp.mapVal)["magic"] = Value::makeStr(f.magicValue);
                    pos += f.magicValue.size();
                    break;
                }
                case FieldKind::U8:
                    if (pos + 1 > limit) return false;
                    (*mp.mapVal)[f.name] = Value::makeInt(bytes[pos++]);
                    break;
                case FieldKind::U16:
                    if (pos + 2 > limit) return false;
                    (*mp.mapVal)[f.name] = Value::makeInt(rd16(bytes, pos));
                    pos += 2;
                    break;
                case FieldKind::U32:
                    if (pos + 4 > limit) return false;
                    (*mp.mapVal)[f.name] = Value::makeInt(rd32(bytes, pos));
                    pos += 4;
                    break;
                case FieldKind::I32:
                    if (pos + 4 > limit) return false;
                    (*mp.mapVal)[f.name] = Value::makeInt(static_cast<int32_t>(rd32(bytes, pos)));
                    pos += 4;
                    break;
                case FieldKind::U64:
                    if (pos + 8 > limit) return false;
                    (*mp.mapVal)[f.name] = Value::makeInt(static_cast<int64_t>(rd64(bytes, pos)));
                    pos += 8;
                    break;
                case FieldKind::STR_FIXED: {
                    if (pos + f.length > limit) return false;
                    std::string s;
                    for (uint32_t i = 0; i < f.length; ++i) {
                        char c = static_cast<char>(bytes[pos + i]);
                        if (c == '\0') break;
                        s.push_back(c);
                    }
                    (*mp.mapVal)[f.name] = Value::makeStr(s);
                    pos += f.length;
                    break;
                }
                case FieldKind::STR_Z: {
                    std::string s;
                    while (pos < limit && bytes[pos] != 0) s.push_back(static_cast<char>(bytes[pos++]));
                    if (pos < limit && bytes[pos] == 0) pos++;
                    (*mp.mapVal)[f.name] = Value::makeStr(s);
                    break;
                }
                case FieldKind::BYTES_FIXED: {
                    if (pos + f.length > limit) return false;
                    (*mp.mapVal)[f.name] = Value::makeBytes(std::vector<uint8_t>(bytes.begin() + pos, bytes.begin() + pos + f.length));
                    pos += f.length;
                    break;
                }
                case FieldKind::BYTES_REST: {
                    (*mp.mapVal)[f.name] = Value::makeBytes(std::vector<uint8_t>(bytes.begin() + pos, bytes.begin() + limit));
                    pos = limit;
                    break;
                }
            }
        }
        outMap = mp;
        return true;
    }

    void requireVmImport(const BytecodeModule& mod, const std::string& feature) {
        if (!mod.hasVmGenerateImport) {
            throw std::runtime_error(
                "VM multi-format feature '" + feature +
                "' requires 'import zvan.generate <type> .VM;' as the first statement! Without it, Zvan VM only runs standard bytecode."
            );
        }
    }

    Value inspectFileToValue(const std::string& path) {
        auto bytes = readAllBytes(path);
        auto info = inspectBinaryBytes(bytes);

        Value res = Value::makeMap();
        auto& m = *res.mapVal;

        for (const auto& kv : registeredFormats) {
            bool hasMagic = false;
            for (const auto& fld : kv.second.fields) {
                if (fld.kind == FieldKind::MAGIC) { hasMagic = true; break; }
            }
            if (hasMagic) {
                Value parsedFields;
                if (tryUnpackCustomFormat(kv.second, bytes, parsedFields)) {
                    info.format = kv.first;
                    info.arch = "custom-format";
                    m["fields"] = parsedFields;
                    break;
                }
            }
        }

        m["format"] = Value::makeStr(info.format);
        m["arch"] = Value::makeStr(info.arch);
        m["entry_point"] = Value::makeInt(static_cast<int64_t>(info.entryPoint));
        m["size"] = Value::makeInt(static_cast<int64_t>(info.fileSize));
        m["valid"] = Value::makeBool(info.valid);
        m["has_zvan_vm"] = Value::makeBool(info.hasZvanPayload);

        Value secs = Value::makeList();
        for (const auto& s : info.sections) secs.listVal->push_back(Value::makeStr(s));
        m["sections"] = secs;

        Value meta = Value::makeMap();
        for (const auto& kv : info.metadata) (*meta.mapVal)[kv.first] = Value::makeStr(kv.second);
        m["meta"] = meta;

        return res;
    }

    Value executeAnyFile(const std::string& path) {
        checkSafePath(path, false);
        auto bytes = readAllBytes(path);
        auto info = inspectBinaryBytes(bytes);

        if (info.hasZvanPayload) {
            if (info.format != "ZBC" && !info.embeddedModule.hasVmGenerateImport) {
                throw std::runtime_error("Non-bytecode container lacks 'import zvan.generate <type> .VM;' authorization");
            }
            ZvanVM childVm(outStream);
            childVm.registeredFormats = registeredFormats;
            childVm.hostExeDir = hostExeDir;
            childVm.sandboxLevel = sandboxLevel;
            childVm.sandboxLocked = sandboxLocked;
            childVm.maxVmSteps = maxVmSteps;
            childVm.maxHeapObjects = maxHeapObjects;
            return childVm.run(info.embeddedModule);
        }

        if (!info.machineCode.empty() && (info.format == "BIN" || info.format == "ELF" || info.format == "EXE")) {
            uint64_t startOff = 0;
            if (info.format == "ELF" && info.entryPoint >= info.codeBaseVAddr)
                startOff = info.entryPoint - info.codeBaseVAddr;
            auto cpuRes = runMiniX64(info.machineCode, startOff, info.codeBaseVAddr);
            if (!cpuRes.stdoutText.empty()) outStream << cpuRes.stdoutText;
            return Value::makeInt(cpuRes.rax);
        }

        throw std::runtime_error("VM could not find executable bytecode or supported machine code in: " + path);
    }

    bool invokeBuiltin(const BytecodeModule& mod, const std::string& name, const std::vector<Value>& args, Value& outVal) {
        if (name == "len") {
            if (args.size() != 1) throw std::runtime_error("len(x) takes 1 argument");
            outVal = evalProperty(args[0], "count");
            return true;
        }
        if (name == "type") {
            if (args.size() != 1) throw std::runtime_error("type(x) takes 1 argument");
            outVal = Value::makeStr(args[0].typeName());
            return true;
        }
        if (name == "str") {
            if (args.size() != 1) throw std::runtime_error("str(x) takes 1 argument");
            outVal = Value::makeStr(args[0].toString());
            return true;
        }
        if (name == "int") {
            if (args.size() < 1 || args.size() > 2) throw std::runtime_error("int(x, [base]) takes 1 or 2 arguments");
            if (args.size() == 2 && args[0].kind == ValKind::V_STR) {
                outVal = Value::makeInt(static_cast<int64_t>(std::stoull(args[0].sVal, nullptr, static_cast<int>(args[1].asInt()))));
            } else {
                outVal = Value::makeInt(args[0].asInt());
            }
            return true;
        }
        if (name == "float") {
            if (args.size() != 1) throw std::runtime_error("float(x) takes 1 argument");
            if (args[0].kind == ValKind::V_STR) outVal = Value::makeFloat(std::stod(args[0].sVal));
            else outVal = Value::makeFloat(args[0].asNumber());
            return true;
        }
        if (name == "float_bits") {
            if (args.size() != 1) throw std::runtime_error("float_bits(f) takes 1 argument");
            double d = args[0].asNumber();
            uint64_t bits = 0;
            std::memcpy(&bits, &d, sizeof(double));
            outVal = Value::makeInt(static_cast<int64_t>(bits));
            return true;
        }
        if (name == "input" || name == "ask") {
            if (!args.empty()) outStream << args[0].toString();
            std::string line;
            std::getline(std::cin, line);
            outVal = Value::makeStr(line);
            return true;
        }
        if (name == "push") {
            if (args.size() != 2 || args[0].kind != ValKind::V_LIST)
                throw std::runtime_error("push(list, item) expects list and value");
            args[0].listVal->push_back(args[1]);
            outVal = args[0];
            return true;
        }
        if (name == "pop") {
            if (args.size() != 1 || args[0].kind != ValKind::V_LIST || args[0].listVal->empty())
                throw std::runtime_error("pop(list) expects non-empty list");
            outVal = args[0].listVal->back();
            args[0].listVal->pop_back();
            return true;
        }
        if (name == "keys") {
            if (args.size() != 1 || args[0].kind != ValKind::V_MAP)
                throw std::runtime_error("keys(map) expects a map");
            outVal = evalProperty(args[0], "keys");
            return true;
        }
        if (name == "has_key") {
            if (args.size() != 2 || args[0].kind != ValKind::V_MAP)
                throw std::runtime_error("has_key(map, key) expects map and key");
            outVal = Value::makeBool(args[0].mapVal->find(args[1].toString()) != args[0].mapVal->end());
            return true;
        }
        if (name == "abs") {
            if (args.size() != 1) throw std::runtime_error("abs(x) takes 1 argument");
            if (args[0].kind == ValKind::V_INT) outVal = Value::makeInt(std::abs(args[0].iVal));
            else outVal = Value::makeFloat(std::fabs(args[0].asNumber()));
            return true;
        }
        if (name == "bit") {
            if (args.size() != 2) throw std::runtime_error("bit(val, index) takes 2 arguments");
            outVal = Value::makeInt((args[0].asInt() >> args[1].asInt()) & 1);
            return true;
        }
        if (name == "heal_report") {
            Value lst = Value::makeList();
            for (const auto& entry : healLog) lst.listVal->push_back(Value::makeStr(entry));
            trackHeapObject(lst);
            outVal = lst;
            return true;
        }
        if (name == "rdtsc") {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
            outVal = Value::makeInt(static_cast<int64_t>(__rdtsc()));
#else
            auto now = std::chrono::high_resolution_clock::now().time_since_epoch();
            outVal = Value::makeInt(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
#endif
            return true;
        }
        if (name == "time_ms") {
            auto now = std::chrono::steady_clock::now().time_since_epoch();
            outVal = Value::makeInt(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
            return true;
        }
        if (name == "sleep") {
            if (args.size() != 1) throw std::runtime_error("sleep(ms) takes 1 argument");
            std::this_thread::sleep_for(std::chrono::milliseconds(std::max<int64_t>(0, args[0].asInt())));
            outVal = Value::makeNull();
            return true;
        }
        if (name == "random") {
            static std::mt19937_64 rng(static_cast<uint64_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count()));
            int64_t lo = (args.size() >= 1) ? args[0].asInt() : 0;
            int64_t hi = (args.size() >= 2) ? args[1].asInt() : 100;
            if (lo > hi) std::swap(lo, hi);
            std::uniform_int_distribution<int64_t> dist(lo, hi);
            outVal = Value::makeInt(dist(rng));
            return true;
        }
        if (name == "clamp") {
            if (args.size() != 3) throw std::runtime_error("clamp(val, lo, hi) takes 3 arguments");
            double v = args[0].asNumber(), lo = args[1].asNumber(), hi = args[2].asNumber();
            double c = std::max(lo, std::min(hi, v));
            if (args[0].kind == ValKind::V_INT && args[1].kind == ValKind::V_INT && args[2].kind == ValKind::V_INT)
                outVal = Value::makeInt(static_cast<int64_t>(c));
            else outVal = Value::makeFloat(c);
            return true;
        }
        // String & Slicing Helpers for Self-Hosting
        if (name == "slice" || name == "substr") {
            if (args.size() != 3) throw std::runtime_error("slice(target, start, end) takes 3 arguments");
            int64_t a = std::max<int64_t>(0, args[1].asInt());
            int64_t b = args[2].asInt();
            if (args[0].kind == ValKind::V_STR) {
                int64_t n = static_cast<int64_t>(args[0].sVal.size());
                a = std::min<int64_t>(n, a);
                if (b < 0) b += n;
                b = std::min<int64_t>(n, std::max<int64_t>(a, b));
                outVal = Value::makeStr(args[0].sVal.substr(static_cast<size_t>(a), static_cast<size_t>(b - a)));
            } else if (args[0].kind == ValKind::V_LIST && args[0].listVal) {
                int64_t n = static_cast<int64_t>(args[0].listVal->size());
                a = std::min<int64_t>(n, a);
                if (b < 0) b += n;
                b = std::min<int64_t>(n, std::max<int64_t>(a, b));
                outVal = Value::makeList(std::vector<Value>(args[0].listVal->begin() + a, args[0].listVal->begin() + b));
            } else if (args[0].kind == ValKind::V_BYTES && args[0].bytesVal) {
                int64_t n = static_cast<int64_t>(args[0].bytesVal->size());
                a = std::min<int64_t>(n, a);
                if (b < 0) b += n;
                b = std::min<int64_t>(n, std::max<int64_t>(a, b));
                outVal = Value::makeBytes(std::vector<uint8_t>(args[0].bytesVal->begin() + a, args[0].bytesVal->begin() + b));
            } else throw std::runtime_error("slice() expects string, list, or bytes");
            return true;
        }
        if (name == "find") {
            if (args.size() < 2) throw std::runtime_error("find(str, sub, [start]) takes 2 or 3 arguments");
            size_t start = (args.size() >= 3) ? static_cast<size_t>(std::max<int64_t>(0, args[2].asInt())) : 0;
            size_t p = args[0].toString().find(args[1].toString(), start);
            outVal = Value::makeInt(p == std::string::npos ? -1 : static_cast<int64_t>(p));
            return true;
        }
        if (name == "rfind") {
            if (args.size() < 2) throw std::runtime_error("rfind(str, sub) takes 2 arguments");
            size_t p = args[0].toString().rfind(args[1].toString());
            outVal = Value::makeInt(p == std::string::npos ? -1 : static_cast<int64_t>(p));
            return true;
        }
        if (name == "starts_with") {
            if (args.size() < 2) throw std::runtime_error("starts_with(str, prefix, [offset])");
            std::string s = args[0].toString(), pre = args[1].toString();
            size_t off = (args.size() >= 3) ? static_cast<size_t>(std::max<int64_t>(0, args[2].asInt())) : 0;
            bool ok = (off + pre.size() <= s.size()) && (s.compare(off, pre.size(), pre) == 0);
            outVal = Value::makeBool(ok);
            return true;
        }
        if (name == "ends_with") {
            if (args.size() != 2) throw std::runtime_error("ends_with(str, suffix)");
            std::string s = args[0].toString(), suf = args[1].toString();
            bool ok = (suf.size() <= s.size()) && (s.compare(s.size() - suf.size(), suf.size(), suf) == 0);
            outVal = Value::makeBool(ok);
            return true;
        }
        if (name == "replace") {
            if (args.size() != 3) throw std::runtime_error("replace(str, old, new)");
            std::string s = args[0].toString(), oldS = args[1].toString(), newS = args[2].toString();
            if (!oldS.empty()) {
                size_t p = 0;
                while ((p = s.find(oldS, p)) != std::string::npos) {
                    s.replace(p, oldS.size(), newS);
                    p += newS.size();
                }
            }
            outVal = Value::makeStr(s);
            return true;
        }
        if (name == "crc32") {
            if (args.size() != 1 || args[0].kind != ValKind::V_BYTES) throw std::runtime_error("crc32(bytes)");
            outVal = Value::makeInt(static_cast<int64_t>(crc32Compute(args[0].bytesVal->data(), args[0].bytesVal->size())));
            return true;
        }
        if (name == "adler32") {
            if (args.size() != 1 || args[0].kind != ValKind::V_BYTES) throw std::runtime_error("adler32(bytes)");
            outVal = Value::makeInt(static_cast<int64_t>(adler32Compute(args[0].bytesVal->data(), args[0].bytesVal->size())));
            return true;
        }
        if (name == "exe_dir") {
            outVal = Value::makeStr(hostExeDir);
            return true;
        }
        if (name == "file_exists") {
            if (args.size() != 1) throw std::runtime_error("file_exists(path)");
            std::string p = args[0].toString();
            checkSafePath(p, false);
            std::ifstream f(p, std::ios::binary);
            outVal = Value::makeBool(static_cast<bool>(f));
            return true;
        }
        if (name == "error" || name == "panic") {
            std::string msg = args.empty() ? "Runtime panic" : args[0].toString();
            throw std::runtime_error(msg);
        }
        if (name == "os_status") {
            Value mp = Value::makeMap();
            (*mp.mapVal)["a20"] = Value::makeBool(osA20);
            (*mp.mapVal)["gdt"] = Value::makeBool(osGdt);
            (*mp.mapVal)["protected_mode_32bit"] = Value::makeBool(osPm32);
            (*mp.mapVal)["pic_remapped"] = Value::makeBool(osPic);
            (*mp.mapVal)["idt"] = Value::makeBool(osIdt);
            (*mp.mapVal)["timer_hz"] = Value::makeInt(osTimerHz);
            (*mp.mapVal)["interrupts"] = Value::makeBool(osInterrupts);
            (*mp.mapVal)["cr0"] = Value::makeInt(cpuRegs[8]);
            outVal = mp;
            return true;
        }
        if (name == "ram_str") {
            if (args.empty()) throw std::runtime_error("ram_str(addr, [max_len]) expects address");
            size_t addr = checkRamAddr(args[0].asInt(), 1);
            size_t maxLen = (args.size() >= 2) ? static_cast<size_t>(args[1].asInt()) : 256;
            std::string s;
            for (size_t i = 0; i < maxLen && (addr + i) < hwRam.size(); ++i) {
                if (hwRam[addr + i] == 0) break;
                s.push_back(static_cast<char>(hwRam[addr + i]));
            }
            outVal = Value::makeStr(s);
            return true;
        }
        if (name == "serial_log") {
            outVal = Value::makeStr(serialCom1Log);
            return true;
        }
        if (name == "bytes") {
            if (args.empty()) { outVal = Value::makeBytes(); return true; }
            std::vector<uint8_t> raw;
            if (args[0].kind == ValKind::V_STR) raw.assign(args[0].sVal.begin(), args[0].sVal.end());
            else if (args[0].kind == ValKind::V_LIST) {
                for (const auto& item : *args[0].listVal) raw.push_back(static_cast<uint8_t>(item.asInt() & 0xFF));
            } else if (args[0].kind == ValKind::V_BYTES) raw = *args[0].bytesVal;
            else throw std::runtime_error("bytes() expects string or list of byte ints");
            outVal = Value::makeBytes(raw);
            return true;
        }
        if (name == "hex") {
            if (args.size() != 1) throw std::runtime_error("hex(x) takes 1 argument");
            outVal = evalProperty(args[0], "hex");
            return true;
        }
        if (name == "from_hex") {
            if (args.size() != 1 || args[0].kind != ValKind::V_STR)
                throw std::runtime_error("from_hex(hex_str) expects hex string");
            std::vector<uint8_t> raw;
            std::string clean;
            for (char c : args[0].sVal)
                if (std::isxdigit(static_cast<unsigned char>(c))) clean.push_back(c);
            for (size_t i = 0; i + 1 < clean.size(); i += 2)
                raw.push_back(static_cast<uint8_t>(std::stoul(clean.substr(i, 2), nullptr, 16)));
            outVal = Value::makeBytes(raw);
            return true;
        }
        if (name == "write_text") {
            if (args.size() != 2) throw std::runtime_error("write_text(path, content) takes 2 arguments");
            std::string p = args[0].toString();
            checkSafePath(p, true);
            std::string s = args[1].toString();
            writeAllBytes(p, std::vector<uint8_t>(s.begin(), s.end()));
            outVal = Value::makeBool(true);
            return true;
        }
        // --- v5.0 Security, Crypto, GC, JSON & High-Level Power Builtins ---
        if (name == "sha256") {
            if (args.size() != 1) throw std::runtime_error("sha256(text) takes 1 argument");
            outVal = Value::makeStr(crypto::sha256Hex(args[0].toString()));
            return true;
        }
        if (name == "hmac_sha256") {
            if (args.size() != 2) throw std::runtime_error("hmac_sha256(key, msg) takes 2 arguments");
            outVal = Value::makeStr(crypto::hmacSha256Hex(args[0].toString(), args[1].toString()));
            return true;
        }
        if (name == "encrypt") {
            if (args.size() != 2) throw std::runtime_error("encrypt(plaintext, key) takes 2 arguments");
            outVal = Value::makeStr(crypto::encryptAuthHex(args[0].toString(), args[1].toString()));
            return true;
        }
        if (name == "decrypt") {
            if (args.size() != 2) throw std::runtime_error("decrypt(cipherHex, key) takes 2 arguments");
            outVal = Value::makeStr(crypto::decryptAuthHex(args[0].toString(), args[1].toString()));
            return true;
        }
        if (name == "base64_encode") {
            if (args.size() != 1) throw std::runtime_error("base64_encode(text) takes 1 argument");
            outVal = Value::makeStr(crypto::base64Encode(args[0].toString()));
            return true;
        }
        if (name == "base64_decode") {
            if (args.size() != 1) throw std::runtime_error("base64_decode(b64) takes 1 argument");
            outVal = Value::makeStr(crypto::base64Decode(args[0].toString()));
            return true;
        }
        if (name == "random_token") {
            size_t n = args.empty() ? 16 : static_cast<size_t>(std::max<int64_t>(1, args[0].asInt()));
            outVal = Value::makeStr(crypto::randomTokenHex(n));
            return true;
        }
        if (name == "sanitize") {
            if (args.size() != 1) throw std::runtime_error("sanitize(text) takes 1 argument");
            outVal = Value::makeStr(crypto::sanitizeHtml(args[0].toString()));
            return true;
        }
        if (name == "gc_collect") {
            outVal = Value::makeInt(static_cast<int64_t>(runMarkAndSweepGC()));
            return true;
        }
        if (name == "gc_stats") {
            size_t arrBytes = 0;
            for (const auto& wp : gcLists) if (auto sp = wp.lock()) arrBytes += sp->capacity() * sizeof(Value);
            Value mp = Value::makeMap();
            (*mp.mapVal)["live"] = Value::makeInt(static_cast<int64_t>(gcLists.size() + gcMaps.size()));
            (*mp.mapVal)["freed"] = Value::makeInt(static_cast<int64_t>(gcTotalFreed));
            (*mp.mapVal)["collections"] = Value::makeInt(static_cast<int64_t>(gcCollections));
            (*mp.mapVal)["cycles_broken"] = Value::makeInt(static_cast<int64_t>(gcCyclesBroken));
            (*mp.mapVal)["threshold"] = Value::makeInt(static_cast<int64_t>(gcThreshold));
            (*mp.mapVal)["ram_bytes"] = Value::makeInt(static_cast<int64_t>(hwRam.size() + arrBytes));
            outVal = mp;
            return true;
        }
        if (name == "ram_stats") {
            size_t arrBytes = 0, liveArrs = 0;
            for (const auto& wp : gcLists) if (auto sp = wp.lock()) { liveArrs++; arrBytes += sp->capacity() * sizeof(Value); }
            Value mp = Value::makeMap();
            (*mp.mapVal)["vm_ram_bytes"] = Value::makeInt(static_cast<int64_t>(hwRam.size()));
            (*mp.mapVal)["arena_used"] = Value::makeInt(static_cast<int64_t>(rawArenaBump - 0x200000));
            (*mp.mapVal)["live_arrays"] = Value::makeInt(static_cast<int64_t>(liveArrs));
            (*mp.mapVal)["array_ram_bytes"] = Value::makeInt(static_cast<int64_t>(arrBytes));
            outVal = mp;
            return true;
        }
        if (name == "vm_stats" || name == "security_status") {
            Value mp = Value::makeMap();
            (*mp.mapVal)["steps"] = Value::makeInt(static_cast<int64_t>(vmSteps));
            (*mp.mapVal)["max_steps"] = Value::makeInt(static_cast<int64_t>(maxVmSteps));
            (*mp.mapVal)["sandbox_level"] = Value::makeInt(sandboxLevel);
            (*mp.mapVal)["consts_locked"] = Value::makeInt(static_cast<int64_t>(constGlobals.size()));
            (*mp.mapVal)["gc_live"] = Value::makeInt(static_cast<int64_t>(gcLists.size() + gcMaps.size()));
            (*mp.mapVal)["gc_collections"] = Value::makeInt(static_cast<int64_t>(gcCollections));
            outVal = mp;
            return true;
        }
        if (name == "json_encode") {
            if (args.size() != 1) throw std::runtime_error("json_encode(val) takes 1 argument");
            outVal = Value::makeStr(jsonEncodeValue(args[0]));
            return true;
        }
        if (name == "json_decode") {
            if (args.size() != 1) throw std::runtime_error("json_decode(jsonStr) takes 1 argument");
            size_t p = 0;
            outVal = jsonDecodeStr(args[0].toString(), p, 0);
            return true;
        }
        if (name == "split") {
            if (args.size() < 1) throw std::runtime_error("split(str, [sep])");
            std::string s = args[0].toString();
            std::string sep = (args.size() >= 2) ? args[1].toString() : " ";
            std::vector<Value> parts;
            if (sep.empty()) {
                for (char c : s) parts.push_back(Value::makeStr(std::string(1, c)));
            } else {
                size_t start = 0, pos = 0;
                while ((pos = s.find(sep, start)) != std::string::npos) {
                    parts.push_back(Value::makeStr(s.substr(start, pos - start)));
                    start = pos + sep.size();
                }
                parts.push_back(Value::makeStr(s.substr(start)));
            }
            outVal = Value::makeList(parts);
            return true;
        }
        if (name == "join") {
            if (args.size() < 1 || args[0].kind != ValKind::V_LIST) throw std::runtime_error("join(list, [sep])");
            std::string sep = (args.size() >= 2) ? args[1].toString() : "";
            std::string out;
            for (size_t i = 0; i < args[0].listVal->size(); ++i) {
                if (i > 0) out += sep;
                out += (*args[0].listVal)[i].toString();
            }
            outVal = Value::makeStr(out);
            return true;
        }
        if (name == "trim") {
            if (args.size() != 1) throw std::runtime_error("trim(str)");
            std::string s = args[0].toString();
            size_t a = 0, b = s.size();
            while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) a++;
            while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) b--;
            outVal = Value::makeStr(s.substr(a, b - a));
            return true;
        }
        if (name == "upper") {
            if (args.size() != 1) throw std::runtime_error("upper(str)");
            std::string s = args[0].toString();
            for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            outVal = Value::makeStr(s);
            return true;
        }
        if (name == "lower") {
            if (args.size() != 1) throw std::runtime_error("lower(str)");
            std::string s = args[0].toString();
            for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            outVal = Value::makeStr(s);
            return true;
        }
        if (name == "values") {
            if (args.size() != 1 || args[0].kind != ValKind::V_MAP) throw std::runtime_error("values(map)");
            std::vector<Value> vs;
            for (const auto& kv : *args[0].mapVal) vs.push_back(kv.second);
            outVal = Value::makeList(vs);
            return true;
        }
        if (name == "now_ms") {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            outVal = Value::makeInt(static_cast<int64_t>(ms));
            return true;
        }
        if (false) { // placeholder to keep original return true below cleanly aligned
            return true;
        }
        if (name == "read_text") {
            if (args.size() != 1) throw std::runtime_error("read_text(path) takes 1 argument");
            std::string p = args[0].toString();
            checkSafePath(p, false);
            auto b = readAllBytes(p);
            outVal = Value::makeStr(std::string(reinterpret_cast<const char*>(b.data()), b.size()));
            return true;
        }
        if (name == "write_bytes") {
            requireVmImport(mod, "write_bytes");
            if (args.size() != 2) throw std::runtime_error("write_bytes(path, bytes_or_list) takes 2 arguments");
            std::string p = args[0].toString();
            checkSafePath(p, true);
            std::vector<uint8_t> raw;
            if (args[1].kind == ValKind::V_BYTES) raw = *args[1].bytesVal;
            else if (args[1].kind == ValKind::V_LIST) {
                for (const auto& x : *args[1].listVal) raw.push_back(static_cast<uint8_t>(x.asInt() & 0xFF));
            } else if (args[1].kind == ValKind::V_STR) raw.assign(args[1].sVal.begin(), args[1].sVal.end());
            else throw std::runtime_error("write_bytes expects bytes, list, or string");
            writeAllBytes(p, raw);
            outVal = Value::makeInt(static_cast<int64_t>(raw.size()));
            return true;
        }
        if (name == "read_bytes") {
            requireVmImport(mod, "read_bytes");
            if (args.size() != 1) throw std::runtime_error("read_bytes(path) takes 1 argument");
            std::string p = args[0].toString();
            checkSafePath(p, false);
            outVal = Value::makeBytes(readAllBytes(p));
            return true;
        }
        if (name == "vm_inspect" || name == "understand") {
            requireVmImport(mod, name);
            if (args.size() != 1) throw std::runtime_error(name + "(path) takes 1 argument");
            std::string p = args[0].toString();
            checkSafePath(p, false);
            outVal = inspectFileToValue(p);
            return true;
        }
        if (name == "vm_run") {
            requireVmImport(mod, "vm_run");
            if (args.size() != 1) throw std::runtime_error("vm_run(path) takes 1 argument");
            std::string p = args[0].toString();
            checkSafePath(p, false);
            outVal = executeAnyFile(p);
            return true;
        }
        if (name == "pack_format") {
            requireVmImport(mod, "pack_format");
            if (args.size() != 2) throw std::runtime_error("pack_format(format_name, map) takes 2 arguments");
            std::string fname = args[0].toString();
            auto it = registeredFormats.find(fname);
            if (it == registeredFormats.end()) throw std::runtime_error("Unknown custom format: " + fname);
            outVal = Value::makeBytes(packCustomFormat(it->second, args[1]));
            return true;
        }
        if (name == "save_format") {
            requireVmImport(mod, "save_format");
            if (args.size() != 3) throw std::runtime_error("save_format(format_name, path, map) takes 3 arguments");
            checkSafePath(args[1].toString(), true);
            std::string fname = args[0].toString();
            auto it = registeredFormats.find(fname);
            if (it == registeredFormats.end()) throw std::runtime_error("Unknown custom format: " + fname);
            auto raw = packCustomFormat(it->second, args[2]);
            writeAllBytes(args[1].toString(), raw);
            outVal = Value::makeInt(static_cast<int64_t>(raw.size()));
            return true;
        }
        if (name == "load_format") {
            requireVmImport(mod, "load_format");
            if (args.size() != 2) throw std::runtime_error("load_format(format_name, path) takes 2 arguments");
            std::string pathStr = args[1].toString();
            checkSafePath(pathStr, false);
            std::string fname = args[0].toString();
            auto it = registeredFormats.find(fname);
            if (it == registeredFormats.end()) throw std::runtime_error("Unknown custom format: " + fname);
            auto raw = readAllBytes(pathStr);
            Value parsed;
            if (!tryUnpackCustomFormat(it->second, raw, parsed))
                throw std::runtime_error("File '" + pathStr + "' does not match format '" + fname + "'");
            outVal = parsed;
            return true;
        }
        if (name == "target_format") {
            outVal = Value::makeStr(mod.targetFormat);
            return true;
        }
        return false;
    }

    Value run(const BytecodeModule& mod, size_t startIp = 0, size_t initLocals = 0) {
        if (mod.hasVmGenerateImport) {
            for (const auto& fmt : mod.formats) registeredFormats[fmt.name] = fmt;
        }

        std::map<std::string, FunctionInfo> funcTable;
        for (const auto& fn : mod.functions) funcTable[fn.name] = fn;

        // v14.1 O(1) Direct Slot Caches (eliminates O(log N) std::map string lookups in hot loops & calls!)
        const size_t spSz = mod.stringPool.size();
        std::vector<const FunctionInfo*> fastFuncs(spSz, nullptr);
        std::vector<Value*> fastGlobalPtr(spSz, nullptr);
        std::vector<uint8_t> fastConstFlag(spSz, 0);
        for (size_t si = 0; si < spSz; ++si) {
            const std::string& s = mod.stringPool[si];
            auto fit = funcTable.find(s);
            if (fit != funcTable.end()) fastFuncs[si] = &fit->second;
            auto git = globals.find(s);
            if (git != globals.end()) fastGlobalPtr[si] = &git->second;
            if (constGlobals.count(s)) fastConstFlag[si] = 1;
        }

        struct FastValVec {
            std::vector<Value> buf;
            size_t sz = 0;
            bool hasAnyHeap = false;
            explicit FastValVec(size_t initCap, size_t initSz = 0) : buf(std::max(initCap, initSz)), sz(initSz) {}
            inline size_t size() const { return sz; }
            inline bool empty() const { return sz == 0; }
            inline Value& back() { return buf[sz - 1]; }
            inline Value& operator[](size_t i) { return buf[i]; }
            inline const Value& operator[](size_t i) const { return buf[i]; }
            inline void ensureCap(size_t need) {
                if (__builtin_expect(need > buf.size(), 0)) {
                    size_t nc = buf.size() * 2;
                    while (nc < need) nc *= 2;
                    buf.resize(nc);
                }
            }
            inline void pushInt(int64_t v) {
                ensureCap(sz + 1);
                Value& slot = buf[sz++];
                if (__builtin_expect(hasAnyHeap && slot.kind >= ValKind::V_STR, 0)) slot.clearHeap();
                slot.kind = ValKind::V_INT;
                slot.iVal = v;
            }
            inline void pushBool(bool b) {
                ensureCap(sz + 1);
                Value& slot = buf[sz++];
                if (__builtin_expect(hasAnyHeap && slot.kind >= ValKind::V_STR, 0)) slot.clearHeap();
                slot.kind = ValKind::V_BOOL;
                slot.bVal = b;
            }
            inline void pushNull() {
                ensureCap(sz + 1);
                Value& slot = buf[sz++];
                if (__builtin_expect(hasAnyHeap && slot.kind >= ValKind::V_STR, 0)) slot.clearHeap();
                slot.kind = ValKind::V_NULL;
            }
            inline void pushFast(const Value& v) {
                ensureCap(sz + 1);
                if (__builtin_expect(v.kind >= ValKind::V_STR, 0)) hasAnyHeap = true;
                buf[sz++].assignFast(v);
            }
            inline void push_back(const Value& v) { pushFast(v); }
            inline void push_back(Value&& v) {
                ensureCap(sz + 1);
                if (__builtin_expect(v.kind <= ValKind::V_FLOAT, 1)) {
                    buf[sz++].assignFast(v);
                } else {
                    hasAnyHeap = true;
                    buf[sz++] = std::move(v);
                }
            }
            inline void pop_back() {
                Value& top = buf[--sz];
                if (__builtin_expect(hasAnyHeap && top.kind >= ValKind::V_STR, 0)) {
                    top.clearHeap();
                    top.kind = ValKind::V_NULL;
                }
            }
            inline void resize(size_t n) {
                if (n < sz) {
                    if (__builtin_expect(hasAnyHeap, 0)) {
                        for (size_t i = n; i < sz; ++i) {
                            if (buf[i].kind >= ValKind::V_STR) {
                                buf[i].clearHeap();
                                buf[i].kind = ValKind::V_NULL;
                            }
                        }
                    }
                } else if (n > sz) {
                    ensureCap(n);
                    for (size_t i = sz; i < n; ++i) {
                        if (__builtin_expect(hasAnyHeap && buf[i].kind >= ValKind::V_STR, 0)) buf[i].clearHeap();
                        buf[i].kind = ValKind::V_NULL;
                    }
                }
                sz = n;
            }
            inline void resize(size_t n, const Value& fill) {
                if (fill.kind == ValKind::V_NULL) { resize(n); return; }
                if (fill.kind >= ValKind::V_STR) hasAnyHeap = true;
                size_t oldSz = sz;
                resize(n);
                for (size_t i = oldSz; i < n; ++i) buf[i].assignFast(fill);
            }
            inline void growForCall(size_t base, uint16_t localCount, uint16_t argCount) {
                size_t need = base + localCount;
                ensureCap(need);
                if (__builtin_expect(localCount > argCount, 0)) {
                    for (size_t i = base + argCount; i < need; ++i) {
                        if (__builtin_expect(hasAnyHeap && buf[i].kind >= ValKind::V_STR, 0)) buf[i].clearHeap();
                        buf[i].kind = ValKind::V_NULL;
                    }
                }
                sz = need;
            }
        };

        FastValVec stack(4096, 0);
        FastValVec locals(4096, initLocals);
        size_t curLocalsBase = 0;
        std::vector<CallFrame> frames;
        frames.reserve(256);
        struct TryHandler {
            uint32_t catchIp;
            size_t stackDepth;
            size_t frameDepth;
            size_t localsDepth;
        };
        std::vector<TryHandler> tryStack;

        const uint8_t* code = mod.code.data();
        const size_t codeSize = mod.code.size();
        size_t ip = startIp;

        auto pop = [&]() -> Value {
            if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
            Value& top = stack.buf[--stack.sz];
            if (__builtin_expect(top.kind <= ValKind::V_FLOAT, 1)) {
                Value v;
                v.kind = top.kind;
                v.iVal = top.iVal;
                v.bVal = top.bVal;
                v.fVal = top.fVal;
                return v;
            }
            Value v = std::move(top);
            top.kind = ValKind::V_NULL;
            return v;
        };

        struct ActiveRootsGuard {
            const std::vector<Value>*& sPtr;
            const size_t*& sLen;
            const std::vector<Value>*& lPtr;
            const size_t*& lLen;
            const std::vector<Value>* prevS;
            const size_t* prevSL;
            const std::vector<Value>* prevL;
            const size_t* prevLL;
            ActiveRootsGuard(const std::vector<Value>*& sp, const size_t*& sl,
                             const std::vector<Value>*& lp, const size_t*& ll,
                             const std::vector<Value>* ns, const size_t* nsl,
                             const std::vector<Value>* nl, const size_t* nll)
                : sPtr(sp), sLen(sl), lPtr(lp), lLen(ll), prevS(sp), prevSL(sl), prevL(lp), prevLL(ll) {
                sPtr = ns; sLen = nsl; lPtr = nl; lLen = nll;
            }
            ~ActiveRootsGuard() { sPtr = prevS; sLen = prevSL; lPtr = prevL; lLen = prevLL; }
        } rootsGuard(activeStackPtr, activeStackLen, activeLocalsPtr, activeLocalsLen,
                     &stack.buf, &stack.sz, &locals.buf, &locals.sz);

#if defined(__GNUC__)
        const void* hotJt[256];
        for (int ji = 0; ji < 256; ++ji) hotJt[ji] = &&L_SLOW;
        hotJt[static_cast<uint8_t>(Op::PUSH_INT)]     = &&L_PUSH_INT;
        hotJt[static_cast<uint8_t>(Op::LOAD_GLOBAL)]  = &&L_LOAD_GLOBAL;
        hotJt[static_cast<uint8_t>(Op::STORE_GLOBAL)] = &&L_STORE_GLOBAL;
        hotJt[static_cast<uint8_t>(Op::LOAD_LOCAL)]   = &&L_LOAD_LOCAL;
        hotJt[static_cast<uint8_t>(Op::STORE_LOCAL)]  = &&L_STORE_LOCAL;
        hotJt[static_cast<uint8_t>(Op::ADD)]          = &&L_ADD;
        hotJt[static_cast<uint8_t>(Op::SUB)]          = &&L_SUB;
        hotJt[static_cast<uint8_t>(Op::MUL)]          = &&L_MUL;
        hotJt[static_cast<uint8_t>(Op::LT)]           = &&L_LT;
        hotJt[static_cast<uint8_t>(Op::LTE)]          = &&L_LTE;
        hotJt[static_cast<uint8_t>(Op::GT)]           = &&L_GT;
        hotJt[static_cast<uint8_t>(Op::GTE)]          = &&L_GTE;
        hotJt[static_cast<uint8_t>(Op::EQ)]           = &&L_EQ;
        hotJt[static_cast<uint8_t>(Op::NEQ)]          = &&L_NEQ;
        hotJt[static_cast<uint8_t>(Op::JMP)]          = &&L_JMP;
        hotJt[static_cast<uint8_t>(Op::JMP_IF_FALSE)] = &&L_JMP_IF_FALSE;
        hotJt[static_cast<uint8_t>(Op::JMP_IF_TRUE)]  = &&L_JMP_IF_TRUE;
        hotJt[static_cast<uint8_t>(Op::CALL)]         = &&L_CALL;
        hotJt[static_cast<uint8_t>(Op::RET)]          = &&L_RET;
#define ZVAN_NEXT() do { \
    if (__builtin_expect(ip >= codeSize, 0)) goto L_LOOP_EXIT; \
    instrIp = ip; \
    if (__builtin_expect(maxVmSteps > 0, 0)) { \
        if (++vmSteps > maxVmSteps) { \
            uint64_t lim = maxVmSteps; \
            maxVmSteps = vmSteps + 2000; \
            throw std::runtime_error("Security Error: CPU step limit (" + std::to_string(lim) + ") exceeded — infinite loop blocked!"); \
        } \
    } \
    op = static_cast<Op>(code[ip++]); \
    goto *hotJt[static_cast<uint8_t>(op)]; \
} while (0)
#endif

        while (ip < codeSize) {
            size_t instrIp = ip;
            try {
            Op op = Op::NOP;
#if defined(__GNUC__)
            ZVAN_NEXT();
            L_PUSH_INT: {
                int64_t v = static_cast<int64_t>(BytecodeModule::readU64(code, codeSize, ip));
                stack.pushInt(v);
                ZVAN_NEXT();
            }
            L_LOAD_LOCAL: {
                uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                size_t idx = curLocalsBase + slot;
                if (__builtin_expect(idx >= locals.sz, 0)) throw std::runtime_error("Local variable slot out of bounds");
                const Value& lv = locals.buf[idx];
                if (__builtin_expect(lv.kind == ValKind::V_INT && ip + 10 <= codeSize && code[ip] == static_cast<uint8_t>(Op::PUSH_INT) && !immuneSaturate && maxVmSteps == 0, 1)) {
                    int64_t imm = 0;
                    std::memcpy(&imm, code + ip + 1, 8);
                    Op op2 = static_cast<Op>(code[ip + 9]);
                    if (op2 == Op::SUB) {
                        stack.pushInt(lv.iVal - imm);
                        ip += 10;
                        ZVAN_NEXT();
                    }
                    if (op2 == Op::ADD) {
                        stack.pushInt(lv.iVal + imm);
                        ip += 10;
                        ZVAN_NEXT();
                    }
                    if (op2 == Op::LTE && ip + 15 <= codeSize && code[ip + 10] == static_cast<uint8_t>(Op::JMP_IF_FALSE)) {
                        if (lv.iVal <= imm) { ip += 15; }
                        else { uint32_t tgt = 0; std::memcpy(&tgt, code + ip + 11, 4); ip = tgt; }
                        ZVAN_NEXT();
                    }
                    if (op2 == Op::LT && ip + 15 <= codeSize && code[ip + 10] == static_cast<uint8_t>(Op::JMP_IF_FALSE)) {
                        if (lv.iVal < imm) { ip += 15; }
                        else { uint32_t tgt = 0; std::memcpy(&tgt, code + ip + 11, 4); ip = tgt; }
                        ZVAN_NEXT();
                    }
                }
                stack.pushFast(lv);
                ZVAN_NEXT();
            }
            L_STORE_LOCAL: {
                uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                size_t idx = curLocalsBase + slot;
                if (__builtin_expect(idx >= locals.sz, 0)) throw std::runtime_error("Local variable slot out of bounds");
                if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
                Value& top = stack.buf[--stack.sz];
                if (__builtin_expect(top.kind <= ValKind::V_FLOAT, 1)) {
                    locals.buf[idx].assignFast(top);
                } else {
                    locals.hasAnyHeap = true;
                    locals.buf[idx] = std::move(top);
                    top.kind = ValKind::V_NULL;
                }
                ZVAN_NEXT();
            }
            L_LOAD_GLOBAL: {
                uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                Value* gp = (idx < spSz) ? fastGlobalPtr[idx] : nullptr;
                if (__builtin_expect(gp != nullptr, 1)) {
                    if (__builtin_expect(gp->kind == ValKind::V_INT && !immuneSaturate && maxVmSteps == 0, 1)) {
                        if (ip + 15 <= codeSize && code[ip] == static_cast<uint8_t>(Op::PUSH_INT)) {
                            int64_t imm = 0;
                            std::memcpy(&imm, code + ip + 1, 8);
                            Op op2 = static_cast<Op>(code[ip + 9]);
                            if (op2 == Op::LT && code[ip + 10] == static_cast<uint8_t>(Op::JMP_IF_FALSE)) {
                                if (gp->iVal < imm) { ip += 15; }
                                else { uint32_t tgt = 0; std::memcpy(&tgt, code + ip + 11, 4); ip = tgt; }
                                ZVAN_NEXT();
                            }
                            if (op2 == Op::LTE && code[ip + 10] == static_cast<uint8_t>(Op::JMP_IF_FALSE)) {
                                if (gp->iVal <= imm) { ip += 15; }
                                else { uint32_t tgt = 0; std::memcpy(&tgt, code + ip + 11, 4); ip = tgt; }
                                ZVAN_NEXT();
                            }
                            if (op2 == Op::ADD && code[ip + 10] == static_cast<uint8_t>(Op::STORE_GLOBAL)) {
                                uint32_t sIdx = 0; std::memcpy(&sIdx, code + ip + 11, 4);
                                if (sIdx == idx && !fastConstFlag[idx]) {
                                    gp->iVal += imm;
                                    ip += 15;
                                    ZVAN_NEXT();
                                }
                            }
                        } else if (ip + 11 <= codeSize && code[ip] == static_cast<uint8_t>(Op::LOAD_GLOBAL) &&
                                   code[ip + 5] == static_cast<uint8_t>(Op::ADD) &&
                                   code[ip + 6] == static_cast<uint8_t>(Op::STORE_GLOBAL)) {
                            uint32_t idx2 = 0, sIdx = 0;
                            std::memcpy(&idx2, code + ip + 1, 4);
                            std::memcpy(&sIdx, code + ip + 7, 4);
                            if (sIdx == idx && !fastConstFlag[idx] && idx2 < spSz && fastGlobalPtr[idx2] && fastGlobalPtr[idx2]->kind == ValKind::V_INT) {
                                gp->iVal += fastGlobalPtr[idx2]->iVal;
                                ip += 11;
                                ZVAN_NEXT();
                            }
                        }
                    }
                    stack.pushFast(*gp);
                    ZVAN_NEXT();
                }
                ip -= 4;
                goto L_SLOW;
            }
            L_STORE_GLOBAL: {
                uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                if (__builtin_expect(idx < spSz && !fastConstFlag[idx] && fastGlobalPtr[idx] != nullptr && stack.sz > 0, 1)) {
                    Value& top = stack.buf[--stack.sz];
                    if (__builtin_expect(top.kind <= ValKind::V_FLOAT, 1)) {
                        fastGlobalPtr[idx]->assignFast(top);
                    } else {
                        *fastGlobalPtr[idx] = std::move(top);
                        top.kind = ValKind::V_NULL;
                    }
                    ZVAN_NEXT();
                }
                ip -= 4;
                goto L_SLOW;
            }
            L_ADD: {
                if (__builtin_expect(stack.sz >= 2 && !immuneSaturate, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.iVal += b.iVal;
                        --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_SUB: {
                if (__builtin_expect(stack.sz >= 2 && !immuneSaturate, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.iVal -= b.iVal;
                        --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_MUL: {
                if (__builtin_expect(stack.sz >= 2 && !immuneSaturate, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.iVal *= b.iVal;
                        --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_LT: {
                if (__builtin_expect(stack.sz >= 2, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.kind = ValKind::V_BOOL; a.bVal = (a.iVal < b.iVal); --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_LTE: {
                if (__builtin_expect(stack.sz >= 2, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.kind = ValKind::V_BOOL; a.bVal = (a.iVal <= b.iVal); --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_GT: {
                if (__builtin_expect(stack.sz >= 2, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.kind = ValKind::V_BOOL; a.bVal = (a.iVal > b.iVal); --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_GTE: {
                if (__builtin_expect(stack.sz >= 2, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.kind = ValKind::V_BOOL; a.bVal = (a.iVal >= b.iVal); --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_EQ: {
                if (__builtin_expect(stack.sz >= 2, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.kind = ValKind::V_BOOL; a.bVal = (a.iVal == b.iVal); --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_NEQ: {
                if (__builtin_expect(stack.sz >= 2, 1)) {
                    Value& a = stack.buf[stack.sz - 2];
                    Value& b = stack.buf[stack.sz - 1];
                    if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                        a.kind = ValKind::V_BOOL; a.bVal = (a.iVal != b.iVal); --stack.sz;
                        ZVAN_NEXT();
                    }
                }
                goto L_SLOW;
            }
            L_JMP: {
                ip = BytecodeModule::readU32(code, codeSize, ip);
                ZVAN_NEXT();
            }
            L_JMP_IF_FALSE: {
                uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
                Value& top = stack.buf[--stack.sz];
                bool cond = false;
                if (__builtin_expect(top.kind == ValKind::V_BOOL, 1)) cond = top.bVal;
                else if (top.kind == ValKind::V_INT) cond = (top.iVal != 0);
                else { cond = top.isTruthy(); if (top.kind >= ValKind::V_STR) { top.clearHeap(); top.kind = ValKind::V_NULL; } }
                if (!cond) ip = target;
                ZVAN_NEXT();
            }
            L_JMP_IF_TRUE: {
                uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
                Value& top = stack.buf[--stack.sz];
                bool cond = false;
                if (__builtin_expect(top.kind == ValKind::V_BOOL, 1)) cond = top.bVal;
                else if (top.kind == ValKind::V_INT) cond = (top.iVal != 0);
                else { cond = top.isTruthy(); if (top.kind >= ValKind::V_STR) { top.clearHeap(); top.kind = ValKind::V_NULL; } }
                if (cond) ip = target;
                ZVAN_NEXT();
            }
            L_CALL: {
                uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                uint16_t argCount = BytecodeModule::readU16(code, codeSize, ip);
                const FunctionInfo* fnPtr = (nameIdx < spSz) ? fastFuncs[nameIdx] : nullptr;
                if (__builtin_expect(fnPtr != nullptr && frames.size() < maxCallDepth && argCount == fnPtr->arity && stack.sz >= argCount, 1)) {
                    size_t base = locals.sz;
                    locals.growForCall(base, fnPtr->localCount, argCount);
                    size_t argStart = stack.sz - argCount;
                    for (uint16_t i = 0; i < argCount; ++i) {
                        Value& src = stack.buf[argStart + i];
                        if (__builtin_expect(src.kind <= ValKind::V_FLOAT, 1)) {
                            locals.buf[base + i].assignFast(src);
                        } else {
                            locals.hasAnyHeap = true;
                            locals.buf[base + i] = std::move(src);
                            src.kind = ValKind::V_NULL;
                        }
                    }
                    stack.sz = argStart;
                    frames.push_back({ip, base, fnPtr->localCount, fnPtr->name.c_str()});
                    curLocalsBase = base;
                    ip = fnPtr->codeOffset;
                    ZVAN_NEXT();
                }
                ip -= 6;
                goto L_SLOW;
            }
            L_RET: {
                if (__builtin_expect(frames.empty(), 0)) return pop();
                CallFrame fr = frames.back();
                frames.pop_back();
                locals.resize(fr.localsBase);
                curLocalsBase = frames.empty() ? 0 : frames.back().localsBase;
                ip = fr.returnIp;
                ZVAN_NEXT();
            }
            L_SLOW:
#else
            while (ip < codeSize) {
            instrIp = ip;
            if (__builtin_expect(maxVmSteps > 0, 0)) {
                if (++vmSteps > maxVmSteps) {
                    uint64_t lim = maxVmSteps;
                    maxVmSteps = vmSteps + 2000;
                    throw std::runtime_error("Security Error: CPU step limit (" + std::to_string(lim) + ") exceeded — infinite loop blocked!");
                }
            }
            op = static_cast<Op>(code[ip++]);
#endif
            switch (op) {
                case Op::NOP: break;
                case Op::PUSH_NULL: stack.pushNull(); break;
                case Op::PUSH_BOOL: {
                    uint8_t b = BytecodeModule::readU8(code, codeSize, ip);
                    stack.pushBool(b != 0);
                    break;
                }
                case Op::PUSH_INT: {
                    int64_t v = static_cast<int64_t>(BytecodeModule::readU64(code, codeSize, ip));
                    stack.pushInt(v);
                    break;
                }
                case Op::PUSH_FLOAT: {
                    uint64_t bits = BytecodeModule::readU64(code, codeSize, ip);
                    double d = 0.0;
                    std::memcpy(&d, &bits, sizeof(double));
                    stack.push_back(Value::makeFloat(d));
                    break;
                }
                case Op::PUSH_STR: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    stack.push_back(Value::makeStr(mod.stringPool.at(idx)));
                    break;
                }
                case Op::PUSH_BYTES: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    const auto& s = mod.stringPool.at(idx);
                    stack.push_back(Value::makeBytes(std::vector<uint8_t>(s.begin(), s.end())));
                    break;
                }
                case Op::POP:
                    if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
                    stack.pop_back();
                    break;
                case Op::DUP:
                    if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow on DUP");
                    stack.pushFast(stack.buf[stack.sz - 1]);
                    break;
                case Op::LOAD_GLOBAL: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    Value* gp = (idx < spSz) ? fastGlobalPtr[idx] : nullptr;
                    if (__builtin_expect(gp != nullptr, 1)) {
                        stack.pushFast(*gp);
                    } else {
                        const std::string& name = mod.stringPool.at(idx);
                        auto it = globals.find(name);
                        if (it == globals.end()) throw std::runtime_error("Undefined variable: " + name);
                        if (idx < spSz) fastGlobalPtr[idx] = &it->second;
                        stack.pushFast(it->second);
                    }
                    break;
                }
                case Op::STORE_GLOBAL: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    if (__builtin_expect(idx < spSz && fastConstFlag[idx], 0)) {
                        throw std::runtime_error("Security Error: Cannot modify constant '" + mod.stringPool[idx] + "'!");
                    }
                    Value* gp = (idx < spSz) ? fastGlobalPtr[idx] : nullptr;
                    if (__builtin_expect(gp != nullptr && stack.sz > 0, 1)) {
                        Value& top = stack.buf[--stack.sz];
                        if (__builtin_expect(top.kind <= ValKind::V_FLOAT, 1)) {
                            gp->assignFast(top);
                        } else {
                            *gp = std::move(top);
                            top.kind = ValKind::V_NULL;
                        }
                    } else {
                        const std::string& gname = mod.stringPool.at(idx);
                        if (constGlobals.count(gname)) {
                            if (idx < spSz) fastConstFlag[idx] = 1;
                            throw std::runtime_error("Security Error: Cannot modify constant '" + gname + "'!");
                        }
                        Value& ref = globals[gname];
                        ref = pop();
                        if (idx < spSz) fastGlobalPtr[idx] = &ref;
                    }
                    break;
                }
                case Op::LOAD_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                    size_t idx = curLocalsBase + slot;
                    if (__builtin_expect(idx >= locals.sz, 0)) throw std::runtime_error("Local variable slot out of bounds");
                    stack.pushFast(locals.buf[idx]);
                    break;
                }
                case Op::STORE_LOCAL: {
                    uint16_t slot = BytecodeModule::readU16(code, codeSize, ip);
                    size_t idx = curLocalsBase + slot;
                    if (__builtin_expect(idx >= locals.sz, 0)) throw std::runtime_error("Local variable slot out of bounds");
                    if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
                    Value& top = stack.buf[--stack.sz];
                    if (__builtin_expect(top.kind <= ValKind::V_FLOAT, 1)) {
                        locals.buf[idx].assignFast(top);
                    } else {
                        locals.buf[idx] = std::move(top);
                        top.kind = ValKind::V_NULL;
                    }
                    break;
                }
                case Op::ADD: {
                    if (__builtin_expect(stack.sz >= 2 && !immuneSaturate, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.iVal += b.iVal;
                            --stack.sz;
                            break;
                        }
                    }
                    Value b = pop(), a = pop();
                    if (a.kind == ValKind::V_STR || b.kind == ValKind::V_STR)
                        stack.push_back(Value::makeStr(a.toString() + b.toString()));
                    else if (a.kind == ValKind::V_INT && b.kind == ValKind::V_INT) {
                        if (immuneSaturate) {
                            __int128 sum = static_cast<__int128>(a.iVal) + static_cast<__int128>(b.iVal);
                            if (sum > INT64_MAX) { healLog.push_back("[healed:overflow] add saturated to INT64_MAX"); stack.pushInt(INT64_MAX); break; }
                            if (sum < INT64_MIN) { healLog.push_back("[healed:overflow] add saturated to INT64_MIN"); stack.pushInt(INT64_MIN); break; }
                        }
                        stack.pushInt(a.iVal + b.iVal);
                    } else if (a.kind == ValKind::V_LIST && b.kind == ValKind::V_LIST) {
                        std::vector<Value> comb = *a.listVal;
                        comb.insert(comb.end(), b.listVal->begin(), b.listVal->end());
                        stack.push_back(Value::makeList(comb));
                    } else if (a.kind == ValKind::V_BYTES && b.kind == ValKind::V_BYTES) {
                        std::vector<uint8_t> comb = *a.bytesVal;
                        comb.insert(comb.end(), b.bytesVal->begin(), b.bytesVal->end());
                        stack.push_back(Value::makeBytes(comb));
                    } else stack.push_back(Value::makeFloat(a.asNumber() + b.asNumber()));
                    break;
                }
                case Op::SUB: {
                    if (__builtin_expect(stack.sz >= 2 && !immuneSaturate, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.iVal -= b.iVal;
                            --stack.sz;
                            break;
                        }
                    }
                    Value b = pop(), a = pop();
                    if (a.kind == ValKind::V_INT && b.kind == ValKind::V_INT) {
                        if (immuneSaturate) {
                            __int128 diff = static_cast<__int128>(a.iVal) - static_cast<__int128>(b.iVal);
                            if (diff > INT64_MAX) { healLog.push_back("[healed:overflow] sub saturated to INT64_MAX"); stack.pushInt(INT64_MAX); break; }
                            if (diff < INT64_MIN) { healLog.push_back("[healed:overflow] sub saturated to INT64_MIN"); stack.pushInt(INT64_MIN); break; }
                        }
                        stack.pushInt(a.iVal - b.iVal);
                    } else stack.push_back(Value::makeFloat(a.asNumber() - b.asNumber()));
                    break;
                }
                case Op::MUL: {
                    if (__builtin_expect(stack.sz >= 2 && !immuneSaturate, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.iVal *= b.iVal;
                            --stack.sz;
                            break;
                        }
                    }
                    Value b = pop(), a = pop();
                    if (a.kind == ValKind::V_INT && b.kind == ValKind::V_INT) {
                        if (immuneSaturate && a.iVal != 0 && b.iVal != 0) {
                            __int128 prod = static_cast<__int128>(a.iVal) * static_cast<__int128>(b.iVal);
                            if (prod > INT64_MAX) {
                                healLog.push_back("[healed:overflow] mul saturated to INT64_MAX");
                                stack.push_back(Value::makeInt(INT64_MAX));
                                break;
                            }
                            if (prod < INT64_MIN) {
                                healLog.push_back("[healed:overflow] mul saturated to INT64_MIN");
                                stack.push_back(Value::makeInt(INT64_MIN));
                                break;
                            }
                        }
                        stack.push_back(Value::makeInt(a.iVal * b.iVal));
                    } else stack.push_back(Value::makeFloat(a.asNumber() * b.asNumber()));
                    break;
                }
                case Op::DIV: {
                    Value b = pop(), a = pop();
                    double denom = b.asNumber();
                    if (denom == 0.0) {
                        if (immuneDivZero) {
                            healLog.push_back("[healed:div_zero] " + a.toString() + " / 0 -> " + immuneDivZeroVal.toString());
                            stack.push_back(immuneDivZeroVal);
                            break;
                        }
                        throw std::runtime_error("Division by zero");
                    }
                    if (a.kind == ValKind::V_INT && b.kind == ValKind::V_INT) {
                        if (a.iVal == INT64_MIN && b.iVal == -1) {
                            if (immuneSaturate) {
                                healLog.push_back("[healed:overflow] INT64_MIN / -1 -> INT64_MAX");
                                stack.push_back(Value::makeInt(INT64_MAX));
                                break;
                            }
                            throw std::runtime_error("Integer division overflow");
                        }
                        if (a.iVal % b.iVal == 0) { stack.push_back(Value::makeInt(a.iVal / b.iVal)); break; }
                    }
                    stack.push_back(Value::makeFloat(a.asNumber() / denom));
                    break;
                }
                case Op::MOD: {
                    Value b = pop(), a = pop();
                    int64_t denom = b.asInt();
                    if (denom == 0) {
                        if (immuneDivZero) {
                            healLog.push_back("[healed:div_zero] " + a.toString() + " % 0 -> " + immuneDivZeroVal.toString());
                            stack.push_back(immuneDivZeroVal);
                            break;
                        }
                        throw std::runtime_error("Modulo by zero");
                    }
                    int64_t num = a.asInt();
                    if (num == INT64_MIN && denom == -1) { stack.push_back(Value::makeInt(0)); break; }
                    stack.push_back(Value::makeInt(num % denom));
                    break;
                }
                case Op::NEG: {
                    Value a = pop();
                    if (a.kind == ValKind::V_INT) stack.push_back(Value::makeInt(-a.iVal));
                    else stack.push_back(Value::makeFloat(-a.asNumber()));
                    break;
                }
                case Op::BIT_AND: { Value b = pop(), a = pop(); stack.push_back(Value::makeInt(a.asInt() & b.asInt())); break; }
                case Op::BIT_OR:  { Value b = pop(), a = pop(); stack.push_back(Value::makeInt(a.asInt() | b.asInt())); break; }
                case Op::BIT_XOR: { Value b = pop(), a = pop(); stack.push_back(Value::makeInt(a.asInt() ^ b.asInt())); break; }
                case Op::BIT_NOT: { Value a = pop(); stack.push_back(Value::makeInt(~a.asInt())); break; }
                case Op::SHL: {
                    Value b = pop(), a = pop();
                    int64_t sh = b.asInt();
                    uint64_t uv = static_cast<uint64_t>(a.asInt());
                    stack.push_back(Value::makeInt((sh < 0 || sh >= 64) ? 0 : static_cast<int64_t>(uv << static_cast<unsigned>(sh))));
                    break;
                }
                case Op::SHR: {
                    Value b = pop(), a = pop();
                    int64_t sh = b.asInt();
                    int64_t av = a.asInt();
                    stack.push_back(Value::makeInt((sh < 0 || sh >= 64) ? (av < 0 ? -1 : 0) : (av >> static_cast<unsigned>(sh))));
                    break;
                }

                case Op::EQ: {
                    if (__builtin_expect(stack.sz >= 2, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.kind = ValKind::V_BOOL; a.bVal = (a.iVal == b.iVal); --stack.sz; break;
                        }
                    }
                    Value b = pop(), a = pop(); stack.pushBool(a.equals(b)); break;
                }
                case Op::NEQ: {
                    if (__builtin_expect(stack.sz >= 2, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.kind = ValKind::V_BOOL; a.bVal = (a.iVal != b.iVal); --stack.sz; break;
                        }
                    }
                    Value b = pop(), a = pop(); stack.pushBool(!a.equals(b)); break;
                }
                case Op::LT: {
                    if (__builtin_expect(stack.sz >= 2, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.kind = ValKind::V_BOOL; a.bVal = (a.iVal < b.iVal); --stack.sz; break;
                        }
                    }
                    Value b = pop(), a = pop();
                    if (a.kind == ValKind::V_STR && b.kind == ValKind::V_STR) stack.pushBool(a.sVal < b.sVal);
                    else stack.pushBool(a.asNumber() < b.asNumber());
                    break;
                }
                case Op::LTE: {
                    if (__builtin_expect(stack.sz >= 2, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.kind = ValKind::V_BOOL; a.bVal = (a.iVal <= b.iVal); --stack.sz; break;
                        }
                    }
                    Value b = pop(), a = pop();
                    stack.pushBool(a.asNumber() <= b.asNumber());
                    break;
                }
                case Op::GT: {
                    if (__builtin_expect(stack.sz >= 2, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.kind = ValKind::V_BOOL; a.bVal = (a.iVal > b.iVal); --stack.sz; break;
                        }
                    }
                    Value b = pop(), a = pop();
                    stack.pushBool(a.asNumber() > b.asNumber());
                    break;
                }
                case Op::GTE: {
                    if (__builtin_expect(stack.sz >= 2, 1)) {
                        Value& a = stack.buf[stack.sz - 2];
                        Value& b = stack.buf[stack.sz - 1];
                        if (__builtin_expect(a.kind == ValKind::V_INT && b.kind == ValKind::V_INT, 1)) {
                            a.kind = ValKind::V_BOOL; a.bVal = (a.iVal >= b.iVal); --stack.sz; break;
                        }
                    }
                    Value b = pop(), a = pop();
                    stack.pushBool(a.asNumber() >= b.asNumber());
                    break;
                }
                case Op::NOT: {
                    stack.push_back(Value::makeBool(!pop().isTruthy()));
                    break;
                }
                case Op::HAS: {
                    Value item = pop(), container = pop();
                    bool found = false;
                    if (container.kind == ValKind::V_LIST && container.listVal) {
                        for (const auto& el : *container.listVal) {
                            if (el.equals(item)) { found = true; break; }
                        }
                    } else if (container.kind == ValKind::V_STR) {
                        found = (container.sVal.find(item.toString()) != std::string::npos);
                    } else if (container.kind == ValKind::V_MAP && container.mapVal) {
                        found = (container.mapVal->find(item.toString()) != container.mapVal->end());
                    }
                    stack.push_back(Value::makeBool(found));
                    break;
                }
                case Op::JMP: {
                    ip = BytecodeModule::readU32(code, codeSize, ip);
                    break;
                }
                case Op::JMP_IF_FALSE: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
                    Value& top = stack.buf[--stack.sz];
                    bool cond = false;
                    if (__builtin_expect(top.kind == ValKind::V_BOOL, 1)) cond = top.bVal;
                    else if (top.kind == ValKind::V_INT) cond = (top.iVal != 0);
                    else { cond = top.isTruthy(); if (top.kind >= ValKind::V_STR) { top.clearHeap(); top.kind = ValKind::V_NULL; } }
                    if (!cond) ip = target;
                    break;
                }
                case Op::JMP_IF_TRUE: {
                    uint32_t target = BytecodeModule::readU32(code, codeSize, ip);
                    if (__builtin_expect(stack.sz == 0, 0)) throw std::runtime_error("VM stack underflow");
                    Value& top = stack.buf[--stack.sz];
                    bool cond = false;
                    if (__builtin_expect(top.kind == ValKind::V_BOOL, 1)) cond = top.bVal;
                    else if (top.kind == ValKind::V_INT) cond = (top.iVal != 0);
                    else { cond = top.isTruthy(); if (top.kind >= ValKind::V_STR) { top.clearHeap(); top.kind = ValKind::V_NULL; } }
                    if (cond) ip = target;
                    break;
                }
                case Op::MAKE_LIST: {
                    uint32_t count = BytecodeModule::readU32(code, codeSize, ip);
                    if (count > stack.size()) throw std::runtime_error("VM stack underflow on MAKE_LIST");
                    std::vector<Value> items(count);
                    for (int64_t i = static_cast<int64_t>(count) - 1; i >= 0; --i) items[static_cast<size_t>(i)] = pop();
                    stack.push_back(Value::makeList(items));
                    trackHeapObject(stack.back());
                    break;
                }
                case Op::MAKE_MAP: {
                    uint32_t count = BytecodeModule::readU32(code, codeSize, ip);
                    if (count > stack.size() / 2) throw std::runtime_error("VM stack underflow on MAKE_MAP");
                    Value mp = Value::makeMap();
                    std::vector<std::pair<std::string, Value>> pairs(count);
                    for (int64_t i = static_cast<int64_t>(count) - 1; i >= 0; --i) {
                        Value val = pop();
                        Value key = pop();
                        pairs[static_cast<size_t>(i)] = {key.toString(), val};
                    }
                    for (const auto& kv : pairs) (*mp.mapVal)[kv.first] = kv.second;
                    stack.push_back(mp);
                    trackHeapObject(stack.back());
                    break;
                }
                case Op::MAKE_BUFFER: {
                    stack.push_back(Value::makeBytes());
                    break;
                }
                case Op::RANGE_LIST: {
                    Value endV = pop(), startV = pop();
                    int64_t s = startV.asInt(), e = endV.asInt();
                    uint64_t count = (s <= e) ? static_cast<uint64_t>(e - s) + 1ULL : static_cast<uint64_t>(s - e) + 1ULL;
                    if (count > 1000000ULL)
                        throw std::runtime_error("Security Error: Range list too large (>1,000,000 elements) — use 'for i in a..b' instead!");
                    std::vector<Value> items;
                    items.reserve(static_cast<size_t>(count));
                    if (s <= e) { for (int64_t x = s; x <= e; ++x) items.push_back(Value::makeInt(x)); }
                    else        { for (int64_t x = s; x >= e; --x) items.push_back(Value::makeInt(x)); }
                    stack.push_back(Value::makeList(items));
                    trackHeapObject(stack.back());
                    break;
                }
                case Op::LIST_ADD: {
                    Value item = pop(), target = pop();
                    if (target.kind == ValKind::V_LIST && target.listVal) {
                        target.listVal->push_back(item);
                    } else if (target.kind == ValKind::V_BYTES && target.bytesVal) {
                        target.bytesVal->push_back(static_cast<uint8_t>(item.asInt() & 0xFF));
                    } else throw std::runtime_error("'add ... to ...' expects a list or buffer");
                    break;
                }
                case Op::LIST_REMOVE: {
                    uint8_t mode = BytecodeModule::readU8(code, codeSize, ip);
                    if (mode == 1) {
                        Value target = pop();
                        if (target.kind == ValKind::V_LIST && target.listVal && !target.listVal->empty())
                            target.listVal->pop_back();
                    } else if (mode == 2) {
                        Value target = pop();
                        if (target.kind == ValKind::V_LIST && target.listVal && !target.listVal->empty())
                            target.listVal->erase(target.listVal->begin());
                    } else {
                        Value item = pop(), target = pop();
                        if (target.kind == ValKind::V_LIST && target.listVal) {
                            auto& vec = *target.listVal;
                            for (auto it = vec.begin(); it != vec.end(); ++it) {
                                if (it->equals(item)) { vec.erase(it); break; }
                            }
                        }
                    }
                    break;
                }
                case Op::BUF_PACK: {
                    uint8_t mode = BytecodeModule::readU8(code, codeSize, ip);
                    Value val = pop(), bufV = pop();
                    if (bufV.kind != ValKind::V_BYTES || !bufV.bytesVal)
                        throw std::runtime_error("'pack ... into <buf>' expects a byte buffer");
                    auto& out = *bufV.bytesVal;
                    if (mode == 1) BytecodeModule::writeU8(out, static_cast<uint8_t>(val.asInt() & 0xFF));
                    else if (mode == 2) BytecodeModule::writeU16(out, static_cast<uint16_t>(val.asInt() & 0xFFFF));
                    else if (mode == 4) BytecodeModule::writeU32(out, static_cast<uint32_t>(val.asInt() & 0xFFFFFFFFULL));
                    else if (mode == 8) BytecodeModule::writeU64(out, static_cast<uint64_t>(val.asInt()));
                    else if (mode == 10) { // raw str / bytes / byte list
                        if (val.kind == ValKind::V_BYTES && val.bytesVal)
                            out.insert(out.end(), val.bytesVal->begin(), val.bytesVal->end());
                        else if (val.kind == ValKind::V_LIST && val.listVal) {
                            for (const auto& el : *val.listVal) out.push_back(static_cast<uint8_t>(el.asInt() & 0xFF));
                        } else {
                            std::string s = val.toString();
                            out.insert(out.end(), s.begin(), s.end());
                        }
                    } else if (mode == 11) { // u32 length + string bytes
                        std::string s = val.toString();
                        BytecodeModule::writeStr(out, s);
                    }
                    break;
                }
                case Op::BUF_PATCH: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    uint64_t val = static_cast<uint64_t>(pop().asInt());
                    int64_t rawOff = pop().asInt();
                    Value bufV = pop();
                    if (bufV.kind != ValKind::V_BYTES || !bufV.bytesVal)
                        throw std::runtime_error("'patch ... in <buf>' expects a byte buffer");
                    auto& out = *bufV.bytesVal;
                    if (rawOff < 0 || static_cast<size_t>(rawOff) > out.size() || w > out.size() - static_cast<size_t>(rawOff))
                        throw std::runtime_error("Buffer patch offset out of bounds: " + std::to_string(rawOff));
                    size_t off = static_cast<size_t>(rawOff);
                    for (uint8_t i = 0; i < w; ++i) out[off + i] = static_cast<uint8_t>((val >> (i * 8)) & 0xFF);
                    break;
                }
                case Op::SLICE_GET: {
                    Value endV = pop(), startV = pop(), target = pop();
                    Value res;
                    invokeBuiltin(mod, "slice", {target, startV, endV}, res);
                    stack.push_back(res);
                    break;
                }
                case Op::PROP_GET: {
                    uint32_t propIdx = BytecodeModule::readU32(code, codeSize, ip);
                    Value target = pop();
                    stack.push_back(evalProperty(target, mod.stringPool.at(propIdx)));
                    break;
                }
                case Op::INDEX_GET: {
                    Value idx = pop(), target = pop();
                    if (target.kind == ValKind::V_NULL && immuneNull) {
                        healLog.push_back("[healed:null_access] null[" + idx.toString() + "] -> " + immuneNullVal.toString());
                        stack.push_back(immuneNullVal);
                        break;
                    }
                    if (target.kind == ValKind::V_LIST) {
                        int64_t rawI = idx.asInt();
                        int64_t i = rawI;
                        if (i < 0) i += static_cast<int64_t>(target.listVal->size());
                        if (target.listVal->empty() && immuneClampIndex) {
                            healLog.push_back("[healed:bad_index] empty list[" + std::to_string(rawI) + "] -> null");
                            stack.push_back(Value::makeNull());
                            break;
                        }
                        if (i < 0 || static_cast<size_t>(i) >= target.listVal->size()) {
                            if (immuneClampIndex) {
                                size_t clamped = (i < 0) ? 0 : (target.listVal->size() - 1);
                                healLog.push_back("[healed:bad_index] list[" + std::to_string(rawI) + "] clamped to [" + std::to_string(clamped) + "]");
                                stack.push_back((*target.listVal)[clamped]);
                                break;
                            }
                            throw std::runtime_error("List index out of bounds: " + std::to_string(i));
                        }
                        stack.push_back((*target.listVal)[static_cast<size_t>(i)]);
                    } else if (target.kind == ValKind::V_MAP) {
                        auto it = target.mapVal->find(idx.toString());
                        stack.push_back(it != target.mapVal->end() ? it->second : Value::makeNull());
                    } else if (target.kind == ValKind::V_STR) {
                        int64_t rawI = idx.asInt();
                        int64_t i = rawI;
                        if (i < 0) i += static_cast<int64_t>(target.sVal.size());
                        if (target.sVal.empty() && immuneClampIndex) {
                            healLog.push_back("[healed:bad_index] empty str[" + std::to_string(rawI) + "] -> \"\"");
                            stack.push_back(Value::makeStr(""));
                            break;
                        }
                        if (i < 0 || static_cast<size_t>(i) >= target.sVal.size()) {
                            if (immuneClampIndex) {
                                size_t clamped = (i < 0) ? 0 : (target.sVal.size() - 1);
                                healLog.push_back("[healed:bad_index] str[" + std::to_string(rawI) + "] clamped to [" + std::to_string(clamped) + "]");
                                stack.push_back(Value::makeStr(std::string(1, target.sVal[clamped])));
                                break;
                            }
                            throw std::runtime_error("String index out of bounds");
                        }
                        stack.push_back(Value::makeStr(std::string(1, target.sVal[static_cast<size_t>(i)])));
                    } else if (target.kind == ValKind::V_BYTES) {
                        int64_t rawI = idx.asInt();
                        int64_t i = rawI;
                        if (i < 0) i += static_cast<int64_t>(target.bytesVal->size());
                        if (target.bytesVal->empty() && immuneClampIndex) {
                            healLog.push_back("[healed:bad_index] empty bytes[" + std::to_string(rawI) + "] -> 0");
                            stack.push_back(Value::makeInt(0));
                            break;
                        }
                        if (i < 0 || static_cast<size_t>(i) >= target.bytesVal->size()) {
                            if (immuneClampIndex) {
                                size_t clamped = (i < 0) ? 0 : (target.bytesVal->size() - 1);
                                healLog.push_back("[healed:bad_index] bytes[" + std::to_string(rawI) + "] clamped to [" + std::to_string(clamped) + "]");
                                stack.push_back(Value::makeInt((*target.bytesVal)[clamped]));
                                break;
                            }
                            throw std::runtime_error("Bytes index out of bounds");
                        }
                        stack.push_back(Value::makeInt((*target.bytesVal)[static_cast<size_t>(i)]));
                    } else throw std::runtime_error("Cannot index into " + target.typeName());
                    break;
                }
                case Op::INDEX_SET: {
                    Value val = pop(), idx = pop(), target = pop();
                    if (target.kind == ValKind::V_LIST) {
                        int64_t i = idx.asInt();
                        if (i < 0) i += static_cast<int64_t>(target.listVal->size());
                        if (i < 0 || static_cast<size_t>(i) >= target.listVal->size())
                            throw std::runtime_error("List index out of bounds");
                        (*target.listVal)[static_cast<size_t>(i)] = val;
                    } else if (target.kind == ValKind::V_MAP) {
                        (*target.mapVal)[idx.toString()] = val;
                    } else if (target.kind == ValKind::V_BYTES) {
                        int64_t i = idx.asInt();
                        if (i < 0) i += static_cast<int64_t>(target.bytesVal->size());
                        if (i < 0 || static_cast<size_t>(i) >= target.bytesVal->size())
                            throw std::runtime_error("Bytes index out of bounds");
                        (*target.bytesVal)[static_cast<size_t>(i)] = static_cast<uint8_t>(val.asInt() & 0xFF);
                    } else throw std::runtime_error("Cannot assign index on " + target.typeName());
                    break;
                }

                // --- Low-Level Hardware, RAM, Registers, Ports, VGA, Bootloader & OS Kernel Ops ---
                case Op::RAM_READ: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    size_t addr = checkRamAddr(pop().asInt(), w);
                    uint64_t v = 0;
                    for (uint8_t i = 0; i < w; ++i) v |= (static_cast<uint64_t>(hwRam[addr + i]) << (i * 8));
                    stack.push_back(Value::makeInt(static_cast<int64_t>(v)));
                    break;
                }
                case Op::RAM_WRITE: {
                    if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Direct RAM write blocked by Strict Zvan Sandbox!");
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    uint64_t v = static_cast<uint64_t>(pop().asInt());
                    size_t addr = checkRamAddr(pop().asInt(), w);
                    for (uint8_t i = 0; i < w; ++i) hwRam[addr + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
                    break;
                }
                case Op::RAM_PUT: {
                    if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Direct RAM write blocked by Strict Zvan Sandbox!");
                    Value data = pop(), addrV = pop();
                    std::vector<uint8_t> raw;
                    if (data.kind == ValKind::V_BYTES && data.bytesVal) raw = *data.bytesVal;
                    else {
                        std::string s = data.toString();
                        raw.assign(s.begin(), s.end());
                        raw.push_back(0);
                    }
                    size_t addr = checkRamAddr(addrV.asInt(), raw.size());
                    std::memcpy(hwRam.data() + addr, raw.data(), raw.size());
                    break;
                }
                case Op::RAM_FILL: {
                    if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Direct RAM write blocked by Strict Zvan Sandbox!");
                    uint8_t byteVal = static_cast<uint8_t>(pop().asInt() & 0xFF);
                    int64_t rawLen = pop().asInt();
                    if (rawLen < 0) throw std::runtime_error("Security Error: Negative length in RAM fill");
                    size_t len = static_cast<size_t>(rawLen);
                    size_t addr = checkRamAddr(pop().asInt(), len);
                    std::memset(hwRam.data() + addr, byteVal, len);
                    break;
                }
                case Op::RAM_COPY: {
                    if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Direct RAM copy blocked by Strict Zvan Sandbox!");
                    int64_t rawLen = pop().asInt();
                    if (rawLen < 0) throw std::runtime_error("Security Error: Negative length in RAM copy");
                    size_t len = static_cast<size_t>(rawLen);
                    size_t dst = checkRamAddr(pop().asInt(), len);
                    size_t src = checkRamAddr(pop().asInt(), len);
                    std::memmove(hwRam.data() + dst, hwRam.data() + src, len);
                    break;
                }
                case Op::REG_GET: {
                    uint8_t r = BytecodeModule::readU8(code, codeSize, ip);
                    stack.push_back(Value::makeInt(cpuRegs[r % 32]));
                    break;
                }
                case Op::REG_SET: {
                    uint8_t r = BytecodeModule::readU8(code, codeSize, ip);
                    cpuRegs[r % 32] = pop().asInt();
                    if (r == 8 && (cpuRegs[8] & 1)) osPm32 = true;
                    break;
                }
                case Op::PORT_OUT: {
                    if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Hardware port write blocked by Strict Zvan Sandbox!");
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    (void)w;
                    uint32_t val = static_cast<uint32_t>(pop().asInt());
                    uint16_t port = static_cast<uint16_t>(pop().asInt() & 0xFFFF);
                    ioPorts[port] = val;
                    if (port == 0x3F8) serialCom1Log.push_back(static_cast<char>(val & 0xFF));
                    break;
                }
                case Op::PORT_IN: {
                    uint8_t w = BytecodeModule::readU8(code, codeSize, ip);
                    (void)w;
                    uint16_t port = static_cast<uint16_t>(pop().asInt() & 0xFFFF);
                    if (port == 0x3FD) stack.push_back(Value::makeInt(0x20));
                    else stack.push_back(Value::makeInt(ioPorts[port]));
                    break;
                }
                case Op::VGA_SET: {
                    Value val = pop();
                    size_t cell = static_cast<size_t>(pop().asInt());
                    std::string s = (val.kind == ValKind::V_INT) ? std::string(1, static_cast<char>(val.iVal & 0xFF)) : val.toString();
                    for (size_t i = 0; i < s.size() && (VGA_BASE + (cell + i) * 2 + 1) < hwRam.size(); ++i) {
                        hwRam[VGA_BASE + (cell + i) * 2] = static_cast<uint8_t>(s[i]);
                        hwRam[VGA_BASE + (cell + i) * 2 + 1] = currentVgaAttr;
                    }
                    break;
                }
                case Op::VGA_GET: {
                    size_t cell = static_cast<size_t>(pop().asInt());
                    if (VGA_BASE + cell * 2 < hwRam.size()) {
                        char ch = static_cast<char>(hwRam[VGA_BASE + cell * 2]);
                        stack.push_back(Value::makeStr(std::string(1, ch)));
                    } else stack.push_back(Value::makeStr(""));
                    break;
                }
                case Op::VGA_AT: {
                    std::string s = pop().toString();
                    size_t row = static_cast<size_t>(pop().asInt());
                    size_t col = static_cast<size_t>(pop().asInt());
                    size_t cell = row * 80 + col;
                    for (size_t i = 0; i < s.size() && (VGA_BASE + (cell + i) * 2 + 1) < hwRam.size(); ++i) {
                        hwRam[VGA_BASE + (cell + i) * 2] = static_cast<uint8_t>(s[i]);
                        hwRam[VGA_BASE + (cell + i) * 2 + 1] = currentVgaAttr;
                    }
                    break;
                }
                case Op::SERIAL_WRITE: {
                    std::string s = pop().toString();
                    serialCom1Log += s;
                    break;
                }
                case Op::SCREEN_CLEAR: {
                    uint8_t bg = BytecodeModule::readU8(code, codeSize, ip);
                    currentVgaAttr = static_cast<uint8_t>((bg << 4) | (currentVgaAttr & 0x0F));
                    checkRamAddr(static_cast<int64_t>(VGA_BASE), 80 * 25 * 2);
                    for (size_t i = 0; i < 80 * 25; ++i) {
                        hwRam[VGA_BASE + i * 2] = ' ';
                        hwRam[VGA_BASE + i * 2 + 1] = currentVgaAttr;
                    }
                    break;
                }
                case Op::SCREEN_COLOR: {
                    uint8_t fg = BytecodeModule::readU8(code, codeSize, ip);
                    uint8_t bg = BytecodeModule::readU8(code, codeSize, ip);
                    currentVgaAttr = static_cast<uint8_t>((bg << 4) | (fg & 0x0F));
                    break;
                }
                case Op::WAIT_KEY: {
                    stack.push_back(Value::makeInt(13));
                    break;
                }
                case Op::CPU_INT: {
                    uint8_t vec = BytecodeModule::readU8(code, codeSize, ip);
                    std::string hInt = "__zvan_int_" + std::to_string(vec);
                    std::string hIrq = "__zvan_irq_" + std::to_string(vec);
                    std::string hFlt = "__zvan_fault_" + std::to_string(vec);
                    auto it = funcTable.find(hInt);
                    if (it == funcTable.end()) it = funcTable.find(hIrq);
                    if (it == funcTable.end()) it = funcTable.find(hFlt);
                    if (it != funcTable.end()) {
                        const FunctionInfo& fn = it->second;
                        size_t base = locals.size();
                        locals.resize(base + fn.localCount, Value::makeNull());
                        frames.push_back({ip, base, fn.localCount, fn.name.c_str()});
                        curLocalsBase = base;
                        ip = fn.codeOffset;
                    } else if (vec == 0x10 && ((cpuRegs[0] >> 8) & 0xFF) == 0x0E) {
                        outStream << static_cast<char>(cpuRegs[0] & 0xFF);
                    }
                    break;
                }
                case Op::CPU_HALT: {
                    return stack.empty() ? Value::makeInt(0) : pop();
                }
                case Op::OS_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { osA20 = true; ioPorts[0x92] |= 2; }
                    else if (sub == 2) { osGdt = true; }
                    else if (sub == 3) { osPm32 = true; cpuRegs[8] |= 1; cpuRegs[7] = 0x90000; }
                    else if (sub == 4) { osPic = true; }
                    else if (sub == 5) { osIdt = true; }
                    else if (sub == 6) { osTimerHz = pop().asInt(); }
                    else if (sub == 7) { osInterrupts = false; }
                    else if (sub == 8) { osInterrupts = true; }
                    else if (sub == 9) { osPaging = true; cpuRegs[8] |= 0x80000000LL; }
                    break;
                }
                case Op::TRY_PUSH: {
                    uint32_t catchIp = BytecodeModule::readU32(code, codeSize, ip);
                    tryStack.push_back({catchIp, stack.size(), frames.size(), locals.size()});
                    break;
                }
                case Op::TRY_POP: {
                    if (!tryStack.empty()) tryStack.pop_back();
                    break;
                }
                case Op::ALLOC_RAW: {
                    int64_t req = pop().asInt();
                    if (req < 0) throw std::runtime_error("Security Error: Negative allocation size");
                    size_t sz = static_cast<size_t>(std::max<int64_t>(1, req));
                    sz = (sz + 15) & ~static_cast<size_t>(15); // 16-byte align
                    size_t addr = 0;
                    bool reused = false;
                    for (size_t fi = 0; fi < rawFreeList.size(); ++fi) {
                        if (rawFreeList[fi].second >= sz) {
                            addr = rawFreeList[fi].first;
                            size_t blkSz = rawFreeList[fi].second;
                            rawFreeList.erase(rawFreeList.begin() + static_cast<ptrdiff_t>(fi));
                            rawAllocSizes[addr] = blkSz;
                            reused = true;
                            break;
                        }
                    }
                    if (!reused) {
                        addr = checkRamAddr(static_cast<int64_t>(rawArenaBump), sz);
                        rawArenaBump = addr + sz;
                        rawAllocSizes[addr] = sz;
                    }
                    stack.push_back(Value::makeInt(static_cast<int64_t>(addr)));
                    break;
                }
                case Op::RDTSC: {
                    Value cyc;
                    invokeBuiltin(mod, "rdtsc", {}, cyc);
                    stack.push_back(cyc);
                    break;
                }
                case Op::RAW_ASM: {
                    uint16_t len = BytecodeModule::readU16(code, codeSize, ip);
                    ip += len; // Raw hardware opcode slice skipped safely in high-level VM simulation
                    break;
                }

                case Op::PRINT: {
                    uint16_t count = BytecodeModule::readU16(code, codeSize, ip);
                    std::vector<Value> args(count);
                    for (int i = static_cast<int>(count) - 1; i >= 0; --i) args[static_cast<size_t>(i)] = pop();
                    std::lock_guard<std::mutex> ioLk(concState->ioMtx);
                    for (size_t i = 0; i < args.size(); ++i) {
                        if (i > 0) outStream << " ";
                        outStream << args[i].toString();
                    }
                    outStream << "\n";
                    break;
                }
                case Op::CALL: {
                    uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                    uint16_t argCount = BytecodeModule::readU16(code, codeSize, ip);
                    const FunctionInfo* fnPtr = (nameIdx < spSz) ? fastFuncs[nameIdx] : nullptr;
                    if (__builtin_expect(fnPtr != nullptr, 1)) {
                        if (__builtin_expect(frames.size() >= maxCallDepth, 0))
                            throw std::runtime_error("Security Error: Maximum call stack depth (" + std::to_string(maxCallDepth) + ") exceeded!");
                        if (__builtin_expect(argCount != fnPtr->arity, 0))
                            throw std::runtime_error("Function '" + fnPtr->name + "' expects " +
                                std::to_string(fnPtr->arity) + " args, got " + std::to_string(argCount));
                        if (__builtin_expect(stack.sz < argCount, 0))
                            throw std::runtime_error("VM stack underflow on CALL");
                        size_t base = locals.sz;
                        locals.growForCall(base, fnPtr->localCount, argCount);
                        size_t argStart = stack.sz - argCount;
                        for (uint16_t i = 0; i < argCount; ++i) {
                            Value& src = stack.buf[argStart + i];
                            if (__builtin_expect(src.kind <= ValKind::V_FLOAT, 1)) {
                                locals.buf[base + i].assignFast(src);
                            } else {
                                locals.buf[base + i] = std::move(src);
                                src.kind = ValKind::V_NULL;
                            }
                        }
                        stack.sz = argStart;
                        frames.push_back({ip, base, fnPtr->localCount, fnPtr->name.c_str()});
                        curLocalsBase = base;
                        ip = fnPtr->codeOffset;
                        break;
                    }

                    const std::string& fnName = mod.stringPool.at(nameIdx);
                    std::vector<Value> args(argCount);
                    for (int i = static_cast<int>(argCount) - 1; i >= 0; --i) args[static_cast<size_t>(i)] = pop();

                    {
                        Value retVal;
                        auto eit = vmExternFuncs.find(fnName);
                        if (eit != vmExternFuncs.end()) {
                            if (sandboxLevel >= 1) throw std::runtime_error("Security Error: External DLL FFI blocked by Zvan Sandbox!");
#ifdef _WIN32
                            HMODULE hMod = LoadLibraryA(eit->second.dllName.c_str());
                            if (!hMod) throw std::runtime_error("FFI Error: Cannot load DLL '" + eit->second.dllName + "'");
                            FARPROC proc = GetProcAddress(hMod, eit->second.symbolName.c_str());
                            if (!proc) throw std::runtime_error("FFI Error: Symbol '" + eit->second.symbolName + "' not found in " + eit->second.dllName);
                            std::vector<std::string> strKeep;
                            strKeep.reserve(args.size());
                            uint64_t a[4] = {0, 0, 0, 0};
                            for (size_t ai = 0; ai < args.size() && ai < 4; ++ai) {
                                if (args[ai].kind == ValKind::V_STR) {
                                    strKeep.push_back(args[ai].sVal);
                                    a[ai] = reinterpret_cast<uint64_t>(strKeep.back().c_str());
                                } else {
                                    a[ai] = static_cast<uint64_t>(args[ai].asInt());
                                }
                            }
                            using Fn4 = int64_t(__stdcall*)(uint64_t, uint64_t, uint64_t, uint64_t);
                            int64_t rv = reinterpret_cast<Fn4>(proc)(a[0], a[1], a[2], a[3]);
                            retVal = Value::makeInt(rv);
#else
                            throw std::runtime_error("FFI Error: Dynamic DLL FFI in VM is available on Windows");
#endif
                        } else if (!invokeBuiltin(mod, fnName, args, retVal)) {
                            throw std::runtime_error("Unknown function: " + fnName);
                        }
                        stack.push_back(retVal);
                        if (stack.back().kind == ValKind::V_LIST || stack.back().kind == ValKind::V_MAP)
                            trackHeapObject(stack.back());
                    }
                    break;
                }
                case Op::RET: {
                    if (__builtin_expect(frames.empty(), 0)) return pop();
                    CallFrame fr = frames.back();
                    frames.pop_back();
                    locals.resize(fr.localsBase);
                    curLocalsBase = frames.empty() ? 0 : frames.back().localsBase;
                    ip = fr.returnIp;
                    break;
                }
                case Op::DEF_FORMAT: {
                    requireVmImport(mod, "format definition");
                    uint32_t fmtIdx = BytecodeModule::readU32(code, codeSize, ip);
                    const auto& fmt = mod.formats.at(fmtIdx);
                    registeredFormats[fmt.name] = fmt;
                    break;
                }
                case Op::HALT: {
                    return stack.empty() ? Value::makeInt(0) : pop();
                }
                case Op::CONST_LOCK: {
                    uint32_t idx = BytecodeModule::readU32(code, codeSize, ip);
                    constGlobals.insert(mod.stringPool.at(idx));
                    if (idx < spSz) fastConstFlag[idx] = 1;
                    break;
                }
                case Op::SANDBOX_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { sandboxLevel = std::max(sandboxLevel, 1); }
                    else if (sub == 2) {
                        sandboxLevel = 2;
                        if (maxVmSteps == 0) maxVmSteps = vmSteps + 200000;
                        if (maxHeapObjects == 0) maxHeapObjects = 50000;
                    } else if (sub == 3) {
                        if (sandboxLocked)
                            throw std::runtime_error("Security Error: Sandbox is permanently locked and cannot be disabled!");
                        sandboxLevel = 0; maxVmSteps = 0; maxHeapObjects = 0;
                    } else if (sub == 4) {
                        int64_t lim = pop().asInt();
                        if (sandboxLocked && (lim <= 0 || (maxVmSteps > 0 && vmSteps + static_cast<uint64_t>(lim) > maxVmSteps)))
                            throw std::runtime_error("Security Error: Sandbox is locked — cannot raise or disable step limit!");
                        maxVmSteps = (lim <= 0) ? 0 : (vmSteps + static_cast<uint64_t>(lim));
                    } else if (sub == 5) {
                        int64_t lim = pop().asInt();
                        if (sandboxLocked && (lim <= 0 || (maxHeapObjects > 0 && static_cast<size_t>(lim) > maxHeapObjects)))
                            throw std::runtime_error("Security Error: Sandbox is locked — cannot raise or disable memory limit!");
                        maxHeapObjects = (lim <= 0) ? 0 : static_cast<size_t>(lim);
                    } else if (sub == 6) {
                        sandboxLocked = true;
                        if (sandboxLevel < 1) sandboxLevel = 1;
                    }
                    break;
                }
                case Op::CALL_METHOD: {
                    uint32_t mIdx = BytecodeModule::readU32(code, codeSize, ip);
                    uint16_t argc = BytecodeModule::readU16(code, codeSize, ip);
                    const std::string& mName = mod.stringPool.at(mIdx);

                    std::vector<Value> args(argc);
                    for (int i = static_cast<int>(argc) - 1; i >= 0; --i) args[static_cast<size_t>(i)] = pop();
                    Value recv = pop();

                    // 1) OOP Class method dispatch (`ClassName::method(self, args...)`)
                    if (recv.kind == ValKind::V_MAP && recv.mapVal) {
                        auto cit = recv.mapVal->find("__class__");
                        if (cit != recv.mapVal->end()) {
                            std::string fullFn = cit->second.toString() + "::" + mName;
                            auto fit = funcTable.find(fullFn);
                            if (fit != funcTable.end()) {
                                if (frames.size() >= maxCallDepth)
                                    throw std::runtime_error("Security Error: Maximum call stack depth exceeded!");
                                const auto& fn = fit->second;
                                if (argc + 1 != fn.arity)
                                    throw std::runtime_error("Method '" + mName + "' expects " +
                                        std::to_string(fn.arity > 0 ? fn.arity - 1 : 0) + " args, got " + std::to_string(argc));
                                size_t base = locals.size();
                                locals.resize(base + fn.localCount, Value::makeNull());
                                locals[base] = recv; // self!
                                for (uint16_t i = 0; i < argc; ++i) locals[base + 1 + i] = args[i];
                                frames.push_back({ip, base, fn.localCount, fn.name.c_str()});
                                curLocalsBase = base;
                                ip = fn.codeOffset;
                                break;
                            }
                        }
                    }

                    // 2) Built-in fluent methods on strings, lists, maps (`s.upper()`, `s.split(",")`, `lst.join("-")`)
                    std::vector<Value> bArgs;
                    bArgs.push_back(recv);
                    bArgs.insert(bArgs.end(), args.begin(), args.end());
                    Value outVal;
                    if (invokeBuiltin(mod, mName, bArgs, outVal)) {
                        stack.push_back(outVal);
                        break;
                    }
                    if (argc == 0) {
                        stack.push_back(evalProperty(recv, mName));
                        break;
                    }
                    throw std::runtime_error("Unknown method '" + mName + "' on " + recv.typeName());
                }
                case Op::LIST_POP: {
                    Value lst = pop();
                    if (lst.kind != ValKind::V_LIST || !lst.listVal)
                        throw std::runtime_error("pop from expects a list/stack");
                    if (lst.listVal->empty())
                        throw std::runtime_error("Stack underflow: cannot pop from empty list");
                    Value top = std::move(lst.listVal->back());
                    lst.listVal->pop_back();
                    stack.push_back(std::move(top));
                    break;
                }
                case Op::HW_CTRL: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        stack.push_back(Value::makeInt(0x756E6547));
                    } else if (sub == 2) {
                        stack.push_back(Value::makeInt(osInterrupts ? 0x202 : 0x002));
                    } else if (sub == 5) {
                        if (sandboxLevel >= 1) throw std::runtime_error("Security Error: Hardware reboot blocked by Zvan Sandbox!");
                        ioPorts[0x64] = 0xFE;
                    }
                    break;
                }
                case Op::HW_DESC: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    int64_t v = pop().asInt();
                    if (sub == 1) { gdtBaseAddr = static_cast<uint64_t>(v); osGdt = true; }
                    else if (sub == 2) { idtBaseAddr = static_cast<uint64_t>(v); osIdt = true; }
                    else if (sub == 3) { taskRegSel = static_cast<uint16_t>(v & 0xFFFF); }
                    break;
                }
                case Op::HW_PAGE_MAP: {
                    uint8_t flags = BytecodeModule::readU8(code, codeSize, ip);
                    uint64_t phys = static_cast<uint64_t>(pop().asInt());
                    uint64_t virt = static_cast<uint64_t>(pop().asInt());
                    pageTable[virt & ~0xFFFULL] = (phys & ~0xFFFULL) | flags;
                    break;
                }
                case Op::HW_CTX_SWITCH: {
                    size_t toAddr = checkRamAddr(pop().asInt(), 64);
                    size_t fromAddr = checkRamAddr(pop().asInt(), 64);
                    for (int i = 0; i < 8; ++i) {
                        uint64_t v = static_cast<uint64_t>(cpuRegs[i]);
                        for (int b = 0; b < 8; ++b) hwRam[fromAddr + i * 8 + b] = static_cast<uint8_t>((v >> (b * 8)) & 0xFF);
                    }
                    for (int i = 0; i < 8; ++i) {
                        uint64_t v = 0;
                        for (int b = 0; b < 8; ++b) v |= (static_cast<uint64_t>(hwRam[toAddr + i * 8 + b]) << (b * 8));
                        if (v != 0) cpuRegs[i] = static_cast<int64_t>(v);
                    }
                    break;
                }
                case Op::HW_ATOMIC_ADD: {
                    uint8_t isGlob = BytecodeModule::readU8(code, codeSize, ip);
                    if (isGlob) {
                        uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                        int64_t delta = pop().asInt();
                        const std::string& gname = mod.stringPool.at(nameIdx);
                        if (constGlobals.count(gname)) throw std::runtime_error("Security Error: Cannot atomically modify constant '" + gname + "'");
                        int64_t cur = globals.count(gname) ? globals[gname].asInt() : 0;
                        globals[gname] = Value::makeInt(cur + delta);
                    } else {
                        int64_t delta = pop().asInt();
                        size_t addr = checkRamAddr(pop().asInt(), 8);
                        uint64_t cur = 0;
                        for (int b = 0; b < 8; ++b) cur |= (static_cast<uint64_t>(hwRam[addr + b]) << (b * 8));
                        cur += static_cast<uint64_t>(delta);
                        for (int b = 0; b < 8; ++b) hwRam[addr + b] = static_cast<uint8_t>((cur >> (b * 8)) & 0xFF);
                    }
                    break;
                }
                case Op::HW_MUTEX_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    uint32_t nameIdx = BytecodeModule::readU32(code, codeSize, ip);
                    const std::string& gname = mod.stringPool.at(nameIdx);
                    globals[gname] = Value::makeInt(sub == 1 ? 1 : 0);
                    break;
                }
                case Op::HW_MSR_READ: {
                    uint32_t msrId = static_cast<uint32_t>(pop().asInt());
                    stack.push_back(Value::makeInt(cpuMsrs.count(msrId) ? static_cast<int64_t>(cpuMsrs[msrId]) : 0));
                    break;
                }
                case Op::HW_MSR_WRITE: {
                    uint64_t val = static_cast<uint64_t>(pop().asInt());
                    uint32_t msrId = static_cast<uint32_t>(pop().asInt());
                    cpuMsrs[msrId] = val;
                    break;
                }
                case Op::HW_STACK_PUSH: {
                    hwCpuStack.push_back(pop().asInt());
                    cpuRegs[7] -= 8;
                    break;
                }
                case Op::HW_STACK_POP: {
                    if (hwCpuStack.empty()) throw std::runtime_error("Hardware CPU stack underflow on pop");
                    int64_t v = hwCpuStack.back();
                    hwCpuStack.pop_back();
                    cpuRegs[7] += 8;
                    stack.push_back(Value::makeInt(v));
                    break;
                }
                case Op::HW_OS_MODE: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { osLongMode64 = true; osPm32 = true; osPaging = true; cpuRegs[11] |= 0x20; cpuMsrs[0xC0000080U] |= 0x100; }
                    else if (sub == 2) { int64_t entry = pop().asInt(); cpuRing = 3; cpuRegs[0] = entry; }
                    else if (sub == 3) { cpuRing = 3; }
                    else if (sub == 4) { int64_t mode = pop().asInt(); cpuRegs[0] = mode; }
                    else if (sub == 5) { int64_t addr = pop().asInt(); int64_t secs = pop().asInt(); checkRamAddr(addr, static_cast<size_t>(std::max<int64_t>(1, secs) * 512)); }
                    else if (sub == 6) { size_t addr = checkRamAddr(pop().asInt(), 24); hwRam[addr] = 1; }
                    break;
                }
                case Op::FN_ADDR: {
                    uint32_t fnIdx = BytecodeModule::readU32(code, codeSize, ip);
                    const std::string& fnName = mod.stringPool.at(fnIdx);
                    auto it = funcTable.find(fnName);
                    if (it == funcTable.end()) throw std::runtime_error("addr of: unknown function '" + fnName + "'");
                    stack.push_back(Value::makeInt(static_cast<int64_t>(it->second.codeOffset)));
                    break;
                }
                case Op::HW_SIMD: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    size_t srcB = checkRamAddr(pop().asInt(), 16);
                    size_t srcA = checkRamAddr(pop().asInt(), 16);
                    size_t dst  = checkRamAddr(pop().asInt(), 16);
                    if (sub == 1 || sub == 2) {
                        for (int lane = 0; lane < 4; ++lane) {
                            uint32_t a = 0, b = 0;
                            std::memcpy(&a, hwRam.data() + srcA + lane * 4, 4);
                            std::memcpy(&b, hwRam.data() + srcB + lane * 4, 4);
                            uint32_t r = (sub == 1) ? (a + b) : (a - b);
                            std::memcpy(hwRam.data() + dst + lane * 4, &r, 4);
                        }
                    } else if (sub == 3) {
                        for (int i = 0; i < 16; ++i)
                            hwRam[dst + i] = static_cast<uint8_t>(hwRam[srcA + i] ^ hwRam[srcB + i]);
                    }
                    break;
                }
                case Op::HW_PCI_READ: {
                    uint32_t reg  = static_cast<uint32_t>(pop().asInt()) & 0xFC;
                    uint32_t func = static_cast<uint32_t>(pop().asInt()) & 7;
                    uint32_t dev  = static_cast<uint32_t>(pop().asInt()) & 31;
                    uint32_t bus  = static_cast<uint32_t>(pop().asInt()) & 255;
                    // Simulated QEMU/PC PCI Bus: 0:0:0 = Intel 440FX (0x12378086), 0:1:0 = PIIX3 ISA (0x70008086)
                    uint32_t val = 0xFFFFFFFFU;
                    if (bus == 0 && dev == 0 && func == 0 && reg == 0) val = 0x12378086U;
                    else if (bus == 0 && dev == 1 && func == 0 && reg == 0) val = 0x70008086U;
                    else if (bus == 0 && dev == 2 && func == 0 && reg == 0) val = 0x11111234U; // Bochs/QEMU VGA
                    stack.push_back(Value::makeInt(static_cast<int64_t>(val)));
                    break;
                }
                case Op::HW_DISK_IO: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    size_t addr = checkRamAddr(pop().asInt(), 512);
                    uint32_t lba = static_cast<uint32_t>(pop().asInt());
                    if (sub == 1) {
                        auto it = virtualAtaDisk.find(lba);
                        if (it != virtualAtaDisk.end()) {
                            std::memcpy(hwRam.data() + addr, it->second.data(), 512);
                        } else {
                            std::memset(hwRam.data() + addr, 0, 512);
                            if (lba == 0) { hwRam[addr + 510] = 0x55; hwRam[addr + 511] = 0xAA; }
                        }
                    } else if (sub == 2) {
                        if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Raw disk write blocked by Strict Sandbox!");
                        std::vector<uint8_t> sec(hwRam.data() + addr, hwRam.data() + addr + 512);
                        virtualAtaDisk[lba] = std::move(sec);
                    }
                    break;
                }
                // --- v9.0 Ultra-Easy Networking, Concurrency, Native File I/O, OS Graphics & Disk FS ---
                case Op::NET_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // route_add(path, fnName)
                        std::string fnName = pop().toString();
                        std::string path = pop().toString();
                        webRoutes[path] = fnName;
                    } else if (sub == 2) { // serve_start(port, bgFlag)
                        int64_t bg = pop().asInt();
                        int port = static_cast<int>(pop().asInt());
                        if (port <= 0 || port > 65535) throw std::runtime_error("Network Error: Invalid server port " + std::to_string(port));
                        if (sandboxLevel >= 1) throw std::runtime_error("Security Error: Web server blocked by Zvan Sandbox!");
                        zvanEnsureSocketsInit();
                        stopWebServer();
                        ZvanSock srv = socket(AF_INET, SOCK_STREAM, 0);
                        if (srv == ZVAN_INVALID_SOCK) throw std::runtime_error("Network Error: Could not open server socket");
                        int opt = 1;
                        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
                        sockaddr_in addr{};
                        addr.sin_family = AF_INET;
                        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        addr.sin_port = htons(static_cast<uint16_t>(port));
                        if (bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
                            zvanCloseSock(srv);
                            throw std::runtime_error("Network Error: Cannot bind port " + std::to_string(port));
                        }
                        if (listen(srv, 16) != 0) {
                            zvanCloseSock(srv);
                            throw std::runtime_error("Network Error: listen() failed");
                        }
                        webListenSock = srv;
                        webRunning.store(true);

                        // Deep-copy module, routes, globals & security settings for race-free worker dispatch!
                        BytecodeModule modCopy = mod;
                        auto routesCopy = webRoutes;
                        auto globalsCopy = deepCloneGlobals(globals);
                        auto constCopy = constGlobals;
                        int sbLevel = sandboxLevel;
                        bool sbLock = sandboxLocked;
                        uint64_t sbMaxSteps = maxVmSteps;
                        size_t sbMaxHeap = maxHeapObjects;
                        auto sharedConc = concState;
                        auto serveLoop = [this, modCopy, routesCopy, globalsCopy, constCopy, sbLevel, sbLock, sbMaxSteps, sbMaxHeap, sharedConc, srv]() {
                            std::map<std::string, FunctionInfo> ftab;
                            for (const auto& f : modCopy.functions) ftab[f.name] = f;
                            while (webRunning.load()) {
                                sockaddr_in cliAddr{};
#ifdef _WIN32
                                int cliLen = sizeof(cliAddr);
#else
                                socklen_t cliLen = sizeof(cliAddr);
#endif
                                ZvanSock cli = accept(srv, reinterpret_cast<sockaddr*>(&cliAddr), &cliLen);
                                if (cli == ZVAN_INVALID_SOCK) {
                                    if (!webRunning.load()) break;
                                    continue;
                                }
                                zvanSetSockTimeout(cli, 5000);
                                std::string rawReq;
                                char rbuf[4096];
                                size_t hdrEnd = std::string::npos;
                                size_t contentLen = 0;
                                bool parsedCL = false;
                                while (rawReq.size() < 4 * 1024 * 1024) {
                                    int rn = recv(cli, rbuf, sizeof(rbuf), 0);
                                    if (rn <= 0) break;
                                    rawReq.append(rbuf, static_cast<size_t>(rn));
                                    if (hdrEnd == std::string::npos) {
                                        hdrEnd = rawReq.find("\r\n\r\n");
                                        if (hdrEnd != std::string::npos && !parsedCL) {
                                            parsedCL = true;
                                            std::string hdrLower = toLower(rawReq.substr(0, hdrEnd));
                                            size_t clPos = hdrLower.find("content-length:");
                                            if (clPos != std::string::npos) {
                                                size_t vStart = clPos + 15;
                                                while (vStart < hdrLower.size() && hdrLower[vStart] == ' ') vStart++;
                                                try { contentLen = static_cast<size_t>(std::stoull(hdrLower.substr(vStart))); } catch (...) { contentLen = 0; }
                                                if (contentLen > 4 * 1024 * 1024) contentLen = 4 * 1024 * 1024;
                                            }
                                        }
                                    }
                                    if (hdrEnd != std::string::npos && rawReq.size() >= hdrEnd + 4 + contentLen) break;
                                }
                                if (!rawReq.empty()) {
                                    std::string reqMethod = "GET";
                                    std::string fullPath = "/";
                                    std::string reqPath = "/";
                                    std::string reqQuery;
                                    std::string reqBody;
                                    size_t sp1 = rawReq.find(' ');
                                    if (sp1 != std::string::npos) {
                                        reqMethod = rawReq.substr(0, sp1);
                                        size_t sp2 = rawReq.find(' ', sp1 + 1);
                                        if (sp2 != std::string::npos) fullPath = rawReq.substr(sp1 + 1, sp2 - sp1 - 1);
                                    }
                                    size_t qpos = fullPath.find('?');
                                    if (qpos != std::string::npos) {
                                        reqPath = fullPath.substr(0, qpos);
                                        reqQuery = fullPath.substr(qpos + 1);
                                    } else {
                                        reqPath = fullPath;
                                    }
                                    if (hdrEnd != std::string::npos) reqBody = rawReq.substr(hdrEnd + 4, contentLen);

                                    std::string respBody = "404 Not Found";
                                    std::string status = "404 Not Found";
                                    auto rit = routesCopy.find(reqPath);
                                    if (rit != routesCopy.end()) {
                                        auto fit = ftab.find(rit->second);
                                        if (fit != ftab.end()) {
                                            ZvanVM childVm(outStream, true);
                                            childVm.globals = deepCloneGlobals(globalsCopy);
                                            childVm.constGlobals = constCopy;
                                            childVm.sandboxLevel = sbLevel;
                                            childVm.sandboxLocked = sbLock;
                                            childVm.maxVmSteps = sbMaxSteps;
                                            childVm.maxHeapObjects = sbMaxHeap;
                                            childVm.concState = sharedConc;
                                            childVm.globals["req_method"] = Value::makeStr(reqMethod);
                                            childVm.globals["req_path"]   = Value::makeStr(reqPath);
                                            childVm.globals["req_query"]  = Value::makeStr(reqQuery);
                                            childVm.globals["req_body"]   = Value::makeStr(reqBody);
                                            try {
                                                childVm.run(modCopy, fit->second.codeOffset, fit->second.localCount);
                                                respBody = childVm.activeReplyBody;
                                                status = "200 OK";
                                            } catch (const std::exception& e) {
                                                respBody = std::string("500 Error: ") + e.what();
                                                status = "500 Internal Server Error";
                                            }
                                        }
                                    }
                                    std::ostringstream httpResp;
                                    httpResp << "HTTP/1.1 " << status << "\r\n"
                                             << "Content-Type: text/plain\r\n"
                                             << "Content-Length: " << respBody.size() << "\r\n"
                                             << "Connection: close\r\n\r\n"
                                             << respBody;
                                    std::string hs = httpResp.str();
                                    zvanSendAll(cli, hs.data(), hs.size());
                                }
                                zvanCloseSock(cli);
                            }
                        };
                        if (bg != 0) {
                            webThread = std::thread(serveLoop);
                        } else {
                            serveLoop();
                        }
                    } else if (sub == 3) { // serve_stop
                        stopWebServer();
                    } else if (sub == 4) { // fetch(url)
                        std::string url = pop().toString();
                        if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Network fetch blocked by Strict Sandbox!");
                        stack.push_back(Value::makeStr(zvanHttpRequest("GET", url, "")));
                    } else if (sub == 5) { // post(url, body)
                        std::string body = pop().toString();
                        std::string url = pop().toString();
                        if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Network post blocked by Strict Sandbox!");
                        stack.push_back(Value::makeStr(zvanHttpRequest("POST", url, body)));
                    } else if (sub == 6) { // reply(body)
                        activeReplyBody = pop().toString();
                    }
                    break;
                }
                case Op::CONC_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // make_channel
                        stack.push_back(Value::makeInt(concState->createChannel()));
                    } else if (sub == 2) { // send(val, chanId)
                        int64_t chId = pop().asInt();
                        Value val = pop();
                        concState->send(chId, val);
                    } else if (sub == 3) { // take(chanId)
                        int64_t chId = pop().asInt();
                        stack.push_back(concState->take(chId));
                    } else if (sub == 4) { // spawn_fn(fnName)
                        std::string fnName = pop().toString();
                        auto fit = funcTable.find(fnName);
                        if (fit == funcTable.end()) throw std::runtime_error("Unknown background task function: " + fnName);
                        FunctionInfo finfo = fit->second;
                        BytecodeModule modCopy = mod;
                        auto globalsCopy = deepCloneGlobals(globals);
                        auto constCopy = constGlobals;
                        int sbLevel = sandboxLevel;
                        bool sbLock = sandboxLocked;
                        uint64_t sbMaxSteps = maxVmSteps;
                        size_t sbMaxHeap = maxHeapObjects;
                        auto sharedConc = concState;
                        bgThreads.emplace_back([this, modCopy, globalsCopy, constCopy, sbLevel, sbLock, sbMaxSteps, sbMaxHeap, sharedConc, finfo]() {
                            ZvanVM childVm(outStream, true);
                            childVm.globals = deepCloneGlobals(globalsCopy);
                            childVm.constGlobals = constCopy;
                            childVm.sandboxLevel = sbLevel;
                            childVm.sandboxLocked = sbLock;
                            childVm.maxVmSteps = sbMaxSteps;
                            childVm.maxHeapObjects = sbMaxHeap;
                            childVm.concState = sharedConc;
                            try {
                                childVm.run(modCopy, finfo.codeOffset, finfo.localCount);
                            } catch (...) {}
                        });
                    } else if (sub == 5) { // wait_all
                        waitAllThreads();
                    }
                    break;
                }
                case Op::FILE_IO_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // save(text, path)
                        std::string path = pop().toString();
                        std::string text = pop().toString();
                        checkSafePath(path, true);
                        std::vector<uint8_t> bytes(text.begin(), text.end());
                        writeAllBytes(path, bytes);
                    } else if (sub == 2) { // load(path)
                        std::string path = pop().toString();
                        checkSafePath(path, false);
                        auto bytes = readAllBytes(path);
                        stack.push_back(Value::makeStr(std::string(bytes.begin(), bytes.end())));
                    }
                    break;
                }
                case Op::OS_GFX_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // draw_pixel(x, y, color)
                        uint32_t col = static_cast<uint32_t>(pop().asInt());
                        int64_t y = pop().asInt();
                        int64_t x = pop().asInt();
                        if (x >= 0 && y >= 0 && x < static_cast<int64_t>(fbWidth) && y < static_cast<int64_t>(fbHeight)) {
                            uint64_t key = (static_cast<uint64_t>(y) << 32) | static_cast<uint64_t>(x);
                            fbPixels[key] = col;
                            size_t vgaOff = 0xA0000 + static_cast<size_t>(y * fbWidth + x);
                            if (vgaOff < hwRam.size()) hwRam[vgaOff] = static_cast<uint8_t>(col & 0xFF);
                        }
                    } else if (sub == 2) { // draw_box(x, y, w, h, color)
                        uint32_t col = static_cast<uint32_t>(pop().asInt());
                        int64_t h = pop().asInt();
                        int64_t w = pop().asInt();
                        int64_t y0 = pop().asInt();
                        int64_t x0 = pop().asInt();
                        fbBoxesDrawn++;
                        for (int64_t dy = 0; dy < h && dy < 200; ++dy) {
                            for (int64_t dx = 0; dx < w && dx < 320; ++dx) {
                                int64_t x = x0 + dx, y = y0 + dy;
                                if (x >= 0 && y >= 0 && x < static_cast<int64_t>(fbWidth) && y < static_cast<int64_t>(fbHeight)) {
                                    uint64_t key = (static_cast<uint64_t>(y) << 32) | static_cast<uint64_t>(x);
                                    fbPixels[key] = col;
                                    size_t vgaOff = 0xA0000 + static_cast<size_t>(y * fbWidth + x);
                                    if (vgaOff < hwRam.size()) hwRam[vgaOff] = static_cast<uint8_t>(col & 0xFF);
                                }
                            }
                        }
                    } else if (sub == 3) { // read_key
                        int64_t keyVal = ioPorts.count(0x60) ? static_cast<int64_t>(ioPorts[0x60]) : 65; // default 'A' (65)
                        stack.push_back(Value::makeInt(keyVal));
                    } else if (sub == 4) { // screen info
                        Value m = Value::makeMap();
                        (*m.mapVal)["width"]  = Value::makeInt(fbWidth);
                        (*m.mapVal)["height"] = Value::makeInt(fbHeight);
                        (*m.mapVal)["pixels"] = Value::makeInt(static_cast<int64_t>(fbPixels.size()));
                        (*m.mapVal)["boxes"]  = Value::makeInt(static_cast<int64_t>(fbBoxesDrawn));
                        (*m.mapVal)["mode"]   = Value::makeStr(osLongMode64 ? "64bit-long" : (osPm32 ? "32bit-pm" : "real"));
                        stack.push_back(m);
                        trackHeapObject(stack.back());
                    }
                    break;
                }
                case Op::OS_DISK_FS: {
                    // ZvanFS on ATA PIO sectors: LBA 10 = Superblock ("ZVFS"), LBA 11 = File Table (16 x 32B), LBA 12+ = Data
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // format
                        if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Disk FS format blocked by Strict Sandbox!");
                        std::vector<uint8_t> sb(512, 0);
                        sb[0]='Z'; sb[1]='V'; sb[2]='F'; sb[3]='S';
                        virtualAtaDisk[10] = std::move(sb);
                        virtualAtaDisk[11] = std::vector<uint8_t>(512, 0);
                    } else if (sub == 2) { // save(name, text)
                        std::string text = pop().toString();
                        std::string name = pop().toString();
                        if (sandboxLevel >= 2) throw std::runtime_error("Security Error: Disk FS write blocked by Strict Sandbox!");
                        if (virtualAtaDisk.find(11) == virtualAtaDisk.end()) {
                            std::vector<uint8_t> sb(512, 0);
                            sb[0]='Z'; sb[1]='V'; sb[2]='F'; sb[3]='S';
                            virtualAtaDisk[10] = std::move(sb);
                            virtualAtaDisk[11] = std::vector<uint8_t>(512, 0);
                        }
                        auto& tbl = virtualAtaDisk[11];
                        int slot = -1;
                        for (int i = 0; i < 16; ++i) {
                            char nm[25] = {0};
                            std::memcpy(nm, tbl.data() + i * 32, 24);
                            if (std::string(nm) == name) { slot = i; break; }
                            if (slot < 0 && tbl[i * 32] == 0) slot = i;
                        }
                        if (slot < 0) throw std::runtime_error("Disk FS Full (max 16 files in ZvanFS root sector)");
                        std::memset(tbl.data() + slot * 32, 0, 32);
                        size_t nlen = std::min<size_t>(name.size(), 23);
                        std::memcpy(tbl.data() + slot * 32, name.data(), nlen);
                        uint32_t dataLba = static_cast<uint32_t>(12 + slot);
                        uint32_t dataSz  = static_cast<uint32_t>(std::min<size_t>(text.size(), 512));
                        std::memcpy(tbl.data() + slot * 32 + 24, &dataLba, 4);
                        std::memcpy(tbl.data() + slot * 32 + 28, &dataSz, 4);
                        std::vector<uint8_t> sec(512, 0);
                        std::memcpy(sec.data(), text.data(), dataSz);
                        virtualAtaDisk[dataLba] = std::move(sec);
                    } else if (sub == 3) { // load(name)
                        std::string name = pop().toString();
                        std::string result;
                        auto it = virtualAtaDisk.find(11);
                        if (it != virtualAtaDisk.end()) {
                            const auto& tbl = it->second;
                            for (int i = 0; i < 16; ++i) {
                                char nm[25] = {0};
                                std::memcpy(nm, tbl.data() + i * 32, 24);
                                if (std::string(nm) == name) {
                                    uint32_t dataLba = 0, dataSz = 0;
                                    std::memcpy(&dataLba, tbl.data() + i * 32 + 24, 4);
                                    std::memcpy(&dataSz,  tbl.data() + i * 32 + 28, 4);
                                    auto dit = virtualAtaDisk.find(dataLba);
                                    if (dit != virtualAtaDisk.end() && dataSz <= 512) {
                                        result.assign(reinterpret_cast<const char*>(dit->second.data()), dataSz);
                                    }
                                    break;
                                }
                            }
                        }
                        stack.push_back(Value::makeStr(result));
                    } else if (sub == 4) { // list
                        Value lst = Value::makeList();
                        auto it = virtualAtaDisk.find(11);
                        if (it != virtualAtaDisk.end()) {
                            const auto& tbl = it->second;
                            for (int i = 0; i < 16; ++i) {
                                if (tbl[i * 32] != 0) {
                                    char nm[25] = {0};
                                    std::memcpy(nm, tbl.data() + i * 32, 24);
                                    lst.listVal->push_back(Value::makeStr(std::string(nm)));
                                }
                            }
                        }
                        stack.push_back(lst);
                        trackHeapObject(stack.back());
                    }
                    break;
                }
                // --- v11.0 Real Free-List Deallocator, Dynamic DLL FFI, SMP Multi-Core & NIC Driver ---
                case Op::FREE_RAW: {
                    size_t addr = static_cast<size_t>(pop().asInt());
                    auto sit = rawAllocSizes.find(addr);
                    if (sit != rawAllocSizes.end()) {
                        rawFreeList.push_back({addr, sit->second});
                        rawAllocSizes.erase(sit);
                    }
                    break;
                }
                case Op::FFI_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        uint16_t arity = static_cast<uint16_t>(pop().asInt());
                        std::string symName = pop().toString();
                        std::string dllName = pop().toString();
                        std::string fnName  = pop().toString();
                        vmExternFuncs[fnName] = {fnName, dllName, symName, arity};
                    }
                    break;
                }
                case Op::HW_SMP_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // cpu cores
                        unsigned int hc = std::thread::hardware_concurrency();
                        stack.push_back(Value::makeInt(hc > 0 ? static_cast<int64_t>(hc) : 1));
                    } else if (sub == 2) { // cpu core_id
                        stack.push_back(Value::makeInt(0));
                    } else if (sub == 3) { // start core <id> at <fnAddr>
                        int64_t fnAddr = pop().asInt();
                        int64_t coreId = pop().asInt();
                        (void)fnAddr;
                        smpStartedCores.push_back(coreId);
                    }
                    break;
                }
                case Op::HW_NIC_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { // net mac
                        stack.push_back(Value::makeStr(nicMacAddr));
                    } else if (sub == 2) { // net send <payload>
                        std::string payload = pop().toString();
                        nicTxPackets.push_back(payload);
                    } else if (sub == 3) { // net stats
                        Value m = Value::makeMap();
                        (*m.mapVal)["mac"]        = Value::makeStr(nicMacAddr);
                        (*m.mapVal)["driver"]     = Value::makeStr("e1000/RTL8139");
                        (*m.mapVal)["tx_packets"] = Value::makeInt(static_cast<int64_t>(nicTxPackets.size()));
                        stack.push_back(m);
                        trackHeapObject(stack.back());
                    }
                    break;
                }
                case Op::IMMUNE_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) { immuneDivZero = true; immuneDivZeroVal = pop(); }
                    else if (sub == 2) { immuneClampIndex = true; }
                    else if (sub == 3) { immuneSaturate = true; }
                    else if (sub == 4) { immuneNull = true; immuneNullVal = pop(); }
                    else if (sub == 5) {
                        Value lst = Value::makeList();
                        for (const auto& entry : healLog) lst.listVal->push_back(Value::makeStr(entry));
                        stack.push_back(lst);
                        trackHeapObject(stack.back());
                    }
                    break;
                }
                case Op::CAPSULE_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    std::string key = pop().toString();
                    std::string path = pop().toString();
                    if (sub == 1) { // freeze
                        checkSafePath(path, true);
                        std::vector<uint8_t> raw;
                        const char magic[8] = {'Z','C','A','P','S','U','L','1'};
                        raw.insert(raw.end(), magic, magic + 8);
                        std::vector<std::pair<std::string, Value>> saved;
                        for (const auto& kv : globals) {
                            if (kv.first.rfind("__zvan_", 0) == 0 || kv.first == "ARGS") continue;
                            saved.push_back(kv);
                        }
                        BytecodeModule::writeU32(raw, static_cast<uint32_t>(saved.size()));
                        for (const auto& kv : saved) {
                            BytecodeModule::writeU32(raw, static_cast<uint32_t>(kv.first.size()));
                            raw.insert(raw.end(), kv.first.begin(), kv.first.end());
                            serializeCapsuleVal(raw, kv.second);
                        }
                        std::string plainStr(reinterpret_cast<const char*>(raw.data()), raw.size());
                        std::string sealedHex = crypto::encryptAuthHex(plainStr, key);
                        std::vector<uint8_t> outBytes(sealedHex.begin(), sealedHex.end());
                        writeAllBytes(path, outBytes);
                    } else if (sub == 2) { // revive
                        checkSafePath(path, false);
                        auto fileBytes = readAllBytes(path);
                        std::string sealedHex(reinterpret_cast<const char*>(fileBytes.data()), fileBytes.size());
                        std::string plainStr = crypto::decryptAuthHex(sealedHex, key);
                        const uint8_t* pdata = reinterpret_cast<const uint8_t*>(plainStr.data());
                        size_t psz = plainStr.size(), ppos = 0;
                        if (psz < 12 || std::memcmp(pdata, "ZCAPSUL1", 8) != 0)
                            throw std::runtime_error("Invalid Zvan State Capsule header");
                        ppos = 8;
                        uint32_t cnt = BytecodeModule::readU32(pdata, psz, ppos);
                        for (uint32_t i = 0; i < cnt; ++i) {
                            uint32_t nlen = BytecodeModule::readU32(pdata, psz, ppos);
                            if (ppos + nlen > psz) throw std::runtime_error("Corrupt capsule var name");
                            std::string vname(reinterpret_cast<const char*>(pdata + ppos), nlen);
                            ppos += nlen;
                            Value restored = deserializeCapsuleVal(pdata, psz, ppos);
                            if (!constGlobals.count(vname)) {
                                globals[vname] = std::move(restored);
                                if (globals[vname].kind == ValKind::V_LIST || globals[vname].kind == ValKind::V_MAP)
                                    trackHeapObject(globals[vname]);
                            }
                        }
                    }
                    break;
                }
                case Op::VAULT_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    if (sub == 1) {
                        int64_t sz = pop().asInt();
                        if (sz < 1) sz = 64;
                        if (static_cast<uint64_t>(sz) > MAX_HW_RAM_SIZE - 64)
                            throw std::runtime_error("Vault RAM size exceeds maximum hardware RAM");
                        size_t aligned = (static_cast<size_t>(sz) + 63u) & ~63u;
                        size_t base = checkRamAddr(static_cast<int64_t>(rawArenaBump), aligned);
                        rawArenaBump = base + aligned;
                        std::memset(hwRam.data() + base, 0, aligned);
                        stack.push_back(Value::makeInt(static_cast<int64_t>(base)));
                    } else if (sub == 2) {
                        int64_t sz = pop().asInt();
                        int64_t base = pop().asInt();
                        if (base >= 0 && sz > 0 && static_cast<size_t>(base) <= hwRam.size() &&
                            static_cast<size_t>(sz) <= hwRam.size() - static_cast<size_t>(base)) {
                            volatile uint8_t* vp = hwRam.data() + static_cast<size_t>(base);
                            for (int64_t i = 0; i < sz; ++i) vp[i] = 0;
                        }
                        vaultShreds++;
                    }
                    break;
                }
                case Op::CYCLE_OP: {
                    uint8_t sub = BytecodeModule::readU8(code, codeSize, ip);
                    uint64_t now = 0;
#if defined(__x86_64__) || defined(_M_X64)
                    uint32_t lo = 0, hi = 0;
                    __asm__ __volatile__("lfence; rdtsc" : "=a"(lo), "=d"(hi));
                    now = (static_cast<uint64_t>(hi) << 32) | lo;
#endif
                    if (sub == 1) {
                        stack.push_back(Value::makeInt(static_cast<int64_t>(now)));
                    } else if (sub == 2) {
                        uint64_t t0 = static_cast<uint64_t>(pop().asInt());
                        stack.push_back(Value::makeInt(static_cast<int64_t>(now - t0)));
                    }
                    break;
                }
                case Op::MORPH_LOAD: {
                    uint32_t keyIdx = BytecodeModule::readU32(code, codeSize, ip);
                    const std::string& skey = mod.stringPool.at(keyIdx);
                    auto it = morphSlots.find(skey);
                    stack.push_back(Value::makeInt(it != morphSlots.end() ? it->second : 1));
                    break;
                }
                case Op::MORPH_PATCH: {
                    uint32_t keyIdx = BytecodeModule::readU32(code, codeSize, ip);
                    const std::string& skey = mod.stringPool.at(keyIdx);
                    morphSlots[skey] = pop().asInt();
                    break;
                }
            } // switch
#if defined(__GNUC__)
            ZVAN_NEXT();
            L_LOOP_EXIT:;
#undef ZVAN_NEXT
#else
            } // inner while
#endif
            } catch (const std::exception& ex) {
                if (tryStack.empty()) {
                    const char* fnPtr = (!frames.empty() && frames.back().fnName) ? frames.back().fnName : "<main>";
                    std::string ctx(fnPtr);
                    uint32_t errLine = mod.lookupLine(static_cast<uint32_t>(instrIp));
                    std::string loc = errLine > 0
                        ? (" [Line " + std::to_string(errLine) + " in " + ctx + " @ ip=" + std::to_string(instrIp) + "]")
                        : (" [in " + ctx + " @ ip=" + std::to_string(instrIp) + "]");
                    throw std::runtime_error(std::string(ex.what()) + loc);
                }
                TryHandler th = tryStack.back();
                tryStack.pop_back();
                stack.resize(th.stackDepth);
                frames.resize(th.frameDepth);
                locals.resize(th.localsDepth);
                curLocalsBase = frames.empty() ? 0 : frames.back().localsBase;
                stack.push_back(Value::makeStr(ex.what()));
                ip = th.catchIp;
            }
        }
        return stack.empty() ? Value::makeInt(0) : pop();
    }
};

} // namespace zvan

#endif // ZVAN_VM_HPP
