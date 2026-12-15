#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#elif defined(__linux__)
#include <unistd.h>
#endif
#include "compiler.hpp"
#include "zvan_vm.hpp"
#include <filesystem>
#include <set>

static void resolveDirectZvanImports(const std::filesystem::path& filePath,
                                     std::set<std::string>& visited,
                                     std::set<std::string>& inStack,
                                     std::string& mergedOut) {
    namespace fs = std::filesystem;
    fs::path resolved = filePath;
    if (!fs::exists(resolved) && resolved.extension().empty()) {
        fs::path withExt = resolved; withExt += ".zvan";
        if (fs::exists(withExt)) resolved = withExt;
    }
    std::string canon = fs::weakly_canonical(resolved).string();
    if (inStack.count(canon)) throw std::runtime_error("Circular module import detected: '" + resolved.string() + "'");
    if (visited.count(canon)) return;
    inStack.insert(canon);
    auto bytes = zvan::readAllBytes(resolved.string());
    std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (text.size() >= 3 && static_cast<uint8_t>(text[0]) == 0xEF &&
        static_cast<uint8_t>(text[1]) == 0xBB && static_cast<uint8_t>(text[2]) == 0xBF) text.erase(0, 3);
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t s = line.find_first_not_of(" \t");
        std::string t = (s == std::string::npos) ? "" : line.substr(s);
        std::string tl = zvan::toLower(t);
        if ((tl.rfind("import ", 0) == 0 || tl.rfind("use ", 0) == 0)) {
            size_t q1 = t.find('"');
            if (q1 != std::string::npos) {
                size_t q2 = t.find('"', q1 + 1);
                if (q2 != std::string::npos) {
                    resolveDirectZvanImports(resolved.parent_path() / t.substr(q1 + 1, q2 - q1 - 1), visited, inStack, mergedOut);
                    continue;
                }
            }
        }
        mergedOut += line + "\n";
    }
    inStack.erase(canon);
    visited.insert(canon);
}

static std::string detectHostExeDir(const char* argv0) {
    std::string full;
#ifdef _WIN32
    char buf[MAX_PATH * 4] = {0};
    DWORD len = GetModuleFileNameA(NULL, buf, sizeof(buf) - 1);
    if (len > 0) full.assign(buf, len);
#elif defined(__linux__)
    char buf[4096] = {0};
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len > 0) full.assign(buf, static_cast<size_t>(len));
#endif
    if (full.empty() && argv0) full = argv0;
    size_t slash = full.find_last_of("\\/");
    return (slash != std::string::npos) ? full.substr(0, slash + 1) : "./";
}

static void printUsage() {
    std::cout << "Zvan Virtual Machine, Interactive REPL & Universal Binary Runtime v10.0\n"
              << "Usage:\n"
              << "  zvan <file>              Run .zvan source, .zbc, .exe, .elf, .bin, .apk, or custom Zvan VM file\n"
              << "  zvan repl                Start interactive Zvan REPL shell\n"
              << "  zvan -e \"<code>\"         Evaluate Zvan code directly\n"
              << "  zvan run <file> [args]   Run any VM-supported binary or .zvan file\n"
              << "  zvan inspect <file>      Inspect headers, sections, and VM payload of any binary\n"
              << "  zvan highlight <file>    Display .zvan source code with ANSI syntax colors\n";
}

static int runZvanRepl(const std::string& exeDir) {
    std::cout << "Zvan v10.0 Interactive REPL (type :help, :vars, :clear, :exit)\n";
    zvan::ZvanVM vm;
    vm.hostExeDir = exeDir;
    std::string savedDefs;
    std::string pending;
    int openBlocks = 0;

    auto countBlockDelta = [](const std::string& line) -> int {
        std::string s = line;
        size_t a = s.find_first_not_of(" \t\r\n");
        if (a == std::string::npos) return 0;
        s = zvan::toLower(s.substr(a));
        if (s.rfind("#", 0) == 0) return 0;
        if (s == "end" || s.rfind("end ", 0) == 0 || s == "}") return -1;
        if (s.find("->") != std::string::npos || s.find(" then ") != std::string::npos) return 0;
        if (s.rfind("fn ", 0) == 0 || s.rfind("def ", 0) == 0 || s.rfind("class ", 0) == 0 ||
            s.rfind("struct ", 0) == 0 || s.rfind("if ", 0) == 0 || s.rfind("while ", 0) == 0 ||
            s.rfind("for ", 0) == 0 || s.rfind("repeat ", 0) == 0 || s.rfind("match ", 0) == 0 ||
            s == "try" || s.rfind("on ", 0) == 0 || s.rfind("in background", 0) == 0 ||
            s.rfind("run together", 0) == 0) {
            return 1;
        }
        return 0;
    };

    std::string line;
    while (true) {
        std::cout << (openBlocks > 0 ? "... " : "zvan> ") << std::flush;
        if (!std::getline(std::cin, line)) break;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (openBlocks == 0) {
            if (line == ":exit" || line == ":quit" || line == "exit" || line == "quit") break;
            if (line == ":help") {
                std::cout << "Commands: :help, :vars, :clear, :exit\n"
                          << "Tip: Type any Zvan code, e.g. `x = 10`, `print x * 5`, or `fn add(a, b) -> return a + b`\n";
                continue;
            }
            if (line == ":vars") {
                for (const auto& kv : vm.globals)
                    std::cout << "  " << kv.first << " = " << kv.second.toString() << "\n";
                continue;
            }
            if (line == ":clear") {
                vm.globals.clear();
                savedDefs.clear();
                std::cout << "REPL state cleared.\n";
                continue;
            }
            if (line.find_first_not_of(" \t") == std::string::npos) continue;
        }

        openBlocks += countBlockDelta(line);
        if (openBlocks < 0) openBlocks = 0;
        pending += line + "\n";
        if (openBlocks > 0) continue;

        std::string snippet = pending;
        pending.clear();
        std::string trimS = snippet;
        size_t f = trimS.find_first_not_of(" \t\r\n");
        std::string lowS = (f != std::string::npos) ? zvan::toLower(trimS.substr(f)) : "";
        bool isDef = (lowS.rfind("fn ", 0) == 0 || lowS.rfind("def ", 0) == 0 ||
                      lowS.rfind("class ", 0) == 0 || lowS.rfind("struct ", 0) == 0);
        try {
            std::string fullSrc = savedDefs + "\n" + snippet;
            zvan::Lexer lex(fullSrc);
            zvan::Compiler comp(lex.tokenize());
            zvan::BytecodeModule mod = comp.compile();
            if (isDef) {
                savedDefs += snippet + "\n";
            } else {
                vm.run(mod);
            }
        } catch (const std::exception& ex) {
            std::cerr << "[REPL Error] " << ex.what() << "\n";
        }
    }
    return 0;
}

static void printHighlightedZvan(const std::string& src) {
#ifdef _WIN32
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(hOut, &mode)) SetConsoleMode(hOut, mode | 0x0004); // ENABLE_VIRTUAL_TERMINAL_PROCESSING
#endif
    static const std::unordered_set<std::string> kws = {
        "import","generate","fn","def","class","struct","enum","if","when","then","elif","else",
        "while","for","in","repeat","break","continue","return","match","dispatch","case","end",
        "on","where","map","try","catch","const","sandbox","strict","lock","limit","assert",
        "push","pop","peek","add","remove","pack","patch","let","list","buffer","true","false","null","self"
    };
    static const std::unordered_set<std::string> hw = {
        "asm","interrupt","enable","disable","setup","enter","halt","pause","stop","cli","sti",
        "serial","vga_at","vga","port","ram","ram8","ram16","ram32","ram64","alloc","write","read",
        "zero","send","listen","show","turn","flip","memory","barrier","flush","tlb","reboot",
        "syscall","irq","ticks","cpu","reg","set","move","set_bit","clear_bit","toggle_bit","swap"
    };
    const char* C_RST = "\033[0m";
    const char* C_CMT = "\033[38;5;244m"; // Gray comments
    const char* C_STR = "\033[38;5;114m"; // Green strings
    const char* C_NUM = "\033[38;5;215m"; // Orange numbers
    const char* C_KW  = "\033[38;5;176m"; // Purple keywords
    const char* C_HW  = "\033[38;5;81m";  // Cyan hardware/registers
    const char* C_FN  = "\033[38;5;221m"; // Yellow functions

    size_t i = 0, n = src.size();
    while (i < n) {
        char c = src[i];
        if (c == '#' || (c == '/' && i + 1 < n && src[i + 1] == '/')) {
            std::cout << C_CMT;
            while (i < n && src[i] != '\n') std::cout << src[i++];
            std::cout << C_RST;
        } else if (c == '"' || c == '\'' || c == '`') {
            char q = c;
            std::cout << C_STR << src[i++];
            while (i < n && src[i] != q) {
                if (src[i] == '\\' && i + 1 < n) { std::cout << src[i++]; }
                std::cout << src[i++];
            }
            if (i < n) std::cout << src[i++];
            std::cout << C_RST;
        } else if (std::isdigit(static_cast<unsigned char>(c))) {
            std::cout << C_NUM;
            while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) || src[i] == '_' || src[i] == '.'))
                std::cout << src[i++];
            std::cout << C_RST;
        } else if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
            size_t st = i;
            while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) || src[i] == '_')) i++;
            std::string w = src.substr(st, i - st);
            if (hw.count(w)) std::cout << C_HW << w << C_RST;
            else if (kws.count(w)) std::cout << C_KW << w << C_RST;
            else if (i < n && src[i] == '(') std::cout << C_FN << w << C_RST;
            else std::cout << w;
        } else {
            std::cout << src[i++];
        }
    }
    std::cout << C_RST;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printUsage();
        return 0;
    }

    try {
        std::string cmd = argv[1];
        if (cmd == "--help" || cmd == "-h") {
            printUsage();
            return 0;
        }

        if (cmd == "highlight" || cmd == "color") {
            if (argc < 3) {
                std::cerr << "Usage: zvan highlight <file.zvan>\n";
                return 1;
            }
            auto bytes = zvan::readAllBytes(argv[2]);
            std::string src(reinterpret_cast<const char*>(bytes.data()), bytes.size());
            printHighlightedZvan(src);
            return 0;
        }

        if (cmd == "inspect") {
            if (argc < 3) {
                std::cerr << "Usage: zvan inspect <file>\n";
                return 1;
            }
            std::string path = argv[2];
            auto bytes = zvan::readAllBytes(path);
            auto info = zvan::inspectBinaryBytes(bytes);

            std::cout << "=== Zvan VM Binary Inspection ===\n";
            std::cout << "File          : " << path << "\n";
            std::cout << "Format        : " << info.format << "\n";
            std::cout << "Architecture  : " << info.arch << "\n";
            std::cout << "Size          : " << info.fileSize << " bytes\n";
            std::cout << "Entry Point   : 0x" << std::hex << info.entryPoint << std::dec << "\n";
            std::cout << "Valid Header  : " << (info.valid ? "yes" : "no") << "\n";
            std::cout << "Zvan VM Ready : " << (info.hasZvanPayload ? "yes" : "no (native/raw)") << "\n";
            if (info.hasZvanPayload) {
                std::cout << "Target Mode   : " << info.embeddedModule.targetFormat << "\n";
                std::cout << "VM Import     : " << (info.embeddedModule.hasVmGenerateImport ? "import zvan.generate " + info.embeddedModule.targetFormat + " .VM;" : "none (standard bytecode)") << "\n";
                std::cout << "Custom Schemas: " << info.embeddedModule.formats.size() << "\n";
            }
            if (!info.sections.empty()) {
                std::cout << "Sections/Files: ";
                for (size_t i = 0; i < info.sections.size(); ++i) {
                    if (i > 0) std::cout << ", ";
                    std::cout << info.sections[i];
                }
                std::cout << "\n";
            }
            for (const auto& kv : info.metadata) {
                std::cout << "Meta [" << kv.first << "] : " << kv.second << "\n";
            }
            return 0;
        }

        if (cmd == "repl") {
            return runZvanRepl(detectHostExeDir(argv[0]));
        }

        if (cmd == "-e" || cmd == "--eval") {
            if (argc < 3) {
                std::cerr << "Usage: zvan -e \"<code>\"\n";
                return 1;
            }
            zvan::Lexer lex(argv[2]);
            zvan::Compiler comp(lex.tokenize());
            zvan::BytecodeModule mod = comp.compile();
            zvan::ZvanVM vm;
            vm.hostExeDir = detectHostExeDir(argv[0]);
            zvan::Value res = vm.run(mod);
            return (res.kind == zvan::ValKind::V_INT) ? static_cast<int>(res.iVal) : 0;
        }

        std::string targetFile = cmd;
        int argStart = 2;
        if (cmd == "run") {
            if (argc < 3) {
                std::cerr << "Usage: zvan run <file>\n";
                return 1;
            }
            targetFile = argv[2];
            argStart = 3;
        }

        // Instant script execution: if given a `.zvan` source file directly, resolve multi-file imports & run in memory!
        if (targetFile.size() >= 5 && zvan::toLower(targetFile.substr(targetFile.size() - 5)) == ".zvan") {
            std::string srcText;
            std::set<std::string> visitedMods, activeMods;
            resolveDirectZvanImports(std::filesystem::path(targetFile), visitedMods, activeMods, srcText);
            zvan::Lexer lex(srcText);
            zvan::Compiler comp(lex.tokenize());
            zvan::BytecodeModule mod = comp.compile();
            zvan::ZvanVM vm;
            vm.hostExeDir = detectHostExeDir(argv[0]);
            zvan::Value argList = zvan::Value::makeList();
            for (int i = argStart; i < argc; ++i) argList.listVal->push_back(zvan::Value::makeStr(argv[i]));
            vm.globals["ARGS"] = argList;
            zvan::Value res = vm.run(mod);
            return (res.kind == zvan::ValKind::V_INT) ? static_cast<int>(res.iVal) : 0;
        }

        auto bytes = zvan::readAllBytes(targetFile);
        auto info = zvan::inspectBinaryBytes(bytes);

        zvan::ZvanVM vm;
        vm.hostExeDir = detectHostExeDir(argv[0]);
        zvan::Value argList = zvan::Value::makeList();
        for (int i = argStart; i < argc; ++i) {
            argList.listVal->push_back(zvan::Value::makeStr(argv[i]));
        }
        vm.globals["ARGS"] = argList;

        if (info.format == "ZBC") {
            zvan::Value res = vm.run(info.embeddedModule);
            return (res.kind == zvan::ValKind::V_INT) ? static_cast<int>(res.iVal) : 0;
        }

        if (info.hasZvanPayload) {
            if (!info.embeddedModule.hasVmGenerateImport) {
                std::cerr << "[Zvan VM Error] Non-bytecode file '" << targetFile
                          << "' was built without 'import zvan.generate <type> .VM;' — VM only accepts standard bytecode unless imported.\n";
                return 1;
            }
            zvan::Value res = vm.run(info.embeddedModule);
            return (res.kind == zvan::ValKind::V_INT) ? static_cast<int>(res.iVal) : 0;
        }

        // External raw machine code binary (.bin / ELF64 / PE64) executed via Zvan's built-in Mini-x64 engine
        if (!info.machineCode.empty() && (info.format == "BIN" || info.format == "ELF" || info.format == "EXE")) {
            uint64_t startOff = 0;
            if (info.format == "ELF" && info.entryPoint >= info.codeBaseVAddr) {
                startOff = info.entryPoint - info.codeBaseVAddr;
            }
            auto cpuRes = zvan::runMiniX64(info.machineCode, startOff, info.codeBaseVAddr);
            if (!cpuRes.stdoutText.empty()) std::cout << cpuRes.stdoutText;
            std::cout << "[Zvan VM Native x86-64 Loader] Executed " << info.format
                      << " (" << info.arch << "), return value (RAX) = " << cpuRes.rax << "\n";
            return static_cast<int>(cpuRes.rax);
        }

        std::cerr << "[Zvan VM Error] Unsupported or unrecognized binary file: " << targetFile << "\n";
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "[Zvan VM Error] " << ex.what() << "\n";
        return 1;
    }
}
