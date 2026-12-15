#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

#include "zvan_vm.hpp"

int main(int argc, char** argv) {
    try {
        std::string selfPath;
#ifdef _WIN32
        char buf[MAX_PATH * 4] = {0};
        DWORD len = GetModuleFileNameA(NULL, buf, sizeof(buf) - 1);
        if (len > 0) selfPath.assign(buf, len);
#elif defined(__linux__)
        char buf[4096] = {0};
        ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
        if (len > 0) selfPath.assign(buf, static_cast<size_t>(len));
#endif
        if (selfPath.empty() && argc > 0) selfPath = argv[0];

        auto bytes = zvan::readAllBytes(selfPath);
        zvan::BytecodeModule mod;
        if (!zvan::extractUniversalCapsule(bytes, mod)) {
            std::cerr << "[Zvan Native Runtime] No embedded Zvan program capsule found in executable.\n";
            return 1;
        }

        zvan::ZvanVM vm;
        size_t slash = selfPath.find_last_of("\\/");
        if (slash != std::string::npos) vm.hostExeDir = selfPath.substr(0, slash + 1);

        zvan::Value argList = zvan::Value::makeList();
        for (int i = 1; i < argc; ++i) {
            argList.listVal->push_back(zvan::Value::makeStr(argv[i]));
        }
        vm.globals["ARGS"] = argList;

        zvan::Value result = vm.run(mod);
        if (result.kind == zvan::ValKind::V_INT) return static_cast<int>(result.iVal);
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[Zvan Runtime Error] " << ex.what() << "\n";
        return 1;
    }
}
