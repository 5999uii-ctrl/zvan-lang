#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

echo "Building Zvan Native Runtime Stub (zvan_rt.bin)..."
g++ -std=c++17 -O3 -s src/runtime_stub.cpp -o zvan_rt.bin

echo "Building Zvan Bootstrap Compiler (zvanc)..."
g++ -std=c++17 -O3 -s src/zvanc_main.cpp -o zvanc

echo "Building Zvan Universal Virtual Machine (zvan)..."
g++ -std=c++17 -O3 -s src/zvan_main.cpp -o zvan

echo "Bootstrapping Self-Hosted Zvan Compiler (zvanc_self)..."
./zvanc self_compiler.zvan -o zvanc_self.exe

echo "Zvan Beta 1.0 (v14.1) Linux Build Complete!"
