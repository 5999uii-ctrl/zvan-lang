#ifndef ZVAN_COMPILER_HPP
#define ZVAN_COMPILER_HPP

#include "zvan_common.hpp"
#include "lexer.hpp"
#include <set>

namespace zvan {

struct LoopCtx {
    std::vector<size_t> breakJumps;
    std::vector<size_t> continueJumps;
};

struct StructFieldInfo {
    uint32_t offset = 0;
    uint8_t width = 4;
    uint8_t bitOffset = 0;
    uint8_t bitWidth = 0; // 0 = normal byte-aligned field; 1..31 = packed bitfield!
};

struct StructLayout {
    std::string name;
    uint32_t totalSize = 0;
    bool isPacked = false;
    bool hasFixedAddr = false;
    uint64_t fixedBaseAddr = 0;
    std::map<std::string, StructFieldInfo> fields;
};

class Compiler {
    std::vector<Token> toks;
    size_t pos = 0;
    BytecodeModule mod;

    bool inFunction = false;
    std::vector<std::string> currentLocals;
    std::set<std::string> knownGlobals;
    std::map<std::string, StructLayout> structs;
    std::vector<LoopCtx> loopStack;
    int tempCounter = 0;
    uint8_t bootFg = 7;
    uint8_t bootBg = 0;
    bool allowMutationAssign = false;
    bool stopAtIn = false;
    std::string currentMorphFn;
    std::vector<std::pair<std::string, std::string>> vaultStack; // {nameVar, sizeVar} for early-return shred!
    int curLine = 1;

public:
    std::string staticStdoutPreview;
    int64_t staticExitCode = 0;

    explicit Compiler(std::vector<Token> tokens) : toks(std::move(tokens)) {}

private:
    const Token& peek(size_t off = 0) const {
        if (pos + off >= toks.size()) return toks.back();
        return toks[pos + off];
    }
    const Token& advance() {
        const Token& t = peek();
        if (t.kind != TokKind::NEWLINE && t.kind != TokKind::END_OF_FILE && t.line > 0) {
            curLine = t.line;
        }
        if (pos < toks.size() - 1) pos++;
        return t;
    }
    bool check(TokKind k) const { return peek().kind == k; }
    bool match(TokKind k) {
        if (check(k)) { advance(); return true; }
        return false;
    }
    const Token& expect(TokKind k, const std::string& msg) {
        if (!check(k))
            throw std::runtime_error("Line " + std::to_string(peek().line) + ": " + msg + " (got '" + peek().text + "')");
        return advance();
    }

    std::string expectAnyName(const std::string& msg) {
        const Token& t = peek();
        if (t.kind == TokKind::IDENT || (!t.text.empty() && (std::isalnum(static_cast<unsigned char>(t.text[0])) || t.text[0] == '_'))) {
            return advance().text;
        }
        throw std::runtime_error("Line " + std::to_string(t.line) + ": " + msg + " (got '" + t.text + "')");
    }

    void skipSep() {
        while (check(TokKind::NEWLINE) || check(TokKind::SEMI)) advance();
    }

    bool isStmtTerminator() const {
        TokKind k = peek().kind;
        return k == TokKind::NEWLINE || k == TokKind::SEMI || k == TokKind::END_OF_FILE ||
               k == TokKind::RBRACE || k == TokKind::KW_END || k == TokKind::KW_ELSE || k == TokKind::KW_ELIF;
    }

    bool isListExprDelimiter() const {
        return isStmtTerminator() || check(TokKind::RPAREN) || check(TokKind::RBRACKET) ||
               check(TokKind::KW_THEN) || check(TokKind::ARROW) || check(TokKind::KW_TO) ||
               check(TokKind::KW_FROM) || check(TokKind::KW_INTO) ||
               check(TokKind::KW_WHERE) || check(TokKind::KW_MAP_OP);
    }

    void emitOp(Op op) {
        uint32_t off = static_cast<uint32_t>(mod.code.size());
        uint32_t ln = static_cast<uint32_t>(curLine > 0 ? curLine : 1);
        if (mod.lineTable.empty() || mod.lineTable.back().second != ln) {
            mod.lineTable.emplace_back(off, ln);
        }
        mod.code.push_back(static_cast<uint8_t>(op));
    }
    void emitU8(uint8_t v) { BytecodeModule::writeU8(mod.code, v); }
    void emitU16(uint16_t v) { BytecodeModule::writeU16(mod.code, v); }
    void emitU32(uint32_t v) { BytecodeModule::writeU32(mod.code, v); }
    void emitU64(uint64_t v) { BytecodeModule::writeU64(mod.code, v); }

    size_t emitJump(Op jmpOp) {
        emitOp(jmpOp);
        size_t patchPos = mod.code.size();
        emitU32(0);
        return patchPos;
    }
    void patchJump(size_t patchPos, uint32_t targetOffset) {
        for (int i = 0; i < 4; ++i)
            mod.code[patchPos + i] = static_cast<uint8_t>((targetOffset >> (i * 8)) & 0xFF);
    }
    uint32_t currentOffset() const { return static_cast<uint32_t>(mod.code.size()); }

    int resolveLocal(const std::string& name) const {
        if (!inFunction) return -1;
        for (size_t i = 0; i < currentLocals.size(); ++i)
            if (currentLocals[i] == name) return static_cast<int>(i);
        return -1;
    }

    int getOrCreateLocal(const std::string& name) {
        int slot = resolveLocal(name);
        if (slot >= 0) return slot;
        currentLocals.push_back(name);
        return static_cast<int>(currentLocals.size() - 1);
    }

    void emitLoadVar(const std::string& name) {
        int slot = resolveLocal(name);
        if (slot >= 0) {
            emitOp(Op::LOAD_LOCAL);
            emitU16(static_cast<uint16_t>(slot));
        } else {
            emitOp(Op::LOAD_GLOBAL);
            emitU32(mod.addString(name));
        }
    }

    void emitStoreVar(const std::string& name) {
        if (inFunction && knownGlobals.find(name) == knownGlobals.end()) {
            int slot = getOrCreateLocal(name);
            emitOp(Op::STORE_LOCAL);
            emitU16(static_cast<uint16_t>(slot));
        } else {
            knownGlobals.insert(name);
            emitOp(Op::STORE_GLOBAL);
            emitU32(mod.addString(name));
        }
    }

    static int ramKeywordWidth(const std::string& id) {
        if (id == "ram" || id == "ram8" || id == "mem" || id == "mem8") return 1;
        if (id == "ram16" || id == "mem16") return 2;
        if (id == "ram32" || id == "mem32") return 4;
        if (id == "ram64" || id == "mem64") return 8;
        return 0;
    }

    static int portKeywordWidth(const std::string& id) {
        if (id == "port" || id == "port8") return 1;
        if (id == "port16") return 2;
        if (id == "port32") return 4;
        return 0;
    }

    void parseOptionalFirstImport() {
        skipSep();
        if (!check(TokKind::KW_IMPORT)) return;

        int ln = peek().line;
        advance();
        const Token& langTok = advance();
        std::string langName = toLower(langTok.text);
        if (langName != "zvan" && langName != "zavn")
            throw std::runtime_error("Line " + std::to_string(ln) + ": Expected 'import zvan.generate <type> .VM;' or 'import zavn.lowworkofHW.!VM.!GC;'");

        expect(TokKind::DOT, "Expected '.' after '" + langTok.text + "'");

        // Mode 1: Pure Hardware Zero-VM Zero-GC Mode! (`import zavn.lowworkofHW.!VM.!GC;`)
        if (toLower(peek().text) == "lowworkofhw") {
            advance(); // lowworkofHW
            expect(TokKind::DOT, "Expected '.' after 'lowworkofHW'");
            expect(TokKind::KW_NOT, "Expected '!VM' in 'import zavn.lowworkofHW.!VM.!GC;'");
            if (toLower(advance().text) != "vm")
                throw std::runtime_error("Line " + std::to_string(ln) + ": Expected '!VM' in 'import zavn.lowworkofHW.!VM.!GC;'");
            expect(TokKind::DOT, "Expected '.' after '!VM'");
            expect(TokKind::KW_NOT, "Expected '!GC' in 'import zavn.lowworkofHW.!VM.!GC;'");
            if (toLower(advance().text) != "gc")
                throw std::runtime_error("Line " + std::to_string(ln) + ": Expected '!GC' in 'import zavn.lowworkofHW.!VM.!GC;'");
            match(TokKind::SEMI);
            mod.lowWorkNoVmNoGc = true;
            mod.hasVmGenerateImport = false;
#ifdef _WIN32
            mod.targetFormat = "exe";
#else
            mod.targetFormat = "elf";
#endif
            return;
        }

        // Mode 2: Multi-Format Universal VM Mode (`import zvan.generate <type> .VM;`)
        if (check(TokKind::KW_GENERATE) || (check(TokKind::IDENT) && toLower(peek().text) == "generate")) advance();
        else throw std::runtime_error("Line " + std::to_string(ln) + ": Expected 'generate' or 'lowworkofHW'");
        match(TokKind::DOT);

        if (check(TokKind::DOT) || check(TokKind::SEMI) || check(TokKind::NEWLINE) || check(TokKind::END_OF_FILE))
            throw std::runtime_error("Line " + std::to_string(ln) + ": Expected target format name after 'generate'");
        std::string targetFmt = advance().text;

        expect(TokKind::DOT, "Expected '.VM' after target format '" + targetFmt + "'");
        const Token& vmTok = advance();
        if (toLower(vmTok.text) != "vm")
            throw std::runtime_error("Line " + std::to_string(ln) + ": Expected 'VM' after '.'");

        match(TokKind::SEMI);
        mod.hasVmGenerateImport = true;
        mod.targetFormat = targetFmt;
    }

    void parseBlock(bool usedBrace, bool allowElse = false) {
        skipSep();
        while (!check(TokKind::END_OF_FILE)) {
            if (usedBrace) {
                if (check(TokKind::RBRACE)) break;
            } else {
                if (check(TokKind::KW_END)) break;
                if (allowElse && (check(TokKind::KW_ELSE) || check(TokKind::KW_ELIF))) break;
            }
            parseStatement();
            skipSep();
        }
    }

    void parseFormatDef() {
        int ln = peek().line;
        advance();
        if (!mod.hasVmGenerateImport)
            throw std::runtime_error("Line " + std::to_string(ln) + ": 'format' requires 'import zvan.generate <type> .VM;' first!");
        std::string fmtName = expectAnyName("Expected format name after 'format'");
        match(TokKind::COLON);
        bool usedBrace = match(TokKind::LBRACE);
        skipSep();

        CustomFormatDef def;
        def.name = fmtName;

        while (!check(TokKind::END_OF_FILE)) {
            if (usedBrace && check(TokKind::RBRACE)) { advance(); break; }
            if (!usedBrace && check(TokKind::KW_END)) { advance(); break; }

            std::string ftype = toLower(expectAnyName("Expected field type inside format"));
            FormatField fld;
            if (ftype == "magic") {
                fld.kind = FieldKind::MAGIC;
                fld.name = "magic";
                fld.magicValue = expect(TokKind::STR_LIT, "Expected magic string").text;
            } else if (ftype == "u8" || ftype == "byte") { fld.kind = FieldKind::U8; fld.name = expectAnyName("Expected field name"); }
            else if (ftype == "u16") { fld.kind = FieldKind::U16; fld.name = expectAnyName("Expected field name"); }
            else if (ftype == "u32") { fld.kind = FieldKind::U32; fld.name = expectAnyName("Expected field name"); }
            else if (ftype == "u64") { fld.kind = FieldKind::U64; fld.name = expectAnyName("Expected field name"); }
            else if (ftype == "i32" || ftype == "int") { fld.kind = FieldKind::I32; fld.name = expectAnyName("Expected field name"); }
            else if (ftype == "cstr" || ftype == "strz") { fld.kind = FieldKind::STR_Z; fld.name = expectAnyName("Expected field name"); }
            else if (ftype.rfind("str", 0) == 0 && ftype.size() > 3) {
                fld.kind = FieldKind::STR_FIXED;
                fld.length = static_cast<uint32_t>(std::stoul(ftype.substr(3)));
                fld.name = expectAnyName("Expected field name");
            } else if (ftype == "str") {
                fld.kind = FieldKind::STR_FIXED;
                fld.length = static_cast<uint32_t>(expect(TokKind::INT_LIT, "Expected length").intVal);
                fld.name = expectAnyName("Expected field name");
            } else if (ftype == "bytes") {
                fld.kind = FieldKind::BYTES_FIXED;
                fld.length = static_cast<uint32_t>(expect(TokKind::INT_LIT, "Expected length").intVal);
                fld.name = expectAnyName("Expected field name");
            } else if (ftype == "rest" || ftype == "payload") {
                fld.kind = FieldKind::BYTES_REST;
                fld.name = expectAnyName("Expected field name");
            } else throw std::runtime_error("Line " + std::to_string(peek().line) + ": Unknown format field type '" + ftype + "'");

            def.fields.push_back(fld);
            skipSep();
        }

        uint32_t idx = static_cast<uint32_t>(mod.formats.size());
        mod.formats.push_back(def);
        emitOp(Op::DEF_FORMAT);
        emitU32(idx);
    }

    void parseHeaderDirective() {
        int ln = peek().line;
        advance();
        if (!mod.hasVmGenerateImport)
            throw std::runtime_error("Line " + std::to_string(ln) + ": 'header' requires 'import zvan.generate <type> .VM;' first!");
        if (check(TokKind::STR_LIT)) {
            std::string s = advance().text;
            mod.customHeaderPrefix.insert(mod.customHeaderPrefix.end(), s.begin(), s.end());
        } else if (match(TokKind::LBRACKET)) {
            while (!check(TokKind::RBRACKET) && !check(TokKind::END_OF_FILE)) {
                int64_t b = expect(TokKind::INT_LIT, "Expected byte integer in header [...]").intVal;
                mod.customHeaderPrefix.push_back(static_cast<uint8_t>(b & 0xFF));
                if (!match(TokKind::COMMA)) break;
            }
            expect(TokKind::RBRACKET, "Expected ']'");
        } else throw std::runtime_error("Line " + std::to_string(ln) + ": Expected string or byte list after 'header'");
    }

    void parseFunctionDef() {
        int ln = peek().line;
        if (inFunction) throw std::runtime_error("Line " + std::to_string(ln) + ": Nested functions are not supported");
        advance();
        std::string fnName = expectAnyName("Expected function name");

        std::vector<std::string> params;
        if (match(TokKind::LPAREN)) {
            if (!check(TokKind::RPAREN)) {
                do { params.push_back(expectAnyName("Expected parameter name")); } while (match(TokKind::COMMA));
            }
            expect(TokKind::RPAREN, "Expected ')' after parameters");
        }
        bool isNaked = false;
        if (check(TokKind::IDENT) && toLower(peek().text) == "naked") {
            advance();
            isNaked = true;
            mod.nakedFunctions.push_back(fnName);
        }
        (void)isNaked;
        match(TokKind::COLON);
        bool inlineArrow = match(TokKind::ARROW);
        bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

        size_t skipFnJmp = emitJump(Op::JMP);
        uint32_t fnStart = currentOffset();

        inFunction = true;
        currentLocals = params;

        if (inlineArrow) {
            TokKind k0 = peek().kind;
            bool isExprKw = (k0 == TokKind::KW_TRUE || k0 == TokKind::KW_FALSE || k0 == TokKind::KW_NULL ||
                             k0 == TokKind::KW_BUFFER || k0 == TokKind::KW_LIST || k0 == TokKind::KW_NOT);
            bool isStmtKw = (!isExprKw && k0 >= TokKind::KW_IMPORT && k0 <= TokKind::KW_VGA_AT);
            bool isVarMut = (k0 == TokKind::IDENT && (peek(1).kind == TokKind::ASSIGN || peek(1).kind == TokKind::PLUS_EQ ||
                             peek(1).kind == TokKind::MINUS_EQ || peek(1).kind == TokKind::STAR_EQ));
            if (isStmtKw || isVarMut) parseStatement();
            else { parseExpr(); emitOp(Op::RET); }
        } else {
            parseBlock(usedBrace, false);
            if (usedBrace) expect(TokKind::RBRACE, "Expected '}' at end of function");
            else expect(TokKind::KW_END, "Expected 'end' at end of function '" + fnName + "'");
        }

        emitOp(Op::PUSH_INT);
        emitU64(0);
        emitOp(Op::RET);

        FunctionInfo info;
        info.name = fnName;
        info.arity = static_cast<uint16_t>(params.size());
        info.localCount = static_cast<uint16_t>(currentLocals.size());
        info.codeOffset = fnStart;
        mod.functions.push_back(info);

        inFunction = false;
        currentLocals.clear();
        patchJump(skipFnJmp, currentOffset());
    }

    void parseIfStmt() {
        // Plain-English Beginner Interrupt Handlers:
        //   `when timer ticks ... end`   -> `on irq 0 ... end`
        //   `when key pressed ... end`   -> `on irq 1 ... end`
        //   `when syscall 0x80 ... end`  -> `on int 0x80 ... end`
        if (toLower(peek().text) == "when" && peek(1).kind == TokKind::IDENT) {
            std::string w1 = toLower(peek(1).text);
            if (w1 == "timer" || w1 == "key" || w1 == "keyboard" || w1 == "syscall") {
                int ln = peek().line;
                if (inFunction) throw std::runtime_error("Line " + std::to_string(ln) + ": Nested interrupt handler not allowed");
                advance(); // 'when'
                advance(); // timer/key/syscall
                bool isIrq = true;
                uint32_t vec = 0x20;
                if (w1 == "timer") {
                    if (check(TokKind::IDENT)) advance();
                    isIrq = true; vec = 0x20;
                } else if (w1 == "key" || w1 == "keyboard") {
                    if (check(TokKind::IDENT)) advance();
                    isIrq = true; vec = 0x21;
                } else {
                    isIrq = false;
                    vec = static_cast<uint32_t>(expect(TokKind::INT_LIT, "Expected syscall vector number (e.g. 0x80)").intVal & 0xFF);
                }
                std::string handlerName = (isIrq ? "__zvan_irq_" : "__zvan_int_") + std::to_string(vec);
                match(TokKind::COLON);
                bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
                bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

                size_t skipJmp = emitJump(Op::JMP);
                uint32_t fnStart = currentOffset();
                inFunction = true;
                currentLocals.clear();
                if (inlineArrow) parseStatement();
                else {
                    parseBlock(usedBrace, false);
                    if (usedBrace) expect(TokKind::RBRACE, "Expected '}'");
                    else expect(TokKind::KW_END, "Expected 'end' after when-handler");
                }
                emitOp(Op::PUSH_INT); emitU64(0); emitOp(Op::RET);
                mod.functions.push_back({handlerName, 0, static_cast<uint16_t>(currentLocals.size()), fnStart});
                inFunction = false;
                currentLocals.clear();
                patchJump(skipJmp, currentOffset());
                return;
            }
        }
        advance();
        parseExpr();
        match(TokKind::COLON);

        if ((match(TokKind::KW_THEN) || match(TokKind::ARROW)) && !check(TokKind::NEWLINE)) {
            size_t falseJmp = emitJump(Op::JMP_IF_FALSE);
            parseStatement();
            if (match(TokKind::KW_ELSE)) {
                size_t endJmp = emitJump(Op::JMP);
                patchJump(falseJmp, currentOffset());
                parseStatement();
                patchJump(endJmp, currentOffset());
            } else {
                patchJump(falseJmp, currentOffset());
            }
            return;
        }

        bool usedBrace = match(TokKind::LBRACE);
        size_t falseJmp = emitJump(Op::JMP_IF_FALSE);
        std::vector<size_t> endJumps;

        parseBlock(usedBrace, true);
        if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after if block");

        while (true) {
            if (usedBrace) skipSep();
            bool isElif = false;
            if (match(TokKind::KW_ELIF)) isElif = true;
            else if (check(TokKind::KW_ELSE) && peek(1).kind == TokKind::KW_IF) { advance(); advance(); isElif = true; }
            if (!isElif) break;

            endJumps.push_back(emitJump(Op::JMP));
            patchJump(falseJmp, currentOffset());

            parseExpr();
            match(TokKind::COLON);
            match(TokKind::KW_THEN);
            bool elifBrace = match(TokKind::LBRACE);
            falseJmp = emitJump(Op::JMP_IF_FALSE);
            parseBlock(elifBrace, true);
            if (elifBrace) expect(TokKind::RBRACE, "Expected '}' after elif block");
            usedBrace = elifBrace;
        }

        if (usedBrace) skipSep();
        if (match(TokKind::KW_ELSE)) {
            match(TokKind::COLON);
            bool elseBrace = match(TokKind::LBRACE);
            endJumps.push_back(emitJump(Op::JMP));
            patchJump(falseJmp, currentOffset());
            parseBlock(elseBrace, false);
            if (elseBrace) expect(TokKind::RBRACE, "Expected '}' after else block");
            else expect(TokKind::KW_END, "Expected 'end' after else block");
        } else {
            if (!usedBrace) expect(TokKind::KW_END, "Expected 'end' after if block");
            patchJump(falseJmp, currentOffset());
        }

        for (size_t j : endJumps) patchJump(j, currentOffset());
    }

    void parseWhileStmt() {
        advance();
        uint32_t loopStart = currentOffset();
        parseExpr();
        match(TokKind::COLON);
        bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
        bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

        size_t exitJmp = emitJump(Op::JMP_IF_FALSE);
        loopStack.push_back(LoopCtx{});

        if (inlineArrow) parseStatement();
        else {
            parseBlock(usedBrace, false);
            if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after while block");
            else expect(TokKind::KW_END, "Expected 'end' after while block");
        }

        LoopCtx ctx = loopStack.back();
        loopStack.pop_back();

        for (size_t cj : ctx.continueJumps) patchJump(cj, loopStart);
        emitOp(Op::JMP);
        emitU32(loopStart);
        uint32_t afterLoop = currentOffset();
        patchJump(exitJmp, afterLoop);
        for (size_t bj : ctx.breakJumps) patchJump(bj, afterLoop);
    }

    void parseRepeatStmt() {
        advance();
        std::string cntVar = "__rep_" + std::to_string(tempCounter++);
        parseExpr();
        emitStoreVar(cntVar);

        match(TokKind::COLON);
        bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
        bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

        uint32_t loopStart = currentOffset();
        emitLoadVar(cntVar);
        emitOp(Op::PUSH_INT);
        emitU64(0);
        emitOp(Op::GT);
        size_t exitJmp = emitJump(Op::JMP_IF_FALSE);

        loopStack.push_back(LoopCtx{});
        if (inlineArrow) parseStatement();
        else {
            parseBlock(usedBrace, false);
            if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after repeat block");
            else expect(TokKind::KW_END, "Expected 'end' after repeat block");
        }

        LoopCtx ctx = loopStack.back();
        loopStack.pop_back();

        uint32_t stepTarget = currentOffset();
        for (size_t cj : ctx.continueJumps) patchJump(cj, stepTarget);

        emitLoadVar(cntVar);
        emitOp(Op::PUSH_INT);
        emitU64(1);
        emitOp(Op::SUB);
        emitStoreVar(cntVar);

        emitOp(Op::JMP);
        emitU32(loopStart);
        uint32_t afterLoop = currentOffset();
        patchJump(exitJmp, afterLoop);
        for (size_t bj : ctx.breakJumps) patchJump(bj, afterLoop);
    }

    bool hasTopLevelDotDotAhead() const {
        int depth = 0;
        for (size_t i = pos; i < toks.size(); ++i) {
            TokKind k = toks[i].kind;
            if (k == TokKind::LPAREN || k == TokKind::LBRACKET) depth++;
            else if (k == TokKind::RPAREN || k == TokKind::RBRACKET) depth--;
            else if (depth == 0) {
                if (k == TokKind::DOTDOT) return true;
                if (k == TokKind::NEWLINE || k == TokKind::SEMI || k == TokKind::COLON ||
                    k == TokKind::ARROW || k == TokKind::KW_THEN || k == TokKind::LBRACE || k == TokKind::END_OF_FILE)
                    return false;
            }
        }
        return false;
    }

    void parseForStmt() {
        advance();
        std::string iterVar = expectAnyName("Expected loop variable after 'for'");
        expect(TokKind::KW_IN, "Expected 'in' after loop variable");

        if (hasTopLevelDotDotAhead()) {
            std::string endVar = "__for_end_" + std::to_string(tempCounter++);
            parseBitwise();
            emitStoreVar(iterVar);
            expect(TokKind::DOTDOT, "Expected '..' in range loop");
            parseBitwise();
            emitStoreVar(endVar);

            match(TokKind::COLON);
            bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
            bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

            uint32_t loopStart = currentOffset();
            emitLoadVar(iterVar);
            emitLoadVar(endVar);
            emitOp(Op::LTE);
            size_t exitJmp = emitJump(Op::JMP_IF_FALSE);

            loopStack.push_back(LoopCtx{});
            if (inlineArrow) parseStatement();
            else {
                parseBlock(usedBrace, false);
                if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after for block");
                else expect(TokKind::KW_END, "Expected 'end' after for block");
            }

            LoopCtx ctx = loopStack.back();
            loopStack.pop_back();
            uint32_t stepTarget = currentOffset();
            for (size_t cj : ctx.continueJumps) patchJump(cj, stepTarget);

            emitLoadVar(iterVar);
            emitOp(Op::PUSH_INT);
            emitU64(1);
            emitOp(Op::ADD);
            emitStoreVar(iterVar);

            emitOp(Op::JMP);
            emitU32(loopStart);
            uint32_t afterLoop = currentOffset();
            patchJump(exitJmp, afterLoop);
            for (size_t bj : ctx.breakJumps) patchJump(bj, afterLoop);
            return;
        }

        std::string listVar = "__for_list_" + std::to_string(tempCounter);
        std::string idxVar  = "__for_idx_" + std::to_string(tempCounter++);

        parseExpr();
        emitStoreVar(listVar);

        emitOp(Op::PUSH_INT);
        emitU64(0);
        emitStoreVar(idxVar);

        match(TokKind::COLON);
        bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
        bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

        uint32_t loopStart = currentOffset();
        emitLoadVar(idxVar);
        emitLoadVar(listVar);
        emitOp(Op::PROP_GET);
        emitU32(mod.addString("count"));
        emitOp(Op::LT);
        size_t exitJmp = emitJump(Op::JMP_IF_FALSE);

        emitLoadVar(listVar);
        emitLoadVar(idxVar);
        emitOp(Op::INDEX_GET);
        emitStoreVar(iterVar);

        loopStack.push_back(LoopCtx{});
        if (inlineArrow) parseStatement();
        else {
            parseBlock(usedBrace, false);
            if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after for block");
            else expect(TokKind::KW_END, "Expected 'end' after for block");
        }

        LoopCtx ctx = loopStack.back();
        loopStack.pop_back();

        uint32_t stepTarget = currentOffset();
        for (size_t cj : ctx.continueJumps) patchJump(cj, stepTarget);

        emitLoadVar(idxVar);
        emitOp(Op::PUSH_INT);
        emitU64(1);
        emitOp(Op::ADD);
        emitStoreVar(idxVar);

        emitOp(Op::JMP);
        emitU32(loopStart);
        uint32_t afterLoop = currentOffset();
        patchJump(exitJmp, afterLoop);
        for (size_t bj : ctx.breakJumps) patchJump(bj, afterLoop);
    }

    void parseBreakStmt() {
        int ln = peek().line;
        advance();
        if (check(TokKind::KW_REPEAT)) advance(); // allow `stop loop`
        if (loopStack.empty()) throw std::runtime_error("Line " + std::to_string(ln) + ": 'break' outside of loop");
        loopStack.back().breakJumps.push_back(emitJump(Op::JMP));
    }

    void parseContinueStmt() {
        int ln = peek().line;
        advance();
        if (loopStack.empty()) throw std::runtime_error("Line " + std::to_string(ln) + ": 'continue' outside of loop");
        loopStack.back().continueJumps.push_back(emitJump(Op::JMP));
    }

    // Ultra-easy binary packing:
    //   `pack u8 0x55 into buf`
    //   `pack u16 0xAA55 into buf`
    //   `pack u32 1024 into buf`
    //   `pack u64 9999 into buf`
    //   `pack str "ZVANBC02" into buf`
    //   `pack lstr "hello" into buf`  (u32 len + string bytes)
    //   `pack raw other_bytes into buf`
    void parsePackStmt() {
        int ln = peek().line;
        advance(); // 'pack'
        std::string kind = toLower(expectAnyName("Expected pack type (u8, u16, u32, u64, str, lstr, raw)"));
        uint8_t mode = 0;
        if (kind == "u8" || kind == "byte") mode = 1;
        else if (kind == "u16") mode = 2;
        else if (kind == "u32" || kind == "i32") mode = 4;
        else if (kind == "u64" || kind == "i64") mode = 8;
        else if (kind == "str" || kind == "raw" || kind == "bytes") mode = 10;
        else if (kind == "lstr") mode = 11;
        else throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown pack type '" + kind + "'");

        std::string tmpVal = "__pack_val_" + std::to_string(tempCounter++);
        parseExpr();
        emitStoreVar(tmpVal);
        if (!match(TokKind::KW_INTO) && !match(TokKind::KW_TO) && !match(TokKind::KW_IN))
            expect(TokKind::KW_INTO, "Expected 'into' in 'pack <type> <val> into <buffer>'");
        parseExpr(); // buffer
        emitLoadVar(tmpVal);
        emitOp(Op::BUF_PACK);
        emitU8(mode);
    }

    // Ultra-easy binary patching:
    //   `patch u32 target at pos in buf`
    void parsePatchStmt() {
        int ln = peek().line;
        advance(); // 'patch'
        std::string kind = toLower(expectAnyName("Expected patch type (u8, u16, u32, u64)"));
        uint8_t w = 0;
        if (kind == "u8" || kind == "byte") w = 1;
        else if (kind == "u16") w = 2;
        else if (kind == "u32" || kind == "i32") w = 4;
        else if (kind == "u64" || kind == "i64") w = 8;
        else throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown patch width '" + kind + "'");

        std::string tmpVal = "__patch_val_" + std::to_string(tempCounter);
        std::string tmpOff = "__patch_off_" + std::to_string(tempCounter++);
        parseExpr(); // val
        emitStoreVar(tmpVal);
        expect(TokKind::KW_AT, "Expected 'at' in 'patch <type> <val> at <offset> in <buffer>'");
        bool prevStop = stopAtIn;
        stopAtIn = true;
        parseExpr(); // offset (stops before 'in' / 'into')
        stopAtIn = prevStop;
        emitStoreVar(tmpOff);
        if (!match(TokKind::KW_IN) && !match(TokKind::KW_INTO))
            expect(TokKind::KW_IN, "Expected 'in' before buffer in 'patch'");
        parseExpr(); // buffer
        emitLoadVar(tmpOff);
        emitLoadVar(tmpVal);
        emitOp(Op::BUF_PATCH);
        emitU8(w);
    }

    void parseListAddStmt() {
        advance();
        std::string tmpItem = "__add_item_" + std::to_string(tempCounter++);
        parseExpr();
        emitStoreVar(tmpItem);
        if (!match(TokKind::KW_TO) && !match(TokKind::KW_ON) && !match(TokKind::KW_INTO))
            expect(TokKind::KW_TO, "Expected 'to' or 'on' in 'add/push <item> to/on <list>'");
        parseExpr();
        emitLoadVar(tmpItem);
        emitOp(Op::LIST_ADD);
    }

    void parseListRemoveStmt() {
        advance();
        if (check(TokKind::IDENT) && (peek().text == "last" || peek().text == "first") && peek(1).kind == TokKind::KW_FROM) {
            uint8_t mode = (advance().text == "last") ? 1 : 2;
            expect(TokKind::KW_FROM, "Expected 'from'");
            parseExpr();
            emitOp(Op::LIST_REMOVE);
            emitU8(mode);
            return;
        }
        std::string tmpItem = "__rem_item_" + std::to_string(tempCounter++);
        parseExpr();
        emitStoreVar(tmpItem);
        expect(TokKind::KW_FROM, "Expected 'from' in 'remove <item> from <list>'");
        parseExpr();
        emitLoadVar(tmpItem);
        emitOp(Op::LIST_REMOVE);
        emitU8(0);
    }

    void parsePutAtStmt() {
        advance();
        std::string tmpData = "__put_data_" + std::to_string(tempCounter++);
        parseExpr();
        emitStoreVar(tmpData);
        expect(TokKind::KW_AT, "Expected 'at' in 'put <data> at <ram_address>'");
        parseExpr();
        emitLoadVar(tmpData);
        emitOp(Op::RAM_PUT);
    }

    void parseFillRamStmt() {
        advance();
        if (check(TokKind::IDENT) && (toLower(peek().text) == "ram" || toLower(peek().text) == "mem")) advance();
        parseExpr();
        if (check(TokKind::IDENT) && (toLower(peek().text) == "len" || toLower(peek().text) == "size")) advance();
        else match(TokKind::COMMA);
        parseExpr();
        if (!match(TokKind::KW_WITH)) match(TokKind::COMMA);
        parseExpr();
        emitOp(Op::RAM_FILL);
    }

    void parseCopyRamStmt() {
        advance();
        if (check(TokKind::IDENT) && (toLower(peek().text) == "ram" || toLower(peek().text) == "mem")) advance();
        parseExpr();
        if (!match(TokKind::KW_TO)) match(TokKind::COMMA);
        parseExpr();
        if (check(TokKind::IDENT) && (toLower(peek().text) == "len" || toLower(peek().text) == "size")) advance();
        else match(TokKind::COMMA);
        parseExpr();
        emitOp(Op::RAM_COPY);
    }

    void parseClearScreenStmt() {
        advance();
        if (check(TokKind::IDENT) && toLower(peek().text) == "screen") advance();
        uint8_t bg = 0;
        if (!isStmtTerminator()) {
            if (check(TokKind::INT_LIT)) bg = static_cast<uint8_t>(advance().intVal & 0x0F);
            else {
                int c = parseBiosColor(expectAnyName("Expected color name"));
                if (c < 0) throw std::runtime_error("Unknown BIOS color name");
                bg = static_cast<uint8_t>(c);
            }
        }
        bootBg = bg;
        emitOp(Op::SCREEN_CLEAR);
        emitU8(bg);
        if (!inFunction) mod.bootActions.push_back({BootActKind::CLEAR_SCREEN, bootFg, bootBg, 0, 0, ""});
    }

    void parseColorStmt() {
        advance();
        uint8_t fg = 7, bg = bootBg;
        if (check(TokKind::INT_LIT)) fg = static_cast<uint8_t>(advance().intVal & 0x0F);
        else {
            int c = parseBiosColor(expectAnyName("Expected foreground color"));
            if (c < 0) throw std::runtime_error("Unknown foreground color");
            fg = static_cast<uint8_t>(c);
        }
        if (match(TokKind::KW_ON)) {
            if (check(TokKind::INT_LIT)) bg = static_cast<uint8_t>(advance().intVal & 0x0F);
            else {
                int c = parseBiosColor(expectAnyName("Expected background color"));
                if (c < 0) throw std::runtime_error("Unknown background color");
                bg = static_cast<uint8_t>(c);
            }
        }
        bootFg = fg;
        bootBg = bg;
        emitOp(Op::SCREEN_COLOR);
        emitU8(fg);
        emitU8(bg);
        if (!inFunction) mod.bootActions.push_back({BootActKind::SET_COLOR, bootFg, bootBg, 0, 0, ""});
    }

    void parseWaitStmt() {
        advance();
        if (check(TokKind::IDENT) && toLower(peek().text) == "all") {
            advance();
            emitOp(Op::CONC_OP); emitU8(5); // wait_all background tasks
            return;
        }
        if (check(TokKind::IDENT) && toLower(peek().text) == "key") advance();
        emitOp(Op::WAIT_KEY);
        emitOp(Op::POP);
        if (!inFunction) mod.bootActions.push_back({BootActKind::WAIT_KEY, bootFg, bootBg, 0, 0, ""});
    }

    void parseHaltStmt() {
        advance();
        if (check(TokKind::IDENT) && toLower(peek().text) == "cpu") advance();
        emitOp(Op::CPU_HALT);
        if (!inFunction) mod.bootActions.push_back({BootActKind::HALT_CPU, bootFg, bootBg, 0, 0, ""});
    }

    void parseInterruptStmt() {
        advance();
        if (check(TokKind::IDENT)) {
            std::string sub = toLower(peek().text);
            if (sub == "video") {
                advance(); parseExpr(); emitOp(Op::HW_OS_MODE); emitU8(4); return;
            } else if (sub == "disk") {
                advance();
                if (check(TokKind::IDENT) && toLower(peek().text) == "read") advance();
                parseExpr(); expect(TokKind::KW_TO, "Expected 'to <addr>'"); parseExpr();
                emitOp(Op::HW_OS_MODE); emitU8(5); return;
            } else if (sub == "memory") {
                advance();
                if (!match(TokKind::KW_MAP_OP) && check(TokKind::IDENT) && toLower(peek().text) == "map") advance();
                match(TokKind::KW_TO); parseExpr();
                emitOp(Op::HW_OS_MODE); emitU8(6); return;
            }
        }
        int64_t vec = expect(TokKind::INT_LIT, "Expected interrupt vector").intVal;
        emitOp(Op::CPU_INT);
        emitU8(static_cast<uint8_t>(vec & 0xFF));
        if (!inFunction) mod.bootActions.push_back({BootActKind::CPU_INT_IMM, bootFg, bootBg, 0, static_cast<uint32_t>(vec & 0xFF), ""});
    }

    // Ultra-Easy Hardware Interrupt / IRQ Handler Definition:
    //   `on irq 0 ... end`    (Hardware IRQ 0..15 -> IDT vector 0x20 + N, auto PIC EOI + iretd!)
    //   `on int 0x80 ... end` (Software/Exception INT 0..255 -> IDT vector N, auto pushad/popad + iretd!)
    void parseOnHandlerStmt() {
        int ln = peek().line;
        if (inFunction) throw std::runtime_error("Line " + std::to_string(ln) + ": Nested 'on irq'/'on int' handlers are not supported");
        advance(); // 'on'
        std::string kind = toLower(expectAnyName("Expected 'irq', 'int', 'fault', 'nmi', 'syscall', or 'web' after 'on'"));
        if (kind == "web") {
            // `on web "/path" ... end` or `on web "/path" -> reply "Hello"`
            std::string routePath = expect(TokKind::STR_LIT, "Expected route string like \"/hello\" after 'on web'").text;
            std::string handlerName = "__zvan_web_route_" + std::to_string(tempCounter++);
            match(TokKind::COLON);
            bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
            bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

            size_t skipJmp = emitJump(Op::JMP);
            uint32_t fnStart = currentOffset();

            inFunction = true;
            currentLocals.clear();
            if (inlineArrow) {
                parseStatement();
            } else {
                parseBlock(usedBrace, false);
                if (usedBrace) expect(TokKind::RBRACE, "Expected '}' at end of 'on web' handler");
                else expect(TokKind::KW_END, "Expected 'end' at end of 'on web' handler");
            }
            emitOp(Op::PUSH_NULL);
            emitOp(Op::RET);

            FunctionInfo info;
            info.name = handlerName;
            info.arity = 0;
            info.localCount = static_cast<uint16_t>(currentLocals.size());
            info.codeOffset = fnStart;
            mod.functions.push_back(info);

            inFunction = false;
            currentLocals.clear();
            patchJump(skipJmp, currentOffset());

            emitOp(Op::PUSH_STR); emitU32(mod.addString(routePath));
            emitOp(Op::PUSH_STR); emitU32(mod.addString(handlerName));
            emitOp(Op::NET_OP); emitU8(1); // register route
            return;
        }
        bool isIrq = false;
        bool isFault = false;
        uint32_t vec = 0;
        if (kind == "irq") {
            isIrq = true;
            int64_t num = expect(TokKind::INT_LIT, "Expected IRQ number (0..15)").intVal;
            vec = static_cast<uint32_t>((0x20 + (num & 0x0F)) & 0xFF);
        } else if (kind == "int" || kind == "interrupt") {
            int64_t num = expect(TokKind::INT_LIT, "Expected interrupt vector number").intVal;
            vec = static_cast<uint32_t>(num & 0xFF);
        } else if (kind == "syscall") {
            vec = 0x80;
            if (check(TokKind::INT_LIT)) vec = static_cast<uint32_t>(advance().intVal & 0xFF);
        } else if (kind == "nmi") {
            isFault = true;
            vec = 2;
        } else if (kind == "fault" || kind == "exception") {
            isFault = true;
            std::string fname = toLower(expectAnyName("Expected fault name (divide, double, tss, segment, stack, protection, page)"));
            if (fname == "divide" || fname == "div0") vec = 0;
            else if (fname == "debug") vec = 1;
            else if (fname == "nmi") vec = 2;
            else if (fname == "breakpoint") vec = 3;
            else if (fname == "overflow") vec = 4;
            else if (fname == "opcode" || fname == "invalid") vec = 6;
            else if (fname == "double") vec = 8;
            else if (fname == "tss") vec = 10;
            else if (fname == "segment") vec = 11;
            else if (fname == "stack") vec = 12;
            else if (fname == "protection" || fname == "gp" || fname == "gpf") vec = 13;
            else if (fname == "page" || fname == "pf") vec = 14;
            else throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown CPU fault '" + fname + "'");
        } else {
            throw std::runtime_error("Line " + std::to_string(ln) + ": Expected 'irq', 'int', 'fault', 'nmi', or 'syscall' after 'on', got '" + kind + "'");
        }
        std::string handlerName = (isIrq ? "__zvan_irq_" : (isFault ? "__zvan_fault_" : "__zvan_int_")) + std::to_string(vec);

        match(TokKind::COLON);
        bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
        bool usedBrace = !inlineArrow && match(TokKind::LBRACE);

        size_t skipJmp = emitJump(Op::JMP);
        uint32_t fnStart = currentOffset();

        inFunction = true;
        currentLocals.clear();

        if (inlineArrow) {
            parseStatement();
        } else {
            parseBlock(usedBrace, false);
            if (usedBrace) expect(TokKind::RBRACE, "Expected '}' at end of interrupt handler");
            else expect(TokKind::KW_END, "Expected 'end' at end of interrupt handler");
        }

        emitOp(Op::PUSH_INT);
        emitU64(0);
        emitOp(Op::RET);

        FunctionInfo info;
        info.name = handlerName;
        info.arity = 0;
        info.localCount = static_cast<uint16_t>(currentLocals.size());
        info.codeOffset = fnStart;
        mod.functions.push_back(info);

        inFunction = false;
        currentLocals.clear();
        patchJump(skipJmp, currentOffset());
    }

    // Ultra-easy OS Kernel Hardware Statements:
    //   `enable a20` / `enable timer 100` / `enable interrupts` / `enable paging`
    //   `disable interrupts`
    //   `setup gdt` / `setup pic` / `setup idt`
    //   `enter 32bit`
    //   `serial "Kernel ready\n"`
    //   `vga_at 0, 24, "Status bar"`
    void parseEnableStmt() {
        int ln = peek().line;
        advance(); // 'enable'
        std::string feat = toLower(expectAnyName("Expected hardware feature after 'enable' (a20, timer, interrupts, paging)"));
        if (feat == "a20") {
            emitOp(Op::OS_OP); emitU8(1);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_ENABLE_A20, bootFg, bootBg, 0, 0, ""});
        } else if (feat == "timer" || feat == "pit") {
            uint32_t hz = 100;
            if (!isStmtTerminator() && check(TokKind::INT_LIT)) hz = static_cast<uint32_t>(peek().intVal);
            if (!isStmtTerminator()) parseExpr();
            else { emitOp(Op::PUSH_INT); emitU64(100); }
            emitOp(Op::OS_OP); emitU8(6);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_ENABLE_TIMER, bootFg, bootBg, 0, hz, ""});
        } else if (feat == "interrupts" || feat == "irq" || feat == "sti") {
            emitOp(Op::OS_OP); emitU8(8);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_STI, bootFg, bootBg, 0, 0, ""});
        } else if (feat == "paging") {
            emitOp(Op::OS_OP); emitU8(9);
        } else {
            throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown feature 'enable " + feat + "'");
        }
    }

    void parseDisableStmt() {
        int ln = peek().line;
        advance(); // 'disable'
        std::string feat = toLower(expectAnyName("Expected 'interrupts' after 'disable'"));
        if (feat == "interrupts" || feat == "irq" || feat == "cli") {
            emitOp(Op::OS_OP); emitU8(7);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_CLI, bootFg, bootBg, 0, 0, ""});
        } else {
            throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown feature 'disable " + feat + "'");
        }
    }

    void parseSetupStmt() {
        int ln = peek().line;
        advance(); // 'setup'
        std::string feat = toLower(expectAnyName("Expected 'gdt', 'pic', or 'idt' after 'setup'"));
        if (feat == "gdt") {
            emitOp(Op::OS_OP); emitU8(2);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_SETUP_GDT, bootFg, bootBg, 0, 0, ""});
        } else if (feat == "pic") {
            emitOp(Op::OS_OP); emitU8(4);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_SETUP_PIC, bootFg, bootBg, 0, 0, ""});
        } else if (feat == "idt") {
            emitOp(Op::OS_OP); emitU8(5);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_SETUP_IDT, bootFg, bootBg, 0, 0, ""});
        } else {
            throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown subsystem 'setup " + feat + "'");
        }
    }

    void parseEnterStmt() {
        int ln = peek().line;
        advance(); // 'enter'
        std::string mode = toLower(expectAnyName("Expected '32bit', '64bit', 'protected', 'long', or 'user' after 'enter'"));
        if (mode == "32bit" || mode == "protected") {
            if (check(TokKind::IDENT) && toLower(peek().text) == "mode") advance();
            emitOp(Op::OS_OP); emitU8(3);
            if (!inFunction) mod.bootActions.push_back({BootActKind::OS_ENTER_32BIT, bootFg, bootBg, 0, 0, ""});
        } else if (mode == "64bit" || mode == "long") {
            if (check(TokKind::IDENT) && toLower(peek().text) == "mode") advance();
            emitOp(Op::HW_OS_MODE); emitU8(1); // 64-bit Long Mode!
        } else if (mode == "user" || mode == "ring3") {
            if (check(TokKind::IDENT) && toLower(peek().text) == "mode") advance();
            match(TokKind::KW_AT);
            parseExpr(); // user entry address
            emitOp(Op::HW_OS_MODE); emitU8(2);
        } else {
            throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown mode 'enter " + mode + "'");
        }
    }

    void parseSerialStmt() {
        advance(); // 'serial'
        std::string imm;
        if (check(TokKind::STR_LIT)) imm = peek().text;
        parseExpr();
        emitOp(Op::SERIAL_WRITE);
        if (!inFunction && !imm.empty()) {
            mod.bootActions.push_back({BootActKind::SERIAL_STR, bootFg, bootBg, 0, 0, imm});
        }
    }

    void parseStructDef() {
        int ln = peek().line;
        advance();
        std::string sname = expectAnyName("Expected struct name");
        StructLayout sl;
        sl.name = sname;

        // Optional `packed` and/or `at <fixed_mmio_addr>` modifiers in any order!
        for (int m = 0; m < 2; ++m) {
            if (check(TokKind::IDENT) && toLower(peek().text) == "packed") {
                advance();
                sl.isPacked = true;
            } else if (match(TokKind::KW_AT)) {
                sl.hasFixedAddr = true;
                sl.fixedBaseAddr = static_cast<uint64_t>(expect(TokKind::INT_LIT, "Expected fixed MMIO address after 'at'").intVal);
            }
        }

        match(TokKind::COLON);
        bool ub = match(TokKind::LBRACE);
        skipSep();

        uint32_t curOff = 0;
        uint32_t bfWordOff = 0;
        uint8_t bfBitCursor = 0;
        bool inBitfieldWord = false;

        while (!check(TokKind::END_OF_FILE)) {
            if (ub && match(TokKind::RBRACE)) break;
            if (!ub && match(TokKind::KW_END)) break;

            std::string ft = toLower(expectAnyName("Expected struct field type (u1..u31, u8, u16, u32, u64, ptr)"));
            uint8_t w = 0;
            uint8_t bw = 0;
            if (ft == "u8" || ft == "i8" || ft == "byte") w = 1;
            else if (ft == "u16" || ft == "i16") w = 2;
            else if (ft == "u32" || ft == "i32" || ft == "int") w = 4;
            else if (ft == "u64" || ft == "i64" || ft == "ptr") w = 8;
            else if (ft.size() >= 2 && ft[0] == 'u' && std::isdigit(static_cast<unsigned char>(ft[1]))) {
                int bits = std::stoi(ft.substr(1));
                if (bits >= 1 && bits <= 31) { w = 4; bw = static_cast<uint8_t>(bits); }
                else throw std::runtime_error("Line " + std::to_string(ln) + ": Invalid bitfield width '" + ft + "'");
            } else throw std::runtime_error("Line " + std::to_string(ln) + ": Unknown struct field type '" + ft + "'");

            std::string fname = expectAnyName("Expected struct field name");
            if (bw > 0) {
                if (!inBitfieldWord || bfBitCursor + bw > 32) {
                    bfWordOff = curOff;
                    curOff += 4;
                    bfBitCursor = 0;
                    inBitfieldWord = true;
                }
                sl.fields[fname] = {bfWordOff, 4, bfBitCursor, bw};
                bfBitCursor += bw;
            } else {
                inBitfieldWord = false;
                if (!sl.isPacked && w > 1 && (curOff % w) != 0) {
                    curOff = (curOff + w - 1) & ~(static_cast<uint32_t>(w) - 1);
                }
                sl.fields[fname] = {curOff, w, 0, 0};
                curOff += w;
            }
            skipSep();
        }
        sl.totalSize = curOff;
        structs[sname] = sl;
    }

    void parseTargetStmt() {
        advance();
        mod.targetFormat = expectAnyName("Expected target name (exe, elf, bin, os, boot)");
    }

    void parseSwapStmt() {
        advance();
        std::string a = expectAnyName("Expected first variable in 'swap a, b'");
        match(TokKind::COMMA);
        std::string b = expectAnyName("Expected second variable in 'swap a, b'");
        std::string tmp = "__swap_" + std::to_string(tempCounter++);
        emitLoadVar(a);
        emitStoreVar(tmp);
        emitLoadVar(b);
        emitStoreVar(a);
        emitLoadVar(tmp);
        emitStoreVar(b);
    }

    void parseBitMutStmt(int mode) {
        advance();
        std::string tmpBit = "__bit_" + std::to_string(tempCounter++);
        bool prevStop = stopAtIn;
        stopAtIn = true;
        parseExpr();
        stopAtIn = prevStop;
        emitStoreVar(tmpBit);

        if (!match(TokKind::KW_IN) && !match(TokKind::KW_INTO) && !match(TokKind::KW_ON))
            match(TokKind::COMMA);
        std::string varName = expectAnyName("Expected variable name in bit operation");

        emitLoadVar(varName);
        emitOp(Op::PUSH_INT); emitU64(1);
        emitLoadVar(tmpBit);
        emitOp(Op::SHL);
        if (mode == 0) emitOp(Op::BIT_OR);
        else if (mode == 1) { emitOp(Op::BIT_NOT); emitOp(Op::BIT_AND); }
        else emitOp(Op::BIT_XOR);
        emitStoreVar(varName);
    }

    void parseAsmStmt() {
        advance();
        std::vector<uint8_t> raw;
        while (!isStmtTerminator()) {
            int64_t b = expect(TokKind::INT_LIT, "Expected byte integer in 'asm'").intVal;
            raw.push_back(static_cast<uint8_t>(b & 0xFF));
            if (!match(TokKind::COMMA)) break;
        }
        emitOp(Op::RAW_ASM);
        emitU16(static_cast<uint16_t>(raw.size()));
        mod.code.insert(mod.code.end(), raw.begin(), raw.end());
        if (!inFunction && !raw.empty()) {
            BootAction ba{BootActKind::RAW_ASM_BYTES, bootFg, bootBg, 0, 0, ""};
            ba.rawBytes = raw;
            mod.bootActions.push_back(std::move(ba));
        }
    }

    void parseMatchStmt() {
        advance();
        std::string mv = "__match_" + std::to_string(tempCounter++);
        parseExpr();
        emitStoreVar(mv);
        match(TokKind::COLON);
        bool ub = match(TokKind::LBRACE);
        skipSep();

        std::vector<size_t> endJumps;
        while (!check(TokKind::END_OF_FILE)) {
            if (ub && match(TokKind::RBRACE)) break;
            if (!ub && match(TokKind::KW_END)) break;

            if (match(TokKind::KW_CASE) || match(TokKind::KW_IF)) {
                emitLoadVar(mv);
                parseOr();
                emitOp(Op::EQ);
                size_t nextArm = emitJump(Op::JMP_IF_FALSE);
                match(TokKind::COLON);
                if (match(TokKind::ARROW) || match(TokKind::KW_THEN)) {
                    if (!check(TokKind::NEWLINE)) parseStatement();
                    else {
                        skipSep();
                        while (!check(TokKind::KW_CASE) && !check(TokKind::KW_IF) && !check(TokKind::KW_ELSE) &&
                               !check(TokKind::KW_END) && !check(TokKind::RBRACE) && !check(TokKind::END_OF_FILE)) {
                            parseStatement();
                            skipSep();
                        }
                    }
                } else parseStatement();
                endJumps.push_back(emitJump(Op::JMP));
                patchJump(nextArm, currentOffset());
            } else if (match(TokKind::KW_ELSE)) {
                match(TokKind::COLON);
                match(TokKind::ARROW);
                match(TokKind::KW_THEN);
                if (!check(TokKind::NEWLINE)) parseStatement();
                else {
                    skipSep();
                    while (!check(TokKind::KW_END) && !check(TokKind::RBRACE) && !check(TokKind::END_OF_FILE)) {
                        parseStatement();
                        skipSep();
                    }
                }
            } else {
                throw std::runtime_error("Line " + std::to_string(peek().line) + ": Expected 'case', 'when', 'else', or 'end' inside match");
            }
            skipSep();
        }
        for (size_t j : endJumps) patchJump(j, currentOffset());
    }

    void parseTryStmt() {
        advance();
        match(TokKind::COLON);
        bool ub = match(TokKind::LBRACE);

        emitOp(Op::TRY_PUSH);
        size_t catchPatch = mod.code.size();
        emitU32(0);

        skipSep();
        while (!check(TokKind::END_OF_FILE) && !check(TokKind::KW_CATCH)) {
            if (ub && check(TokKind::RBRACE)) break;
            parseStatement();
            skipSep();
        }
        if (ub) expect(TokKind::RBRACE, "Expected '}' before catch");
        emitOp(Op::TRY_POP);
        size_t afterTryJmp = emitJump(Op::JMP);

        expect(TokKind::KW_CATCH, "Expected 'catch' after try block");
        std::string errVar = "__err";
        if (!check(TokKind::COLON) && !check(TokKind::LBRACE) && !check(TokKind::NEWLINE))
            errVar = expectAnyName("Expected error variable name after 'catch'");
        match(TokKind::COLON);
        bool cb = match(TokKind::LBRACE);

        patchJump(catchPatch, currentOffset());
        emitStoreVar(errVar);

        parseBlock(cb, false);
        if (cb) expect(TokKind::RBRACE, "Expected '}' after catch block");
        else expect(TokKind::KW_END, "Expected 'end' after catch block");

        patchJump(afterTryJmp, currentOffset());
    }

    void parseVgaAtStmt() {
        advance(); // 'vga_at'
        bool immC = check(TokKind::INT_LIT);
        uint32_t col = immC ? static_cast<uint32_t>(peek().intVal) : 0;
        parseExpr();
        match(TokKind::COMMA);
        bool immR = check(TokKind::INT_LIT);
        uint32_t row = immR ? static_cast<uint32_t>(peek().intVal) : 0;
        parseExpr();
        match(TokKind::COMMA);
        std::string immTxt;
        if (check(TokKind::STR_LIT)) immTxt = peek().text;
        parseExpr();
        emitOp(Op::VGA_AT);
        if (!inFunction && immC && immR && !immTxt.empty()) {
            mod.bootActions.push_back({BootActKind::VGA_AT_POS, bootFg, bootBg, row * 80 + col, 0, immTxt});
        }
    }

    bool isParenCallPrint() const {
        if (!check(TokKind::LPAREN)) return false;
        int depth = 0;
        for (size_t i = pos; i < toks.size(); ++i) {
            if (toks[i].kind == TokKind::LPAREN) depth++;
            else if (toks[i].kind == TokKind::RPAREN) {
                depth--;
                if (depth == 0) {
                    TokKind nextK = (i + 1 < toks.size()) ? toks[i + 1].kind : TokKind::END_OF_FILE;
                    return nextK == TokKind::NEWLINE || nextK == TokKind::SEMI ||
                           nextK == TokKind::END_OF_FILE || nextK == TokKind::RBRACE ||
                           nextK == TokKind::KW_END || nextK == TokKind::KW_ELSE || nextK == TokKind::KW_ELIF;
                }
            } else if (toks[i].kind == TokKind::NEWLINE && depth == 0) break;
        }
        return false;
    }

    void parsePrintStmt() {
        advance();
        uint16_t count = 0;
        bool allStaticThisLine = !inFunction;
        std::string previewLine;

        auto checkStaticPiece = [&](const Token& tok, const Token& after) {
            bool simpleEnd = (after.kind == TokKind::COMMA || after.kind == TokKind::RPAREN ||
                              after.kind == TokKind::NEWLINE || after.kind == TokKind::SEMI || after.kind == TokKind::END_OF_FILE);
            if (!simpleEnd) { allStaticThisLine = false; return; }
            if (tok.kind == TokKind::STR_LIT) {
                if (count > 0) previewLine += " ";
                previewLine += tok.text;
            } else if (tok.kind == TokKind::INT_LIT) {
                if (count > 0) previewLine += " ";
                previewLine += std::to_string(tok.intVal);
            } else allStaticThisLine = false;
        };

        if (isParenCallPrint()) {
            advance();
            if (!check(TokKind::RPAREN)) {
                do {
                    checkStaticPiece(peek(), peek(1));
                    parseExpr();
                    count++;
                } while (match(TokKind::COMMA));
            }
            expect(TokKind::RPAREN, "Expected ')' after print arguments");
        } else if (!isStmtTerminator()) {
            do {
                checkStaticPiece(peek(), peek(1));
                parseExpr();
                count++;
                if (count == 1 && match(TokKind::KW_AT)) {
                    // Plain-English `show "HELLO" at row 24 col 0` or `print "HELLO" at row 5 col 10`!
                    std::string tmpStr = "__show_" + std::to_string(tempCounter++);
                    emitStoreVar(tmpStr);
                    if (check(TokKind::IDENT) && toLower(peek().text) == "row") advance();
                    std::string tmpRow = "__srow_" + std::to_string(tempCounter++);
                    parseExpr();
                    emitStoreVar(tmpRow);
                    match(TokKind::COMMA);
                    if (check(TokKind::IDENT) && (toLower(peek().text) == "col" || toLower(peek().text) == "column")) advance();
                    parseExpr();
                    emitLoadVar(tmpRow);
                    emitLoadVar(tmpStr);
                    emitOp(Op::VGA_AT);
                    return;
                }
            } while (match(TokKind::COMMA));
        }

        if (allStaticThisLine) {
            staticStdoutPreview += previewLine + "\n";
            mod.bootActions.push_back({BootActKind::PRINT_LINE, bootFg, bootBg, 0, 0, previewLine});
        }

        emitOp(Op::PRINT);
        emitU16(count);
    }

    void parseReturnStmt() {
        advance();
        if (check(TokKind::KW_TO) && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "user") {
            advance(); advance();
            if (check(TokKind::IDENT) && toLower(peek().text) == "mode") advance();
            emitOp(Op::HW_OS_MODE); emitU8(3);
            return;
        }
        if (isStmtTerminator()) emitOp(Op::PUSH_NULL);
        else {
            if (!inFunction && check(TokKind::INT_LIT)) staticExitCode = peek().intVal;
            parseExpr();
        }
        // Security guarantee: shred all enclosing active `vault` regions even on early `return`!
        for (auto it = vaultStack.rbegin(); it != vaultStack.rend(); ++it) {
            emitLoadVar(it->first);
            emitLoadVar(it->second);
            emitOp(Op::VAULT_OP); emitU8(2);
        }
        emitOp(Op::RET);
    }

    void parseStatement() {
        if (check(TokKind::KW_IMPORT))
            throw std::runtime_error("Line " + std::to_string(peek().line) + ": 'import zvan.generate <type> .VM;' must be the VERY FIRST statement!");
        if (check(TokKind::KW_FORMAT))     { parseFormatDef(); return; }
        if (check(TokKind::KW_HEADER))     { parseHeaderDirective(); return; }
        if (check(TokKind::KW_TARGET))     { parseTargetStmt(); return; }
        if (check(TokKind::KW_STRUCT))     { parseStructDef(); return; }
        if (check(TokKind::KW_MATCH))      { parseMatchStmt(); return; }
        if (check(TokKind::KW_TRY))        { parseTryStmt(); return; }
        if (check(TokKind::KW_SWAP))       { parseSwapStmt(); return; }
        if (check(TokKind::KW_SET_BIT))    { parseBitMutStmt(0); return; }
        if (check(TokKind::KW_CLEAR_BIT))  { parseBitMutStmt(1); return; }
        if (check(TokKind::KW_TOGGLE_BIT)) { parseBitMutStmt(2); return; }
        if (check(TokKind::KW_ASM))        { parseAsmStmt(); return; }
        if (check(TokKind::KW_FN))         { parseFunctionDef(); return; }
        if (check(TokKind::KW_IF))        { parseIfStmt(); return; }
        if (check(TokKind::KW_WHILE))     { parseWhileStmt(); return; }
        if (check(TokKind::KW_REPEAT))    { parseRepeatStmt(); return; }
        if (check(TokKind::KW_FOR))       { parseForStmt(); return; }
        if (check(TokKind::KW_BREAK) && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "web") {
            advance(); advance();
            emitOp(Op::NET_OP); emitU8(3); // stop web
            return;
        }
        if (check(TokKind::KW_BREAK))     { parseBreakStmt(); return; }
        if (check(TokKind::KW_CONTINUE))  { parseContinueStmt(); return; }
        if (check(TokKind::KW_PACK))      { parsePackStmt(); return; }
        if (check(TokKind::KW_PATCH)) {
            // v14.0 Live Machine-Code Morph Patch: `patch <fnName> @GAIN = 12 [, @BIAS = 5]`
            if (peek(1).kind == TokKind::IDENT && peek(2).kind == TokKind::AT_SLOT) {
                advance(); // consume `patch`
                std::string fnName = advance().text;
                do {
                    std::string slotName = expect(TokKind::AT_SLOT, "Expected @SLOT name after function name in 'patch'").text;
                    if (!match(TokKind::ASSIGN)) match(TokKind::KW_TO);
                    parseExpr();
                    emitOp(Op::MORPH_PATCH);
                    emitU32(mod.addString(fnName + "::" + slotName));
                } while (match(TokKind::COMMA));
                return;
            }
            parsePatchStmt();
            return;
        }
        if (check(TokKind::KW_PRINT))     { parsePrintStmt(); return; }
        if (check(TokKind::KW_RETURN))    { parseReturnStmt(); return; }
        if (check(TokKind::KW_ADD))       { parseListAddStmt(); return; }
        if (check(TokKind::KW_REMOVE))    { parseListRemoveStmt(); return; }
        if (check(TokKind::KW_PUT))       { parsePutAtStmt(); return; }
        if (check(TokKind::KW_FILL))      { parseFillRamStmt(); return; }
        if (check(TokKind::KW_COPY))      { parseCopyRamStmt(); return; }
        if (check(TokKind::KW_CLEAR))     { parseClearScreenStmt(); return; }
        if (check(TokKind::KW_COLOR))     { parseColorStmt(); return; }
        if (check(TokKind::KW_WAIT))      { parseWaitStmt(); return; }
        if (check(TokKind::KW_HALT))      { parseHaltStmt(); return; }
        if (check(TokKind::KW_INTERRUPT)) { parseInterruptStmt(); return; }
        if (check(TokKind::KW_ON))        { parseOnHandlerStmt(); return; }
        if (check(TokKind::KW_ENABLE))    { parseEnableStmt(); return; }
        if (check(TokKind::KW_DISABLE))   { parseDisableStmt(); return; }
        if (check(TokKind::KW_SETUP))     { parseSetupStmt(); return; }
        if (check(TokKind::KW_ENTER))     { parseEnterStmt(); return; }
        if (check(TokKind::KW_SERIAL))    { parseSerialStmt(); return; }
        if (check(TokKind::KW_VGA_AT))    { parseVgaAtStmt(); return; }
        // --- v9.0 Ultra-Easy Concurrency: `in background ... end` ---
        if (check(TokKind::KW_IN) && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "background") {
            advance(); advance();
            std::string fnName = "__zvan_bg_" + std::to_string(tempCounter++);
            match(TokKind::COLON);
            bool inlineArrow = (match(TokKind::ARROW) || match(TokKind::KW_THEN)) && !check(TokKind::NEWLINE);
            bool usedBrace = !inlineArrow && match(TokKind::LBRACE);
            size_t skipJmp = emitJump(Op::JMP);
            uint32_t fnStart = currentOffset();
            bool prevInFn = inFunction;
            auto prevLocals = currentLocals;
            inFunction = true;
            currentLocals.clear();
            if (inlineArrow) {
                parseStatement();
            } else {
                parseBlock(usedBrace, false);
                if (usedBrace) expect(TokKind::RBRACE, "Expected '}' at end of 'in background'");
                else expect(TokKind::KW_END, "Expected 'end' at end of 'in background'");
            }
            emitOp(Op::PUSH_NULL); emitOp(Op::RET);
            FunctionInfo info;
            info.name = fnName;
            info.arity = 0;
            info.localCount = static_cast<uint16_t>(currentLocals.size());
            info.codeOffset = fnStart;
            mod.functions.push_back(info);
            inFunction = prevInFn;
            currentLocals = prevLocals;
            patchJump(skipJmp, currentOffset());
            emitOp(Op::PUSH_STR); emitU32(mod.addString(fnName));
            emitOp(Op::CONC_OP); emitU8(4); // spawn_fn
            return;
        }
        if (check(TokKind::KW_MAP_OP) && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "page") {
            advance(); advance();
            parseExpr(); // virt
            expect(TokKind::KW_TO, "Expected 'to' in 'map page <virt> to <phys>'");
            parseExpr(); // phys
            uint8_t flags = 1;
            while (check(TokKind::IDENT)) {
                std::string fl = toLower(peek().text);
                if (fl == "writable" || fl == "rw") { flags |= 2; advance(); }
                else if (fl == "user" || fl == "ring3") { flags |= 4; advance(); }
                else break;
            }
            emitOp(Op::HW_PAGE_MAP); emitU8(flags);
            return;
        }

        if (match(TokKind::KW_LET)) {
            if (check(TokKind::IDENT) && toLower(peek().text) == "cpu" && peek(1).kind == TokKind::IDENT) {
                advance(); // 'cpu'
                std::string rname = expectAnyName("Expected CPU register name");
                int regId = parseCpuRegId(rname);
                if (regId < 0) throw std::runtime_error("Unknown CPU register: " + rname);
                if (!match(TokKind::KW_TO) && !match(TokKind::ASSIGN))
                    expect(TokKind::KW_TO, "Expected 'to' or '=' in 'set cpu <reg> to <val>'");
                parseExpr();
                emitOp(Op::REG_SET);
                emitU8(static_cast<uint8_t>(regId));
                return;
            }
            std::string name = expectAnyName("Expected variable name after 'let'");
            expect(TokKind::ASSIGN, "Expected '=' after variable name");
            parseExpr();
            emitStoreVar(name);
            return;
        }

        if (check(TokKind::IDENT)) {
            std::string idExact = peek().text;
            std::string idLower = toLower(idExact);

            // --- v5.0 High-Level Security, Immutability & OOP Statements ---
            if (idLower == "const" && peek(1).kind == TokKind::IDENT) {
                advance();
                std::string cname = expectAnyName("Expected constant name after 'const'");
                expect(TokKind::ASSIGN, "Expected '=' after const name");
                parseExpr();
                emitStoreVar(cname);
                if (!inFunction) {
                    emitOp(Op::CONST_LOCK);
                    emitU32(mod.addString(cname));
                }
                return;
            }
            if (idLower == "sandbox" && (peek(1).kind == TokKind::IDENT || peek(1).kind == TokKind::KW_ON)) {
                advance();
                std::string mode = toLower(advance().text);
                emitOp(Op::SANDBOX_OP);
                if (mode == "strict") emitU8(2);
                else if (mode == "off" || mode == "disable") emitU8(3);
                else if (mode == "lock" || mode == "freeze") emitU8(6);
                else emitU8(1);
                return;
            }
            // `enum Name ... end` — Immutable named constants (perfect for VM opcodes & states!)
            if (idLower == "enum" && peek(1).kind == TokKind::IDENT && !inFunction) {
                advance();
                std::string enumName = expectAnyName("Expected enum name");
                match(TokKind::COLON);
                bool usedBrace = match(TokKind::LBRACE);
                skipSep();
                uint32_t count = 0;
                int64_t nextVal = 0;
                while (!check(TokKind::END_OF_FILE)) {
                    if (usedBrace && match(TokKind::RBRACE)) break;
                    if (!usedBrace && match(TokKind::KW_END)) break;
                    std::string item = expectAnyName("Expected enum member name");
                    if (match(TokKind::ASSIGN)) {
                        nextVal = expect(TokKind::INT_LIT, "Expected integer value in enum").intVal;
                    }
                    emitOp(Op::PUSH_STR); emitU32(mod.addString(item));
                    emitOp(Op::PUSH_INT); emitU64(static_cast<uint64_t>(nextVal));
                    nextVal++;
                    count++;
                    match(TokKind::COMMA);
                    skipSep();
                }
                emitOp(Op::MAKE_MAP); emitU32(count);
                emitStoreVar(enumName);
                emitOp(Op::CONST_LOCK); emitU32(mod.addString(enumName));
                return;
            }
            // `assert <cond> [, "message"]`
            if (idLower == "assert" && peek(1).kind != TokKind::ASSIGN) {
                int ln = peek().line;
                advance();
                parseExpr();
                size_t okJmp = emitJump(Op::JMP_IF_TRUE);
                if (match(TokKind::COMMA)) {
                    parseExpr();
                } else {
                    emitOp(Op::PUSH_STR);
                    emitU32(mod.addString("Assertion failed at line " + std::to_string(ln)));
                }
                emitOp(Op::CALL); emitU32(mod.addString("error")); emitU16(1);
                emitOp(Op::POP);
                patchJump(okJmp, currentOffset());
                return;
            }
            // `dispatch <expr> ... end` (VM bytecode switch alias for `match`)
            if (idLower == "dispatch" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN) {
                parseMatchStmt();
                return;
            }
            // `push <val> on <stack>` OR standalone hardware `push <val>` (while keeping `push(list, item)` function call!)
            if (idLower == "push" && peek(1).kind != TokKind::ASSIGN) {
                bool isFnCall = false;
                if (peek(1).kind == TokKind::LPAREN) {
                    size_t scan = pos + 2;
                    int d = 1;
                    bool hasComma = false;
                    while (scan < toks.size() && d > 0) {
                        if (toks[scan].kind == TokKind::LPAREN) d++;
                        else if (toks[scan].kind == TokKind::RPAREN) d--;
                        else if (toks[scan].kind == TokKind::COMMA && d == 1) hasComma = true;
                        scan++;
                    }
                    TokKind afterP = (scan < toks.size()) ? toks[scan].kind : TokKind::END_OF_FILE;
                    if (hasComma || (afterP != TokKind::KW_ON && afterP != TokKind::KW_TO && afterP != TokKind::KW_INTO)) {
                        isFnCall = true;
                    }
                }
                if (!isFnCall) {
                    advance();
                    std::string tmpVal = "__pushv_" + std::to_string(tempCounter++);
                    parseExpr();
                    if (match(TokKind::KW_ON) || match(TokKind::KW_TO) || match(TokKind::KW_INTO)) {
                        emitStoreVar(tmpVal);
                        parseExpr();
                        emitLoadVar(tmpVal);
                        emitOp(Op::LIST_ADD);
                    } else {
                        emitOp(Op::HW_STACK_PUSH); // Standalone hardware stack push!
                    }
                    return;
                }
            }
            // Standalone hardware stack pop: `pop x`
            if (idLower == "pop" && peek(1).kind == TokKind::IDENT && peek(1).kind != TokKind::KW_FROM) {
                advance();
                std::string varName = expectAnyName("Expected variable name after 'pop'");
                emitOp(Op::HW_STACK_POP);
                emitStoreVar(varName);
                return;
            }
            // --- v7.0 Descriptor Tables, Paging, Context Switch, Atomics, Mutex, MSR, Long/User/BIOS ---
            // `load gdt at <addr>` / `load idt at <addr>` / `load task register <sel>`
            if (idLower == "load" && peek(1).kind == TokKind::IDENT) {
                std::string w1 = toLower(peek(1).text);
                if (w1 == "gdt" || w1 == "idt") {
                    advance(); advance();
                    match(TokKind::KW_AT);
                    parseExpr();
                    emitOp(Op::HW_DESC); emitU8(w1 == "gdt" ? 1 : 2);
                    return;
                }
                if (w1 == "task") {
                    advance(); advance();
                    if (check(TokKind::IDENT) && toLower(peek().text) == "register") advance();
                    parseExpr();
                    emitOp(Op::HW_DESC); emitU8(3);
                    return;
                }
            }
            // `map page <virt> to <phys> [writable] [user]`
            if (idLower == "map" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "page") {
                advance(); advance();
                parseExpr(); // virt
                expect(TokKind::KW_TO, "Expected 'to' in 'map page <virt> to <phys>'");
                parseExpr(); // phys
                uint8_t flags = 1; // Present
                while (check(TokKind::IDENT)) {
                    std::string fl = toLower(peek().text);
                    if (fl == "writable" || fl == "rw") { flags |= 2; advance(); }
                    else if (fl == "user" || fl == "ring3") { flags |= 4; advance(); }
                    else break;
                }
                emitOp(Op::HW_PAGE_MAP); emitU8(flags);
                return;
            }
            // --- v8.0 World-Class Hardware Statements: 128-Bit SSE2 SIMD & ATA PIO Disk Driver ---
            // `simd add 4 ints at dst = a + b` / `simd sub 4 ints at dst = a - b` / `simd xor 16 bytes at dst = a ^ b`
            if (idLower == "simd" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN) {
                advance();
                std::string opWord = toLower(expectAnyName("Expected 'add', 'sub', or 'xor' after 'simd'"));
                uint8_t sub = 1;
                if (opWord == "add") sub = 1;
                else if (opWord == "sub") sub = 2;
                else if (opWord == "xor") sub = 3;
                else throw std::runtime_error("Unknown simd operation '" + opWord + "' (use add, sub, or xor)");
                // Skip optional beginner sugar: `4 ints` / `16 bytes` / `at`
                if (check(TokKind::INT_LIT)) advance();
                if (check(TokKind::IDENT) && (toLower(peek().text) == "ints" || toLower(peek().text) == "bytes" || toLower(peek().text) == "u32")) advance();
                match(TokKind::KW_AT);
                parseUnary(); // dst
                if (!match(TokKind::ASSIGN)) match(TokKind::COMMA);
                parseUnary(); // srcA
                if (!match(TokKind::PLUS) && !match(TokKind::MINUS) && !match(TokKind::BIT_XOR)) match(TokKind::COMMA);
                parseUnary(); // srcB
                emitOp(Op::HW_SIMD); emitU8(sub);
                return;
            }
            // `disk read sector <lba> to <ramAddr>` / `disk write sector <lba> from <ramAddr>`
            // v9.0 Ultra-Easy Disk Filesystem: `disk format` / `disk save "name.txt" text "hello"`
            if (idLower == "disk" && (peek(1).kind == TokKind::IDENT || peek(1).kind == TokKind::KW_FORMAT)) {
                std::string rw = toLower(peek(1).text);
                if (rw == "read" || rw == "write") {
                    advance(); advance();
                    if (check(TokKind::IDENT) && toLower(peek().text) == "sector") advance();
                    parseExpr(); // lba
                    if (rw == "read") { if (!match(TokKind::KW_TO) && !match(TokKind::KW_INTO)) match(TokKind::COMMA); }
                    else              { if (!match(TokKind::KW_FROM) && !match(TokKind::KW_AT)) match(TokKind::COMMA); }
                    parseExpr(); // ramAddr
                    emitOp(Op::HW_DISK_IO);
                    emitU8(rw == "read" ? 1 : 2);
                    return;
                } else if (rw == "format") {
                    advance(); advance();
                    emitOp(Op::OS_DISK_FS); emitU8(1);
                    return;
                } else if (rw == "save") {
                    advance(); advance();
                    parseExpr(); // filename
                    if (check(TokKind::IDENT) && (toLower(peek().text) == "text" || toLower(peek().text) == "content" || toLower(peek().text) == "data")) advance();
                    else if (!match(TokKind::KW_WITH)) match(TokKind::COMMA);
                    parseExpr(); // content
                    emitOp(Op::OS_DISK_FS); emitU8(2);
                    return;
                }
            }
            // --- v11.0 100% Low-Level Systems Syntax: `extern fn`, `free`, `start core`, `net send` ---
            // `extern fn Name(a, b) from "kernel32.dll"`
            if (idLower == "extern" && (peek(1).kind == TokKind::KW_FN || (peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "fn"))) {
                advance(); advance();
                std::string fname = expectAnyName("Expected function name after 'extern fn'");
                uint16_t arity = 0;
                if (match(TokKind::LPAREN)) {
                    if (!check(TokKind::RPAREN)) {
                        do { expectAnyName("Expected parameter name"); arity++; } while (match(TokKind::COMMA));
                    }
                    expect(TokKind::RPAREN, "Expected ')' after extern fn parameters");
                }
                if (!match(TokKind::KW_FROM) && !match(TokKind::KW_IN)) match(TokKind::COMMA);
                std::string dllName = expect(TokKind::STR_LIT, "Expected DLL/library string like \"kernel32.dll\" after 'from'").text;
                std::string symName = fname;
                if (check(TokKind::IDENT) && toLower(peek().text) == "as") {
                    advance();
                    symName = expect(TokKind::STR_LIT, "Expected symbol name string after 'as'").text;
                }
                mod.externFuncs.push_back({fname, dllName, symName, arity});
                // Emit runtime registration for VM mode (no-op in NativeAotX64 which uses mod.externFuncs directly!)
                emitOp(Op::PUSH_STR); emitU32(mod.addString(fname));
                emitOp(Op::PUSH_STR); emitU32(mod.addString(dllName));
                emitOp(Op::PUSH_STR); emitU32(mod.addString(symName));
                emitOp(Op::PUSH_INT); emitU64(arity);
                emitOp(Op::FFI_OP); emitU8(1);
                return;
            }
            // `free <ptr>` — Zero-GC Free-List Deallocator!
            if (idLower == "free" && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                advance();
                parseExpr();
                emitOp(Op::FREE_RAW);
                return;
            }
            // `start core <id> at <fnName>` — Multi-Core SMP LAPIC INIT-SIPI!
            if (idLower == "start" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "core") {
                advance(); advance();
                parseUnary(); // coreId
                if (!match(TokKind::KW_AT) && !match(TokKind::KW_WITH)) match(TokKind::COMMA);
                if (check(TokKind::IDENT) && peek(1).kind != TokKind::LPAREN) {
                    std::string fnName = advance().text;
                    emitOp(Op::FN_ADDR); emitU32(mod.addString(fnName));
                } else {
                    parseExpr();
                }
                emitOp(Op::HW_SMP_OP); emitU8(3);
                return;
            }
            // `net send <payload>` — Bare-Metal Ethernet NIC TX!
            if (idLower == "net" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "send") {
                advance(); advance();
                parseExpr();
                emitOp(Op::HW_NIC_OP); emitU8(2);
                return;
            }
            // --- v14.0 World-First High-Level & Silicon Low-Level Syntax ---
            // 1. `immune ... end` — Self-Healing Runtime Policy!
            if (idLower == "immune" && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                advance();
                match(TokKind::COLON);
                bool usedBrace = match(TokKind::LBRACE);
                skipSep();
                while (!check(TokKind::END_OF_FILE) && !(usedBrace ? check(TokKind::RBRACE) : check(TokKind::KW_END))) {
                    match(TokKind::KW_ON);
                    std::string fault = toLower(expectAnyName("Expected fault name (div_zero, bad_index, overflow, null_access) inside 'immune'"));
                    if (!match(TokKind::ARROW)) match(TokKind::COLON);
                    if (fault == "div_zero") {
                        if (check(TokKind::IDENT) && toLower(peek().text) == "heal") advance();
                        parseExpr();
                        emitOp(Op::IMMUNE_OP); emitU8(1);
                    } else if (fault == "bad_index") {
                        if (check(TokKind::IDENT)) advance(); // `clamp`
                        emitOp(Op::IMMUNE_OP); emitU8(2);
                    } else if (fault == "overflow") {
                        if (check(TokKind::IDENT)) advance(); // `saturate`
                        emitOp(Op::IMMUNE_OP); emitU8(3);
                    } else if (fault == "null_access") {
                        if (check(TokKind::IDENT) && toLower(peek().text) == "heal") advance();
                        parseExpr();
                        emitOp(Op::IMMUNE_OP); emitU8(4);
                    } else {
                        throw std::runtime_error("Line " + std::to_string(peek().line) + ": Unknown immune fault '" + fault + "'");
                    }
                    skipSep();
                }
                if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after immune block");
                else expect(TokKind::KW_END, "Expected 'end' after immune block");
                return;
            }
            // 2. `freeze <path> with key <key>` / `revive <path> with key <key>` — Signed Executable State Capsules!
            if ((idLower == "freeze" || idLower == "revive") && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                bool isFreeze = (idLower == "freeze");
                advance();
                parseUnary(); // path
                match(TokKind::KW_WITH);
                if (check(TokKind::IDENT) && toLower(peek().text) == "key") advance();
                parseExpr(); // secret key
                emitOp(Op::CAPSULE_OP);
                emitU8(isFreeze ? 1 : 2);
                return;
            }
            // 3. `vault <name>[<size>] ... end` — Hardware-Sealed Self-Shredding Silicon Memory (REP STOSB + CLFLUSH + MFENCE)!
            if (idLower == "vault" && peek(1).kind == TokKind::IDENT) {
                advance();
                std::string vName = advance().text;
                if (match(TokKind::LBRACKET)) {
                    parseExpr();
                    expect(TokKind::RBRACKET, "Expected ']' after vault size");
                } else {
                    emitOp(Op::PUSH_INT); emitU64(64);
                }
                std::string szTmp = "__zvan_vsz_" + std::to_string(tempCounter++);
                emitOp(Op::DUP);
                emitStoreVar(szTmp);
                emitOp(Op::VAULT_OP); emitU8(1); // vault_enter(size) -> base offset
                emitStoreVar(vName);
                vaultStack.push_back({vName, szTmp});
                match(TokKind::COLON);
                bool usedBrace = match(TokKind::LBRACE);
                skipSep();
                while (!check(TokKind::END_OF_FILE) && !(usedBrace ? check(TokKind::RBRACE) : check(TokKind::KW_END))) {
                    parseStatement();
                    skipSep();
                }
                if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after vault block");
                else expect(TokKind::KW_END, "Expected 'end' after vault block");
                vaultStack.pop_back();
                // Un-optimizable Silicon Wipe on Exit!
                emitLoadVar(vName);
                emitLoadVar(szTmp);
                emitOp(Op::VAULT_OP); emitU8(2); // vault_shred(base, size)
                return;
            }
            // 4. `morph fn <name>(...) ... @SLOT ... end` — Live Self-Mutating Machine Code Function!
            if (idLower == "morph" && (peek(1).kind == TokKind::KW_FN || (peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "fn"))) {
                advance(); // consume `morph`
                std::string prevMorph = currentMorphFn;
                if (peek(1).kind == TokKind::IDENT) currentMorphFn = peek(1).text;
                parseFunctionDef();
                currentMorphFn = prevMorph;
                return;
            }
            // 5. `within <budget> cycles ... [on overrun(<var>) ...] end` — Hardware Serialized RDTSC/RDTSCP Cycle Contract!
            if (idLower == "within" && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                advance();
                std::string bgtVar = "__zvan_cbgt_" + std::to_string(tempCounter++);
                std::string t0Var  = "__zvan_ct0_"  + std::to_string(tempCounter++);
                std::string elVar  = "__zvan_cel_"  + std::to_string(tempCounter++);
                parseUnary(); // budget cycles
                emitStoreVar(bgtVar);
                if (check(TokKind::IDENT) && (toLower(peek().text) == "cycles" || toLower(peek().text) == "cycle")) advance();
                match(TokKind::COLON);
                bool usedBrace = match(TokKind::LBRACE);
                skipSep();
                // Serialized LFENCE; RDTSC start
                emitOp(Op::CYCLE_OP); emitU8(1);
                emitStoreVar(t0Var);
                while (!check(TokKind::END_OF_FILE) &&
                       !(usedBrace ? check(TokKind::RBRACE) : check(TokKind::KW_END)) &&
                       !(check(TokKind::KW_ON) && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "overrun")) {
                    parseStatement();
                    skipSep();
                }
                // Serialized RDTSCP; LFENCE end -> elapsed = end - t0
                emitLoadVar(t0Var);
                emitOp(Op::CYCLE_OP); emitU8(2);
                emitStoreVar(elVar);
                if (check(TokKind::KW_ON) && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "overrun") {
                    advance(); advance(); // consume `on overrun`
                    std::string userVar = elVar;
                    if (match(TokKind::LPAREN)) {
                        userVar = expectAnyName("Expected variable name inside 'on overrun(used)'");
                        expect(TokKind::RPAREN, "Expected ')' after overrun variable");
                    }
                    match(TokKind::COLON);
                    emitLoadVar(elVar);
                    emitLoadVar(bgtVar);
                    emitOp(Op::GT);
                    size_t skipOverrun = emitJump(Op::JMP_IF_FALSE);
                    if (userVar != elVar) {
                        emitLoadVar(elVar);
                        emitStoreVar(userVar);
                    }
                    skipSep();
                    while (!check(TokKind::END_OF_FILE) && !(usedBrace ? check(TokKind::RBRACE) : check(TokKind::KW_END))) {
                        parseStatement();
                        skipSep();
                    }
                    patchJump(skipOverrun, currentOffset());
                }
                if (usedBrace) expect(TokKind::RBRACE, "Expected '}' after within cycles block");
                else expect(TokKind::KW_END, "Expected 'end' after within cycles block");
                return;
            }
            // --- v9.0 Ultra-Easy Kid-Friendly Statements (Web, Concurrency, File I/O, OS Graphics) ---
            // `start web on <port> [in background]`
            if (idLower == "start" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "web") {
                advance(); advance();
                if (!match(TokKind::KW_ON)) match(TokKind::KW_AT);
                parseUnary(); // port (use parseUnary so `in background` isn't parsed as `in` operator!)
                bool bg = false;
                if (check(TokKind::KW_IN) && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "background") {
                    advance(); advance();
                    bg = true;
                }
                emitOp(Op::PUSH_INT); emitU64(bg ? 1 : 0);
                emitOp(Op::NET_OP); emitU8(2);
                return;
            }
            // `reply <expr>`
            if (idLower == "reply" && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                advance();
                parseExpr();
                emitOp(Op::NET_OP); emitU8(6);
                return;
            }
            // `send <val> to port <num>` (Hardware I/O) OR `send <val> to <channel>` (Concurrency Channel!)
            if (idLower == "send" && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                advance();
                std::string tmpVal = "__sval_" + std::to_string(tempCounter++);
                parseExpr(); // val
                emitStoreVar(tmpVal);
                expect(TokKind::KW_TO, "Expected 'to <channel>' or 'to port <num>' after 'send'");
                if (check(TokKind::IDENT) && toLower(peek().text) == "port") {
                    advance();
                    parseExpr(); // port
                    emitLoadVar(tmpVal);
                    emitOp(Op::PORT_OUT); emitU8(1);
                } else {
                    emitLoadVar(tmpVal);
                    parseExpr(); // chanId
                    emitOp(Op::CONC_OP); emitU8(2);
                }
                return;
            }
            // `run together ... end` (spawns every task in parallel and waits for all!)
            if (idLower == "run" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "together") {
                advance(); advance();
                match(TokKind::COLON);
                bool usedBrace = match(TokKind::LBRACE);
                while (match(TokKind::NEWLINE) || match(TokKind::SEMI)) {}
                std::vector<std::string> taskFns;
                while (!check(TokKind::END_OF_FILE) &&
                       !(usedBrace ? check(TokKind::RBRACE) : check(TokKind::KW_END))) {
                    if (check(TokKind::IDENT) && toLower(peek().text) == "task") {
                        advance();
                        if (check(TokKind::STR_LIT)) advance(); // optional task label
                        match(TokKind::ARROW);
                        match(TokKind::COLON);
                    }
                    std::string tFn = "__zvan_task_" + std::to_string(tempCounter++);
                    size_t skipJmp = emitJump(Op::JMP);
                    uint32_t fnStart = currentOffset();
                    bool prevInFn = inFunction;
                    auto prevLocals = currentLocals;
                    inFunction = true;
                    currentLocals.clear();
                    parseStatement();
                    emitOp(Op::PUSH_NULL); emitOp(Op::RET);
                    FunctionInfo info;
                    info.name = tFn;
                    info.arity = 0;
                    info.localCount = static_cast<uint16_t>(currentLocals.size());
                    info.codeOffset = fnStart;
                    mod.functions.push_back(info);
                    inFunction = prevInFn;
                    currentLocals = prevLocals;
                    patchJump(skipJmp, currentOffset());
                    taskFns.push_back(tFn);
                    while (match(TokKind::NEWLINE) || match(TokKind::SEMI)) {}
                }
                if (usedBrace) expect(TokKind::RBRACE, "Expected '}' at end of 'run together'");
                else expect(TokKind::KW_END, "Expected 'end' at end of 'run together'");
                for (const auto& tf : taskFns) {
                    emitOp(Op::PUSH_STR); emitU32(mod.addString(tf));
                    emitOp(Op::CONC_OP); emitU8(4); // spawn_fn
                }
                emitOp(Op::CONC_OP); emitU8(5); // wait_all
                return;
            }
            // `save <text> to <path>` (Ultra-Easy File I/O — works in BOTH VM & Pure Native !VM.!GC!)
            if (idLower == "save" && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                advance();
                parseExpr(); // text
                if (!match(TokKind::KW_TO) && !match(TokKind::KW_INTO)) match(TokKind::COMMA);
                parseExpr(); // path
                emitOp(Op::FILE_IO_OP); emitU8(1);
                return;
            }
            // `draw pixel at x, y color c` / `draw box at x, y size w, h color c`
            if (idLower == "draw" && peek(1).kind == TokKind::IDENT) {
                std::string shape = toLower(peek(1).text);
                if (shape == "pixel") {
                    advance(); advance();
                    match(TokKind::KW_AT);
                    parseExpr(); // x
                    match(TokKind::COMMA);
                    parseExpr(); // y
                    if (!match(TokKind::KW_COLOR)) match(TokKind::COMMA);
                    parseExpr(); // color
                    emitOp(Op::OS_GFX_OP); emitU8(1);
                    return;
                } else if (shape == "box" || shape == "rect") {
                    advance(); advance();
                    match(TokKind::KW_AT);
                    parseExpr(); // x
                    match(TokKind::COMMA);
                    parseExpr(); // y
                    if (check(TokKind::IDENT) && toLower(peek().text) == "size") advance();
                    else match(TokKind::COMMA);
                    parseExpr(); // w
                    match(TokKind::COMMA);
                    parseExpr(); // h
                    if (!match(TokKind::KW_COLOR)) match(TokKind::COMMA);
                    parseExpr(); // color
                    emitOp(Op::OS_GFX_OP); emitU8(2);
                    return;
                }
            }
            // `init task <taskPtr> fn <fnName> stack <stackTop>` — 1-line real multi-stack task setup!
            if (idLower == "init" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "task") {
                advance(); advance();
                std::string tmpT = "__itask_" + std::to_string(tempCounter);
                std::string tmpS = "__istk_" + std::to_string(tempCounter++);
                parseExpr(); // taskPtr
                emitStoreVar(tmpT);
                if (!match(TokKind::KW_FN) && check(TokKind::IDENT)) advance();
                std::string fnName = expectAnyName("Expected function name in 'init task <ptr> fn <fn> stack <top>'");
                if (check(TokKind::IDENT) && toLower(peek().text) == "stack") advance();
                else match(TokKind::COMMA);
                parseExpr(); // stackTop
                // sp = stackTop - 4; [sp] = addr of fnName; [taskPtr + 16] = sp; [taskPtr + 20] = addr of fnName
                emitOp(Op::PUSH_INT); emitU64(4); emitOp(Op::SUB);
                emitStoreVar(tmpS);
                emitLoadVar(tmpS);
                emitOp(Op::FN_ADDR); emitU32(mod.addString(fnName));
                emitOp(Op::RAM_WRITE); emitU8(4);
                emitLoadVar(tmpT); emitOp(Op::PUSH_INT); emitU64(16); emitOp(Op::ADD);
                emitLoadVar(tmpS);
                emitOp(Op::RAM_WRITE); emitU8(4);
                emitLoadVar(tmpT); emitOp(Op::PUSH_INT); emitU64(20); emitOp(Op::ADD);
                emitOp(Op::FN_ADDR); emitU32(mod.addString(fnName));
                emitOp(Op::RAM_WRITE); emitU8(4);
                return;
            }
            // `switch task <from> to <to>` / `switch to long mode`
            if (idLower == "switch") {
                if (peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "task") {
                    advance(); advance();
                    parseExpr(); // from_ptr
                    expect(TokKind::KW_TO, "Expected 'to' in 'switch task <from> to <to>'");
                    parseExpr(); // to_ptr
                    emitOp(Op::HW_CTX_SWITCH);
                    return;
                }
                if (peek(1).kind == TokKind::KW_TO && peek(2).kind == TokKind::IDENT && toLower(peek(2).text) == "long") {
                    advance(); advance(); advance();
                    if (check(TokKind::IDENT) && toLower(peek().text) == "mode") advance();
                    emitOp(Op::HW_OS_MODE); emitU8(1);
                    return;
                }
            }
            // `atomic add <var> <delta>`
            if (idLower == "atomic" && peek(1).kind == TokKind::KW_ADD) {
                advance(); advance();
                std::string vname = expectAnyName("Expected variable name in 'atomic add <var> <delta>'");
                match(TokKind::COMMA);
                parseExpr();
                emitOp(Op::HW_ATOMIC_ADD);
                emitU8(1);
                emitU32(mod.addString(vname));
                return;
            }
            // `lock mutex <var>` / `unlock mutex <var>`
            if ((idLower == "lock" || idLower == "unlock") && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "mutex") {
                bool isLock = (idLower == "lock");
                advance(); advance();
                std::string mname = expectAnyName("Expected mutex variable name");
                emitOp(Op::HW_MUTEX_OP);
                emitU8(isLock ? 1 : 2);
                emitU32(mod.addString(mname));
                return;
            }
            // `write msr <id> <val>`
            if (idLower == "write" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "msr") {
                advance(); advance();
                parseUnary(); // msr_id
                match(TokKind::COMMA);
                match(TokKind::ASSIGN);
                parseExpr(); // val
                emitOp(Op::HW_MSR_WRITE);
                return;
            }
            // `bios video <mode>` / `bios disk read <sectors> to <addr>` / `bios memory map to <addr>`
            if (idLower == "bios" && peek(1).kind == TokKind::IDENT) {
                advance();
                std::string sub = toLower(advance().text);
                if (sub == "video") {
                    parseExpr();
                    emitOp(Op::HW_OS_MODE); emitU8(4);
                    return;
                } else if (sub == "disk") {
                    if (check(TokKind::IDENT) && toLower(peek().text) == "read") advance();
                    parseExpr(); // sectors
                    expect(TokKind::KW_TO, "Expected 'to <addr>' in 'bios disk read <sectors> to <addr>'");
                    parseExpr(); // addr
                    emitOp(Op::HW_OS_MODE); emitU8(5);
                    return;
                } else if (sub == "memory") {
                    if (check(TokKind::IDENT) && toLower(peek().text) == "map") advance();
                    match(TokKind::KW_TO);
                    parseExpr(); // addr
                    emitOp(Op::HW_OS_MODE); emitU8(6);
                    return;
                }
            }
            // --- v6.0 Plain-English Direct CPU Register & Hardware Control ---
            // `set cpu eax to 42`
            if (idLower == "set" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "cpu") {
                advance(); advance();
                std::string rname = expectAnyName("Expected CPU register name (eax, ebx, cr0, esp...)");
                int regId = parseCpuRegId(rname);
                if (regId < 0) throw std::runtime_error("Unknown CPU register: " + rname);
                if (!match(TokKind::KW_TO) && !match(TokKind::ASSIGN))
                    expect(TokKind::KW_TO, "Expected 'to' or '=' in 'set cpu <reg> to <val>'");
                parseExpr();
                emitOp(Op::REG_SET);
                emitU8(static_cast<uint8_t>(regId));
                return;
            }
            // `move cpu eax to cpu ebx`
            if (idLower == "move" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "cpu") {
                advance(); advance();
                std::string srcReg = expectAnyName("Expected source CPU register");
                int sId = parseCpuRegId(srcReg);
                if (sId < 0) throw std::runtime_error("Unknown CPU register: " + srcReg);
                expect(TokKind::KW_TO, "Expected 'to' in 'move cpu <src> to cpu <dst>'");
                if (check(TokKind::IDENT) && toLower(peek().text) == "cpu") advance();
                std::string dstReg = expectAnyName("Expected destination CPU register");
                int dId = parseCpuRegId(dstReg);
                if (dId < 0) throw std::runtime_error("Unknown CPU register: " + dstReg);
                emitOp(Op::REG_GET); emitU8(static_cast<uint8_t>(sId));
                emitOp(Op::REG_SET); emitU8(static_cast<uint8_t>(dId));
                return;
            }
            // `memory barrier` / `flush tlb` / `reboot pc` / `cpu spin`
            if (idLower == "memory" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "barrier") {
                advance(); advance(); emitOp(Op::HW_CTRL); emitU8(3); return;
            }
            if (idLower == "flush" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "tlb") {
                advance(); advance(); emitOp(Op::HW_CTRL); emitU8(4); return;
            }
            if (idLower == "reboot" && peek(1).kind == TokKind::IDENT &&
                (toLower(peek(1).text) == "pc" || toLower(peek(1).text) == "cpu" || toLower(peek(1).text) == "system")) {
                advance(); advance(); emitOp(Op::HW_CTRL); emitU8(5); return;
            }
            if (idLower == "cpu" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "spin") {
                advance(); advance(); emitOp(Op::HW_CTRL); emitU8(6); return;
            }
            if (idLower == "limit" && peek(1).kind == TokKind::IDENT) {
                std::string what = toLower(peek(1).text);
                if (what == "steps" || what == "cpu" || what == "mem" || what == "memory") {
                    advance(); advance();
                    parseExpr();
                    emitOp(Op::SANDBOX_OP);
                    emitU8((what == "steps" || what == "cpu") ? 4 : 5);
                    return;
                }
            }
            if (idLower == "class" && peek(1).kind == TokKind::IDENT && !inFunction) {
                advance();
                std::string clsName = expectAnyName("Expected class name");
                match(TokKind::COLON);
                bool usedBrace = match(TokKind::LBRACE);
                skipSep();
                std::vector<std::string> fieldNames;
                while (!check(TokKind::END_OF_FILE)) {
                    if (usedBrace && match(TokKind::RBRACE)) break;
                    if (!usedBrace && match(TokKind::KW_END)) break;
                    if (check(TokKind::KW_FN)) {
                        advance();
                        std::string mName = expectAnyName("Expected method name");
                        std::vector<std::string> params;
                        params.push_back("self");
                        if (match(TokKind::LPAREN)) {
                            if (!check(TokKind::RPAREN)) {
                                do {
                                    std::string p = expectAnyName("Expected param name");
                                    if (p != "self") params.push_back(p);
                                } while (match(TokKind::COMMA));
                            }
                            expect(TokKind::RPAREN, "Expected ')'");
                        }
                        match(TokKind::COLON);
                        bool inlineArrow = match(TokKind::ARROW);
                        bool mBrace = !inlineArrow && match(TokKind::LBRACE);
                        size_t skipM = emitJump(Op::JMP);
                        uint32_t mStart = currentOffset();
                        inFunction = true;
                        currentLocals = params;
                        if (inlineArrow) {
                            TokKind k0 = peek().kind;
                            bool isExprKw = (k0 == TokKind::KW_TRUE || k0 == TokKind::KW_FALSE || k0 == TokKind::KW_NULL ||
                                             k0 == TokKind::KW_BUFFER || k0 == TokKind::KW_LIST || k0 == TokKind::KW_NOT);
                            bool isStmtKw = (!isExprKw && k0 >= TokKind::KW_IMPORT && k0 <= TokKind::KW_VGA_AT);
                            if (isStmtKw) parseStatement();
                            else { parseExpr(); emitOp(Op::RET); }
                        } else {
                            parseBlock(mBrace, false);
                            if (mBrace) expect(TokKind::RBRACE, "Expected '}'");
                            else expect(TokKind::KW_END, "Expected 'end' after method");
                        }
                        emitOp(Op::PUSH_NULL); emitOp(Op::RET);
                        mod.functions.push_back({clsName + "::" + mName, static_cast<uint16_t>(params.size()),
                                                 static_cast<uint16_t>(currentLocals.size()), mStart});
                        inFunction = false;
                        currentLocals.clear();
                        patchJump(skipM, currentOffset());
                    } else if (check(TokKind::IDENT)) {
                        std::string fName = advance().text;
                        fieldNames.push_back(fName);
                        if (match(TokKind::ASSIGN)) {
                            parseExpr();
                            emitStoreVar("__cls_def_" + clsName + "_" + fName);
                        }
                    } else {
                        throw std::runtime_error("Unexpected token inside class '" + clsName + "': " + peek().text);
                    }
                    skipSep();
                }
                size_t skipCtor = emitJump(Op::JMP);
                uint32_t ctorStart = currentOffset();
                inFunction = true;
                currentLocals = fieldNames;
                emitOp(Op::PUSH_STR); emitU32(mod.addString("__class__"));
                emitOp(Op::PUSH_STR); emitU32(mod.addString(clsName));
                for (size_t i = 0; i < fieldNames.size(); ++i) {
                    emitOp(Op::PUSH_STR); emitU32(mod.addString(fieldNames[i]));
                    emitOp(Op::LOAD_LOCAL); emitU16(static_cast<uint16_t>(i));
                }
                emitOp(Op::MAKE_MAP);
                emitU32(static_cast<uint32_t>(fieldNames.size() + 1));
                emitOp(Op::RET);
                mod.functions.push_back({clsName, static_cast<uint16_t>(fieldNames.size()),
                                         static_cast<uint16_t>(fieldNames.size()), ctorStart});
                inFunction = false;
                currentLocals.clear();
                patchJump(skipCtor, currentOffset());
                return;
            }

            // --- v5.0 World's Easiest Plain-English Beginner Low-Level Commands ---
            if (idLower == "write" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN) {
                advance();
                uint8_t w = 4;
                if (check(TokKind::IDENT)) {
                    std::string sz = toLower(peek().text);
                    if (sz == "byte" || sz == "u8")       { w = 1; advance(); }
                    else if (sz == "u16" || sz == "word") { w = 2; advance(); }
                    else if (sz == "u32" || sz == "int")  { w = 4; advance(); }
                    else if (sz == "u64" || sz == "long") { w = 8; advance(); }
                }
                std::string tmpVal = "__wval_" + std::to_string(tempCounter++);
                parseExpr();
                emitStoreVar(tmpVal);
                if (!match(TokKind::KW_TO) && !match(TokKind::KW_AT) && !match(TokKind::KW_INTO))
                    expect(TokKind::KW_TO, "Expected 'to memory <addr>'");
                if (check(TokKind::IDENT) && (toLower(peek().text) == "memory" || toLower(peek().text) == "ram")) advance();
                parseExpr();
                emitLoadVar(tmpVal);
                emitOp(Op::RAM_WRITE);
                emitU8(w);
                return;
            }
            if (idLower == "zero" && peek(1).kind == TokKind::IDENT &&
                (toLower(peek(1).text) == "memory" || toLower(peek(1).text) == "ram")) {
                advance(); advance();
                parseExpr();
                if (check(TokKind::IDENT) && (toLower(peek().text) == "size" || toLower(peek().text) == "bytes")) advance();
                else match(TokKind::COMMA);
                parseExpr();
                emitOp(Op::PUSH_INT); emitU64(0);
                emitOp(Op::RAM_FILL);
                return;
            }
            // `send` is already handled above (supports both `send <val> to port <num>` and `send <val> to <channel>`).
            if (idLower == "show" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN) {
                advance();
                std::string tmpStr = "__show_" + std::to_string(tempCounter++);
                parseExpr();
                emitStoreVar(tmpStr);
                expect(TokKind::KW_AT, "Expected 'at row <r> col <c>'");
                if (check(TokKind::IDENT) && toLower(peek().text) == "row") advance();
                std::string tmpRow = "__srow_" + std::to_string(tempCounter++);
                parseExpr();
                emitStoreVar(tmpRow);
                match(TokKind::COMMA);
                if (check(TokKind::IDENT) && (toLower(peek().text) == "col" || toLower(peek().text) == "column")) advance();
                parseExpr();
                emitLoadVar(tmpRow);
                emitLoadVar(tmpStr);
                emitOp(Op::VGA_AT);
                return;
            }
            if (idLower == "turn" && (peek(1).kind == TokKind::KW_ON || (peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "off"))) {
                bool isOn = (peek(1).kind == TokKind::KW_ON);
                advance(); advance();
                if (check(TokKind::IDENT) && toLower(peek().text) == "bit") advance();
                std::string tmpBit = "__bit_" + std::to_string(tempCounter++);
                bool prevStop = stopAtIn; stopAtIn = true;
                parseExpr();
                stopAtIn = prevStop;
                emitStoreVar(tmpBit);
                if (!match(TokKind::KW_IN) && !match(TokKind::KW_INTO)) match(TokKind::COMMA);
                std::string varName = expectAnyName("Expected variable name");
                emitLoadVar(varName);
                emitOp(Op::PUSH_INT); emitU64(1);
                emitLoadVar(tmpBit);
                emitOp(Op::SHL);
                if (isOn) emitOp(Op::BIT_OR);
                else { emitOp(Op::BIT_NOT); emitOp(Op::BIT_AND); }
                emitStoreVar(varName);
                return;
            }
            if (idLower == "flip" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "bit") {
                advance(); advance();
                std::string tmpBit = "__bit_" + std::to_string(tempCounter++);
                bool prevStop = stopAtIn; stopAtIn = true;
                parseExpr();
                stopAtIn = prevStop;
                emitStoreVar(tmpBit);
                if (!match(TokKind::KW_IN) && !match(TokKind::KW_INTO)) match(TokKind::COMMA);
                std::string varName = expectAnyName("Expected variable name");
                emitLoadVar(varName);
                emitOp(Op::PUSH_INT); emitU64(1);
                emitLoadVar(tmpBit);
                emitOp(Op::SHL);
                emitOp(Op::BIT_XOR);
                emitStoreVar(varName);
                return;
            }
            if (idLower == "call" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "syscall") {
                advance(); advance();
                int64_t vec = expect(TokKind::INT_LIT, "Expected syscall vector").intVal;
                emitOp(Op::CPU_INT); emitU8(static_cast<uint8_t>(vec & 0xFF));
                return;
            }
            if ((idLower == "pause" || idLower == "stop") && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "cpu") {
                advance(); advance();
                emitOp(Op::CPU_HALT);
                return;
            }

            if (idLower == "target" && peek(1).kind == TokKind::IDENT) {
                parseTargetStmt();
                return;
            }

            auto sit = structs.find(idExact);
            // Fixed-Address MMIO Struct Write: `Lapic.eoi = 0`!
            if (sit != structs.end() && sit->second.hasFixedAddr && peek(1).kind == TokKind::DOT && peek(3).kind == TokKind::ASSIGN) {
                advance(); advance();
                std::string fname = expectAnyName("Expected struct field name");
                auto fit = sit->second.fields.find(fname);
                if (fit == sit->second.fields.end())
                    throw std::runtime_error("Struct '" + idExact + "' has no field '" + fname + "'");
                expect(TokKind::ASSIGN, "Expected '='");
                uint64_t fAddr = sit->second.fixedBaseAddr + fit->second.offset;
                if (fit->second.bitWidth > 0) {
                    uint64_t mask = ((1ULL << fit->second.bitWidth) - 1ULL) << fit->second.bitOffset;
                    std::string tmpV = "__bfv_" + std::to_string(tempCounter++);
                    parseExpr();
                    emitStoreVar(tmpV);
                    emitOp(Op::PUSH_INT); emitU64(fAddr);
                    emitOp(Op::PUSH_INT); emitU64(fAddr);
                    emitOp(Op::RAM_READ); emitU8(4);
                    emitOp(Op::PUSH_INT); emitU64(~mask);
                    emitOp(Op::BIT_AND);
                    emitLoadVar(tmpV);
                    emitOp(Op::PUSH_INT); emitU64((1ULL << fit->second.bitWidth) - 1ULL);
                    emitOp(Op::BIT_AND);
                    if (fit->second.bitOffset > 0) { emitOp(Op::PUSH_INT); emitU64(fit->second.bitOffset); emitOp(Op::SHL); }
                    emitOp(Op::BIT_OR);
                    emitOp(Op::RAM_WRITE); emitU8(4);
                } else {
                    emitOp(Op::PUSH_INT); emitU64(fAddr);
                    parseExpr();
                    emitOp(Op::RAM_WRITE); emitU8(fit->second.width);
                }
                return;
            }
            if (sit != structs.end() && peek(1).kind == TokKind::LBRACKET) {
                size_t saved = pos;
                advance(); advance();
                int depth = 1;
                while (pos < toks.size() && depth > 0) {
                    if (check(TokKind::LBRACKET)) depth++;
                    else if (check(TokKind::RBRACKET)) depth--;
                    pos++;
                }
                bool isFieldWrite = (check(TokKind::DOT) && peek(2).kind == TokKind::ASSIGN);
                pos = saved;
                if (isFieldWrite) {
                    advance(); advance();
                    parseExpr();
                    expect(TokKind::RBRACKET, "Expected ']' after struct base address");
                    expect(TokKind::DOT, "Expected '.' after struct[addr]");
                    std::string fname = expectAnyName("Expected struct field name");
                    auto fit = sit->second.fields.find(fname);
                    if (fit == sit->second.fields.end())
                        throw std::runtime_error("Struct '" + idExact + "' has no field '" + fname + "'");
                    if (fit->second.offset > 0) {
                        emitOp(Op::PUSH_INT);
                        emitU64(fit->second.offset);
                        emitOp(Op::ADD);
                    }
                    expect(TokKind::ASSIGN, "Expected '='");
                    if (fit->second.bitWidth > 0) {
                        uint64_t mask = ((1ULL << fit->second.bitWidth) - 1ULL) << fit->second.bitOffset;
                        std::string tmpA = "__bfa_" + std::to_string(tempCounter);
                        std::string tmpV = "__bfv_" + std::to_string(tempCounter++);
                        emitStoreVar(tmpA);
                        parseExpr();
                        emitStoreVar(tmpV);
                        emitLoadVar(tmpA);
                        emitLoadVar(tmpA);
                        emitOp(Op::RAM_READ); emitU8(4);
                        emitOp(Op::PUSH_INT); emitU64(~mask);
                        emitOp(Op::BIT_AND);
                        emitLoadVar(tmpV);
                        emitOp(Op::PUSH_INT); emitU64((1ULL << fit->second.bitWidth) - 1ULL);
                        emitOp(Op::BIT_AND);
                        if (fit->second.bitOffset > 0) { emitOp(Op::PUSH_INT); emitU64(fit->second.bitOffset); emitOp(Op::SHL); }
                        emitOp(Op::BIT_OR);
                        emitOp(Op::RAM_WRITE); emitU8(4);
                    } else {
                        parseExpr();
                        emitOp(Op::RAM_WRITE);
                        emitU8(fit->second.width);
                    }
                    return;
                }
            }

            // 1. `reg.ax = ...` / `reg.cr0 = ...`
            if (idLower == "reg" && peek(1).kind == TokKind::DOT && peek(3).kind == TokKind::ASSIGN) {
                advance(); advance();
                std::string rname = advance().text;
                int regId = parseCpuRegId(rname);
                if (regId < 0) throw std::runtime_error("Unknown CPU register: reg." + rname);
                advance();
                bool immVal = check(TokKind::INT_LIT);
                uint32_t vNum = immVal ? static_cast<uint32_t>(peek().intVal) : 0;
                parseExpr();
                emitOp(Op::REG_SET);
                emitU8(static_cast<uint8_t>(regId));
                if (!inFunction && immVal)
                    mod.bootActions.push_back({BootActKind::REG_SET_IMM, bootFg, bootBg, static_cast<uint32_t>(regId), vNum, ""});
                return;
            }

            // 2. `port 0x3F8 <- 65` or `port[0x3F8] = 65`
            int pw = portKeywordWidth(idLower);
            if (pw > 0) {
                if (peek(1).kind != TokKind::LBRACKET && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::LPAREN) {
                    advance();
                    bool immPort = check(TokKind::INT_LIT);
                    uint32_t pNum = immPort ? static_cast<uint32_t>(peek().intVal & 0xFFFF) : 0;
                    parseExpr();
                    if (!match(TokKind::LARROW) && !match(TokKind::ASSIGN))
                        expect(TokKind::LARROW, "Expected '<-' or '=' in 'port <num> <- <value>'");
                    bool immVal = check(TokKind::INT_LIT) || check(TokKind::STR_LIT);
                    uint32_t vNum = 0;
                    if (check(TokKind::INT_LIT)) vNum = static_cast<uint32_t>(peek().intVal & 0xFFFF);
                    else if (check(TokKind::STR_LIT) && !peek().text.empty()) vNum = static_cast<uint8_t>(peek().text[0]);
                    parseExpr();
                    emitOp(Op::PORT_OUT);
                    emitU8(static_cast<uint8_t>(pw));
                    if (!inFunction && immPort && immVal)
                        mod.bootActions.push_back({BootActKind::PORT_OUT_IMM, bootFg, bootBg, pNum, vNum, ""});
                    return;
                }
                if (peek(1).kind == TokKind::LBRACKET) {
                    size_t saved = pos;
                    advance(); advance();
                    int depth = 1;
                    while (pos < toks.size() && depth > 0) {
                        if (check(TokKind::LBRACKET)) depth++;
                        else if (check(TokKind::RBRACKET)) depth--;
                        pos++;
                    }
                    bool isAssign = check(TokKind::ASSIGN) || check(TokKind::LARROW);
                    pos = saved;
                    if (isAssign) {
                        advance(); advance();
                        bool immPort = check(TokKind::INT_LIT);
                        uint32_t pNum = immPort ? static_cast<uint32_t>(peek().intVal & 0xFFFF) : 0;
                        parseExpr();
                        expect(TokKind::RBRACKET, "Expected ']'");
                        advance();
                        bool immVal = check(TokKind::INT_LIT);
                        uint32_t vNum = immVal ? static_cast<uint32_t>(peek().intVal & 0xFFFF) : 0;
                        parseExpr();
                        emitOp(Op::PORT_OUT);
                        emitU8(static_cast<uint8_t>(pw));
                        if (!inFunction && immPort && immVal)
                            mod.bootActions.push_back({BootActKind::PORT_OUT_IMM, bootFg, bootBg, pNum, vNum, ""});
                        return;
                    }
                }
            }

            // 3. `ram[0x500] = 65`, `ram16[...] = ...`, `ram32[0x100000] = 0x5A56414E`
            int rw = ramKeywordWidth(idLower);
            if (rw > 0 && peek(1).kind == TokKind::LBRACKET) {
                size_t saved = pos;
                advance(); advance();
                int depth = 1;
                while (pos < toks.size() && depth > 0) {
                    if (check(TokKind::LBRACKET)) depth++;
                    else if (check(TokKind::RBRACKET)) depth--;
                    pos++;
                }
                bool isAssign = check(TokKind::ASSIGN);
                pos = saved;
                if (isAssign) {
                    advance(); advance();
                    bool immAddr = check(TokKind::INT_LIT);
                    uint32_t aNum = immAddr ? static_cast<uint32_t>(peek().intVal) : 0;
                    parseExpr();
                    expect(TokKind::RBRACKET, "Expected ']' after RAM address");
                    advance();
                    bool immVal = check(TokKind::INT_LIT);
                    uint32_t vNum = immVal ? static_cast<uint32_t>(peek().intVal) : 0;
                    parseExpr();
                    emitOp(Op::RAM_WRITE);
                    emitU8(static_cast<uint8_t>(rw));
                    if (!inFunction && immAddr && immVal && (rw == 1 || rw == 2 || rw == 4)) {
                        BootActKind bk = (rw == 1) ? BootActKind::RAM_POKE8 : ((rw == 2) ? BootActKind::RAM_POKE16 : BootActKind::RAM_POKE32);
                        mod.bootActions.push_back({bk, bootFg, bootBg, aNum, vNum, ""});
                    }
                    return;
                }
            }

            // 4. `vga[0] = "ZVAN"`
            if (idLower == "vga" && peek(1).kind == TokKind::LBRACKET) {
                size_t saved = pos;
                advance(); advance();
                int depth = 1;
                while (pos < toks.size() && depth > 0) {
                    if (check(TokKind::LBRACKET)) depth++;
                    else if (check(TokKind::RBRACKET)) depth--;
                    pos++;
                }
                bool isAssign = check(TokKind::ASSIGN);
                pos = saved;
                if (isAssign) {
                    advance(); advance();
                    bool immCell = check(TokKind::INT_LIT);
                    uint32_t cellNum = immCell ? static_cast<uint32_t>(peek().intVal) : 0;
                    parseExpr();
                    expect(TokKind::RBRACKET, "Expected ']' after VGA cell index");
                    advance();
                    std::string immText;
                    if (check(TokKind::STR_LIT)) immText = peek().text;
                    parseExpr();
                    emitOp(Op::VGA_SET);
                    if (!inFunction && immCell && !immText.empty())
                        mod.bootActions.push_back({BootActKind::VGA_PUT_CHAR, bootFg, bootBg, cellNum, 0, immText});
                    return;
                }
            }

            // 5. `cli` / `sti` shortcuts
            TokKind afterKw = peek(1).kind;
            bool nextIsTerm = (afterKw == TokKind::NEWLINE || afterKw == TokKind::SEMI || afterKw == TokKind::END_OF_FILE ||
                               afterKw == TokKind::RBRACE || afterKw == TokKind::KW_END || afterKw == TokKind::KW_ELSE || afterKw == TokKind::KW_ELIF);
            if (idLower == "cli" && nextIsTerm) { advance(); emitOp(Op::OS_OP); emitU8(7); return; }
            if (idLower == "sti" && nextIsTerm) { advance(); emitOp(Op::OS_OP); emitU8(8); return; }

            // 6. Variable assignment
            TokKind nextK = peek(1).kind;
            if (nextK == TokKind::ASSIGN) {
                std::string name = advance().text;
                advance();
                parseExpr();
                emitStoreVar(name);
                return;
            }
            if (nextK == TokKind::PLUS_EQ || nextK == TokKind::MINUS_EQ || nextK == TokKind::STAR_EQ) {
                std::string name = advance().text;
                TokKind opK = advance().kind;
                emitLoadVar(name);
                parseExpr();
                if (opK == TokKind::PLUS_EQ) emitOp(Op::ADD);
                else if (opK == TokKind::MINUS_EQ) emitOp(Op::SUB);
                else emitOp(Op::MUL);
                emitStoreVar(name);
                return;
            }
        }

        allowMutationAssign = true;
        parseExpr(true);
        allowMutationAssign = false;
    }

    void parseExpr(bool discardResultIfExpr = false) {
        if (!discardResultIfExpr && match(TokKind::KW_BUFFER)) {
            emitOp(Op::MAKE_BUFFER);
            return;
        }
        if (!discardResultIfExpr && match(TokKind::KW_LIST)) {
            uint32_t count = 0;
            if (!isListExprDelimiter()) {
                do { parseOr(); count++; } while (match(TokKind::COMMA));
            }
            emitOp(Op::MAKE_LIST);
            emitU32(count);
            return;
        }

        parseComprehension();
        if (discardResultIfExpr) emitOp(Op::POP);
    }

    void parseComprehension() {
        parseOr();
        while (check(TokKind::KW_WHERE) || check(TokKind::KW_MAP_OP) || check(TokKind::PIPE_GT)) {
            if (match(TokKind::PIPE_GT)) {
                if (check(TokKind::KW_WHERE) || check(TokKind::KW_MAP_OP)) {
                    // Fall through to where/map below!
                } else {
                    std::string fnName = expectAnyName("Expected function name after '|>'");
                    uint16_t extraArgs = 0;
                    if (match(TokKind::LPAREN)) {
                        if (!check(TokKind::RPAREN)) {
                            do { parseOr(); extraArgs++; } while (match(TokKind::COMMA));
                        }
                        expect(TokKind::RPAREN, "Expected ')' after pipeline args");
                    }
                    emitOp(Op::CALL);
                    emitU32(mod.addString(fnName));
                    emitU16(static_cast<uint16_t>(extraArgs + 1));
                    continue;
                }
            }
            bool isWhere = (advance().kind == TokKind::KW_WHERE);
            std::string itemVar = expectAnyName("Expected variable name after where/map");
            expect(TokKind::ARROW, "Expected '->' in where/map expression");

            std::string srcVar = "__cmp_src_" + std::to_string(tempCounter);
            std::string resVar = "__cmp_res_" + std::to_string(tempCounter);
            std::string idxVar = "__cmp_idx_" + std::to_string(tempCounter++);

            emitStoreVar(srcVar);
            emitOp(Op::MAKE_LIST); emitU32(0);
            emitStoreVar(resVar);
            emitOp(Op::PUSH_INT); emitU64(0);
            emitStoreVar(idxVar);

            uint32_t lp = currentOffset();
            emitLoadVar(idxVar);
            emitLoadVar(srcVar);
            emitOp(Op::PROP_GET); emitU32(mod.addString("count"));
            emitOp(Op::LT);
            size_t doneJmp = emitJump(Op::JMP_IF_FALSE);

            emitLoadVar(srcVar);
            emitLoadVar(idxVar);
            emitOp(Op::INDEX_GET);
            emitStoreVar(itemVar);

            if (isWhere) {
                parseOr();
                size_t skipItem = emitJump(Op::JMP_IF_FALSE);
                emitLoadVar(resVar);
                emitLoadVar(itemVar);
                emitOp(Op::LIST_ADD);
                patchJump(skipItem, currentOffset());
            } else {
                emitLoadVar(resVar);
                parseOr();
                emitOp(Op::LIST_ADD);
            }

            emitLoadVar(idxVar);
            emitOp(Op::PUSH_INT); emitU64(1);
            emitOp(Op::ADD);
            emitStoreVar(idxVar);

            emitOp(Op::JMP); emitU32(lp);
            patchJump(doneJmp, currentOffset());
            emitLoadVar(resVar);
        }
    }

    void parseOr() {
        parseAnd();
        while (match(TokKind::KW_OR)) {
            emitOp(Op::DUP);
            size_t shortCircuit = emitJump(Op::JMP_IF_TRUE);
            emitOp(Op::POP);
            parseAnd();
            patchJump(shortCircuit, currentOffset());
        }
    }

    void parseAnd() {
        parseEquality();
        while (match(TokKind::KW_AND)) {
            emitOp(Op::DUP);
            size_t shortCircuit = emitJump(Op::JMP_IF_FALSE);
            emitOp(Op::POP);
            parseEquality();
            patchJump(shortCircuit, currentOffset());
        }
    }

    void parseEquality() {
        parseComparison();
        while (true) {
            if (match(TokKind::EQ)) {
                parseComparison();
                emitOp(Op::EQ);
            } else if (match(TokKind::KW_IS)) {
                if (match(TokKind::KW_NOT)) { parseComparison(); emitOp(Op::NEQ); }
                else                        { parseComparison(); emitOp(Op::EQ); }
            } else if (match(TokKind::ASSIGN)) {
                parseComparison();
                emitOp(Op::EQ);
            } else if (match(TokKind::NEQ) || match(TokKind::KW_ISNT)) {
                parseComparison();
                emitOp(Op::NEQ);
            } else if (match(TokKind::KW_HAS)) {
                parseComparison();
                emitOp(Op::HAS);
            } else if (!stopAtIn && match(TokKind::KW_IN)) {
                std::string tmpNeedle = "__in_item_" + std::to_string(tempCounter++);
                emitStoreVar(tmpNeedle);
                parseComparison();
                emitLoadVar(tmpNeedle);
                emitOp(Op::HAS);
            } else if (check(TokKind::KW_NOT) && peek(1).kind == TokKind::KW_IN) {
                advance(); advance();
                std::string tmpNeedle = "__in_item_" + std::to_string(tempCounter++);
                emitStoreVar(tmpNeedle);
                parseComparison();
                emitLoadVar(tmpNeedle);
                emitOp(Op::HAS);
                emitOp(Op::NOT);
            } else break;
        }
    }

    void parseComparison() {
        parseRange();
        while (true) {
            if (match(TokKind::LT))       { parseRange(); emitOp(Op::LT); }
            else if (match(TokKind::LTE)) { parseRange(); emitOp(Op::LTE); }
            else if (match(TokKind::GT))  { parseRange(); emitOp(Op::GT); }
            else if (match(TokKind::GTE)) { parseRange(); emitOp(Op::GTE); }
            else break;
        }
    }

    void parseRange() {
        parseBitwise();
        if (match(TokKind::DOTDOT)) {
            parseBitwise();
            emitOp(Op::RANGE_LIST);
        }
    }

    void parseBitwise() {
        parseShift();
        while (true) {
            if (match(TokKind::BIT_AND))      { parseShift(); emitOp(Op::BIT_AND); }
            else if (match(TokKind::BIT_OR))  { parseShift(); emitOp(Op::BIT_OR); }
            else if (match(TokKind::BIT_XOR)) { parseShift(); emitOp(Op::BIT_XOR); }
            else break;
        }
    }

    void parseShift() {
        parseTerm();
        while (true) {
            if (match(TokKind::SHL))      { parseTerm(); emitOp(Op::SHL); }
            else if (match(TokKind::SHR)) { parseTerm(); emitOp(Op::SHR); }
            else break;
        }
    }

    void parseTerm() {
        parseFactor();
        while (true) {
            if (match(TokKind::PLUS))       { parseFactor(); emitOp(Op::ADD); }
            else if (match(TokKind::MINUS)) { parseFactor(); emitOp(Op::SUB); }
            else break;
        }
    }

    void parseFactor() {
        parseUnary();
        while (true) {
            if (match(TokKind::STAR))         { parseUnary(); emitOp(Op::MUL); }
            else if (match(TokKind::SLASH))   { parseUnary(); emitOp(Op::DIV); }
            else if (match(TokKind::PERCENT)) { parseUnary(); emitOp(Op::MOD); }
            else break;
        }
    }

    void parseUnary() {
        if (match(TokKind::MINUS))   { parseUnary(); emitOp(Op::NEG); return; }
        if (match(TokKind::KW_NOT))  { parseUnary(); emitOp(Op::NOT); return; }
        if (match(TokKind::BIT_NOT)) { parseUnary(); emitOp(Op::BIT_NOT); return; }
        parsePostfix(true);
    }

    bool isStmtIndexAssignAhead() const {
        return allowMutationAssign && check(TokKind::ASSIGN);
    }

    void parsePostfix(bool allowIndexAssign = false) {
        parsePrimary();
        while (true) {
            if (match(TokKind::LBRACKET)) {
                bool prev = allowMutationAssign;
                allowMutationAssign = false;

                // Support slicing `target[start : end]`, `target[start :]`, `target[: end]`!
                if (match(TokKind::COLON)) {
                    emitOp(Op::PUSH_INT); emitU64(0);
                    if (check(TokKind::RBRACKET)) { emitOp(Op::PUSH_INT); emitU64(0x3FFFFFFF); }
                    else parseExpr();
                    allowMutationAssign = prev;
                    expect(TokKind::RBRACKET, "Expected ']' after slice");
                    emitOp(Op::SLICE_GET);
                    continue;
                }

                parseExpr();
                if (match(TokKind::COLON)) {
                    if (check(TokKind::RBRACKET)) { emitOp(Op::PUSH_INT); emitU64(0x3FFFFFFF); }
                    else parseExpr();
                    allowMutationAssign = prev;
                    expect(TokKind::RBRACKET, "Expected ']' after slice");
                    emitOp(Op::SLICE_GET);
                    continue;
                }

                allowMutationAssign = prev;
                expect(TokKind::RBRACKET, "Expected ']'");
                if (allowIndexAssign && isStmtIndexAssignAhead()) {
                    advance();
                    bool p2 = allowMutationAssign; allowMutationAssign = false;
                    parseExpr();
                    allowMutationAssign = p2;
                    emitOp(Op::INDEX_SET);
                    emitOp(Op::PUSH_NULL);
                } else {
                    emitOp(Op::INDEX_GET);
                }
            } else if (match(TokKind::DOT)) {
                std::string prop = advance().text;
                if (match(TokKind::LPAREN)) {
                    bool prev = allowMutationAssign; allowMutationAssign = false;
                    uint16_t argc = 0;
                    if (!check(TokKind::RPAREN)) {
                        do { parseOr(); argc++; } while (match(TokKind::COMMA));
                    }
                    allowMutationAssign = prev;
                    expect(TokKind::RPAREN, "Expected ')' after method arguments");
                    emitOp(Op::CALL_METHOD);
                    emitU32(mod.addString(prop));
                    emitU16(argc);
                } else if (allowIndexAssign && (check(TokKind::ASSIGN) || check(TokKind::PLUS_EQ) || check(TokKind::MINUS_EQ) || check(TokKind::STAR_EQ))) {
                    TokKind opK = advance().kind;
                    bool p2 = allowMutationAssign; allowMutationAssign = false;
                    if (opK == TokKind::ASSIGN) {
                        emitOp(Op::PUSH_STR); emitU32(mod.addString(prop));
                        parseExpr();
                    } else {
                        std::string tmpObj = "__mobj_" + std::to_string(tempCounter++);
                        emitStoreVar(tmpObj);
                        emitLoadVar(tmpObj);
                        emitOp(Op::PUSH_STR); emitU32(mod.addString(prop));
                        emitLoadVar(tmpObj);
                        emitOp(Op::PROP_GET); emitU32(mod.addString(prop));
                        parseExpr();
                        if (opK == TokKind::PLUS_EQ) emitOp(Op::ADD);
                        else if (opK == TokKind::MINUS_EQ) emitOp(Op::SUB);
                        else emitOp(Op::MUL);
                    }
                    allowMutationAssign = p2;
                    emitOp(Op::INDEX_SET);
                    emitOp(Op::PUSH_NULL);
                } else {
                    emitOp(Op::PROP_GET);
                    emitU32(mod.addString(prop));
                }
            } else break;
        }
    }

    void parsePrimary() {
        if (match(TokKind::KW_NULL))   { emitOp(Op::PUSH_NULL); return; }
        if (match(TokKind::KW_TRUE))   { emitOp(Op::PUSH_BOOL); emitU8(1); return; }
        if (match(TokKind::KW_FALSE))  { emitOp(Op::PUSH_BOOL); emitU8(0); return; }
        if (match(TokKind::KW_BUFFER)) { emitOp(Op::MAKE_BUFFER); return; }
        if (match(TokKind::KW_LIST))   { emitOp(Op::MAKE_LIST); emitU32(0); return; }
        if (match(TokKind::KW_ALLOC)) {
            if (check(TokKind::IDENT) && structs.find(peek().text) != structs.end()) {
                uint32_t sz = structs[advance().text].totalSize;
                emitOp(Op::PUSH_INT);
                emitU64(sz);
            } else {
                parseUnary();
            }
            emitOp(Op::ALLOC_RAW);
            return;
        }

        if (check(TokKind::AT_SLOT)) {
            std::string slotName = advance().text;
            std::string fullKey = currentMorphFn.empty() ? slotName : (currentMorphFn + "::" + slotName);
            emitOp(Op::MORPH_LOAD);
            emitU32(mod.addString(fullKey));
            return;
        }
        if (check(TokKind::INT_LIT)) {
            int64_t v = advance().intVal;
            emitOp(Op::PUSH_INT);
            emitU64(static_cast<uint64_t>(v));
            return;
        }
        if (check(TokKind::FLOAT_LIT)) {
            double d = advance().floatVal;
            uint64_t bits = 0;
            std::memcpy(&bits, &d, sizeof(double));
            emitOp(Op::PUSH_FLOAT);
            emitU64(bits);
            return;
        }
        if (check(TokKind::STR_LIT)) {
            std::string s = advance().text;
            emitOp(Op::PUSH_STR);
            emitU32(mod.addString(s));
            return;
        }
        if (match(TokKind::LPAREN)) {
            bool prev = allowMutationAssign;
            allowMutationAssign = false;
            parseExpr();
            allowMutationAssign = prev;
            expect(TokKind::RPAREN, "Expected ')'");
            return;
        }
        if (match(TokKind::LBRACKET)) {
            bool prev = allowMutationAssign;
            allowMutationAssign = false;
            uint32_t count = 0;
            skipSep();
            if (!check(TokKind::RBRACKET)) {
                do {
                    skipSep();
                    if (check(TokKind::RBRACKET)) break;
                    parseOr();
                    count++;
                    skipSep();
                } while (match(TokKind::COMMA));
            }
            skipSep();
            allowMutationAssign = prev;
            expect(TokKind::RBRACKET, "Expected ']' at end of list");
            emitOp(Op::MAKE_LIST);
            emitU32(count);
            return;
        }
        if (match(TokKind::LBRACE)) {
            bool prev = allowMutationAssign;
            allowMutationAssign = false;
            uint32_t count = 0;
            skipSep();
            if (!check(TokKind::RBRACE)) {
                do {
                    skipSep();
                    if (check(TokKind::RBRACE)) break;
                    if ((check(TokKind::IDENT) || !peek().text.empty()) && peek(1).kind == TokKind::COLON && peek().kind != TokKind::STR_LIT) {
                        std::string key = advance().text;
                        emitOp(Op::PUSH_STR);
                        emitU32(mod.addString(key));
                    } else {
                        parseOr();
                    }
                    expect(TokKind::COLON, "Expected ':' in map literal");
                    parseOr();
                    count++;
                    skipSep();
                } while (match(TokKind::COMMA));
            }
            skipSep();
            allowMutationAssign = prev;
            expect(TokKind::RBRACE, "Expected '}' at end of map");
            emitOp(Op::MAKE_MAP);
            emitU32(count);
            return;
        }

        if (match(TokKind::KW_IS) && check(TokKind::IDENT) && toLower(peek().text) == "bit") {
            advance(); // 'bit'
            std::string tmpB = "__isb_" + std::to_string(tempCounter++);
            bool prevStop = stopAtIn; stopAtIn = true;
            parseTerm();
            stopAtIn = prevStop;
            emitStoreVar(tmpB);
            if (check(TokKind::KW_ON)) advance();
            if (!match(TokKind::KW_IN) && !match(TokKind::KW_FROM)) match(TokKind::COMMA);
            parseUnary();
            emitLoadVar(tmpB);
            emitOp(Op::SHR);
            emitOp(Op::PUSH_INT); emitU64(1);
            emitOp(Op::BIT_AND);
            return;
        }
        if (check(TokKind::IDENT)) {
            std::string idExact = peek().text;
            std::string idLower = toLower(idExact);

            // --- v11.0 SMP Multi-Core & NIC Driver Expressions ---
            // `cpu cores` / `cpu core_id`
            if (idLower == "cpu" && peek(1).kind == TokKind::IDENT) {
                std::string sub = toLower(peek(1).text);
                if (sub == "cores" || sub == "core_count") {
                    advance(); advance();
                    emitOp(Op::HW_SMP_OP); emitU8(1);
                    return;
                } else if (sub == "core_id" || sub == "apic_id") {
                    advance(); advance();
                    emitOp(Op::HW_SMP_OP); emitU8(2);
                    return;
                }
            }
            // `net mac` / `net stats`
            if (idLower == "net" && peek(1).kind == TokKind::IDENT) {
                std::string sub = toLower(peek(1).text);
                if (sub == "mac") {
                    advance(); advance();
                    emitOp(Op::HW_NIC_OP); emitU8(1);
                    return;
                } else if (sub == "stats") {
                    advance(); advance();
                    emitOp(Op::HW_NIC_OP); emitU8(3);
                    return;
                }
            }
            // --- v9.0 Ultra-Easy Kid-Friendly Expressions ---
            // `fetch <url>` (HTTP GET)
            if (idLower == "fetch" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN) {
                advance();
                parseUnary();
                emitOp(Op::NET_OP); emitU8(4);
                return;
            }
            // `post <url> body <data>` (HTTP POST)
            if (idLower == "post" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN) {
                advance();
                parseUnary(); // url
                if (check(TokKind::IDENT) && (toLower(peek().text) == "body" || toLower(peek().text) == "data" || toLower(peek().text) == "text")) advance();
                else if (!match(TokKind::KW_WITH)) match(TokKind::COMMA);
                parseUnary(); // body
                emitOp(Op::NET_OP); emitU8(5);
                return;
            }
            // `channel` -> creates a new thread-safe concurrency channel
            if (idLower == "channel" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN && peek(1).kind != TokKind::DOT) {
                advance();
                emitOp(Op::CONC_OP); emitU8(1);
                return;
            }
            // `take from <chan>` -> receives next item from channel
            if (idLower == "take" && peek(1).kind == TokKind::KW_FROM) {
                advance(); advance();
                parseUnary();
                emitOp(Op::CONC_OP); emitU8(3);
                return;
            }
            // `load from <path>` -> reads file contents as string (VM & Pure Native !VM.!GC!)
            if (idLower == "load" && peek(1).kind == TokKind::KW_FROM) {
                advance(); advance();
                parseUnary();
                emitOp(Op::FILE_IO_OP); emitU8(2);
                return;
            }
            // `read key` -> reads keyboard key code
            if (idLower == "read" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "key") {
                advance(); advance();
                emitOp(Op::OS_GFX_OP); emitU8(3);
                return;
            }
            // `screen info` -> returns framebuffer info map
            if (idLower == "screen" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "info") {
                advance(); advance();
                emitOp(Op::OS_GFX_OP); emitU8(4);
                return;
            }
            // `disk load <name>` / `disk files`
            if (idLower == "disk" && peek(1).kind == TokKind::IDENT) {
                std::string sub = toLower(peek(1).text);
                if (sub == "load") {
                    advance(); advance();
                    parseUnary();
                    emitOp(Op::OS_DISK_FS); emitU8(3);
                    return;
                } else if (sub == "files" || sub == "list") {
                    advance(); advance();
                    emitOp(Op::OS_DISK_FS); emitU8(4);
                    return;
                }
            }
            // --- v8.0 PCI Hardware Bus Scanner Expression ---
            // `pci read bus 0 dev 0 func 0 reg 0` | `pci vendor bus 0 dev 0` | `pci device bus 0 dev 0`
            if (idLower == "pci" && peek(1).kind == TokKind::IDENT) {
                std::string mode = toLower(peek(1).text);
                if (mode == "read" || mode == "vendor" || mode == "device") {
                    advance(); advance();
                    if (check(TokKind::IDENT) && toLower(peek().text) == "bus") advance();
                    parseUnary(); // bus
                    match(TokKind::COMMA);
                    if (check(TokKind::IDENT) && (toLower(peek().text) == "dev" || toLower(peek().text) == "device" || toLower(peek().text) == "slot")) advance();
                    parseUnary(); // dev
                    if (mode == "read") {
                        match(TokKind::COMMA);
                        if (!match(TokKind::KW_FN) && check(TokKind::IDENT) && (toLower(peek().text) == "func" || toLower(peek().text) == "function")) advance();
                        parseUnary(); // func
                        match(TokKind::COMMA);
                        if (check(TokKind::IDENT) && (toLower(peek().text) == "reg" || toLower(peek().text) == "offset")) advance();
                        parseUnary(); // reg
                    } else {
                        emitOp(Op::PUSH_INT); emitU64(0); // func = 0
                        emitOp(Op::PUSH_INT); emitU64(0); // reg = 0
                    }
                    emitOp(Op::HW_PCI_READ);
                    if (mode == "vendor") {
                        emitOp(Op::PUSH_INT); emitU64(0xFFFF); emitOp(Op::BIT_AND);
                    } else if (mode == "device") {
                        emitOp(Op::PUSH_INT); emitU64(16); emitOp(Op::SHR);
                        emitOp(Op::PUSH_INT); emitU64(0xFFFF); emitOp(Op::BIT_AND);
                    }
                    return;
                }
            }
            // `addr of <fnName>` -> pushes exact native address of function!
            if (idLower == "addr" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "of") {
                advance(); advance();
                std::string fnName = expectAnyName("Expected function name after 'addr of'");
                emitOp(Op::FN_ADDR);
                emitU32(mod.addString(fnName));
                return;
            }
            // `read msr <id>`
            if (idLower == "read" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "msr") {
                advance(); advance();
                parseUnary();
                emitOp(Op::HW_MSR_READ);
                return;
            }
            if (idLower == "read" && peek(1).kind != TokKind::LPAREN) {
                advance();
                uint8_t w = 4;
                if (check(TokKind::IDENT)) {
                    std::string sz = toLower(peek().text);
                    if (sz == "byte" || sz == "u8")       { w = 1; advance(); }
                    else if (sz == "u16" || sz == "word") { w = 2; advance(); }
                    else if (sz == "u32" || sz == "int")  { w = 4; advance(); }
                    else if (sz == "u64" || sz == "long") { w = 8; advance(); }
                }
                match(TokKind::KW_FROM);
                if (check(TokKind::IDENT) && (toLower(peek().text) == "memory" || toLower(peek().text) == "ram")) advance();
                parseUnary();
                emitOp(Op::RAM_READ);
                emitU8(w);
                return;
            }
            if (idLower == "listen" && peek(1).kind == TokKind::IDENT && toLower(peek(1).text) == "port") {
                advance(); advance();
                parseUnary();
                emitOp(Op::PORT_IN);
                emitU8(1);
                return;
            }
            // --- v6.0 Direct CPU Register / Hardware & VM-Stack Expressions ---
            // `cpu id` / `cpu flags` / `cpu eax` / `cpu cr0`
            if (idLower == "cpu" && peek(1).kind == TokKind::IDENT) {
                std::string w1 = toLower(peek(1).text);
                if (w1 == "id" || w1 == "vendor") { advance(); advance(); emitOp(Op::HW_CTRL); emitU8(1); return; }
                if (w1 == "flags" || w1 == "eflags" || w1 == "rflags") { advance(); advance(); emitOp(Op::HW_CTRL); emitU8(2); return; }
                int regId = parseCpuRegId(w1);
                if (regId >= 0) { advance(); advance(); emitOp(Op::REG_GET); emitU8(static_cast<uint8_t>(regId)); return; }
            }
            // `pop from <stack>`
            if (idLower == "pop" && peek(1).kind == TokKind::KW_FROM) {
                advance(); advance();
                parseUnary();
                emitOp(Op::LIST_POP);
                return;
            }
            // `peek <stack>`
            if (idLower == "peek" && peek(1).kind != TokKind::LPAREN && peek(1).kind != TokKind::ASSIGN) {
                advance();
                parseUnary();
                emitOp(Op::PROP_GET);
                emitU32(mod.addString("last"));
                return;
            }
            // `sizeof(StructName)` and `offsetof(StructName, fieldName)`
            if (idLower == "sizeof" && peek(1).kind == TokKind::LPAREN) {
                advance(); advance();
                std::string sName = expectAnyName("Expected struct name in sizeof(...)");
                expect(TokKind::RPAREN, "Expected ')'");
                auto it = structs.find(sName);
                if (it == structs.end()) throw std::runtime_error("sizeof: unknown struct '" + sName + "'");
                emitOp(Op::PUSH_INT); emitU64(it->second.totalSize);
                return;
            }
            if (idLower == "offsetof" && peek(1).kind == TokKind::LPAREN) {
                advance(); advance();
                std::string sName = expectAnyName("Expected struct name in offsetof(...)");
                expect(TokKind::COMMA, "Expected ',' in offsetof(Struct, field)");
                std::string fName = expectAnyName("Expected field name in offsetof(...)");
                expect(TokKind::RPAREN, "Expected ')'");
                auto it = structs.find(sName);
                if (it == structs.end()) throw std::runtime_error("offsetof: unknown struct '" + sName + "'");
                auto fit = it->second.fields.find(fName);
                if (fit == it->second.fields.end()) throw std::runtime_error("offsetof: unknown field '" + fName + "'");
                emitOp(Op::PUSH_INT); emitU64(fit->second.offset);
                return;
            }

            auto sit = structs.find(idExact);
            if (sit != structs.end()) {
                if (peek(1).kind == TokKind::DOT && toLower(peek(2).text) == "size") {
                    advance(); advance(); advance();
                    emitOp(Op::PUSH_INT);
                    emitU64(sit->second.totalSize);
                    return;
                }
                // Fixed-Address MMIO Struct Read: `Lapic.id`!
                if (sit->second.hasFixedAddr && peek(1).kind == TokKind::DOT) {
                    advance(); advance();
                    std::string fname = expectAnyName("Expected struct field name");
                    auto fit = sit->second.fields.find(fname);
                    if (fit == sit->second.fields.end())
                        throw std::runtime_error("Struct '" + idExact + "' has no field '" + fname + "'");
                    emitOp(Op::PUSH_INT);
                    emitU64(sit->second.fixedBaseAddr + fit->second.offset);
                    emitOp(Op::RAM_READ);
                    emitU8(fit->second.width);
                    if (fit->second.bitWidth > 0) {
                        if (fit->second.bitOffset > 0) { emitOp(Op::PUSH_INT); emitU64(fit->second.bitOffset); emitOp(Op::SHR); }
                        emitOp(Op::PUSH_INT); emitU64((1ULL << fit->second.bitWidth) - 1ULL);
                        emitOp(Op::BIT_AND);
                    }
                    return;
                }
                if (peek(1).kind == TokKind::LBRACKET) {
                    advance(); advance();
                    bool prev = allowMutationAssign; allowMutationAssign = false;
                    parseOr();
                    allowMutationAssign = prev;
                    expect(TokKind::RBRACKET, "Expected ']' after struct base address");
                    expect(TokKind::DOT, "Expected '.' after struct[addr]");
                    std::string fname = expectAnyName("Expected struct field name");
                    auto fit = sit->second.fields.find(fname);
                    if (fit == sit->second.fields.end())
                        throw std::runtime_error("Struct '" + idExact + "' has no field '" + fname + "'");
                    if (fit->second.offset > 0) {
                        emitOp(Op::PUSH_INT);
                        emitU64(fit->second.offset);
                        emitOp(Op::ADD);
                    }
                    emitOp(Op::RAM_READ);
                    emitU8(fit->second.width);
                    if (fit->second.bitWidth > 0) {
                        if (fit->second.bitOffset > 0) { emitOp(Op::PUSH_INT); emitU64(fit->second.bitOffset); emitOp(Op::SHR); }
                        emitOp(Op::PUSH_INT); emitU64((1ULL << fit->second.bitWidth) - 1ULL);
                        emitOp(Op::BIT_AND);
                    }
                    return;
                }
            }

            if (idLower == "reg" && peek(1).kind == TokKind::DOT) {
                advance(); advance();
                std::string rname = advance().text;
                int regId = parseCpuRegId(rname);
                if (regId < 0) throw std::runtime_error("Unknown CPU register: reg." + rname);
                emitOp(Op::REG_GET);
                emitU8(static_cast<uint8_t>(regId));
                return;
            }
            int rw = ramKeywordWidth(idLower);
            if (rw > 0 && peek(1).kind == TokKind::LBRACKET) {
                advance(); advance();
                bool prev = allowMutationAssign; allowMutationAssign = false;
                parseOr();
                allowMutationAssign = prev;
                expect(TokKind::RBRACKET, "Expected ']' after RAM address");
                emitOp(Op::RAM_READ);
                emitU8(static_cast<uint8_t>(rw));
                return;
            }
            int pw = portKeywordWidth(idLower);
            if (pw > 0 && peek(1).kind == TokKind::LBRACKET) {
                advance(); advance();
                bool prev = allowMutationAssign; allowMutationAssign = false;
                parseOr();
                allowMutationAssign = prev;
                expect(TokKind::RBRACKET, "Expected ']' after port number");
                emitOp(Op::PORT_IN);
                emitU8(static_cast<uint8_t>(pw));
                return;
            }
            if (idLower == "vga" && peek(1).kind == TokKind::LBRACKET) {
                advance(); advance();
                bool prev = allowMutationAssign; allowMutationAssign = false;
                parseOr();
                allowMutationAssign = prev;
                expect(TokKind::RBRACKET, "Expected ']' after VGA cell index");
                emitOp(Op::VGA_GET);
                return;
            }

            std::string name = advance().text;
            if (match(TokKind::LPAREN)) {
                bool prev = allowMutationAssign;
                allowMutationAssign = false;
                uint16_t argc = 0;
                if (!check(TokKind::RPAREN)) {
                    do { parseOr(); argc++; } while (match(TokKind::COMMA));
                }
                allowMutationAssign = prev;
                expect(TokKind::RPAREN, "Expected ')' after arguments");
                emitOp(Op::CALL);
                emitU32(mod.addString(name));
                emitU16(argc);
            } else {
                emitLoadVar(name);
            }
            return;
        }

        if (peek().kind == TokKind::NEWLINE)
            throw std::runtime_error("Line " + std::to_string(peek().line) + ": Unexpected end of line (incomplete expression)");
        if (peek().kind == TokKind::END_OF_FILE)
            throw std::runtime_error("Line " + std::to_string(peek().line) + ": Unexpected end of file (incomplete expression)");
        throw std::runtime_error("Line " + std::to_string(peek().line) + ": Unexpected token '" + peek().text + "'");
    }

public:
    BytecodeModule compile() {
        parseOptionalFirstImport();
        skipSep();
        while (!check(TokKind::END_OF_FILE)) {
            allowMutationAssign = false;
            parseStatement();
            skipSep();
        }
        emitOp(Op::PUSH_INT);
        emitU64(static_cast<uint64_t>(staticExitCode));
        emitOp(Op::HALT);
        return mod;
    }
};

} // namespace zvan

#endif // ZVAN_COMPILER_HPP
