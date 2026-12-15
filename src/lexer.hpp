#ifndef ZVAN_LEXER_HPP
#define ZVAN_LEXER_HPP

#include "zvan_common.hpp"
#include <cctype>

namespace zvan {

enum class TokKind {
    END_OF_FILE,
    NEWLINE,
    IDENT,
    INT_LIT,
    FLOAT_LIT,
    STR_LIT,

    // Core Keywords
    KW_IMPORT,
    KW_GENERATE,
    KW_FN,
    KW_RETURN,
    KW_IF,
    KW_THEN,
    KW_ELIF,
    KW_ELSE,
    KW_WHILE,
    KW_FOR,
    KW_IN,
    KW_REPEAT,
    KW_BREAK,
    KW_CONTINUE,
    KW_END,
    KW_LET,
    KW_PRINT,
    KW_FORMAT,
    KW_HEADER,
    KW_TARGET,      // target exe | elf | bin | os | boot
    KW_MATCH,       // match x ... case 1 -> ... end
    KW_CASE,        // case
    KW_TRY,         // try
    KW_CATCH,       // catch err
    KW_STRUCT,      // struct Task ... end
    KW_ALLOC,       // p = alloc 64 / alloc Task
    KW_SWAP,        // swap a, b
    KW_SET_BIT,     // set_bit 3 in flags
    KW_CLEAR_BIT,   // clear_bit 0 in flags
    KW_TOGGLE_BIT,  // toggle_bit 1 in flags
    KW_ASM,         // asm 0x90, 0x90

    // Ultra-Easy List, Buffer & High-Level Comprehension Keywords
    KW_ADD,
    KW_REMOVE,
    KW_PACK,
    KW_PATCH,
    KW_PUT,
    KW_FILL,
    KW_COPY,
    KW_CLEAR,
    KW_COLOR,
    KW_WAIT,
    KW_HALT,
    KW_INTERRUPT,
    KW_ENABLE,
    KW_DISABLE,
    KW_SETUP,
    KW_ENTER,
    KW_SERIAL,
    KW_VGA_AT,

    // Expression / Operator Keywords (placed after KW_VGA_AT so statement-keyword range check stays clean!)
    KW_TRUE,
    KW_FALSE,
    KW_NULL,
    KW_AND,
    KW_OR,
    KW_NOT,
    KW_IS,
    KW_ISNT,
    KW_HAS,
    KW_LIST,
    KW_BUFFER,
    KW_WHERE,       // nums where x -> x.even
    KW_MAP_OP,      // nums map x -> x * x
    KW_INTO,
    KW_TO,
    KW_FROM,
    KW_AT,
    KW_WITH,
    KW_ON,

    // Punctuation & Operators
    DOT,
    DOTDOT,
    ARROW,
    LARROW,
    PIPE_GT,        // |> pipeline operator
    COMMA,
    SEMI,
    COLON,
    LPAREN,
    RPAREN,
    LBRACKET,
    RBRACKET,
    LBRACE,
    RBRACE,

    ASSIGN,
    PLUS_EQ,
    MINUS_EQ,
    STAR_EQ,
    PLUS,
    MINUS,
    STAR,
    SLASH,
    PERCENT,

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
    AT_SLOT         // @GAIN, @BIAS for live `morph fn` & `patch`!
};

struct Token {
    TokKind kind = TokKind::END_OF_FILE;
    std::string text;
    int64_t intVal = 0;
    double floatVal = 0.0;
    int line = 1;
};

class Lexer {
    std::string src;
    size_t pos = 0;
    int line = 1;

    char peek(size_t offset = 0) const {
        return (pos + offset < src.size()) ? src[pos + offset] : '\0';
    }
    char get() {
        char c = peek();
        if (c == '\n') line++;
        if (pos < src.size()) pos++;
        return c;
    }

    // Expand interpolated string `` `Hello {name}, {2+2}!` `` or `$"Hello {name}!"` into tokens!
    void lexInterpolatedString(char endQuote, int ln, std::vector<Token>& tokens) {
        tokens.push_back({TokKind::LPAREN, "(", 0, 0.0, ln});
        tokens.push_back({TokKind::STR_LIT, "", 0, 0.0, ln});
        std::string lit;

        auto flushLit = [&]() {
            if (!lit.empty()) {
                tokens.push_back({TokKind::PLUS, "+", 0, 0.0, ln});
                tokens.push_back({TokKind::STR_LIT, lit, 0, 0.0, ln});
                lit.clear();
            }
        };

        while (pos < src.size() && peek() != endQuote) {
            char ch = get();
            if (ch == '\\' && pos < src.size()) {
                char esc = get();
                if (esc == 'n') lit.push_back('\n');
                else if (esc == 't') lit.push_back('\t');
                else if (esc == 'r') lit.push_back('\r');
                else if (esc == '{') lit.push_back('{');
                else if (esc == '}') lit.push_back('}');
                else lit.push_back(esc);
            } else if (ch == '{') {
                flushLit();
                std::string exprSrc;
                int braceDepth = 1;
                char inQ = 0;
                while (pos < src.size() && braceDepth > 0) {
                    char ec = get();
                    if (inQ) {
                        exprSrc.push_back(ec);
                        if (ec == '\\' && pos < src.size()) exprSrc.push_back(get());
                        else if (ec == inQ) inQ = 0;
                        continue;
                    }
                    if (ec == '"' || ec == '\'') { inQ = ec; exprSrc.push_back(ec); continue; }
                    if (ec == '{') braceDepth++;
                    else if (ec == '}') {
                        braceDepth--;
                        if (braceDepth == 0) break;
                    }
                    exprSrc.push_back(ec);
                }
                if (braceDepth != 0)
                    throw std::runtime_error("Line " + std::to_string(ln) + ": Unterminated '{...}' inside interpolated string");
                tokens.push_back({TokKind::PLUS, "+", 0, 0.0, ln});
                tokens.push_back({TokKind::IDENT, "str", 0, 0.0, ln});
                tokens.push_back({TokKind::LPAREN, "(", 0, 0.0, ln});
                Lexer subLex(exprSrc);
                auto subToks = subLex.tokenize();
                for (const auto& st : subToks) {
                    if (st.kind != TokKind::END_OF_FILE && st.kind != TokKind::NEWLINE)
                        tokens.push_back(st);
                }
                tokens.push_back({TokKind::RPAREN, ")", 0, 0.0, ln});
            } else {
                lit.push_back(ch);
            }
        }
        if (peek() != endQuote)
            throw std::runtime_error("Line " + std::to_string(ln) + ": Unterminated interpolated string");
        get();
        flushLit();
        tokens.push_back({TokKind::RPAREN, ")", 0, 0.0, ln});
    }

public:
    explicit Lexer(std::string source) : src(std::move(source)) {}

    std::vector<Token> tokenize() {
        std::vector<Token> tokens;
        while (pos < src.size()) {
            char c = peek();

            if (c == ' ' || c == '\t' || c == '\r') { get(); continue; }

            if (c == '\n') {
                int ln = line;
                get();
                if (tokens.empty() || tokens.back().kind != TokKind::NEWLINE)
                    tokens.push_back({TokKind::NEWLINE, "\\n", 0, 0.0, ln});
                continue;
            }

            if (c == '#' || (c == '/' && peek(1) == '/')) {
                while (pos < src.size() && peek() != '\n') get();
                continue;
            }
            if (c == '/' && peek(1) == '*') {
                int cmtLn = line;
                get(); get();
                bool closed = false;
                while (pos < src.size()) {
                    if (peek() == '*' && peek(1) == '/') { get(); get(); closed = true; break; }
                    get();
                }
                if (!closed)
                    throw std::runtime_error("Line " + std::to_string(cmtLn) + ": Unterminated block comment '/*'");
                continue;
            }

            int ln = line;

            // Interpolated template strings: `Hello {name}!` or $"Hello {name}!"
            if (c == '`') {
                get();
                lexInterpolatedString('`', ln, tokens);
                continue;
            }
            if (c == '$' && (peek(1) == '"' || peek(1) == '\'')) {
                get();
                char q = get();
                lexInterpolatedString(q, ln, tokens);
                continue;
            }

            // Normal string literals
            if (c == '"' || c == '\'') {
                char quote = get();
                std::string s;
                while (pos < src.size() && peek() != quote) {
                    char ch = get();
                    if (ch == '\\' && pos < src.size()) {
                        char esc = get();
                        if (esc == 'n') s.push_back('\n');
                        else if (esc == 't') s.push_back('\t');
                        else if (esc == 'r') s.push_back('\r');
                        else if (esc == '0') s.push_back('\0');
                        else if (esc == '\\') s.push_back('\\');
                        else if (esc == '"') s.push_back('"');
                        else if (esc == '\'') s.push_back('\'');
                        else if (esc == 'x' && std::isxdigit(static_cast<unsigned char>(peek())) &&
                                 std::isxdigit(static_cast<unsigned char>(peek(1)))) {
                            std::string hx;
                            hx.push_back(get());
                            hx.push_back(get());
                            s.push_back(static_cast<char>(std::stoul(hx, nullptr, 16)));
                        } else s.push_back(esc);
                    } else s.push_back(ch);
                }
                if (peek() != quote)
                    throw std::runtime_error("Line " + std::to_string(ln) + ": Unterminated string literal");
                get();
                tokens.push_back({TokKind::STR_LIT, s, 0, 0.0, ln});
                continue;
            }

            // Numbers
            if (std::isdigit(static_cast<unsigned char>(c))) {
                if (c == '0' && (peek(1) == 'x' || peek(1) == 'X')) {
                    get(); get();
                    std::string hx;
                    while (std::isxdigit(static_cast<unsigned char>(peek())) || peek() == '_') {
                        char d = get();
                        if (d != '_') hx.push_back(d);
                    }
                    if (hx.empty()) throw std::runtime_error("Line " + std::to_string(ln) + ": Invalid hex literal");
                    tokens.push_back({TokKind::INT_LIT, "0x" + hx, static_cast<int64_t>(std::stoull(hx, nullptr, 16)), 0.0, ln});
                    continue;
                }
                if (c == '0' && (peek(1) == 'b' || peek(1) == 'B')) {
                    get(); get();
                    std::string bn;
                    while (peek() == '0' || peek() == '1' || peek() == '_') {
                        char d = get();
                        if (d != '_') bn.push_back(d);
                    }
                    if (bn.empty()) throw std::runtime_error("Line " + std::to_string(ln) + ": Invalid binary literal");
                    tokens.push_back({TokKind::INT_LIT, "0b" + bn, static_cast<int64_t>(std::stoull(bn, nullptr, 2)), 0.0, ln});
                    continue;
                }
                std::string num;
                bool isFloat = false;
                while (std::isdigit(static_cast<unsigned char>(peek())) || peek() == '_') {
                    char d = get();
                    if (d != '_') num.push_back(d);
                }
                if (peek() == '.' && peek(1) != '.' && std::isdigit(static_cast<unsigned char>(peek(1)))) {
                    isFloat = true;
                    num.push_back(get());
                    while (std::isdigit(static_cast<unsigned char>(peek())) || peek() == '_') {
                        char d = get();
                        if (d != '_') num.push_back(d);
                    }
                }
                if (!isFloat && (peek() == 'b' || peek() == 'B') && peek(1) == 'i' && peek(2) == 't') {
                    num.push_back(get()); num.push_back(get()); num.push_back(get());
                    tokens.push_back({TokKind::IDENT, num, 0, 0.0, ln});
                    continue;
                }
                if (isFloat) tokens.push_back({TokKind::FLOAT_LIT, num, 0, std::stod(num), ln});
                else tokens.push_back({TokKind::INT_LIT, num, std::stoll(num), 0.0, ln});
                continue;
            }

            // Identifiers & Keywords
            if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
                std::string id;
                while (std::isalnum(static_cast<unsigned char>(peek())) || peek() == '_') id.push_back(get());

                bool afterDot = (!tokens.empty() && tokens.back().kind == TokKind::DOT);
                TokKind k = TokKind::IDENT;

                if (!afterDot) {
                    if (id == "import") k = TokKind::KW_IMPORT;
                    else if (id == "generate") k = TokKind::KW_GENERATE;
                    else if (id == "fn" || id == "def" || id == "func") k = TokKind::KW_FN;
                    else if (id == "return") k = TokKind::KW_RETURN;
                    else if (id == "if" || id == "when") k = TokKind::KW_IF;
                    else if (id == "then") k = TokKind::KW_THEN;
                    else if (id == "elif") k = TokKind::KW_ELIF;
                    else if (id == "else" || id == "otherwise") k = TokKind::KW_ELSE;
                    else if (id == "while") k = TokKind::KW_WHILE;
                    else if (id == "for" || id == "each") k = TokKind::KW_FOR;
                    else if (id == "in") k = TokKind::KW_IN;
                    else if (id == "repeat" || id == "loop") k = TokKind::KW_REPEAT;
                    else if (id == "break" || id == "stop") k = TokKind::KW_BREAK;
                    else if (id == "continue" || id == "skip") k = TokKind::KW_CONTINUE;
                    else if (id == "end") k = TokKind::KW_END;
                    else if (id == "let" || id == "set" || id == "var") k = TokKind::KW_LET;
                    else if (id == "print" || id == "show" || id == "say") k = TokKind::KW_PRINT;
                    else if (id == "format" || id == "teach") k = TokKind::KW_FORMAT;
                    else if (id == "header") k = TokKind::KW_HEADER;
                    else if (id == "struct" || id == "layout") k = TokKind::KW_STRUCT;
                    else if (id == "try") k = TokKind::KW_TRY;
                    else if (id == "catch") k = TokKind::KW_CATCH;
                    else if (id == "case") k = TokKind::KW_CASE;
                    else if (id == "true" || id == "yes") k = TokKind::KW_TRUE;
                    else if (id == "false" || id == "no") k = TokKind::KW_FALSE;
                    else if (id == "null" || id == "none") k = TokKind::KW_NULL;
                    else if (id == "and") k = TokKind::KW_AND;
                    else if (id == "or") k = TokKind::KW_OR;
                    else if (id == "not") k = TokKind::KW_NOT;
                    else if (id == "is" || id == "equals") k = TokKind::KW_IS;
                    else if (id == "isnt") k = TokKind::KW_ISNT;
                    else if (id == "has" || id == "contains") k = TokKind::KW_HAS;
                    else if (id == "list") k = TokKind::KW_LIST;
                    else if (id == "buffer") k = TokKind::KW_BUFFER;
                    else if (id == "into") k = TokKind::KW_INTO;
                    else if (id == "to") k = TokKind::KW_TO;
                    else if (id == "from") k = TokKind::KW_FROM;
                    else if (id == "at") k = TokKind::KW_AT;
                    else if (id == "with") k = TokKind::KW_WITH;
                    else if (id == "on") k = TokKind::KW_ON;
                    else if (peek() != '(' && peek() != '=' && peek() != ':') {
                        if (id == "where") k = TokKind::KW_WHERE;
                        else if (id == "map") k = TokKind::KW_MAP_OP;
                        else if (id == "match") k = TokKind::KW_MATCH;
                        else if (id == "alloc") k = TokKind::KW_ALLOC;
                        else if (id == "swap") k = TokKind::KW_SWAP;
                        else if (id == "set_bit") k = TokKind::KW_SET_BIT;
                        else if (id == "clear_bit") k = TokKind::KW_CLEAR_BIT;
                        else if (id == "toggle_bit") k = TokKind::KW_TOGGLE_BIT;
                        else if (id == "asm") k = TokKind::KW_ASM;
                        else if (id == "pack") k = TokKind::KW_PACK;
                        else if (id == "patch") k = TokKind::KW_PATCH;
                        else if (id == "add") k = TokKind::KW_ADD;
                        else if (id == "remove") k = TokKind::KW_REMOVE;
                        else if (id == "put") k = TokKind::KW_PUT;
                        else if (id == "fill") k = TokKind::KW_FILL;
                        else if (id == "copy") k = TokKind::KW_COPY;
                        else if (id == "clear") k = TokKind::KW_CLEAR;
                        else if (id == "color") k = TokKind::KW_COLOR;
                        else if (id == "wait") k = TokKind::KW_WAIT;
                        else if (id == "halt") k = TokKind::KW_HALT;
                        else if (id == "interrupt" || id == "bios") k = TokKind::KW_INTERRUPT;
                        else if (id == "enable") k = TokKind::KW_ENABLE;
                        else if (id == "disable") k = TokKind::KW_DISABLE;
                        else if (id == "setup") k = TokKind::KW_SETUP;
                        else if (id == "enter") k = TokKind::KW_ENTER;
                        else if (id == "serial") k = TokKind::KW_SERIAL;
                        else if (id == "vga_at") k = TokKind::KW_VGA_AT;
                    }
                }

                tokens.push_back({k, id, 0, 0.0, ln});
                continue;
            }

            // Live Morph Slot token: `@GAIN`, `@BIAS`, `@K`
            if (c == '@' && (std::isalpha(static_cast<unsigned char>(peek(1))) || peek(1) == '_')) {
                get(); // consume '@'
                std::string sname;
                while (std::isalnum(static_cast<unsigned char>(peek())) || peek() == '_') sname.push_back(get());
                tokens.push_back({TokKind::AT_SLOT, sname, 0, 0.0, ln});
                continue;
            }

            if (c == '-' && peek(1) == '>') { get(); get(); tokens.push_back({TokKind::ARROW, "->", 0, 0.0, ln}); continue; }
            if (c == '<' && peek(1) == '-') { get(); get(); tokens.push_back({TokKind::LARROW, "<-", 0, 0.0, ln}); continue; }
            if (c == '.' && peek(1) == '.') { get(); get(); tokens.push_back({TokKind::DOTDOT, "..", 0, 0.0, ln}); continue; }
            if (c == '=' && peek(1) == '=') { get(); get(); tokens.push_back({TokKind::EQ, "==", 0, 0.0, ln}); continue; }
            if (c == '!' && peek(1) == '=') { get(); get(); tokens.push_back({TokKind::NEQ, "!=", 0, 0.0, ln}); continue; }
            if (c == '<' && peek(1) == '=') { get(); get(); tokens.push_back({TokKind::LTE, "<=", 0, 0.0, ln}); continue; }
            if (c == '>' && peek(1) == '=') { get(); get(); tokens.push_back({TokKind::GTE, ">=", 0, 0.0, ln}); continue; }
            if (c == '<' && peek(1) == '<') { get(); get(); tokens.push_back({TokKind::SHL, "<<", 0, 0.0, ln}); continue; }
            if (c == '>' && peek(1) == '>') { get(); get(); tokens.push_back({TokKind::SHR, ">>", 0, 0.0, ln}); continue; }
            if (c == '&' && peek(1) == '&') { get(); get(); tokens.push_back({TokKind::KW_AND, "&&", 0, 0.0, ln}); continue; }
            if (c == '|' && peek(1) == '|') { get(); get(); tokens.push_back({TokKind::KW_OR, "||", 0, 0.0, ln}); continue; }
            if (c == '|' && peek(1) == '>') { get(); get(); tokens.push_back({TokKind::PIPE_GT, "|>", 0, 0.0, ln}); continue; }
            if (c == '+' && peek(1) == '=') { get(); get(); tokens.push_back({TokKind::PLUS_EQ, "+=", 0, 0.0, ln}); continue; }
            if (c == '-' && peek(1) == '=') { get(); get(); tokens.push_back({TokKind::MINUS_EQ, "-=", 0, 0.0, ln}); continue; }
            if (c == '*' && peek(1) == '=') { get(); get(); tokens.push_back({TokKind::STAR_EQ, "*=", 0, 0.0, ln}); continue; }

            get();
            switch (c) {
                case '.': tokens.push_back({TokKind::DOT, ".", 0, 0.0, ln}); break;
                case ',': tokens.push_back({TokKind::COMMA, ",", 0, 0.0, ln}); break;
                case ';': tokens.push_back({TokKind::SEMI, ";", 0, 0.0, ln}); break;
                case ':': tokens.push_back({TokKind::COLON, ":", 0, 0.0, ln}); break;
                case '(': tokens.push_back({TokKind::LPAREN, "(", 0, 0.0, ln}); break;
                case ')': tokens.push_back({TokKind::RPAREN, ")", 0, 0.0, ln}); break;
                case '[': tokens.push_back({TokKind::LBRACKET, "[", 0, 0.0, ln}); break;
                case ']': tokens.push_back({TokKind::RBRACKET, "]", 0, 0.0, ln}); break;
                case '{': tokens.push_back({TokKind::LBRACE, "{", 0, 0.0, ln}); break;
                case '}': tokens.push_back({TokKind::RBRACE, "}", 0, 0.0, ln}); break;
                case '=': tokens.push_back({TokKind::ASSIGN, "=", 0, 0.0, ln}); break;
                case '+': tokens.push_back({TokKind::PLUS, "+", 0, 0.0, ln}); break;
                case '-': tokens.push_back({TokKind::MINUS, "-", 0, 0.0, ln}); break;
                case '*': tokens.push_back({TokKind::STAR, "*", 0, 0.0, ln}); break;
                case '/': tokens.push_back({TokKind::SLASH, "/", 0, 0.0, ln}); break;
                case '%': tokens.push_back({TokKind::PERCENT, "%", 0, 0.0, ln}); break;
                case '&': tokens.push_back({TokKind::BIT_AND, "&", 0, 0.0, ln}); break;
                case '|': tokens.push_back({TokKind::BIT_OR, "|", 0, 0.0, ln}); break;
                case '^': tokens.push_back({TokKind::BIT_XOR, "^", 0, 0.0, ln}); break;
                case '~': tokens.push_back({TokKind::BIT_NOT, "~", 0, 0.0, ln}); break;
                case '<': tokens.push_back({TokKind::LT, "<", 0, 0.0, ln}); break;
                case '>': tokens.push_back({TokKind::GT, ">", 0, 0.0, ln}); break;
                case '!': tokens.push_back({TokKind::KW_NOT, "!", 0, 0.0, ln}); break;
                default:
                    throw std::runtime_error("Line " + std::to_string(ln) + ": Unexpected character '" + std::string(1, c) + "'");
            }
        }

        tokens.push_back({TokKind::END_OF_FILE, "", 0, 0.0, line});
        return tokens;
    }
};

} // namespace zvan

#endif // ZVAN_LEXER_HPP
