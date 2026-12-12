#ifndef I2PBOX_COMMON_JSON_HPP
#define I2PBOX_COMMON_JSON_HPP

// Minimal JSON value, parser and serializer used by `i2pbox ctl`.
//
// Scope: the subset I2PControl actually speaks (objects, arrays, strings,
// numbers, booleans, null). Numbers keep their original token so an integer
// id or an uptime in milliseconds round-trips without going through double.
// The parser is strict (no trailing garbage, bounded nesting depth) because
// the input is a remote server's reply.

#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

namespace i2pbox {

class Json {
public:
    enum Type { NUL, BOOL, NUM, STR, ARR, OBJ };

    Json() = default;

    static Json makeObject() { Json j; j.type_ = OBJ; return j; }
    static Json makeArray() { Json j; j.type_ = ARR; return j; }
    static Json makeString(std::string s) { Json j; j.type_ = STR; j.str_ = std::move(s); return j; }
    static Json makeNumber(std::string raw) { Json j; j.type_ = NUM; j.num_ = std::move(raw); return j; }
    static Json makeBool(bool b) { Json j; j.type_ = BOOL; j.bool_ = b; return j; }

    Type type() const { return type_; }
    bool isObject() const { return type_ == OBJ; }
    bool isArray() const { return type_ == ARR; }
    bool isString() const { return type_ == STR; }
    bool isNumber() const { return type_ == NUM; }
    bool isNull() const { return type_ == NUL; }

    const std::string& asString() const { return str_; }
    const std::string& rawNumber() const { return num_; }

    long long asInt(long long fallback = 0) const
    {
        if (type_ != NUM) return fallback;
        errno = 0;
        char *end = nullptr;
        const long long v = std::strtoll(num_.c_str(), &end, 10);
        if (errno != 0 || end == num_.c_str()) return fallback;
        return v;
    }

    double asDouble(double fallback = 0) const
    {
        if (type_ != NUM) return fallback;
        errno = 0;
        char *end = nullptr;
        const double v = std::strtod(num_.c_str(), &end);
        if (errno != 0 || end == num_.c_str()) return fallback;
        return v;
    }

    const Json *find(const std::string & key) const
    {
        if (type_ != OBJ) return nullptr;
        for (const auto & kv : obj_)
            if (kv.first == key) return &kv.second;
        return nullptr;
    }

    // Inserts or replaces a member of an object. Returns *this for chaining.
    Json & set(const std::string & key, Json value)
    {
        if (type_ != OBJ) { type_ = OBJ; arr_.clear(); }
        for (auto & kv : obj_) {
            if (kv.first == key) { kv.second = std::move(value); return *this; }
        }
        obj_.emplace_back(key, std::move(value));
        return *this;
    }

    void push(Json value)
    {
        if (type_ != ARR) { type_ = ARR; obj_.clear(); }
        arr_.push_back(std::move(value));
    }

    const std::vector<std::pair<std::string, Json>> & members() const { return obj_; }
    const std::vector<Json> & items() const { return arr_; }

    std::string dump(int indent = -1) const
    {
        std::string out;
        write(out, indent < 0 ? -1 : 0, indent);
        return out;
    }

    static bool parse(const std::string & text, Json & out, std::string & error, size_t maxDepth = 64)
    {
        Parser p{text, 0, maxDepth, std::string()};
        if (!p.parseValue(out, 0)) { error = p.error.empty() ? "invalid JSON" : p.error; return false; }
        p.skipWs();
        if (p.pos != text.size()) { error = "trailing characters after JSON value"; return false; }
        return true;
    }

private:
    struct Parser {
        const std::string & s;
        size_t pos;
        size_t maxDepth;
        std::string error;

        void skipWs()
        {
            while (pos < s.size()) {
                const char c = s[pos];
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++pos;
                else break;
            }
        }

        bool fail(const std::string & msg) { error = msg + " at offset " + std::to_string(pos); return false; }

        bool parseValue(Json & out, size_t depth)
        {
            if (depth > maxDepth) return fail("JSON nesting too deep");
            skipWs();
            if (pos >= s.size()) return fail("unexpected end of JSON");
            const char c = s[pos];
            if (c == '{') return parseObject(out, depth);
            if (c == '[') return parseArray(out, depth);
            if (c == '"') {
                std::string v;
                if (!parseString(v)) return false;
                out = makeString(std::move(v));
                return true;
            }
            if (c == 't' || c == 'f' || c == 'n') return parseLiteral(out);
            if (c == '-' || (c >= '0' && c <= '9')) return parseNumber(out);
            return fail(std::string("unexpected character '") + c + "'");
        }

        bool parseLiteral(Json & out)
        {
            if (s.compare(pos, 4, "true") == 0) { pos += 4; out = makeBool(true); return true; }
            if (s.compare(pos, 5, "false") == 0) { pos += 5; out = makeBool(false); return true; }
            if (s.compare(pos, 4, "null") == 0) { pos += 4; out = Json(); return true; }
            return fail("invalid literal");
        }

        bool parseNumber(Json & out)
        {
            const size_t start = pos;
            if (s[pos] == '-') ++pos;
            if (pos >= s.size()) return fail("truncated number");
            if (s[pos] == '0') {
                ++pos;
            } else if (s[pos] >= '1' && s[pos] <= '9') {
                while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
            } else {
                return fail("invalid number");
            }
            if (pos < s.size() && s[pos] == '.') {
                ++pos;
                const size_t digits = pos;
                while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
                if (pos == digits) return fail("invalid fraction");
            }
            if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
                ++pos;
                if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) ++pos;
                const size_t digits = pos;
                while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
                if (pos == digits) return fail("invalid exponent");
            }
            out = makeNumber(s.substr(start, pos - start));
            return true;
        }

        static void appendUtf8(std::string & out, uint32_t cp)
        {
            if (cp <= 0x7F) {
                out.push_back((char)cp);
            } else if (cp <= 0x7FF) {
                out.push_back((char)(0xC0 | (cp >> 6)));
                out.push_back((char)(0x80 | (cp & 0x3F)));
            } else if (cp <= 0xFFFF) {
                out.push_back((char)(0xE0 | (cp >> 12)));
                out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back((char)(0x80 | (cp & 0x3F)));
            } else {
                out.push_back((char)(0xF0 | (cp >> 18)));
                out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
                out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back((char)(0x80 | (cp & 0x3F)));
            }
        }

        bool parseHex4(uint32_t & cp)
        {
            if (pos + 4 > s.size()) return fail("truncated \\u escape");
            cp = 0;
            for (int i = 0; i < 4; ++i) {
                const char c = s[pos + i];
                cp <<= 4;
                if (c >= '0' && c <= '9') cp |= (uint32_t)(c - '0');
                else if (c >= 'a' && c <= 'f') cp |= (uint32_t)(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') cp |= (uint32_t)(c - 'A' + 10);
                else return fail("invalid \\u escape");
            }
            pos += 4;
            return true;
        }

        bool parseString(std::string & out)
        {
            if (pos >= s.size() || s[pos] != '"') return fail("expected string");
            ++pos;
            out.clear();
            while (pos < s.size()) {
                const char c = s[pos++];
                if (c == '"') return true;
                if (c == '\\') {
                    if (pos >= s.size()) return fail("truncated escape");
                    const char e = s[pos++];
                    switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parseHex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            // surrogate pair: high surrogate must be followed by a low one
                            if (pos + 1 < s.size() && s[pos] == '\\' && s[pos + 1] == 'u') {
                                pos += 2;
                                uint32_t low = 0;
                                if (!parseHex4(low)) return false;
                                if (low >= 0xDC00 && low <= 0xDFFF) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                } else {
                                    appendUtf8(out, 0xFFFD);
                                    cp = low;
                                }
                            } else {
                                cp = 0xFFFD;
                            }
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            cp = 0xFFFD;
                        }
                        appendUtf8(out, cp);
                        break;
                    }
                    default:
                        return fail("invalid escape");
                    }
                } else if ((unsigned char)c < 0x20) {
                    return fail("raw control character in string");
                } else {
                    out.push_back(c);
                }
            }
            return fail("unterminated string");
        }

        bool parseObject(Json & out, size_t depth)
        {
            ++pos; // '{'
            out = makeObject();
            skipWs();
            if (pos < s.size() && s[pos] == '}') { ++pos; return true; }
            while (true) {
                skipWs();
                std::string key;
                if (!parseString(key)) return false;
                skipWs();
                if (pos >= s.size() || s[pos] != ':') return fail("expected ':'");
                ++pos;
                Json value;
                if (!parseValue(value, depth + 1)) return false;
                out.set(key, std::move(value));
                skipWs();
                if (pos >= s.size()) return fail("unterminated object");
                if (s[pos] == ',') {
                    ++pos;
                    continue;
                }
                if (s[pos] == '}') { ++pos; return true; }
                return fail("expected ',' or '}'");
            }
        }

        bool parseArray(Json & out, size_t depth)
        {
            ++pos; // '['
            out = makeArray();
            skipWs();
            if (pos < s.size() && s[pos] == ']') { ++pos; return true; }
            while (true) {
                Json value;
                if (!parseValue(value, depth + 1)) return false;
                out.push(std::move(value));
                skipWs();
                if (pos >= s.size()) return fail("unterminated array");
                if (s[pos] == ',') {
                    ++pos;
                    continue;
                }
                if (s[pos] == ']') { ++pos; return true; }
                return fail("expected ',' or ']'");
            }
        }
    };

    static void writeEscaped(std::string & out, const std::string & v)
    {
        out.push_back('"');
        for (const char ch : v) {
            const unsigned char c = (unsigned char)ch;
            switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(ch);
                }
            }
        }
        out.push_back('"');
    }

    // indent < 0: compact with Python json.dumps' default separators
    // indent >= 0: pretty, this level's indentation is `indent`
    void write(std::string & out, int cur, int indent) const
    {
        switch (type_) {
        case NUL: out += "null"; return;
        case BOOL: out += bool_ ? "true" : "false"; return;
        case NUM: out += num_; return;
        case STR: writeEscaped(out, str_); return;
        case ARR: {
            if (arr_.empty()) { out += "[]"; return; }
            out.push_back('[');
            for (size_t i = 0; i < arr_.size(); ++i) {
                if (i) out += indent < 0 ? ", " : ",";
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append((size_t)(cur + indent), ' ');
                }
                arr_[i].write(out, cur + (indent < 0 ? 0 : indent), indent);
            }
            if (indent >= 0) {
                out.push_back('\n');
                out.append((size_t)cur, ' ');
            }
            out.push_back(']');
            return;
        }
        case OBJ: {
            if (obj_.empty()) { out += "{}"; return; }
            out.push_back('{');
            for (size_t i = 0; i < obj_.size(); ++i) {
                if (i) out += indent < 0 ? ", " : ",";
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append((size_t)(cur + indent), ' ');
                }
                writeEscaped(out, obj_[i].first);
                out += indent < 0 ? ": " : ": ";
                obj_[i].second.write(out, cur + (indent < 0 ? 0 : indent), indent);
            }
            if (indent >= 0) {
                out.push_back('\n');
                out.append((size_t)cur, ' ');
            }
            out.push_back('}');
            return;
        }
        }
    }

    Type type_ = NUL;
    bool bool_ = false;
    std::string num_;
    std::string str_;
    std::vector<Json> arr_;
    std::vector<std::pair<std::string, Json>> obj_;
};

} // namespace i2pbox

#endif
