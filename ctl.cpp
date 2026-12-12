// i2pbox ctl — talk to a running i2pd over I2PControl (JSON-RPC 2.0).
//
// Native port of upstream i2pd-tools scripts/i2pdctl: same three actions
// (info, raw_info, exec), same environment variables, same default endpoint
// and password. TLS certificates are not verified, matching upstream's
// ssl._create_unverified_context(): I2PControl binds to localhost and uses a
// self-signed certificate, so chain validation would always fail.

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include <openssl/ssl.h>
#include <openssl/err.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef int socklen_type;
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef socklen_t socklen_type;
#endif

#include "common/json.hpp"
#include "tools.h"

using i2pbox::Json;

namespace {

constexpr int kTimeoutSeconds = 10;
constexpr size_t kMaxResponseBytes = 8u * 1024u * 1024u;

struct Url {
    std::string scheme;
    std::string host;
    std::string port;
    std::string path;
};

bool parseUrl(const std::string & text, Url & url, std::string & err)
{
    const size_t sep = text.find("://");
    if (sep == std::string::npos) { err = "URL must start with http:// or https://"; return false; }
    url.scheme = text.substr(0, sep);
    if (url.scheme != "http" && url.scheme != "https") {
        err = "unsupported URL scheme '" + url.scheme + "' (only http and https)";
        return false;
    }
    const std::string rest = text.substr(sep + 3);
    const size_t slash = rest.find('/');
    std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
    url.path = slash == std::string::npos ? "/" : rest.substr(slash);
    if (authority.empty()) { err = "URL has no host"; return false; }
    // Strip userinfo, if any: user:pass@host
    const size_t at = authority.rfind('@');
    if (at != std::string::npos) authority = authority.substr(at + 1);

    if (authority[0] == '[') { // IPv6 literal
        const size_t close = authority.find(']');
        if (close == std::string::npos) { err = "unterminated IPv6 literal in URL"; return false; }
        url.host = authority.substr(1, close - 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') { err = "invalid authority in URL"; return false; }
            url.port = authority.substr(close + 2);
        }
    } else {
        const size_t colon = authority.rfind(':');
        if (colon != std::string::npos) {
            url.host = authority.substr(0, colon);
            url.port = authority.substr(colon + 1);
        } else {
            url.host = authority;
        }
    }
    if (url.host.empty()) { err = "URL has no host"; return false; }
    if (url.port.empty()) url.port = url.scheme == "https" ? "443" : "80";
    for (const char c : url.port)
        if (c < '0' || c > '9') { err = "invalid port '" + url.port + "'"; return false; }
    if (url.path.empty()) url.path = "/";
    return true;
}

#ifdef _WIN32
void closeSocket(int fd) { closesocket((SOCKET)fd); }
void initSockets() { WSADATA d; WSAStartup(MAKEWORD(2, 2), &d); }
#else
void closeSocket(int fd) { ::close(fd); }
void initSockets()
{
    signal(SIGPIPE, SIG_IGN);
}
#endif

int connectTcp(const Url & url, std::string & err)
{
    struct addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    const int rc = getaddrinfo(url.host.c_str(), url.port.c_str(), &hints, &res);
    if (rc != 0) { err = "cannot resolve " + url.host + ": " + gai_strerror(rc); return -1; }

    int fd = -1;
    std::string lastErr = "connection failed";
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = (int)socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv;
        tv.tv_sec = kTimeoutSeconds;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, (socklen_type)ai->ai_addrlen) == 0) { lastErr.clear(); break; }
        lastErr = std::string("connect to ") + url.host + ":" + url.port + " failed: " + std::strerror(errno);
        closeSocket(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) err = lastErr;
    return fd;
}

bool sendAll(int fd, SSL *ssl, const std::string & data, std::string & err)
{
    size_t off = 0;
    while (off < data.size()) {
        const int chunk = (int)std::min<size_t>(data.size() - off, 16384);
        int n;
        if (ssl) {
            n = SSL_write(ssl, data.data() + off, chunk);
            if (n <= 0) { err = "TLS write failed"; return false; }
        } else {
            n = (int)send(fd, data.data() + off, (size_t)chunk, 0);
            if (n <= 0) { err = std::string("write failed: ") + std::strerror(errno); return false; }
        }
        off += (size_t)n;
    }
    return true;
}

// True once `raw` holds a complete HTTP response. Python's ssl server drops
// the connection without close_notify, which OpenSSL 3 reports as
// "unexpected eof"; stopping at Content-Length avoids depending on EOF at all.
std::string toLower(std::string s)
{
    for (char & c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

bool httpResponseComplete(const std::string & raw)
{
    const size_t hdrEnd = raw.find("\r\n\r\n");
    if (hdrEnd == std::string::npos) return false;
    const std::string headers = toLower(raw.substr(0, hdrEnd));
    const std::string body = raw.substr(hdrEnd + 4);
    if (headers.find("transfer-encoding: chunked") != std::string::npos)
        return body.compare(0, 5, "0\r\n\r\n") == 0 || body.find("\r\n0\r\n\r\n") != std::string::npos;
    const size_t cl = headers.find("content-length:");
    if (cl == std::string::npos) return false;
    const long len = std::strtol(headers.c_str() + cl + 15, nullptr, 10);
    if (len < 0) return false;
    return body.size() >= (size_t)len;
}

bool readAll(int fd, SSL *ssl, std::string & out, std::string & err)
{
    char buf[8192];
    while (true) {
        int n;
        if (ssl) {
            n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) {
                const int e = SSL_get_error(ssl, n);
                if (e == SSL_ERROR_ZERO_RETURN) break;
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
                if (httpResponseComplete(out)) break; // truncated TLS close, body already complete
                if (e == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    err = "timed out waiting for the server";
                } else {
                    err = "TLS read failed";
                }
                return false;
            }
        } else {
            n = (int)recv(fd, buf, sizeof(buf), 0);
            if (n == 0) break;
            if (n < 0) {
                if (httpResponseComplete(out)) break;
                if (errno == EAGAIN || errno == EWOULDBLOCK) err = "timed out waiting for the server";
                else err = std::string("read failed: ") + std::strerror(errno);
                return false;
            }
        }
        out.append(buf, (size_t)n);
        if (httpResponseComplete(out)) return true;
        if (out.size() > kMaxResponseBytes) { err = "response larger than 8 MiB"; return false; }
    }
    return true;
}

bool decodeChunked(const std::string & in, std::string & out, std::string & err)
{
    size_t pos = 0;
    while (true) {
        const size_t eol = in.find("\r\n", pos);
        if (eol == std::string::npos) { err = "malformed chunked response"; return false; }
        const std::string sizeLine = in.substr(pos, eol - pos);
        char *end = nullptr;
        const unsigned long long len = std::strtoull(sizeLine.c_str(), &end, 16);
        if (end == sizeLine.c_str()) { err = "malformed chunk size"; return false; }
        pos = eol + 2;
        if (len == 0) return true;
        if (pos + len + 2 > in.size()) { err = "truncated chunked response"; return false; }
        out.append(in, pos, (size_t)len);
        pos += (size_t)len + 2;
    }
}

struct HttpResponse {
    int status = 0;
    std::string body;
};

bool httpPost(const Url & url, const std::string & body, HttpResponse & resp, std::string & err)
{
    const int fd = connectTcp(url, err);
    if (fd < 0) return false;

    SSL_CTX *ctx = nullptr;
    SSL *ssl = nullptr;
    bool ok = false;

    do {
        if (url.scheme == "https") {
            ctx = SSL_CTX_new(TLS_client_method());
            if (!ctx) { err = "cannot create TLS context"; break; }
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
            SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
            ssl = SSL_new(ctx);
            if (!ssl) { err = "cannot create TLS session"; break; }
            SSL_set_fd(ssl, fd);
            SSL_set_tlsext_host_name(ssl, url.host.c_str());
            if (SSL_connect(ssl) != 1) { err = "TLS handshake failed"; break; }
        }

        std::string req;
        req += "POST " + url.path + " HTTP/1.1\r\n";
        req += "Host: " + url.host + (url.port.empty() ? "" : ":" + url.port) + "\r\n";
        req += "User-Agent: i2pbox\r\n";
        req += "Accept: application/json\r\n";
        req += "Content-Type: application/json\r\n";
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        req += "Connection: close\r\n\r\n";
        req += body;

        if (!sendAll(fd, ssl, req, err)) break;

        std::string raw;
        if (!readAll(fd, ssl, raw, err)) break;

        const size_t hdrEnd = raw.find("\r\n\r\n");
        if (hdrEnd == std::string::npos) { err = "malformed HTTP response"; break; }
        const std::string headers = raw.substr(0, hdrEnd);
        const std::string payload = raw.substr(hdrEnd + 4);

        if (headers.compare(0, 5, "HTTP/") != 0) { err = "not an HTTP response"; break; }
        const size_t sp = headers.find(' ');
        if (sp == std::string::npos) { err = "malformed HTTP status line"; break; }
        resp.status = std::atoi(headers.c_str() + sp + 1);

        std::string lower = toLower(headers);
        if (lower.find("transfer-encoding: chunked") != std::string::npos) {
            if (!decodeChunked(payload, resp.body, err)) break;
        } else {
            resp.body = payload;
        }
        ok = true;
    } while (false);

    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    if (ctx) SSL_CTX_free(ctx);
    closeSocket(fd);
    return ok;
}

class I2PControl {
public:
    I2PControl(Url url, std::string password) : url_(std::move(url)), password_(std::move(password)) {}

    // 2 = network/TLS failure, 3 = RPC/authentication/protocol failure.
    int lastKind() const { return kind_; }

    bool call(const std::string & method, Json params, Json & result, std::string & err)
    {
        if (!ensureToken(err)) return false;
        params.set("Token", Json::makeString(token_));
        Json reply;
        if (!rpc(method, params, reply, err)) return false;
        const Json *res = reply.find("result");
        if (!res) { err = errorMessage(reply); return false; }
        result = *res;
        return true;
    }

    // Full JSON-RPC reply (for `ctl exec`), not just the result object.
    bool rawCall(const std::string & method, Json params, Json & reply, std::string & err)
    {
        if (!ensureToken(err)) return false;
        params.set("Token", Json::makeString(token_));
        return rpc(method, params, reply, err);
    }

private:
    static std::string errorMessage(const Json & reply)
    {
        const Json *e = reply.find("error");
        if (e && e->isObject()) {
            const Json *m = e->find("message");
            if (m && m->isString()) return m->asString();
        }
        return "I2PControl returned no result";
    }

    bool rpc(const std::string & method, Json params, Json & reply, std::string & err)
    {
        Json req = Json::makeObject();
        req.set("id", Json::makeNumber("1"));
        req.set("method", Json::makeString(method));
        req.set("params", std::move(params));
        req.set("jsonrpc", Json::makeString("2.0"));

        HttpResponse resp;
        if (!httpPost(url_, req.dump(-1), resp, err)) { kind_ = 2; return false; }
        if (resp.status < 200 || resp.status >= 300) {
            kind_ = 3;
            err = "HTTP status " + std::to_string(resp.status);
            return false;
        }
        std::string parseErr;
        if (!Json::parse(resp.body, reply, parseErr)) {
            kind_ = 3;
            err = "invalid JSON reply: " + parseErr;
            return false;
        }
        return true;
    }

    bool ensureToken(std::string & err)
    {
        if (!token_.empty()) return true;
        Json params = Json::makeObject();
        params.set("API", Json::makeNumber("1"));
        params.set("Password", Json::makeString(password_));
        Json reply;
        if (!rpc("Authenticate", std::move(params), reply, err)) return false;
        const Json *res = reply.find("result");
        if (!res) { err = errorMessage(reply); return false; }
        const Json *tok = res->find("Token");
        if (!tok || !tok->isString()) { err = "authenticate reply has no Token"; return false; }
        token_ = tok->asString();
        return true;
    }

    Url url_;
    std::string password_;
    std::string token_;
    int kind_ = 3;
};

// Python's round(x, 2) then str(float): 1.0 -> "1.0", 1.25 -> "1.25".
std::string formatSize(double v)
{
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.2f", v);
    std::string s(buf);
    while (s.size() > 3 && s.back() == '0') s.pop_back();
    if (!s.empty() && s.back() == '.') s.push_back('0');
    return s;
}

std::string humanizeSize(long long bytes)
{
    static const char *suffixes[] = {"B", "KB", "MB", "GB", "TB"};
    double size = (double)bytes;
    int idx = 0;
    bool divided = false;
    while (size > 1024.0 && idx < 4) {
        size /= 1024.0;
        ++idx;
        divided = true;
    }
    if (!divided) return std::to_string(bytes) + suffixes[0];
    return formatSize(size) + suffixes[idx];
}

std::string humanizeTime(long long milliseconds)
{
    const bool negative = milliseconds < 0;
    unsigned long long ms = negative ? (unsigned long long)(-milliseconds) : (unsigned long long)milliseconds;
    const unsigned long long totalSeconds = ms / 1000;
    const unsigned long long micros = (ms % 1000) * 1000;
    const unsigned long long days = totalSeconds / 86400;
    const unsigned long long hours = (totalSeconds % 86400) / 3600;
    const unsigned long long minutes = (totalSeconds % 3600) / 60;
    const unsigned long long seconds = totalSeconds % 60;

    char buf[96];
    std::string out;
    if (days > 0) {
        std::snprintf(buf, sizeof(buf), "%llu day%s, ", days, days == 1 ? "" : "s");
        out += buf;
    }
    std::snprintf(buf, sizeof(buf), "%llu:%02llu:%02llu", hours, minutes, seconds);
    out += buf;
    if (micros != 0) {
        std::snprintf(buf, sizeof(buf), ".%06llu", micros);
        out += buf;
    }
    if (negative) out = "-" + out;
    return out;
}

const char *kStatus[] = {
    "OK",
    "TESTING",
    "FIREWALLED",
    "HIDDEN",
    "WARN_FIREWALLED_AND_FAST",
    "WARN_FIREWALLED_AND_FLOODFILL",
    "WARN_FIREWALLED_WITH_INBOUND_TCP",
    "WARN_FIREWALLED_WITH_UDP_DISABLED",
    "ERROR_I2CP",
    "ERROR_CLOCK_SKEW",
    "ERROR_PRIVATE_TCP_ADDRESS",
    "ERROR_SYMMETRIC_NAT",
    "ERROR_UDP_PORT_IN_USE",
    "ERROR_NO_ACTIVE_PEERS_CHECK_CONNECTION_AND_FIREWALL",
    "ERROR_UDP_DISABLED_AND_TCP_UNSET",
};

Json routerInfoParams()
{
    static const char *keys[] = {
        "i2p.router.uptime",
        "i2p.router.net.status",
        "i2p.router.netdb.knownpeers",
        "i2p.router.netdb.activepeers",
        "i2p.router.net.bw.inbound.1s",
        "i2p.router.net.bw.outbound.1s",
        "i2p.router.net.tunnels.participating",
        "i2p.router.net.tunnels.successrate",
        "i2p.router.net.total.received.bytes",
        "i2p.router.net.total.sent.bytes",
    };
    Json params = Json::makeObject();
    for (const char *k : keys) params.set(k, Json::makeString(""));
    return params;
}

Json clientServicesParams()
{
    static const char *keys[] = {"I2PTunnel", "SOCKS", "HTTPProxy", "SAM", "BOB", "I2CP"};
    Json params = Json::makeObject();
    for (const char *k : keys) params.set(k, Json::makeString(""));
    return params;
}

std::string strField(const Json & obj, const char *key)
{
    const Json *v = obj.find(key);
    if (!v) return "";
    if (v->isString()) return v->asString();
    if (v->isNumber()) return v->rawNumber();
    return "";
}

long long numField(const Json & obj, const char *key, long long fallback = 0)
{
    const Json *v = obj.find(key);
    return v ? v->asInt(fallback) : fallback;
}

void printInfo(const Json & ri, const Json *csi)
{
    std::printf("\n### Router info\n");
    std::printf("Uptime: %s\n", humanizeTime(numField(ri, "i2p.router.uptime")).c_str());
    const long long status = numField(ri, "i2p.router.net.status", -1);
    const size_t statusCount = sizeof(kStatus) / sizeof(kStatus[0]);
    if (status >= 0 && (size_t)status < statusCount)
        std::printf("Status: %s\n", kStatus[status]);
    else
        std::printf("Status: UNKNOWN (%lld)\n", status);

    if (ri.find("i2p.router.net.tunnels.successrate"))
        std::printf("Tunnel creation success rate: %lld%%\n", numField(ri, "i2p.router.net.tunnels.successrate"));

    if (ri.find("i2p.router.net.total.received.bytes")) {
        std::printf("Received: %s (%s B/s)  /  Sent: %s (%s B/s)\n",
                    humanizeSize(numField(ri, "i2p.router.net.total.received.bytes")).c_str(),
                    humanizeSize(numField(ri, "i2p.router.net.bw.inbound.1s")).c_str(),
                    humanizeSize(numField(ri, "i2p.router.net.total.sent.bytes")).c_str(),
                    humanizeSize(numField(ri, "i2p.router.net.bw.outbound.1s")).c_str());
    } else {
        std::printf("Received: %s B/s  /  Sent: %s B/s\n",
                    humanizeSize(numField(ri, "i2p.router.net.bw.inbound.1s")).c_str(),
                    humanizeSize(numField(ri, "i2p.router.net.bw.outbound.1s")).c_str());
    }
    std::printf("Known routers: %lld  /  Active: %lld\n",
                numField(ri, "i2p.router.netdb.knownpeers"),
                numField(ri, "i2p.router.netdb.activepeers"));

    if (!csi) return;

    std::printf("\n### Interfaces\n");
    for (const char *name : {"HTTPProxy", "SOCKS", "BOB", "SAM", "I2CP"}) {
        const Json *svc = csi->find(name);
        const bool on = svc && strField(*svc, "enabled") == "true";
        std::printf("- %s: %s\n", name, on ? "ON" : "OFF");
    }

    const Json *tunnels = csi->find("I2PTunnel");
    if (!tunnels) return;
    const Json *clients = tunnels->find("client");
    if (clients && clients->isObject() && !clients->members().empty()) {
        std::printf("\n### Client I2P Tunnels\n");
        for (const auto & kv : clients->members())
            std::printf("- %s %s\n", kv.first.c_str(), kv.second.dump(-1).c_str());
    }
    const Json *servers = tunnels->find("server");
    if (servers && servers->isObject() && !servers->members().empty()) {
        std::printf("\n### Server I2P Tunnels\n");
        for (const auto & kv : servers->members()) {
            const std::string addr = strField(kv.second, "address");
            if (kv.second.find("port"))
                std::printf("- %s %s:%lld\n", kv.first.c_str(), addr.c_str(), numField(kv.second, "port"));
            else
                std::printf("- %s %s\n", kv.first.c_str(), addr.c_str());
        }
    }
}

void usage()
{
    std::printf(
        "Usage: i2pbox ctl [--url URL] [--password PASSWORD] <action> [args]\n"
        "\n"
        "Control a running i2pd through its I2PControl JSON-RPC endpoint.\n"
        "Defaults: --url https://127.0.0.1:7650/  --password itoopie\n"
        "Environment: I2PCONTROL_URL, I2PCONTROL_PASSWORD (flags win).\n"
        "  --password -   read the password from the first line of stdin\n"
        "                 (keeps it out of the process list)\n"
        "\n"
        "Actions:\n"
        "  info                          human-readable router status\n"
        "  raw_info [METHOD...]          raw JSON for RouterInfo/ClientServicesInfo\n"
        "  exec METHOD '<json params>'   call any I2PControl method\n"
        "                                -j  print the raw JSON reply\n"
        "\n"
        "Exit codes: 0 ok, 1 usage, 2 network/TLS, 3 RPC or authentication error.\n");
}

std::string envOr(const char *name, const char *fallback)
{
    const char *v = std::getenv(name);
    return (v && *v) ? std::string(v) : std::string(fallback);
}

} // namespace

int tool_ctl(int argc, char *argv[])
{
    std::string urlText = envOr("I2PCONTROL_URL", "https://127.0.0.1:7650/");
    std::string password = envOr("I2PCONTROL_PASSWORD", "itoopie");
    bool passwordFromStdin = false;
    std::vector<std::string> args;

    for (int i = 1; i < argc; ++i) {
        const std::string a(argv[i]);
        if (a == "-h" || a == "--help") { usage(); return 0; }
        if (a == "--url") {
            if (i + 1 >= argc) { std::fprintf(stderr, "ctl: --url needs a value\n"); return 1; }
            urlText = argv[++i];
        } else if (a.rfind("--url=", 0) == 0) {
            urlText = a.substr(6);
        } else if (a == "--password") {
            if (i + 1 >= argc) { std::fprintf(stderr, "ctl: --password needs a value\n"); return 1; }
            password = argv[++i];
            passwordFromStdin = password == "-";
        } else if (a.rfind("--password=", 0) == 0) {
            password = a.substr(11);
            passwordFromStdin = password == "-";
        } else {
            args.push_back(a);
        }
    }
    if (args.empty()) { usage(); return 1; }

    if (passwordFromStdin) {
        std::string line;
        if (!std::getline(std::cin, line)) {
            std::fprintf(stderr, "ctl: --password - but stdin is empty\n");
            return 1;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        password = line;
    }

    Url url;
    std::string err;
    if (!parseUrl(urlText, url, err)) { std::fprintf(stderr, "ctl: %s\n", err.c_str()); return 1; }

    initSockets();
    I2PControl ctl(url, password);

    const std::string action = args[0];
    if (action == "info") {
        if (args.size() > 1) { std::fprintf(stderr, "ctl: info takes no arguments\n"); return 1; }
        Json ri;
        if (!ctl.call("RouterInfo", routerInfoParams(), ri, err)) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return ctl.lastKind();
        }
        Json csi;
        const bool haveCsi = ctl.call("ClientServicesInfo", clientServicesParams(), csi, err);
        printInfo(ri, haveCsi ? &csi : nullptr);
        return 0;
    }

    if (action == "raw_info") {
        Json out = Json::makeObject();
        const std::vector<std::string> supported = {"RouterInfo", "ClientServicesInfo"};
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string &m = args[i];
            bool known = false;
            for (const auto &s : supported) known = known || s == m;
            if (!known) {
                std::fprintf(stderr, "Invalid method %s. Supported methods are RouterInfo, ClientServicesInfo\n", m.c_str());
                return 1;
            }
            Json res;
            if (!ctl.call(m, m == "RouterInfo" ? routerInfoParams() : clientServicesParams(), res, err)) {
                std::fprintf(stderr, "Error: %s\n", err.c_str());
                return ctl.lastKind();
            }
            out.set(m, std::move(res));
        }
        if (args.size() == 1) {
            // Upstream with no method returns an empty object.
            std::printf("{}\n");
            return 0;
        }
        std::printf("%s\n", out.dump(-1).c_str());
        return 0;
    }

    if (action == "exec") {
        bool raw = false;
        std::vector<std::string> pos;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-j" || args[i] == "--json-output") raw = true;
            else pos.push_back(args[i]);
        }
        if (pos.size() != 2) {
            std::fprintf(stderr, "ctl: exec takes METHOD and a JSON object\n");
            return 1;
        }
        Json params;
        std::string parseErr;
        if (!Json::parse(pos[1], params, parseErr) || !params.isObject()) {
            std::fprintf(stderr, "Error: parameters should be a valid JSON object\n");
            return 1;
        }
        Json reply;
        if (!ctl.rawCall(pos[0], std::move(params), reply, err)) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return ctl.lastKind();
        }
        if (raw) {
            const Json *rpcError = reply.find("error");
            if (rpcError && !reply.find("result")) {
                std::fprintf(stderr, "Error: %s\n", reply.find("error")->dump(-1).c_str());
                return 3;
            }
            std::printf("%s\n", reply.dump(-1).c_str());
            return 0;
        }
        const Json *result = reply.find("result");
        if (!result) {
            const Json *rpcError = reply.find("error");
            if (rpcError && rpcError->isObject()) {
                const Json *m = rpcError->find("message");
                std::fprintf(stderr, "Error: %s\n", (m && m->isString()) ? m->asString().c_str() : "RPC error");
            } else {
                std::fprintf(stderr, "Error: I2PControl returned no result\n");
            }
            return 3;
        }
        std::printf("%s\n", result->dump(2).c_str());
        return 0;
    }

    std::fprintf(stderr, "ctl: unknown action '%s'\n", action.c_str());
    usage();
    return 1;
}
