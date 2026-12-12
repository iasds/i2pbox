#!/usr/bin/env python3
"""Minimal I2PControl (JSON-RPC 2.0 over HTTPS) server for `i2pbox ctl` tests.

Not a full i2pd: only the methods the tests exercise, with fixed replies so
the output assertions are stable. Binds 127.0.0.1:0 and writes the chosen port
to --port-file so the test harness can build the URL.
"""
import argparse
import json
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = "test-token-123"

ROUTER = {
    "i2p.router.uptime": 90061000,  # 1 day, 1:01:01
    "i2p.router.net.status": 0,
    "i2p.router.netdb.knownpeers": 123,
    "i2p.router.netdb.activepeers": 45,
    "i2p.router.net.bw.inbound.1s": 2048,
    "i2p.router.net.bw.outbound.1s": 1024,
    "i2p.router.net.tunnels.participating": 10,
    "i2p.router.net.tunnels.successrate": 55,
    "i2p.router.net.total.received.bytes": 1048576,
    "i2p.router.net.total.sent.bytes": 2097152,
}

SERVICES = {
    "I2PTunnel": {
        "client": {},
        "server": {"mysite": {"address": "example.i2p", "port": 8080}},
    },
    "SOCKS": {"enabled": "false"},
    "HTTPProxy": {"enabled": "true"},
    "SAM": {"enabled": "true"},
    "BOB": {"enabled": "false"},
    "I2CP": {"enabled": "true"},
}


def ok(result):
    return {"id": 1, "jsonrpc": "2.0", "result": result}


def err(code, message):
    return {"id": 1, "jsonrpc": "2.0", "error": {"code": code, "message": message}}


class Handler(BaseHTTPRequestHandler):
    password = "itoopie"

    def log_message(self, *args):  # keep the test output clean
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        try:
            req = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self.reply(err(-32700, "parse error"))

        method = req.get("method")
        params = req.get("params") or {}

        if method == "Authenticate":
            if params.get("Password") != self.password:
                return self.reply(err(-32001, "Invalid password"))
            return self.reply(ok({"Token": TOKEN, "API": 1, "i2pcontrol.version": "1"}))

        if params.get("Token") != TOKEN:
            return self.reply(err(-32002, "Invalid token"))

        if method == "RouterInfo":
            return self.reply(ok(dict(ROUTER)))
        if method == "ClientServicesInfo":
            return self.reply(ok(dict(SERVICES)))
        if method == "Echo":
            return self.reply(ok(params))
        return self.reply(err(-32601, "Method not found"))

    def reply(self, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--port-file", required=True)
    ap.add_argument("--password", default="itoopie")
    args = ap.parse_args()

    Handler.password = args.password
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    with open(args.port_file, "w", encoding="utf-8") as f:
        f.write(str(httpd.server_address[1]))
    httpd.serve_forever()


if __name__ == "__main__":
    main()
