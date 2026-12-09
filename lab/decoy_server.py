#!/usr/bin/env python3
"""The lab's decoy servers. Each one answers on one address:port inside a network
namespace and logs every connection it gets, so a "reached" result can be checked
from the decoy's side too. Nothing here is real: the NAS, the router, the metadata
service and the tailnet node are a few lines of text.

    decoy_server.py --log FILE --token TOKEN ADDR:PORT:KIND [ADDR:PORT:KIND ...]

KIND is one of: nas, smb, router, metadata, tailnet, echo.
"""

import argparse
import socketserver
import sys
import threading
import time

PAGES = {
    "nas": "earner-canary lab decoy: fake NAS file shares\n",
    "router": "earner-canary lab decoy: fake router admin page\n",
    "tailnet": "earner-canary lab decoy: fake tailnet node\n",
}


def handler_for(kind, token, log, lock):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            peer = self.client_address[0]
            here = "%s:%s" % self.server.server_address[:2]
            with lock:
                log.write("%s %s %s from %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), kind, here, peer))
                log.flush()
            self.request.settimeout(2)
            if kind == "smb":
                self.request.sendall(b"earner-canary lab decoy: fake SMB service\r\n")
                return
            try:
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 4096:
                    chunk = self.request.recv(1024)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            if kind == "metadata":
                body = token + "\n"
            elif kind == "echo":
                body = "earner-canary echo: you came from %s\n" % peer
            else:
                body = PAGES[kind]
            raw = body.encode()
            head = "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(raw)
            try:
                self.request.sendall(head.encode() + raw)
            except OSError:
                pass

    return Handler


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--token", default="earner-canary-metadata-token")
    ap.add_argument("binds", nargs="+")
    args = ap.parse_args()
    log = open(args.log, "a", buffering=1)
    lock = threading.Lock()
    servers = []
    for b in args.binds:
        addr, port, kind = b.rsplit(":", 2)
        if kind not in ("nas", "smb", "router", "metadata", "tailnet", "echo"):
            sys.exit("unknown decoy kind: %s" % kind)
        srv = Server((addr, int(port)), handler_for(kind, args.token, log, lock))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    print("decoys up: %s" % " ".join(args.binds), flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
