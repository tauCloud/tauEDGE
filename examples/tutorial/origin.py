"""Two loopback origins for the tauEDGE tutorial. Requires only the Python standard library."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
from urllib.parse import urlsplit

HOST = "127.0.0.1"


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if urlsplit(self.path).path not in ("/", "/api/status"):
            self.send_error(404)
            return
        body = (json.dumps({"origin": "demo", "path": self.path}) + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve():
    with ThreadingHTTPServer((HOST, 8080), Origin) as http, socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind((HOST, 51820))
        threading.Thread(target=http.serve_forever, daemon=True).start()
        print("Ready on 127.0.0.1 (HTTP 8080, UDP 51820)", flush=True)
        try:
            while True:
                payload, address = udp.recvfrom(65535)
                udp.sendto(payload, address)
        except KeyboardInterrupt:
            http.shutdown()


def probe():
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect((HOST, 51821))
        client.send(b"hello")
        if client.recv(1024) != b"hello":
            raise SystemExit("UDP response did not match")
        print("UDP 51821 -> 51820 -> hello")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["serve", "probe"])
    args = parser.parse_args()
    if args.action == "serve":
        serve()
    else:
        probe()
