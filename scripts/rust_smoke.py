"""Exercise real processes, both Python/Rust directions and TCP half-close."""

import contextlib
import json
import os
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

exe = str(Path(sys.argv[1]).resolve())
os.environ["KAZE_PSK"] = secrets.token_hex(32)
os.environ.pop("KAZE_BACKEND_PORT", None)
py = [sys.executable, "-m", "kaze"]


class Mirror(socketserver.BaseRequestHandler):
    def handle(self):
        while chunk := self.request.recv(32768):
            self.request.sendall(chunk)


@contextlib.contextmanager
def process(cmd, env=None):
    p = subprocess.Popen(cmd, env=env)
    try:
        yield p
        if p.poll() is not None:
            raise RuntimeError(f"process exited: {cmd}")
    finally:
        p.terminate()
        try:
            p.wait(4)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def endpoint():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return "127.0.0.1:" + str(s.getsockname()[1])


def exact(s, n):
    out = bytearray()
    while len(out) < n:
        data = s.recv(n - len(out))
        if not data:
            raise RuntimeError("premature EOF")
        out.extend(data)
    return out


def connect(addr):
    deadline = time.monotonic() + 16
    while True:
        try:
            return socket.create_connection(("127.0.0.1", int(addr.split(":")[1])), 10)
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)


def relay(server, client, socks=False, deny=False):
    addr, local = endpoint(), endpoint()
    target = "127.0.0.1:" + str(port)
    srv = [exe, "server", "--bind", addr] if server else py + ["server", addr]
    srv += (["--allow-dial"] if not deny else []) if socks else ["--target", target]
    cli = [exe, "client", "--server", addr] if client else py + ["client", addr]
    cli += ["--paths", "1", "--socks5" if socks else "--listen", local]
    with process(srv):
        time.sleep(0.5)
        with process(cli), connect(local) as s:
            if socks:
                s.sendall(bytes.fromhex("050100"))
                assert exact(s, 2) == bytes.fromhex("0500")
                s.sendall(bytes.fromhex("050100017f000001") + port.to_bytes(2, "big"))
                reply = exact(s, 10)
                assert reply[1] == (2 if deny else 0), reply
                if deny:
                    return
            payload = os.urandom(512 * 1024)
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)
            assert exact(s, len(payload)) == payload
            assert not s.recv(1)
    print("relay OK", server, client, socks, flush=True)


def bench(mode="udp"):
    addr = endpoint()
    srv = [exe, "server", "--bind", addr]
    cli = [exe, "client", "--server", addr, "--bench", "--seconds", "2", "--mbps", "3"]
    if mode in ("tls", "quic"):
        srv += ["--transport", mode, "--cert", sys.argv[2], "--key", sys.argv[3]]
        cli += ["--transport", mode, "--ca", sys.argv[4], "--server-name", "localhost"]
    with contextlib.ExitStack() as stack:
        if mode == "range":
            port=int(addr.split(":")[1])
            assert port < 65535
            srv[3]=f"127.0.0.1:{port}-{port+1}"
            cli[3]=f"127.0.0.1:{port-1}-{port+1}"
        if mode == "middle":
            front=endpoint()
            env = os.environ.copy()
            del env["KAZE_PSK"]
            stack.enter_context(process([exe, "middle", "--bind", front, "--upstream", addr,
                                         "--from", "127.0.0.1"], env=env))
            cli[3]=front
        stack.enter_context(process(srv))
        time.sleep(0.5)
        out = subprocess.run(cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        print(out.stderr.decode(), file=sys.stderr)
        out.check_returncode()
        if mode == "tls":
            assert b"X25519MLKEM768" in out.stderr
        result = json.loads(out.stdout)
        if mode == "quic":
            assert result["carrier"] == "quic"
        print(result, flush=True)
        assert result["received"] > 0 and result["loss_pct"] < 5


with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Mirror) as service:
    port = service.server_address[1]
    threading.Thread(target=service.serve_forever, daemon=True).start()
    relay(True, True)
    relay(True, True, True, True)
    relay(True, True, True)
    relay(False, True)
    relay(True, False)
    bench()
    bench("range")
    bench("middle")
    if len(sys.argv) == 5:
        bench("tls")
        bench("quic")
