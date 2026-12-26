"""Compare Kaze builds with 30 short TCP echoes during one 4 MiB transfer."""

import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while chunk := self.request.recv(32768):
            self.request.sendall(chunk)


def endpoint(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


@contextlib.contextmanager
def process(env, *args):
    with subprocess.Popen(args, env=env) as child:
        try:
            yield
            if child.poll() is not None:
                raise RuntimeError(f"process exited with {child.returncode}")
        finally:
            child.terminate()
            try:
                child.wait(4)
            except subprocess.TimeoutExpired:
                child.kill()


def echo_once(sock, data):
    sock.sendall(data)
    reply = bytearray()
    while len(reply) < len(data):
        chunk = sock.recv(len(data) - len(reply))
        if not chunk:
            raise RuntimeError("early EOF")
        reply.extend(chunk)
    if reply != data:
        raise RuntimeError("echo mismatch")


def measure(binary, target):
    exe = str(Path(binary).resolve())
    addr = endpoint(socket.SOCK_DGRAM)
    local = endpoint(socket.SOCK_STREAM)
    dest = ("127.0.0.1", int(local.split(":")[1]))
    env = {k: v for k, v in os.environ.items() if not k.startswith("KAZE_")}
    env["KAZE_PSK"] = secrets.token_hex(32)
    args = ["--max-mbps", "16"]

    def probe():
        start = time.monotonic()
        with socket.create_connection(dest, 10) as conn:
            echo_once(conn, b"x" * 64)
        return (time.monotonic() - start) * 1000

    def transfer():
        with socket.create_connection(dest, 20) as conn:
            start = time.monotonic()
            echo_once(conn, body)
            return time.monotonic() - start

    body = os.urandom(4 * 1024 * 1024)
    with contextlib.ExitStack() as stack:
        stack.enter_context(process(env, exe, "server", "--bind", addr, "--target", target, *args))
        time.sleep(0.25)
        stack.enter_context(process(env, exe, "client", "--server", addr, "--listen", local,
                                    "--paths", "2", *args))
        for _ in range(100):
            try:
                probe()
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        else:
            raise RuntimeError("client did not become ready")
        with concurrent.futures.ThreadPoolExecutor(32) as pool:
            bulk = pool.submit(transfer)
            time.sleep(0.2)
            jobs = []
            for _ in range(30):
                jobs.append(pool.submit(probe))
                time.sleep(0.05)
            elapsed = bulk.result()
            samples = sorted(job.result() for job in jobs)
        print(json.dumps(dict(binary=binary, samples=len(samples), bulk_s=round(elapsed, 3),
                              p50_ms=round(samples[15], 2), p95_ms=round(samples[28], 2),
                              max_ms=round(samples[-1], 2))), flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: python scripts/mixed_load.py KAZE_BINARY [OTHER_BINARY ...]")
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as service:
        threading.Thread(target=service.serve_forever, daemon=True).start()
        for binary in sys.argv[1:]:
            measure(binary, f"127.0.0.1:{service.server_address[1]}")
