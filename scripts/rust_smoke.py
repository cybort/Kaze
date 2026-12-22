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


def bench(mode="udp", profile=None):
    addr = endpoint()
    srv = [exe, "server", "--bind", addr]
    cli = [exe, "client", "--server", addr, "--bench", "--seconds", "2", "--mbps", "3"]
    transport = "tls" if mode == "tls-range" else mode
    if transport in ("tls", "quic"):
        srv += ["--transport", transport, "--cert", sys.argv[2], "--key", sys.argv[3]]
        cli += ["--transport", transport, "--ca", sys.argv[4], "--server-name", "localhost"]
        if profile:
            cli += ["--profile", profile]
    with contextlib.ExitStack() as stack:
        if mode in ("range", "tls-range"):
            port=int(addr.split(":")[1])
            assert port < 65535
            srv[3]=f"127.0.0.1:{port}-{port+1}"
            cli[3]=f"127.0.0.1:{port-1}-{port+1}"
        if mode in ("middle", "middle-range"):
            front=endpoint()
            env = os.environ.copy()
            del env["KAZE_PSK"]
            if mode == "middle-range":
                port=int(front.split(":")[1])
                assert port < 65535
                front=f"127.0.0.1:{port}-{port+1}"
                up=int(addr.split(":")[1])
                addr=f"127.0.0.1:{up}-{up+1}"
                srv[3]=addr
            stack.enter_context(process([exe, "middle", "--bind", front, "--upstream", addr,
                                         "--from", "127.0.0.1"], env=env))
            cli[3]=front.split("-")[0] if mode=="middle-range" else front
        stack.enter_context(process(srv))
        time.sleep(0.5)
        out = subprocess.run(cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        print(out.stderr.decode(), file=sys.stderr)
        out.check_returncode()
        if mode == "tls":
            assert b"X25519MLKEM768" in out.stderr
            if profile:
                assert f"profile={profile.lower()}".encode() in out.stderr
        result = json.loads(out.stdout)
        if mode == "quic":
            assert result["carrier"] == "quic"
        print(result, flush=True)
        assert result["received"] > 0 and result["loss_pct"] < 5


def fallback_probe():
    import ssl
    site = endpoint()
    import subprocess as sp
    site_proc = sp.Popen([
        "openssl", "s_server", "-quiet", "-accept", site.split(":")[1],
        "-cert", sys.argv[2], "-key", sys.argv[3], "-www"
    ])
    try:
        time.sleep(0.3)
        addr = endpoint()
        srv = [exe, "server", "--bind", addr, "--transport", "tls", "--cert", sys.argv[2],
               "--key", sys.argv[3], "--fallback", site, "--target", "127.0.0.1:9"]
        with process(srv):
            time.sleep(0.4)
            raw = socket.create_connection(("127.0.0.1", int(addr.split(":")[1])), 5)
            ctx = ssl._create_unverified_context()
            tls = ctx.wrap_socket(raw, server_hostname="localhost")
            tls.sendall(b"GET / HTTP/1.0\r\n\r\n")
            data = tls.recv(200)
            assert b"HTTP" in data or b"s_server" in data or len(data) > 0, data
            print("fallback OK", flush=True)
    finally:
        site_proc.terminate()
        site_proc.wait(3)


def faketcp_smoke():
    os.environ["KAZE_FAKETCP_USERSPACE"] = "1"
    addr = endpoint()
    srv = [exe, "server", "--bind", addr, "--transport", "faketcp"]
    cli = [exe, "client", "--server", addr, "--transport", "faketcp", "--bench", "--seconds", "2", "--mbps", "3"]
    with process(srv):
        time.sleep(0.6)
        out = subprocess.run(cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        print(out.stderr.decode(), file=sys.stderr)
        out.check_returncode()
        result = json.loads(out.stdout)
        print(result, flush=True)
        assert result["received"] > 0
    os.environ.pop("KAZE_FAKETCP_USERSPACE", None)



def text_obfs_smoke():
    # 1) Bench echo over --obfs text (reusing KAZE_PSK)
    addr = endpoint()
    srv = [exe, "server", "--bind", addr, "--obfs", "text"]
    cli = [exe, "client", "--server", addr, "--obfs", "text", "--paths", "1",
           "--bench", "--seconds", "2", "--mbps", "0.15", "--size", "400"]
    with process(srv):
        time.sleep(0.5)
        out = subprocess.run(cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        print(out.stderr.decode(), file=sys.stderr)
        out.check_returncode()
        assert b"lexis bb-k-v4s" in out.stderr
        result = json.loads(out.stdout)
        print("text bench:", result, flush=True)
        assert result["received"] > 0 and result["loss_pct"] < 5

    # 2) TCP relay over --obfs text
    addr2, local = endpoint(), endpoint()
    target = "127.0.0.1:" + str(port)
    srv2 = [exe, "server", "--bind", addr2, "--obfs", "text", "--target", target]
    cli2 = [exe, "client", "--server", addr2, "--obfs", "text", "--paths", "1", "--listen", local]
    with process(srv2):
        time.sleep(0.5)
        with process(cli2), connect(local) as s:
            payload = os.urandom(64 * 1024)
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)
            assert exact(s, len(payload)) == payload
            assert not s.recv(1)
    print("text relay OK", flush=True)

    # 3) Bench echo over --obfs random (via KAZE_OBFS env, reusing KAZE_PSK)
    addr3 = endpoint()
    env_rand = dict(os.environ, KAZE_OBFS="RAND")
    srv3 = [exe, "server", "--bind", addr3]
    cli3 = [exe, "client", "--server", addr3, "--paths", "1",
            "--bench", "--seconds", "2", "--mbps", "0.5", "--size", "800"]
    with process(srv3, env=env_rand):
        time.sleep(0.5)
        out = subprocess.run(cli3, env=env_rand, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        print(out.stderr.decode(), file=sys.stderr)
        out.check_returncode()
        assert b"random obfuscation enabled" in out.stderr
        result = json.loads(out.stdout)
        print("random bench:", result, flush=True)
        assert result["received"] > 0 and result["loss_pct"] < 5

    # 4) TCP relay over --obfs random (multiple paths)
    addr4, local4 = endpoint(), endpoint()
    srv4 = [exe, "server", "--bind", addr4, "--obfs", "random", "--target", target]
    cli4 = [exe, "client", "--server", addr4, "--obfs", "Random", "--paths", "2", "--listen", local4]
    with process(srv4):
        time.sleep(0.5)
        with process(cli4), connect(local4) as s:
            payload = os.urandom(256 * 1024)
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)
            assert exact(s, len(payload)) == payload
            assert not s.recv(1)
    print("random relay OK", flush=True)

    # 5) --obfs random with a non-UDP transport must fail fast
    bad = subprocess.run(
        [exe, "client", "--server", "127.0.0.1:9", "--transport", "tls", "--obfs", "random"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
    )
    assert bad.returncode != 0 and b"--obfs random currently requires --transport udp" in bad.stderr, bad.stderr

    # 6) Unknown --obfs value must fail fast
    bad = subprocess.run(
        [exe, "client", "--server", "127.0.0.1:9", "--obfs", "unknown-obfs"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
    )
    assert bad.returncode != 0 and b"unknown --obfs mode" in bad.stderr, bad.stderr

def socks_auth_smoke():
    addr, local = endpoint(), endpoint()
    srv = [exe, "server", "--bind", addr, "--allow-dial"]
    cli = [
        exe, "client", "--server", addr, "--paths", "1",
        "--socks5", local, "--socks5-user", "alice", "--socks5-pass", "s3cr3t",
    ]
    with process(srv):
        time.sleep(0.5)
        with process(cli):
            with connect(local) as s:
                s.sendall(bytes.fromhex("050100"))
                assert exact(s, 2) == bytes.fromhex("05ff")
            with connect(local) as s:
                s.sendall(bytes.fromhex("050102"))
                assert exact(s, 2) == bytes.fromhex("0502")
                s.sendall(b"\x01\x05alice\x05wrong")
                assert exact(s, 2) == bytes.fromhex("0101")
            with connect(local) as s:
                s.sendall(bytes.fromhex("05020002"))
                assert exact(s, 2) == bytes.fromhex("0502")
                s.sendall(b"\x01\x05alice\x06s3cr3t")
                assert exact(s, 2) == bytes.fromhex("0100")
                s.sendall(bytes.fromhex("050100017f000001") + port.to_bytes(2, "big"))
                reply = exact(s, 10)
                assert reply[1] == 0, reply
                payload = os.urandom(64 * 1024)
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)
                assert exact(s, len(payload)) == payload
                assert not s.recv(1)
    print("socks5 auth OK", flush=True)


def no_stream_smoke():
    bad = subprocess.run(
        [exe, "client", "--server", "127.0.0.1:9", "--no-stream", "--listen", "127.0.0.1:0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
    )
    assert bad.returncode != 0 and b"--stream" in bad.stderr, bad.stderr
    addr, local = endpoint(), endpoint()
    srv = [exe, "server", "--bind", addr, "--allow-dial", "--no-stream"]
    cli = [exe, "client", "--server", addr, "--paths", "1", "--socks5", local]
    with process(srv):
        time.sleep(0.5)
        with process(cli), connect(local) as s:
            s.sendall(bytes.fromhex("050100"))
            assert exact(s, 2) == bytes.fromhex("0500")
            s.sendall(bytes.fromhex("050100017f000001") + port.to_bytes(2, "big"))
            reply = exact(s, 10)
            assert reply[1] == 2, reply
    print("no-stream OK", flush=True)


with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Mirror) as service:
    port = service.server_address[1]
    threading.Thread(target=service.serve_forever, daemon=True).start()
    relay(True, True)
    relay(True, True, True, True)
    relay(True, True, True)
    socks_auth_smoke()
    no_stream_smoke()
    relay(False, True)
    relay(True, False)
    bench()
    bench("range")
    bench("middle")
    bench("middle-range")
    text_obfs_smoke()
    if len(sys.argv) == 5:
        bench("tls")
        bench("tls", "firefox")
        bench("tls", "Safari")
        bench("quic")
        bench("quic", "firefox")
        bench("quic", "safari")
        bench("tls-range")
        bad = subprocess.run(
            [exe, "client", "--server", "127.0.0.1:9", "--transport", "tls", "--ca", sys.argv[4], "--profile", "unknown-browser"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
        )
        assert bad.returncode != 0 and b"unknown handshake profile" in bad.stderr, bad.stderr
        fallback_probe()
        faketcp_smoke()
