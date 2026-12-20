import asyncio
import os
import socket
import sys
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from kaze import KazeConfig, KazeSession
from kaze.carriers import FakeTcpCarrier, UdpCarrier
from kaze.sidecar import LocalBackend


def ports(n):
    with ExitStack() as stack:
        socks = [stack.enter_context(socket.socket()) for _ in range(n)]
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]


class Runtime(unittest.IsolatedAsyncioTestCase):
    async def test_sidecar_migration(self):
        # Two loopback backends connected directly. Tests the adapter, not a native TCP stack.
        x, y = ports(2)
        peers = []
        for client, local, remote in [(True, x, y), (False, y, x)]:
            cfg = KazeConfig(b"t" * 32)
            cfg.carrier.allow_faketcp = True
            s = KazeSession(client, cfg)
            u = UdpCarrier("udp", ("127.0.0.1", 0), ("127.0.0.1", 0))
            self.addCleanup(u.close)
            s.attach_carrier(u)
            with patch.dict(
                os.environ, KAZE_LOCAL_PORT=str(local), KAZE_BACKEND_PORT=str(remote)
            ):
                backend = LocalBackend()
            f = FakeTcpCarrier("fake", backend.send, backend.receive, backend.close)
            self.addCleanup(f.close)
            s.attach_carrier(f)
            peers.append(s)
        a, b = peers
        for s, peer in [(a, b), (b, a)]:
            s.carriers["udp"].remote_addr = (
                "127.0.0.1",
                peer.carriers["udp"].local_port,
            )

        async def pump(s, pid, now):
            c = s.carriers[pid]
            receive = (
                c.receive()
                if pid == "fake"
                else asyncio.get_running_loop().sock_recv(c.sock, 65535)
            )
            self.assertTrue(s.on_packet(await asyncio.wait_for(receive, 1), pid, now))

        a.send_hello("udp", 0)
        for s in (b, a, b, a):
            await pump(s, "udp", 0.5)
        for pid, t in [("fake", 1), ("udp", 46)]:
            a.tick_10sec(t, True)
            self.assertIsNotNone(a.tick_10sec(t + 13, True))
            for s in (b, a, b, a):
                await pump(s, pid, t + 13.1)
            a.send_stream(1, b"hello", t + 14)
            await pump(b, pid, t + 14.1)
            await pump(a, pid, t + 14.2)
        self.assertEqual(b.delivered_stream_data[1], b"hellohello")

    async def test_tcp_proxy(self):
        target, listen, tunnel, metrics = ports(4)

        async def echo(r, w):
            while data := await r.read(4096):
                w.write(data)
                await w.drain()
            w.close()

        async def start(*args):
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "kaze",
                *args,
                env=dict(os.environ, KAZE_PSK="ab" * 32),
                stderr=asyncio.subprocess.PIPE,
            )

            async def stop():
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()

            self.addAsyncCleanup(stop)
            return proc

        def addr(port):
            return "127.0.0.1:" + str(port)

        async with await asyncio.start_server(echo, "127.0.0.1", target):
            srv = await start("server", addr(tunnel), "--target", addr(target))
            self.assertIn(
                b"listening", await asyncio.wait_for(srv.stderr.readline(), 10)
            )
            cli = await start(
                "client",
                addr(tunnel),
                "--listen",
                addr(listen),
                "--metrics",
                str(metrics),
            )
            for expected in (b"connecting", b"connected"):
                line = await asyncio.wait_for(cli.stderr.readline(), 15)
                self.assertEqual(line.strip(), expected)
            await asyncio.sleep(0.15)
            for _ in range(2):
                r, w = await asyncio.open_connection("127.0.0.1", listen)
                data = os.urandom(131072)
                w.write(data)
                await w.drain()
                self.assertEqual(
                    await asyncio.wait_for(r.readexactly(len(data)), 10), data
                )
                w.close()
                await w.wait_closed()
            for path, needle in [
                ("healthz", b"200 OK"),
                ("metrics", b"kaze_path_srtt_ms"),
            ]:
                r, w = await asyncio.open_connection("127.0.0.1", metrics)
                w.write(f"GET /{path} HTTP/1.0\r\n\r\n".encode())
                self.assertIn(needle, await asyncio.wait_for(r.read(), 2))
                w.close()
                await w.wait_closed()
