"""Single-peer asyncio endpoint. Each locally accepted connection gets a stream."""

import argparse
import asyncio
import importlib
import json
import math
import os
import socket
import ssl
import struct
import sys
import time

from . import KazeConfig, KazeSession
from .carriers import FakeTcpCarrier, TcpTlsCarrier, UdpCarrier
from .control import PathMemoryStore
from .metrics import http

clock = time.monotonic


def address(value):
    host, port = value.rsplit(":", 1)
    return host, int(port)


async def bridge(s, sid, reader, writer, client):
    async def send(payload):
        frame = struct.pack("!H", len(payload)) + payload
        while not s.send_stream(sid, frame, clock()):
            if s.timed_out or s.streams[sid].failed:
                raise ConnectionError("stream failed")
            await asyncio.sleep(0.002)

    async def upload():
        if client:
            await send(b"OPEN")
        while data := await reader.read(8192):
            await send(data)
        await send(b"")

    async def download():
        buf = s.delivered_stream_data.setdefault(sid, bytearray())
        while True:
            if s.timed_out or (sid in s.streams and s.streams[sid].failed):
                raise ConnectionError("stream failed")
            if len(buf) < 2 or len(buf) < 2 + int.from_bytes(buf[:2], "big"):
                await asyncio.sleep(0.002)
                continue
            n = int.from_bytes(buf[:2], "big")
            data = bytes(buf[2 : 2 + n])
            del buf[: 2 + n]
            if not n:
                writer.write_eof()
                return
            writer.write(data)
            await writer.drain()

    try:
        async with asyncio.TaskGroup() as group:
            group.create_task(upload())
            group.create_task(download())
    finally:
        writer.close()


async def bench(s, args):
    lat = []
    start = clock()
    sent = 0
    due = start
    end = start + args.seconds
    while (now := clock()) < end + args.settle:
        for _ in range(32):
            if now >= end or due > now:
                break
            pkt = struct.pack("!Id", sent, now) + bytes(args.size - 12)
            paths = [p.path_id for p in s.path_mgr.paths.values() if p.active]
            if not s.send_datagram(pkt, now, paths[sent % len(paths)]):
                break
            sent += 1
            due += 8 * args.size / (args.mbps * 1e6)
        while s.delivered_datagrams:
            _, ts = struct.unpack("!Id", s.delivered_datagrams.popleft()[:12])
            lat.append((clock() - ts) * 1000)
        await asyncio.sleep(0.001)
    lat.sort()
    if not lat:
        raise RuntimeError("no echo received")
    print(
        json.dumps(
            dict(
                transport=args.transport,
                seconds=args.seconds,
                sent=sent,
                echoes=len(lat),
                delivery=len(lat) / sent,
                goodput_mbps=len(lat) * args.size * 8 / args.seconds / 1e6,
                p99_ms=lat[math.ceil(0.99 * len(lat)) - 1],
                wire_amplification=s.metrics.wire_amplification_ratio,
                paths=s.metrics.snapshot()["paths"],
                tier=s.fec_ctrl.tier_idx,
            )
        ),
        flush=True,
    )


async def run(args):
    client = args.role == "client"
    cfg = KazeConfig(bytes.fromhex(os.environ["KAZE_PSK"]))
    cfg.carrier.allow_faketcp = bool(args.faketcp_backend)
    cfg.fec.initial_tier = args.tier
    store = PathMemoryStore(cfg.resume.memory_ttl_s, args.memory)
    s = KazeSession(client, cfg, memory_store=store)
    host, port = args.endpoint
    host = socket.gethostbyname(host)
    loop = asyncio.get_running_loop()
    servers = []
    tasks = set()
    errors = []
    disconnected = asyncio.Event()

    def launch(coro):
        task = asyncio.create_task(coro)
        tasks.add(task)

        def done(t):
            tasks.discard(t)
            if not t.cancelled() and t.exception():
                errors.append(t.exception())

        task.add_done_callback(done)

    async def udp(c):
        while True:
            raw, addr = await loop.sock_recvfrom(c.sock, 65535)
            if client and addr != c.remote_addr:
                continue
            old = c.remote_addr
            if not client:
                if old[1] and old != addr:
                    continue
                c.remote_addr = addr
            if not s.on_packet(raw, c.path_id, clock()):
                c.remote_addr = old
            await asyncio.sleep(0)

    async def receive(c):
        while True:
            while args.bench and not client and len(s.delivered_datagrams) > 1024:
                await asyncio.sleep(0.002)
            try:
                raw = await c.receive()
            except (asyncio.IncompleteReadError, ConnectionError) as exc:
                path = s.path_mgr.paths[c.path_id]
                if path.active:
                    if (
                        isinstance(exc, asyncio.IncompleteReadError)
                        and not exc.partial
                        and c.carrier_type == "tcp_tls"
                    ):
                        disconnected.set()
                        return
                    raise
                s.detach_standby(c.path_id)
                return
            s.on_packet(raw, c.path_id, clock())

    if args.transport != "tls":
        for i in range(args.paths):
            c = UdpCarrier(
                f"udp{i}",
                (host, port + i) if client else ("127.0.0.1", 0),
                ("0.0.0.0", 0) if client else (host, port + i),
            )
            s.attach_carrier(c)
            launch(udp(c))
    if args.faketcp_backend:
        backend = importlib.import_module(args.faketcp_backend).open_backend(
            client, host, port
        )
        c = FakeTcpCarrier("fake", backend.send, backend.receive, backend.close)
        s.attach_carrier(c)
        launch(receive(c))
    if args.transport in ("tls", "auto"):

        def attach(reader, writer):
            if "tls" in s.carriers:
                writer.close()
                return
            c = TcpTlsCarrier(reader, writer)
            s.attach_carrier(c)
            launch(receive(c))

        if client:
            ctx = ssl.create_default_context(cafile=args.ca)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            attach(
                *await asyncio.open_connection(
                    host,
                    port,
                    ssl=ctx,
                    server_hostname=args.server_name or args.endpoint[0],
                )
            )
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(args.cert, args.key)
            servers.append(await asyncio.start_server(attach, host, port, ssl=ctx))
    if args.metrics:
        servers.append(
            await asyncio.start_server(
                lambda r, w: http(s, r, w), "127.0.0.1", args.metrics
            )
        )
    endpoint = f"{host}:{port}"

    def fingerprint():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((host, port))
            return store.compute_fingerprint("", probe.getsockname()[0], "")

    if client:
        fp = fingerprint()
        if args.memory:
            s.apply_careful_resume(endpoint, fp, time.time())
    print("listening" if not client else "connecting", file=sys.stderr, flush=True)
    start = clock()
    retry = 0
    while not s.handshake_complete:
        if disconnected.is_set():
            raise ConnectionError("connection closed during handshake")
        if errors:
            raise errors.pop()
        now = clock()
        if client and now - start > 15:
            raise TimeoutError("Kaze handshake")
        if client and now >= retry:
            pid = s.path_mgr.best_path().path_id
            if now - start >= 3 and not s.response:
                paths = list(s.carriers)
                pid = paths[int((now - start) // 3) % len(paths)]
            s.send_hello(pid, now)
            retry = now + 0.4
        await asyncio.sleep(0.002)
    if client:
        from .wire import MsgType

        for path in s.path_mgr.paths.values():
            if path.active:
                s._send_encrypted(
                    MsgType.KEEPALIVE, b"", path.path_id, clock(), "keepalive"
                )
    print("connected", file=sys.stderr, flush=True)
    opened = set()

    async def connect(sid):
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(*args.target), 10)
        except OSError:
            while not s.send_stream(sid, bytes(2), clock()):
                await asyncio.sleep(0.005)
            return
        await bridge(s, sid, r, w, False)

    def accept(r, w):
        sid = len(opened) + 1
        if sid > 1024:
            w.close()
            return
        opened.add(sid)
        launch(bridge(s, sid, r, w, True))

    benchmark = None
    if client:
        if args.bench:
            benchmark = asyncio.create_task(bench(s, args))
        else:
            servers.append(await asyncio.start_server(accept, *args.listen))
    fast = slow = score = clock()
    try:
        while True:
            if disconnected.is_set():
                if benchmark:
                    raise ConnectionError("peer closed before benchmark completed")
                return
            if errors:
                raise errors.pop()
            if benchmark and benchmark.done():
                return benchmark.result()
            now = clock()
            s.tick_ms(now)
            if s.timed_out:
                raise TimeoutError("peer timeout")
            if now >= fast:
                s.tick_sec(now)
                fast = now + 1
                if client and (new := fingerprint()) != fp:
                    fp = new
                    s.network_changed()
                if client and args.memory and s.resume_ctrl.rate_cap_bps is None:
                    s.save_path_memory(endpoint, fp, time.time())
            if now >= slow:
                s.tick_10sec(now, now - s.last_rx > cfg.keepalive_s * 2)
                slow = now + min(1, cfg.carrier.eval_interval_s)
            if args.score and now >= score:
                print(json.dumps(s.metrics.snapshot()), file=sys.stderr, flush=True)
                score = now + args.score
            if not client:
                if args.bench:
                    while s.delivered_datagrams:
                        if not s.send_datagram(s.delivered_datagrams[0], now):
                            break
                        s.delivered_datagrams.popleft()
                else:
                    for sid, buf in list(s.delivered_stream_data.items()):
                        if sid not in opened and buf.startswith(b"\x00\x04OPEN"):
                            del buf[:6]
                            opened.add(sid)
                            launch(connect(sid))
            await asyncio.sleep(0.001)
    finally:
        for task in tasks:
            task.cancel()
        for server in servers:
            server.close()
        for carrier in s.carriers.values():
            carrier.close()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=("client", "server"))
    p.add_argument("endpoint", type=address)
    p.add_argument("--transport", choices=("udp", "tls", "auto"), default="udp")
    p.add_argument("--paths", type=int, choices=range(1, 17), default=1)
    p.add_argument("--tier", type=int, choices=range(5), default=0)
    p.add_argument("--listen", type=address, default="127.0.0.1:1080")
    p.add_argument("--target", type=address)
    for arg in ("cert", "key", "ca", "server-name", "memory", "faketcp-backend"):
        p.add_argument("--" + arg)
    p.add_argument("--bench", action="store_true")
    for name, default in dict(
        metrics=0, score=0, seconds=5, settle=1, size=1000, mbps=12
    ).items():
        p.add_argument("--" + name, type=int, default=default)
    a = p.parse_args()
    if a.role == "server" and not a.bench and not a.target:
        p.error("server requires --target or --bench")
    if a.size < 12 or a.size > 60000 or min(a.mbps, a.seconds) <= 0:
        p.error("invalid benchmark arguments")
    if "KAZE_PSK" not in os.environ:
        p.error("set KAZE_PSK to a shared 32-byte hex secret")
    try:
        asyncio.run(run(a))
    except KeyboardInterrupt:
        pass
