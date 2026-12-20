"""Local datagram API for an independently managed, full-duplex FakeTCP backend."""

import asyncio
import os
import socket


class LocalBackend:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", int(os.environ["KAZE_LOCAL_PORT"])))
        self.sock.connect(("127.0.0.1", int(os.environ["KAZE_BACKEND_PORT"])))
        self.sock.setblocking(False)

    def send(self, packet, now):
        self.sock.send(packet)

    async def receive(self):
        return await asyncio.get_running_loop().sock_recv(self.sock, 65535)

    def close(self):
        self.sock.close()


def open_backend(client, host, port):
    return LocalBackend()
