"""Minecraft Server List Ping: direct (mcstatus) or through a proxy tunnel, and result formatting."""
import asyncio
import json
import re
import struct

from mcstatus import JavaServer
from mcstatus.responses import JavaStatusResponse

from .proxy import proxy_probe


def _varint(n: int) -> bytes:
    n &= 0xFFFFFFFF
    out = b''
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


async def _read_varint(reader) -> int:
    n = 0
    for i in range(5):
        (b,) = await reader.readexactly(1)
        n |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            return n
    raise ValueError("varint too long")


def _packet(data: bytes) -> bytes:
    return _varint(len(data)) + data


#Server List Ping over an already open stream (used through proxies)
async def raw_status(reader, writer, ip: str, port: int) -> JavaStatusResponse:
    host = ip.encode()
    handshake = b'\x00' + _varint(47) + _varint(len(host)) + host + struct.pack('>H', port) + _varint(1)
    writer.write(_packet(handshake) + _packet(b'\x00'))
    await writer.drain()
    await _read_varint(reader)          # packet length
    if await _read_varint(reader) != 0:  # packet id
        raise ValueError("unexpected packet")
    size = await _read_varint(reader)
    data = await reader.readexactly(size)
    return JavaStatusResponse.build(json.loads(data.decode('utf-8', 'replace')))


async def fetch_status(ip: str, port: int, pool=None, timeout: float = 5.0):
    """Return the server status, or None if the port is not a Minecraft server."""
    try:
        if pool is None:
            return await asyncio.wait_for(JavaServer(ip, port, timeout=3).async_status(tries=1), 4)
        conn = await proxy_probe(pool, ip, port, timeout, keep_open=True)
        if not conn:
            return None
        reader, writer = conn
        try:
            return await asyncio.wait_for(raw_status(reader, writer, ip, port), 5)
        finally:
            writer.close()
    except Exception:
        return None


def format_status(ip: str, port: int, status) -> str:
    online = getattr(status.players, 'online', 0) if status.players is not None else 0
    maximum = getattr(status.players, 'max', 0) if status.players is not None else 0
    version = getattr(status.version, 'name', 'N/A') if status.version is not None else 'N/A'
    motd_raw = getattr(status, 'description', None) or getattr(status, 'motd', None)
    motd_parse = str(motd_raw) if motd_raw is not None else 'N/A'
    motd = re.sub(r'§.', '', motd_parse).replace('\\n', ' ').strip() if motd_parse else 'N/A'
    clean_motd = motd.replace('\r', ' ').replace('\n', ' ')
    clean_motd = re.sub(r'\s+', ' ', clean_motd).strip()
    return f"{ip}:{port} | Players: {online}/{maximum} | Version: {version} | MOTD: {clean_motd}\n"
