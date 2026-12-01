"""Proxy support: SOCKS5, SOCKS4 and HTTP CONNECT tunnels, plus a rotating pool."""
import asyncio
import base64
import ipaddress
import struct
from urllib.parse import urlsplit, unquote

from . import output


class ProxyError(Exception):
    """The proxy itself failed (unreachable, bad auth, protocol error): the port result is unknown."""


class Proxy:
    def __init__(self, scheme, host, port, user=None, password=None):
        self.scheme, self.host, self.port = scheme, host, port
        self.user, self.password = user, password
        self.failures = 0
        self.dead = False

    def __str__(self):
        return f"{self.scheme}://{self.host}:{self.port}"


#parse "socks5://user:pass@host:port", "http://host:port", "host:port" or "host:port:user:pass" (socks5)
def parse_proxy(text: str) -> Proxy:
    text = text.strip()
    if '://' not in text:
        parts = text.split(':')
        if len(parts) == 4:  # host:port:user:pass
            text = f"socks5://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
        else:
            text = 'socks5://' + text
    u = urlsplit(text)
    scheme = u.scheme.lower()
    if scheme == 'socks5h':
        scheme = 'socks5'
    if scheme == 'https':
        scheme = 'http'
    if scheme not in ('socks5', 'socks4', 'socks4a', 'http'):
        raise ValueError(f"unsupported scheme '{u.scheme}'")
    if not u.hostname or not u.port:
        raise ValueError("missing host or port")
    return Proxy('socks4' if scheme == 'socks4a' else scheme, u.hostname, u.port,
                 unquote(u.username) if u.username else None,
                 unquote(u.password) if u.password else None)


def read_proxy_file(path: str) -> list:
    """Return the non-empty, non-comment lines of a proxy list file (raises OSError)."""
    with open(path, 'r', encoding='utf-8') as f:
        return [l.strip() for l in f if l.strip() and not l.strip().startswith('#')]


def parse_proxies(lines) -> list:
    proxies = []
    for line in lines:
        try:
            proxies.append(parse_proxy(line))
        except ValueError as e:
            output.warn(f"Ignored proxy '{line}': {e}")
    return proxies


class ProxyPool:
    MAX_FAILURES = 15  # consecutive failures before a proxy is dropped

    def __init__(self, proxies):
        self.proxies = proxies
        self._i = 0

    def __len__(self):
        return len(self.proxies)

    def alive_count(self):
        return sum(not p.dead for p in self.proxies)

    def next(self) -> Proxy:
        n = len(self.proxies)
        for _ in range(n):
            p = self.proxies[self._i % n]
            self._i += 1
            if not p.dead:
                return p
        raise ProxyError("all proxies are dead")

    def report(self, proxy: Proxy, ok: bool):
        if ok:
            proxy.failures = 0
        else:
            proxy.failures += 1
            # never drop the last one: the user would rather see errors than nothing
            if proxy.failures >= self.MAX_FAILURES and self.alive_count() > 1:
                proxy.dead = True
                output.warn(f"Proxy {proxy} dropped (too many failures)")


async def check_proxies(proxies, timeout: float) -> list:
    """Keep only the proxies that accept a TCP connection."""
    async def check(p):
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(p.host, p.port), timeout)
            w.close()
            return p
        except (OSError, asyncio.TimeoutError):
            output.warn(f"Proxy {p} unreachable")
            return None
    return [p for p in await asyncio.gather(*(check(p) for p in proxies)) if p]


# ------------------------------------------------------------- tunneling

def _target_bytes(ip: str):
    try:
        return ipaddress.IPv4Address(ip).packed
    except ValueError:
        return None


async def _read(reader, n):
    try:
        return await reader.readexactly(n)
    except (asyncio.IncompleteReadError, OSError) as e:
        raise ProxyError(f"connection closed by proxy: {e}")


#open a tunnel to ip:port through the proxy.
#returns (reader, writer) if the port is open, None if closed, raises ProxyError if the proxy failed
async def proxy_connect(proxy: Proxy, ip: str, port: int, timeout: float):
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(proxy.host, proxy.port), timeout)
    except (OSError, asyncio.TimeoutError) as e:
        raise ProxyError(f"cannot reach proxy: {e!r}")
    try:
        # a timeout here means the proxy is still waiting for the target: filtered port
        ok = await asyncio.wait_for(_handshake(proxy, reader, writer, ip, port), timeout)
    except asyncio.TimeoutError:
        writer.close()
        return None
    except BaseException:
        writer.close()
        raise
    if not ok:
        writer.close()
        return None
    return reader, writer


async def _handshake(proxy, reader, writer, ip, port) -> bool:
    if proxy.scheme == 'socks5':
        return await _socks5(proxy, reader, writer, ip, port)
    if proxy.scheme == 'socks4':
        return await _socks4(proxy, reader, writer, ip, port)
    return await _http_connect(proxy, reader, writer, ip, port)


async def _socks5(proxy, reader, writer, ip, port) -> bool:
    auth = proxy.user is not None
    writer.write(b'\x05\x02\x00\x02' if auth else b'\x05\x01\x00')
    await writer.drain()
    ver, method = await _read(reader, 2)
    if ver != 5:
        raise ProxyError("not a SOCKS5 proxy")
    if method == 2:
        u = (proxy.user or '').encode()
        pw = (proxy.password or '').encode()
        writer.write(b'\x01' + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
        await writer.drain()
        _, st = await _read(reader, 2)
        if st != 0:
            raise ProxyError("SOCKS5 authentication failed")
    elif method != 0:
        raise ProxyError("SOCKS5 auth method refused")
    packed = _target_bytes(ip)
    if packed:
        addr = b'\x01' + packed
    else:
        h = ip.encode()
        addr = b'\x03' + bytes([len(h)]) + h
    writer.write(b'\x05\x01\x00' + addr + struct.pack('>H', port))
    await writer.drain()
    ver, rep, _, atyp = await _read(reader, 4)
    if rep != 0:
        # 3 network / 4 host unreachable / 5 refused / 6 TTL expired => port not open
        if rep in (3, 4, 5, 6):
            return False
        raise ProxyError(f"SOCKS5 error code {rep}")
    if atyp == 1:
        await _read(reader, 6)
    elif atyp == 3:
        (ln,) = await _read(reader, 1)
        await _read(reader, ln + 2)
    elif atyp == 4:
        await _read(reader, 18)
    return True


async def _socks4(proxy, reader, writer, ip, port) -> bool:
    user = (proxy.user or '').encode()
    packed = _target_bytes(ip)
    if packed:
        writer.write(b'\x04\x01' + struct.pack('>H', port) + packed + user + b'\x00')
    else:  # socks4a
        writer.write(b'\x04\x01' + struct.pack('>H', port) + b'\x00\x00\x00\x01' + user + b'\x00' + ip.encode() + b'\x00')
    await writer.drain()
    resp = await _read(reader, 8)
    if resp[0] != 0:
        raise ProxyError("not a SOCKS4 proxy")
    return resp[1] == 0x5A


async def _http_connect(proxy, reader, writer, ip, port) -> bool:
    req = f"CONNECT {ip}:{port} HTTP/1.1\r\nHost: {ip}:{port}\r\n"
    if proxy.user is not None:
        cred = base64.b64encode(f"{proxy.user}:{proxy.password or ''}".encode()).decode()
        req += f"Proxy-Authorization: Basic {cred}\r\n"
    writer.write((req + "\r\n").encode())
    await writer.drain()
    try:
        head = await reader.readuntil(b'\r\n\r\n')
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError) as e:
        raise ProxyError(f"bad HTTP proxy response: {e}")
    try:
        code = int(head.split(b' ', 2)[1])
    except (IndexError, ValueError):
        raise ProxyError("bad HTTP proxy response")
    if code == 200:
        return True
    if code == 407:
        raise ProxyError("HTTP proxy authentication failed")
    if code in (502, 503, 504):  # proxy could not reach the target
        return False
    raise ProxyError(f"HTTP proxy returned {code}")


#check a port through the pool, retrying on other proxies when a proxy fails.
#returns True/False (open/closed), the (reader, writer) tunnel if keep_open, or None if unknown
async def proxy_probe(pool: ProxyPool, ip: str, port: int, timeout: float, keep_open=False):
    for _ in range(3):
        try:
            proxy = pool.next()
        except ProxyError:
            break
        try:
            conn = await proxy_connect(proxy, ip, port, timeout)
        except ProxyError:
            pool.report(proxy, False)
            continue
        pool.report(proxy, True)
        if conn is None:
            return False
        if keep_open:
            return conn
        conn[1].close()
        return True
    return None
