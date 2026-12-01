"""Port scanning engine: a fixed pool of asyncio workers sharing one (ip, port) queue."""
import asyncio
import socket
from dataclasses import dataclass

from . import output
from .minecraft import fetch_status, format_status
from .proxy import proxy_probe

STATUS_CONCURRENCY = 100


@dataclass
class ScanStats:
    servers: int = 0
    open: int = 0
    unchecked: int = 0  # ports that could not be checked because the proxies failed


#fast non-blocking TCP connect check
async def probe(loop, ip: str, port: int, timeout: float) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        await asyncio.wait_for(loop.sock_connect(s, (ip, port)), timeout)
        return True
    except (OSError, asyncio.TimeoutError):
        return False
    finally:
        s.close()


async def _query(ip: str, port: int, sem: asyncio.Semaphore, stats: ScanStats, pool, timeout: float):
    async with sem:
        status = await fetch_status(ip, port, pool, timeout)
    if status is None:
        return
    output.report_server(format_status(ip, port, status))
    stats.servers += 1


#scan every (ip, port) pair with a fixed pool of concurrent connections
async def run_scan(ips, ports: range, total: int, max_workers: int, timeout: float, progress, stats: ScanStats, pool=None):
    loop = asyncio.get_running_loop()
    targets = ((ip, port) for ip in ips for port in ports)
    status_sem = asyncio.Semaphore(STATUS_CONCURRENCY)
    status_tasks = set()

    async def worker():
        # The generator is shared: next() runs synchronously, so each pair is handed out once
        for ip, port in targets:
            if pool is None:
                is_open = await probe(loop, ip, port, timeout)
            else:
                is_open = await proxy_probe(pool, ip, port, timeout)
                if is_open is None:
                    stats.unchecked += 1
            if is_open:
                stats.open += 1
                task = asyncio.create_task(_query(ip, port, status_sem, stats, pool, timeout))
                status_tasks.add(task)
                task.add_done_callback(status_tasks.discard)
            progress.update(1)

    await asyncio.gather(*(worker() for _ in range(min(max_workers, total))))
    if status_tasks:
        await asyncio.gather(*status_tasks)
    progress.set_postfix(servers=stats.servers, refresh=True)
