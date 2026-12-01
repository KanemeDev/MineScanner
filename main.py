import asyncio
import os
import time

from dotenv import load_dotenv

from components import output
from components.cli import parse_args
from components.proxy import ProxyPool, check_proxies, parse_proxies, read_proxy_file
from components.scanner import ScanStats, run_scan
from components.system import raise_fd_limit
from components.targets import count_iprange, expand_iprange, parse_ports


def load_proxy_pool(args):
    """Build the proxy pool from -proxy / -proxies. Returns (pool or None, ok)."""
    lines = list(args.proxy)
    if args.proxy_file:
        try:
            lines += read_proxy_file(args.proxy_file)
        except OSError as e:
            output.error(f"Cannot read proxy file: {e}")
            return None, False
    if not lines:
        return None, True
    proxies = parse_proxies(lines)
    output.info(f"Checking {len(proxies)} proxies...")
    alive = asyncio.run(check_proxies(proxies, args.timeout or 5.0))
    if not alive:
        output.error("No working proxy, aborting.")
        return None, False
    output.info(f"{len(alive)}/{len(proxies)} proxies reachable")
    return ProxyPool(alive), True


def main(argv=None):
    load_dotenv()
    webhook = os.environ.get("WEBHOOK_URL")
    print('It is recommended to run `ulimit -n 50000` on Linux systems to avoid issues.')
    args = parse_args(argv)

    output.banner()
    output.reset_results()

    iprange = args.iprange
    ports = parse_ports(args.port_range)
    if webhook is None and args.webhook:
        print("No webhook URL found in .env file")
        return
    if not iprange:
        print("No IP range provided")
        return

    pool, ok = load_proxy_pool(args)
    if not ok:
        return

    if args.max_workers is not None:
        max_workers = max(1, args.max_workers)
    else:
        max_workers = 2000 if pool is None else min(2000, 100 * len(pool))
    timeout = args.timeout if args.timeout is not None else (1.0 if pool is None else 5.0)
    max_workers = raise_fd_limit(max_workers)

    output.info(f"IP Range: {iprange}")
    output.info(f"Ports: {ports.start}-{ports.stop - 1} | Connections: {max_workers} | Timeout: {timeout}s"
                + (f" | Proxies: {len(pool)}" if pool else "") + "\n")

    t1 = time.time()
    total_probes = count_iprange(iprange) * len(ports)
    progress = output.make_progress(total_probes)
    stats = ScanStats()
    try:
        asyncio.run(run_scan(expand_iprange(iprange), ports, total_probes, max_workers, timeout, progress, stats, pool))
    except KeyboardInterrupt:
        output.warn("Scan interrupted by user")
    finally:
        progress.close()
    duration = output.format_duration(time.time() - t1)

    if args.webhook and not output.send_webhook(webhook, iprange, duration, max_workers):
        output.success("Scan complete. Results saved in result.txt")
        output.warn("No results to send.")
    else:
        output.success("Scan complete. Results saved in result.txt")
    output.stat(f"Total scan time: {duration}")
    output.stat(f"Open ports: {stats.open}")
    output.stat(f"Total servers found: {stats.servers}")
    if pool is not None:
        output.stat(f"Proxies still alive: {pool.alive_count()}/{len(pool)}")
        if stats.unchecked:
            output.warn(f"Ports not checked (proxy errors): {stats.unchecked}")


if __name__ == '__main__':
    main()
