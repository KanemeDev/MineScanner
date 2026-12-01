import requests as r
import socket
import asyncio
from datetime import datetime
import argparse
from mcstatus import JavaServer
from dotenv import load_dotenv
import os
import re
import time
from tqdm import tqdm
from colorama import init as colorama_init, Fore, Style
try:
    import resource
except ImportError:
    resource = None

load_dotenv()
colorama_init(autoreset=True)
parser = argparse.ArgumentParser()
webhook = os.environ.get("WEBHOOK_URL")

#args init
parser.add_argument('-ip', type=str, dest='iprange', required=True, help='IP range to scan (e.g. 192.168.*.*)')
parser.add_argument('-p', type=str, dest='port_range', default='25560-25580', help='Port range for scanning (inclusive, e.g. 1-65535)')
parser.add_argument('-t', type=int, dest='max_workers', default=2000, help='Max simultaneous connections (default: 2000)')
parser.add_argument('-timeout', type=float, dest='timeout', default=1.0, help='TCP connect timeout in seconds (default: 1.0)')
parser.add_argument('-w', type=bool, dest='webhook', default=False, help='Discord webhook result file sender')

print('It is recommended to run `ulimit -n 50000` on Linux systems to avoid issues.')

#initialize and start scanning
def init():
    print(Fore.MAGENTA + "-- MineScanner --" + Style.RESET_ALL + "\n")
    open("result.txt", "w+", encoding='utf-8').close()

    #args parse
    args = parser.parse_args()
    iprange = args.iprange
    ports = parse_ports(args.port_range)
    max_workers = max(1, args.max_workers)
    timeout = args.timeout
    webhook_sender = args.webhook
    if webhook is None and webhook_sender:
        print("No webhook URL found in .env file")
        return

    if not iprange:
        print("No IP range provided")
        return

    # Raise the file descriptor limit (Linux/macOS) so every connection gets a socket
    if resource is not None:
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            wanted = max_workers + 256
            if soft < wanted:
                new_soft = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
                resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
                soft = new_soft
            if soft < wanted:
                max_workers = max(1, soft - 256)
                print(Fore.YELLOW + f"File descriptor limit too low, using {max_workers} connections" + Style.RESET_ALL)
        except Exception:
            pass

    print(Fore.BLUE + f"IP Range: {iprange}" + Style.RESET_ALL)
    print(Fore.BLUE + f"Ports: {ports.start}-{ports.stop - 1} | Connections: {max_workers} | Timeout: {timeout}s" + Style.RESET_ALL + "\n")

    t1 = time.time()
    ip_count = count_iprange(iprange)
    total_probes = ip_count * len(ports)
    progress = tqdm(total=total_probes, desc='Ports', ncols=90, unit='port', unit_scale=True,
                    bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}] • {rate_fmt}', colour='green')
    stats = {'servers': 0, 'open': 0}

    try:
        asyncio.run(run_scan(expand_iprange(iprange), ports, total_probes, max_workers, timeout, progress, stats))
    except KeyboardInterrupt:
        tqdm.write(Fore.YELLOW + "Scan interrupted by user" + Style.RESET_ALL)
    finally:
        progress.close()

    total_servers = stats['servers']
    t2 = time.time()
    total = round(t2 - t1, 2)
    minutes = total // 60
    seconds = total % 60
    total = f"{int(minutes)} minutes {int(seconds)} seconds" if minutes else f"{seconds:.1f} seconds"
    if webhook_sender:
        with open("result.txt", "r", encoding='utf-8') as f:
            content = f.read()
        if len(content) > 0:
            with open("result.txt", "rb") as f:
                r.post(webhook, data={"content": f"Scan: **{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}**, {int(''.join(content).count('Players:'))} server found in range `{iprange}`.\nRan for **{total}** with **{max_workers} connections**."}, files={"result.txt": f})
            print(Fore.GREEN + "Scan complete. Results saved in result.txt" + Style.RESET_ALL)
        else:
            r.post(webhook, json={"content": f"Scan: **{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}**, no result found."})
            print(Fore.GREEN + "Scan complete. Results saved in result.txt" + Style.RESET_ALL)
            print(Fore.YELLOW + "No results to send." + Style.RESET_ALL)
    else:
        print(Fore.GREEN + "Scan complete. Results saved in result.txt" + Style.RESET_ALL)
    print(Fore.CYAN + f"Total scan time: {total}" + Style.RESET_ALL)
    print(Fore.CYAN + f"Open ports: {stats['open']}" + Style.RESET_ALL)
    print(Fore.CYAN + f"Total servers found: {total_servers}" + Style.RESET_ALL)

#write results in result.txt
def write_result(text: str):
    try:
        with open('result.txt', 'a', encoding='utf-8') as f:
            f.write(text + "\n")
    except Exception as e:
        print(f"Failed to write: {e}")

#port range parsing ("25565" or "1-65535", both bounds inclusive)
def parse_ports(port_range: str) -> range:
    parts = port_range.split('-')
    start = int(parts[0])
    end = int(parts[1]) if len(parts) > 1 else start
    start = max(1, start)
    end = min(65535, end)
    return range(start, end + 1)

#ip range expansion
def _octets(iprange: str):
    parts = iprange.strip().split('.')
    if len(parts) != 4:
        return None
    return [range(256) if p.strip() == '*' else [p.strip()] for p in parts]

def count_iprange(iprange: str) -> int:
    octets = _octets(iprange)
    if octets is None:
        return 1
    n = 1
    for o in octets:
        n *= len(o)
    return n

def expand_iprange(iprange: str):
    octets = _octets(iprange)
    if octets is None:
        yield iprange.strip()
        return
    for a in octets[0]:
        for b in octets[1]:
            for c in octets[2]:
                for d in octets[3]:
                    yield f"{a}.{b}.{c}.{d}"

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

#query Minecraft status on an open port
async def query_status(ip: str, port: int, sem: asyncio.Semaphore, stats: dict):
    async with sem:
        try:
            status = await JavaServer(ip, port, timeout=3).async_status()
        except Exception:
            return

    online = getattr(status.players, 'online', 0) if status.players is not None else 0
    maximum = getattr(status.players, 'max', 0) if status.players is not None else 0
    version = getattr(status.version, 'name', 'N/A') if status.version is not None else 'N/A'
    motd_raw = getattr(status, 'description', None) or getattr(status, 'motd', None)
    motd_parse = str(motd_raw) if motd_raw is not None else 'N/A'
    motd = re.sub(r'§.', '', motd_parse).replace('\\n', ' ').strip() if motd_parse else 'N/A'
    clean_motd = motd.replace('\r', ' ').replace('\n', ' ')
    clean_motd = re.sub(r'\s+', ' ', clean_motd).strip()
    port_msg = f"{ip}:{port} | Players: {online}/{maximum} | Version: {version} | MOTD: {clean_motd}\n"

    tqdm.write(Fore.GREEN + port_msg + Style.RESET_ALL)
    write_result(port_msg)
    stats['servers'] += 1

#scan every (ip, port) pair with a fixed pool of concurrent connections
async def run_scan(ips, ports: range, total: int, max_workers: int, timeout: float, progress, stats: dict):
    loop = asyncio.get_running_loop()
    targets = ((ip, port) for ip in ips for port in ports)
    status_sem = asyncio.Semaphore(100)
    status_tasks = set()

    async def worker():
        for ip, port in targets:
            if await probe(loop, ip, port, timeout):
                stats['open'] += 1
                task = asyncio.create_task(query_status(ip, port, status_sem, stats))
                status_tasks.add(task)
                task.add_done_callback(status_tasks.discard)
            progress.update(1)

    await asyncio.gather(*(worker() for _ in range(min(max_workers, total))))
    if status_tasks:
        await asyncio.gather(*status_tasks)
    progress.set_postfix(servers=stats['servers'], refresh=True)


if __name__ == '__main__':
    init()
