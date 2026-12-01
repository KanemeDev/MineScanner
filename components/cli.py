"""Command line arguments."""
import argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='main.py', description='Fast Minecraft server scanner')
    parser.add_argument('-ip', type=str, dest='iprange', required=True, help='IP range to scan (e.g. 192.168.*.*)')
    parser.add_argument('-p', type=str, dest='port_range', default='25560-25580', help='Port range for scanning (inclusive, e.g. 1-65535)')
    parser.add_argument('-t', type=int, dest='max_workers', default=None, help='Max simultaneous connections (default: 2000, or 100 per proxy)')
    parser.add_argument('-timeout', type=float, dest='timeout', default=None, help='Connect timeout in seconds (default: 1.0, or 5.0 with proxies)')
    parser.add_argument('-proxy', type=str, dest='proxy', action='append', default=[], help='Proxy URL, repeatable (socks5://user:pass@host:port, socks4://host:port, http://host:port)')
    parser.add_argument('-proxies', type=str, dest='proxy_file', default=None, help='File with one proxy per line (host:port without scheme = socks5)')
    parser.add_argument('-w', type=bool, dest='webhook', default=False, help='Discord webhook result file sender')
    return parser


def parse_args(argv=None) -> argparse.Namespace:
    return build_parser().parse_args(argv)
