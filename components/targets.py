"""IP range and port range parsing."""


#port range parsing ("25565" or "1-65535", both bounds inclusive)
def parse_ports(port_range: str) -> range:
    parts = port_range.split('-')
    start = int(parts[0])
    end = int(parts[1]) if len(parts) > 1 else start
    start = max(1, start)
    end = min(65535, end)
    return range(start, end + 1)


#ip range expansion ("192.168.*.*")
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
    """Yield every IP of the range lazily (a /16 is 65536 IPs, no need to build a list)."""
    octets = _octets(iprange)
    if octets is None:
        yield iprange.strip()
        return
    for a in octets[0]:
        for b in octets[1]:
            for c in octets[2]:
                for d in octets[3]:
                    yield f"{a}.{b}.{c}.{d}"
