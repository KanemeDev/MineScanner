# MineScanner

A multi-threaded Minecraft server scanner for IP ranges  
Useful for checking if certain ports are open and quickly detecting active servers

---

## Download  

You can download MineScanner from the [releases page](https://github.com/KanemeDev/MineScanner/releases)   

---

## Usage  

Python is required to run the scanner.  
Running it on a Linux VPS or dedicated server is strongly recommended for the best performance.

To run it:  
```bash
cp .env.example .env
nano .env  # Set webhook if you use one
pip install -r requirements.txt
sudo py main.py -ip 127.80.*.* -p 25560-25590 -w True

-ip = your ip range with * instead of 0
exemple: 127.80.0.0/16 -> 127.80.*.*

-t = max simultaneous connections (default: 2000, or 100 per proxy)

-timeout = connect timeout in seconds (default: 1.0, or 5.0 with proxies)

-proxy = proxy to use, can be repeated (socks5://user:pass@host:port, socks4://host:port, http://host:port)

-proxies = file with one proxy per line (host:port or host:port:user:pass = socks5)

-p = port range, inclusive (default: 25560-25580, full scan: 1-65535)

-w = webhook result file sender (default: False)
# Set webhook in .env file.
```

### Proxies

```bash
py main.py -ip 163.5.143.* -p 25565 -proxy socks5://user:pass@1.2.3.4:1080
py main.py -ip 163.5.143.* -p 25560-25590 -proxies proxies.txt
```
Connections are spread round-robin over the proxies. Unreachable proxies are skipped at startup, and a proxy that keeps failing is dropped during the scan.
Scanning through proxies is much slower than a direct scan: use more proxies to go faster.
---

---

## Project structure

```
main.py                  entry point: wires arguments, proxies, scanner and output together
components/
  cli.py                 command line arguments
  targets.py             IP range / port range parsing
  scanner.py             asyncio port scan engine
  minecraft.py           Minecraft status ping + result formatting
  proxy.py               SOCKS5 / SOCKS4 / HTTP proxies and rotating pool
  output.py              console, result.txt and Discord webhook
  system.py              file descriptor limit (Linux)
```
