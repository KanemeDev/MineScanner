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

-t = max simultaneous connections (default: 2000)

-timeout = TCP connect timeout in seconds (default: 1.0)

-p = port range, inclusive (default: 25560-25580, full scan: 1-65535)

-w = webhook result file sender (default: False)
# Set webhook in .env file.
```
---
