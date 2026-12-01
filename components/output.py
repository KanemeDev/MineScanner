"""Console output, result file and Discord webhook."""
from datetime import datetime

import requests
from colorama import init as colorama_init, Fore, Style
from tqdm import tqdm

RESULT_FILE = 'result.txt'

colorama_init(autoreset=True)


def color(text: str, c: str) -> str:
    return c + text + Style.RESET_ALL


def info(text: str):
    print(color(text, Fore.BLUE))


def warn(text: str):
    # tqdm.write keeps the progress bar intact when it is running
    tqdm.write(color(text, Fore.YELLOW))


def error(text: str):
    print(color(text, Fore.RED))


def success(text: str):
    print(color(text, Fore.GREEN))


def stat(text: str):
    print(color(text, Fore.CYAN))


def banner():
    print(color("-- MineScanner --", Fore.MAGENTA) + "\n")


def make_progress(total: int) -> tqdm:
    return tqdm(total=total, desc='Ports', ncols=90, unit='port', unit_scale=True,
                bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}] • {rate_fmt}', colour='green')


def reset_results():
    open(RESULT_FILE, "w+", encoding='utf-8').close()


def report_server(line: str):
    """Print a found server and append it to result.txt."""
    tqdm.write(color(line, Fore.GREEN))
    try:
        with open(RESULT_FILE, 'a', encoding='utf-8') as f:
            f.write(line + "\n")
    except Exception as e:
        print(f"Failed to write: {e}")


def format_duration(seconds: float) -> str:
    minutes, sec = divmod(round(seconds, 2), 60)
    return f"{int(minutes)} minutes {int(sec)} seconds" if minutes else f"{sec:.1f} seconds"


def send_webhook(url: str, iprange: str, duration: str, connections: int):
    """Send result.txt to the Discord webhook. Returns False when there was nothing to send."""
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with open(RESULT_FILE, "r", encoding='utf-8') as f:
        content = f.read()
    if not content:
        requests.post(url, json={"content": f"Scan: **{now}**, no result found."})
        return False
    with open(RESULT_FILE, "rb") as f:
        requests.post(url, data={"content": f"Scan: **{now}**, {content.count('Players:')} server found in range `{iprange}`.\nRan for **{duration}** with **{connections} connections**."},
                      files={RESULT_FILE: f})
    return True
