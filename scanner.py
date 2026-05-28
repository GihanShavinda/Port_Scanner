"""
scanner.py - Core Port Scanner Logic (Enhanced with Color Output)
Uses Python's built-in `socket` library + colorama for terminal colors.
"""

import socket
import concurrent.futures
from datetime import datetime
from colorama import init, Fore, Back, Style

init(autoreset=True)  # Auto-reset colors after each print

# ── Common port → service name map ──────────────────────────────────────────
COMMON_SERVICES = {
    21: "FTP",      22: "SSH",         23: "Telnet",   25: "SMTP",
    53: "DNS",      80: "HTTP",        110: "POP3",    143: "IMAP",
    443: "HTTPS",   445: "SMB",        3306: "MySQL",  3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC",   6379: "Redis",  8080: "HTTP-Alt",
    8443: "HTTPS-Alt",  9200: "Elasticsearch",         27017: "MongoDB",
    3000: "Node/Dev",   4000: "Dev",   5000: "Flask",  8000: "Django",
}

# ── Risk levels per service ──────────────────────────────────────────────────
HIGH_RISK  = {21, 23, 25, 445, 3389, 5900}   # FTP, Telnet, SMTP, SMB, RDP, VNC
MEDIUM_RISK = {22, 80, 8080, 6379, 27017}     # SSH, HTTP, Redis, MongoDB
LOW_RISK   = {443, 53, 8443}                   # HTTPS, DNS

def _risk_color(port: int) -> str:
    if port in HIGH_RISK:   return Fore.RED
    if port in MEDIUM_RISK: return Fore.YELLOW
    return Fore.GREEN


# ── Banner art ───────────────────────────────────────────────────────────────
BANNER = f"""
{Fore.GREEN}╔══════════════════════════════════════════════════════╗
║  {Fore.CYAN}██████╗  ██████╗ ██████╗ ████████╗   {Fore.GREEN}              ║
║  {Fore.CYAN}██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝   {Fore.GREEN}  SCAN//v2   ║
║  {Fore.CYAN}██████╔╝██║   ██║██████╔╝   ██║      {Fore.GREEN}             ║
║  {Fore.CYAN}██╔═══╝ ██║   ██║██╔══██╗   ██║      {Fore.YELLOW}  ⚡ Python  ║
║  {Fore.CYAN}██║     ╚██████╔╝██║  ██║   ██║      {Fore.GREEN}  Socket     ║
║  {Fore.CYAN}╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝      {Fore.GREEN}  Scanner   ║
╚══════════════════════════════════════════════════════╝{Style.RESET_ALL}
  {Fore.WHITE}Only scan systems you own or have explicit permission to test.{Style.RESET_ALL}
"""

# ── Helpers ──────────────────────────────────────────────────────────────────
def resolve_host(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f"Could not resolve host: {target}")


def scan_port(ip: str, port: int, timeout: float = 1.0) -> dict:
    result = {
        "port": port,
        "status": "closed",
        "service": COMMON_SERVICES.get(port, "unknown"),
        "banner": None,
    }
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if sock.connect_ex((ip, port)) == 0:
            result["status"] = "open"
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                result["banner"] = banner[:80] if banner else None
            except Exception:
                pass
        sock.close()
    except socket.error:
        pass
    return result


def scan_range(target: str, start_port: int = 1, end_port: int = 1024,
               timeout: float = 1.0, max_threads: int = 100) -> dict:

    print(BANNER)

    ip = resolve_host(target)
    ports = list(range(start_port, end_port + 1))
    total = len(ports)
    results = []
    scan_start = datetime.now()

    # ── Header box ──────────────────────────────────────────────────────────
    print(f"{Fore.GREEN}{'─'*56}")
    print(f"  {Fore.CYAN}Target  {Fore.WHITE}: {target} {Fore.YELLOW}({ip})")
    print(f"  {Fore.CYAN}Ports   {Fore.WHITE}: {start_port}–{end_port}  {Fore.YELLOW}({total} ports)")
    print(f"  {Fore.CYAN}Threads {Fore.WHITE}: {max_threads}   {Fore.CYAN}Timeout{Fore.WHITE}: {timeout}s")
    print(f"  {Fore.CYAN}Started {Fore.WHITE}: {scan_start.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{Fore.GREEN}{'─'*56}{Style.RESET_ALL}\n")

    completed = 0
    BAR_W = 40

    def _progress(done: int):
        pct = done / total
        filled = int(BAR_W * pct)
        bar = (Fore.GREEN + "█" * filled +
               Fore.WHITE + "░" * (BAR_W - filled))
        elapsed = (datetime.now() - scan_start).total_seconds()
        speed = int(done / elapsed) if elapsed > 0 else 0
        print(
            f"\r  {bar}{Style.RESET_ALL}  "
            f"{Fore.YELLOW}{pct*100:5.1f}%{Style.RESET_ALL}  "
            f"{Fore.CYAN}{done}/{total}{Style.RESET_ALL}  "
            f"{Fore.WHITE}{speed}/s{Style.RESET_ALL}",
            end="", flush=True
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_port = {
            executor.submit(scan_port, ip, port, timeout): port
            for port in ports
        }
        for future in concurrent.futures.as_completed(future_to_port):
            result = future.result()
            results.append(result)
            completed += 1

            if result["status"] == "open":
                print()  # newline before open port line
                rc = _risk_color(result["port"])
                risk = ("HIGH  " if result["port"] in HIGH_RISK else
                        "MED   " if result["port"] in MEDIUM_RISK else "LOW   ")
                svc  = result["service"].ljust(14)
                ban  = f"  {Fore.WHITE}» {result['banner'][:40]}" if result["banner"] else ""
                print(
                    f"  {Fore.GREEN}[OPEN]{Style.RESET_ALL}  "
                    f"Port {Fore.CYAN}{result['port']:5d}{Style.RESET_ALL}  "
                    f"{Fore.WHITE}{svc}{Style.RESET_ALL}  "
                    f"{rc}[{risk}]{Style.RESET_ALL}"
                    f"{ban}"
                )

            _progress(completed)

    print(f"\n\n{Fore.GREEN}{'─'*56}")
    open_ports = [r for r in results if r["status"] == "open"]
    elapsed = (datetime.now() - scan_start).total_seconds()

    if open_ports:
        print(f"  {Fore.GREEN}✔ {len(open_ports)} open port(s) found:{Style.RESET_ALL}")
        for p in sorted(open_ports, key=lambda x: x["port"]):
            rc = _risk_color(p["port"])
            print(f"    {rc}▸{Style.RESET_ALL}  "
                  f"{Fore.CYAN}{p['port']:5d}{Style.RESET_ALL}  "
                  f"{Fore.WHITE}{p['service']}{Style.RESET_ALL}")
    else:
        print(f"  {Fore.YELLOW}No open ports detected.{Style.RESET_ALL}")

    print(f"  {Fore.WHITE}Completed in {Fore.YELLOW}{elapsed:.1f}s{Style.RESET_ALL}  "
          f"│  {Fore.WHITE}Scanned {Fore.CYAN}{total}{Style.RESET_ALL} ports")
    print(f"{Fore.GREEN}{'─'*56}{Style.RESET_ALL}\n")

    results.sort(key=lambda x: x["port"])
    return {
        "target": target,
        "ip": ip,
        "start_port": start_port,
        "end_port": end_port,
        "total_scanned": total,
        "open_count": len(open_ports),
        "scan_time": scan_start.isoformat(),
        "elapsed_seconds": elapsed,
        "results": results,
        "open_ports": open_ports,
    }