"""
cli.py - Command Line Interface for Port Scanner (Enhanced)
Run: python cli.py --target <host> --start <port> --end <port>
"""

import argparse
import sys
from colorama import init, Fore, Style
from scanner import scan_range

init(autoreset=True)


def main():
    parser = argparse.ArgumentParser(
        description=f"{Fore.GREEN}Simple Port Scanner{Style.RESET_ALL} — Built with Python sockets",
        epilog="Example: python cli.py --target scanme.nmap.org --start 1 --end 1024",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--target", "-t", required=True,
                        help="Target hostname or IP address (e.g. 192.168.1.1)")
    parser.add_argument("--start",  "-s", type=int, default=1,
                        help="Start port (default: 1)")
    parser.add_argument("--end",    "-e", type=int, default=1024,
                        help="End port (default: 1024)")
    parser.add_argument("--timeout",     type=float, default=0.5,
                        help="Timeout per port in seconds (default: 0.5)")
    parser.add_argument("--threads",     type=int,   default=100,
                        help="Number of concurrent threads (default: 100)")
    parser.add_argument("--output", "-o",
                        help="Save results to a text file (optional)")

    args = parser.parse_args()

    # ── Validate ─────────────────────────────────────────────────────────────
    if args.start < 1 or args.end > 65535:
        print(f"{Fore.RED}Error: Ports must be between 1 and 65535{Style.RESET_ALL}")
        sys.exit(1)
    if args.start > args.end:
        print(f"{Fore.RED}Error: Start port must be ≤ end port{Style.RESET_ALL}")
        sys.exit(1)

    try:
        data = scan_range(
            target=args.target,
            start_port=args.start,
            end_port=args.end,
            timeout=args.timeout,
            max_threads=args.threads,
        )

        # ── Save to file ──────────────────────────────────────────────────────
        if args.output:
            with open(args.output, "w") as f:
                f.write("Port Scan Report\n")
                f.write(f"Target  : {data['target']} ({data['ip']})\n")
                f.write(f"Scanned : {data['start_port']}–{data['end_port']}\n")
                f.write(f"Open    : {data['open_count']} port(s)\n")
                f.write(f"Elapsed : {data['elapsed_seconds']:.1f}s\n\n")
                f.write(f"{'Port':>6}  {'Service':<16}  Risk\n")
                f.write("─" * 34 + "\n")
                for p in data["open_ports"]:
                    from scanner import HIGH_RISK, MEDIUM_RISK
                    risk = ("HIGH  " if p["port"] in HIGH_RISK else
                            "MEDIUM" if p["port"] in MEDIUM_RISK else "LOW   ")
                    f.write(f"{p['port']:>6}  {p['service']:<16}  {risk}\n")
            print(f"{Fore.GREEN}Results saved to:{Style.RESET_ALL} {args.output}")

    except ValueError as e:
        print(f"{Fore.RED}Error: {e}{Style.RESET_ALL}")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}Scan interrupted by user.{Style.RESET_ALL}\n")
        sys.exit(0)


if __name__ == "__main__":
    main()