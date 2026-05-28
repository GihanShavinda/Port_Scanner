# 🔍 Simple Port Scanner

A beginner-friendly port scanner built using Python's built-in `socket` library.
No external packages required!

---

## 📁 Project Structure

```
port_scanner/
├── scanner.py        ← Core logic (socket scanning + threading)
├── cli.py            ← Command-line interface
├── requirements.txt  ← No installs needed (built-ins only)
└── README.md         ← This file
```

---

## 🚀 How to Run

### Basic scan (ports 1–1024):
```bash
python cli.py --target scanme.nmap.org
```

### Custom port range:
```bash
python cli.py --target 192.168.1.1 --start 20 --end 500
```

### Save results to a file:
```bash
python cli.py --target scanme.nmap.org --output results.txt
```

### Full options:
```bash
python cli.py --target <host> --start <port> --end <port> --timeout 0.5 --threads 100
```

---

## 🧠 How It Works

1. **Resolve host** → convert hostname to IP with `socket.gethostbyname()`
2. **TCP connect** → try `connect_ex()` on each port (returns 0 = open)
3. **Threading** → scan 100 ports at once with `ThreadPoolExecutor`
4. **Banner grab** → attempt to read service info on open ports

---

## ⚠️ Legal Note

Only scan systems you own or have **explicit permission** to test.
Unauthorized port scanning may be illegal in your jurisdiction.

---

## 💡 Key Concepts Learned

| Concept | Where |
|--------|-------|
| TCP sockets | `scanner.py → scan_port()` |
| DNS resolution | `scanner.py → resolve_host()` |
| Threading | `scanner.py → scan_range()` |
| Argparse CLI | `cli.py` |
| Error handling | Throughout |
