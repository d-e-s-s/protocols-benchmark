import csv, json, math, socket, statistics, subprocess, time

SWEDEN_IP = "<SERVER_IP>"
MTUS = [1420, 1360, 1280, 1000, 576]
PROTOCOLS = [
    ("baseline",      "direct", (SWEDEN_IP, 40106),  SWEDEN_IP,   40105),
    ("wireguard",     "direct", ("10.99.0.1", 45202), "10.99.0.1", 45201),
    ("trojan_tls",    "socks5", ("127.0.0.1", 42101), "127.0.0.1", 41101),
    ("vless_tls",     "socks5", ("127.0.0.1", 42102), "127.0.0.1", 41102),
    ("vless_reality", "socks5", ("127.0.0.1", 42103), "127.0.0.1", 41103),
    ("ss2022",        "socks5", ("127.0.0.1", 42104), "127.0.0.1", 41104),
]

def read_cpu():
    with open("/proc/stat") as f:
        vals = [int(x) for x in f.readline().split()[1:]]
    return vals[3] + vals[4], sum(vals)

def read_retrans():
    with open("/proc/net/snmp") as f:
        lines = f.read().splitlines()
    for i, line in enumerate(lines):
        if line.startswith("Tcp:") and i + 1 < len(lines):
            hdr, val = line.split(), lines[i + 1].split()
            if "RetransSegs" in hdr:
                return int(val[hdr.index("RetransSegs")])
    return 0

def set_mss(mss):
    remove_mss()
    subprocess.run([
        "iptables", "-t", "mangle", "-I", "POSTROUTING", "1", "-p", "tcp",
        "-m", "multiport", "--dports", "40101:40106",
        "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", str(mss)
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def remove_mss():
    while True:
        res = subprocess.run(["iptables", "-t", "mangle", "-L", "POSTROUTING", "-n", "--line-numbers"],
                             capture_output=True, text=True)
        found = False
        for line in res.stdout.splitlines():
            if "40101:40106" in line and "TCPMSS" in line:
                subprocess.run(["iptables", "-t", "mangle", "-D", "POSTROUTING", line.split()[0]],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                found = True
                break
        if not found:
            break

def open_echo_sock(mode, addr, timeout=10):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    s.connect(addr)
    if mode == "socks5":
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00": raise RuntimeError("SOCKS5 auth failed")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + (45202).to_bytes(2, "big"))
        resp = s.recv(10)
        if len(resp) < 4 or resp[1] != 0: raise RuntimeError("SOCKS5 connect failed")
    return s

def measure_latency(mode, addr):
    # 1. Honest Cold Setup + 1st Echo (7 connections, take median)
    cold_rtts = []
    for _ in range(7):
        t0 = time.perf_counter()
        s = open_echo_sock(mode, addr)
        s.sendall(b"E" + b"X" * 64)
        got = b""
        while len(got) < 64:
            d = s.recv(64 - len(got))
            if not d: raise RuntimeError("EOF")
            got += d
        cold_rtts.append((time.perf_counter() - t0) * 1000.0)
        s.close()

    # 2. Steady-state Echo RTT (35 samples)
    s = open_echo_sock(mode, addr)
    s.sendall(b"E" + b"W" * 64)
    w = b""
    while len(w) < 64: w += s.recv(64 - len(w))

    rtts = []
    payload = b"P" * 64
    for _ in range(35):
        t0 = time.perf_counter()
        s.sendall(payload)
        got = b""
        while len(got) < 64:
            d = s.recv(64 - len(got))
            if not d: raise RuntimeError("EOF")
            got += d
        rtts.append((time.perf_counter() - t0) * 1000.0)
    s.close()

    rtts_sorted = sorted(rtts)
    p95_idx = min(len(rtts_sorted) - 1, int(math.ceil(0.95 * len(rtts_sorted))) - 1)
    trimmed = rtts_sorted[:max(5, int(len(rtts_sorted) * 0.9))]
    return (
        statistics.median(cold_rtts),
        statistics.median(rtts),
        min(rtts),
        rtts_sorted[p95_idx],
        statistics.stdev(trimmed) if len(trimmed) > 1 else 0.0
    )

def measure_iperf_once(host, port, duration=4):
    i0, t0 = read_cpu()
    r0 = read_retrans()
    rx_mbps = cv_pct = 0.0
    status = "ok"
    try:
        res = subprocess.run(
            ["iperf3", "-c", host, "-p", str(port), "-t", str(duration), "-J"],
            capture_output=True, text=True, timeout=25
        )
        i1, t1 = read_cpu()
        r1 = read_retrans()
        data = json.loads(res.stdout)
        if "error" in data:
            status = f"err"
        else:
            end = data.get("end", {})
            rx_mbps = end.get("sum_received", {}).get("bits_per_second", 0.0) / 1e6
            ivs = [iv["sum"]["bits_per_second"] / 1e6 for iv in data.get("intervals", []) if "sum" in iv]
            if len(ivs) > 1 and statistics.mean(ivs) > 0:
                cv_pct = (statistics.stdev(ivs) / statistics.mean(ivs)) * 100.0
            if end.get("sum_received", {}).get("seconds", 0) > duration + 2.0:
                status = "stall"
    except subprocess.TimeoutExpired:
        i1, t1 = read_cpu(); r1 = read_retrans(); status = "timeout"
    except Exception:
        i1, t1 = read_cpu(); r1 = read_retrans(); status = "exc"

    dt_cpu = t1 - t0
    cpu_pct = ((dt_cpu - (i1 - i0)) / dt_cpu * 100.0) if dt_cpu > 0 else 0.0
    return rx_mbps, cv_pct, cpu_pct, max(0, r1 - r0), status

def measure_iperf_median(host, port, repeats=3, duration=4):
    runs = []
    for k in range(repeats):
        runs.append(measure_iperf_once(host, port, duration))
        if k < repeats - 1:
            time.sleep(0.8)
    runs_sorted = sorted(runs, key=lambda x: x[0])
    med = runs_sorted[len(runs_sorted) // 2]
    return med

csv_path = "/root/coursetest/benchmark_results.csv"
fields = [
    "protocol", "mtu", "cold_setup_ms", "rtt_med_ms", "rtt_min_ms", "rtt_p95_ms",
    "jitter_ms", "rx_mbps", "stability_cv_pct", "cpu_pct", "wan_retrans", "status"
]

try:
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        f.flush()

        print(f"{'Proto':14s} | {'MTU':>4s} | {'Cold ms':>7s} | {'RTT med':>7s} | {'p95 ms':>6s} | {'Jitter':>6s} | {'RX Mbps':>8s} | {'CV %':>6s} | {'CPU %':>5s} | {'Retr':>5s} | Status")
        print("-" * 102)

        for mtu in MTUS:
            set_mss(mtu - 40)
            subprocess.run(["ip", "link", "set", "dev", "wg_test", "mtu", str(mtu)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)

            for name, mode, echo_addr, ihost, iport in PROTOCOLS:
                try:
                    cold, rmed, rmin, rp95, jit = measure_latency(mode, echo_addr)
                except Exception:
                    cold = rmed = rmin = rp95 = jit = -1.0
                rx_m, cv, cpu, retr, st = measure_iperf_median(ihost, iport, repeats=3, duration=4)

                row = {
                    "protocol": name, "mtu": mtu,
                    "cold_setup_ms": round(cold, 2), "rtt_med_ms": round(rmed, 2),
                    "rtt_min_ms": round(rmin, 2), "rtt_p95_ms": round(rp95, 2),
                    "jitter_ms": round(jit, 2), "rx_mbps": round(rx_m, 2),
                    "stability_cv_pct": round(cv, 2), "cpu_pct": round(cpu, 2),
                    "wan_retrans": retr, "status": st
                }
                writer.writerow(row)
                f.flush()
                print(f"{name:14s} | {mtu:4d} | {cold:7.2f} | {rmed:7.2f} | {rp95:6.2f} | {jit:6.2f} | {rx_m:8.2f} | {cv:6.2f} | {cpu:5.1f} | {retr:5d} | {st}")
                time.sleep(1.0)
finally:
    remove_mss()
    subprocess.run(["ip", "link", "set", "dev", "wg_test", "mtu", "1360"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("\nSaved to", csv_path)
