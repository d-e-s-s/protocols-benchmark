import os, socket, struct, subprocess, time

SWEDEN_IP = "<SERVER_IP>"
TESTS = [
    ("baseline",      "direct", (SWEDEN_IP, 40106), 40106),
    ("wireguard",     "direct", ("10.99.0.1", 45202), 40100),
    ("trojan_tls",    "socks5", ("127.0.0.1", 42101), 40101),
    ("vless_tls",     "socks5", ("127.0.0.1", 42102), 40102),
    ("vless_reality", "socks5", ("127.0.0.1", 42103), 40103),
    ("ss2022",        "socks5", ("127.0.0.1", 42104), 40104),
]

def run(cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def open_conn(mode, addr, nodelay=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if nodelay:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(20)
    s.connect(addr)
    if mode == "socks5":
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + (45202).to_bytes(2, "big"))
        resp = s.recv(10)
        assert len(resp) >= 4 and resp[1] == 0
        time.sleep(0.2)
    return s

def send_bulk(mode, addr, size=1_000_000):
    s = open_conn(mode, addr, nodelay=False)
    s.sendall(b"B" + size.to_bytes(8, "big"))
    chunk = b"A" * 8192
    sent = 0
    while sent < size:
        n = min(8192, size - sent)
        s.sendall(chunk[:n])
        sent += n
    ack = s.recv(2)
    assert ack == b"OK", f"Expected OK, got {ack}"
    s.close()

def send_small(mode, addr, count=10, msg_size=64):
    s = open_conn(mode, addr, nodelay=True)
    s.sendall(b"E")
    payload = b"X" * msg_size
    for _ in range(count):
        s.sendall(payload)
        recvd = b""
        while len(recvd) < msg_size:
            d = s.recv(msg_size - len(recvd))
            if not d:
                raise RuntimeError("Unexpected EOF")
            recvd += d
    s.close()

def capture(name, kind, mode, addr, wire_port):
    pcap = f"/root/coursetest/pcap_{kind}_{name}.pcap"
    flt = f"host {SWEDEN_IP} and port {wire_port}"
    proc = subprocess.Popen(
        ["tcpdump", "-U", "--immediate-mode", "-B", "8192", "-i", "enp0s3", "-nn", "-w", pcap, flt],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    try:
        time.sleep(0.5)
        if name == "wireguard":
            run(["ip", "link", "set", "down", "dev", "wg_test"])
            run(["ip", "link", "set", "up", "dev", "wg_test"])
            run(["ip", "link", "set", "dev", "wg_test", "mtu", "1360"])
        if kind == "bulk":
            send_bulk(mode, addr, 1_000_000)
        else:
            send_small(mode, addr, 10, 64)
        time.sleep(0.6)
    finally:
        proc.send_signal(subprocess.signal.SIGINT)
        proc.communicate(timeout=5)
    return pcap

def analyze_bulk(pcap, is_tcp=True):
    dst_target = socket.inet_aton(SWEDEN_IP)
    tx_pkts = rx_pkts = tx_ip = rx_ip = max_ip = 0
    tx_seqs = []
    with open(pcap, "rb") as f:
        f.read(24)
        while True:
            ph = f.read(16)
            if len(ph) < 16: break
            _, _, incl, orig = struct.unpack("<IIII", ph)
            if incl > 65535: break
            pkt = f.read(incl)
            if len(pkt) < incl: break
            ip_len = orig - 14
            if len(pkt) >= 34 and pkt[12:14] == b"\x08\x00":
                if pkt[30:34] == dst_target:
                    tx_pkts += 1
                    tx_ip += ip_len
                    if ip_len > max_ip: max_ip = ip_len
                    if is_tcp and len(pkt) >= 54:
                        seq = struct.unpack("!I", pkt[38:42])[0]
                        ipl = struct.unpack("!H", pkt[16:18])[0]
                        ihl = (pkt[14] & 0x0f) * 4
                        thl = (pkt[14 + ihl + 12] >> 4) * 4
                        tx_seqs.append((seq, ipl - ihl - thl))
                else:
                    rx_pkts += 1
                    rx_ip += ip_len
    proto_extra = "N/A (UDP)"
    if is_tcp and tx_seqs:
        span = (tx_seqs[-1][0] + tx_seqs[-1][1] - tx_seqs[0][0] - 1) & 0xffffffff
        proto_extra = f"+{span - 1_000_009} B"
    ov_bytes = tx_ip - 1_000_000
    ov_pct = (ov_bytes / 1_000_000) * 100.0
    return tx_pkts, rx_pkts, max_ip, tx_ip, ov_bytes, ov_pct, proto_extra

def analyze_small(pcap):
    dst_target = socket.inet_aton(SWEDEN_IP)
    tx_pkts = rx_pkts = tx_ip = rx_ip = 0
    with open(pcap, "rb") as f:
        f.read(24)
        while True:
            ph = f.read(16)
            if len(ph) < 16: break
            _, _, incl, orig = struct.unpack("<IIII", ph)
            if incl > 65535: break
            pkt = f.read(incl)
            if len(pkt) < incl: break
            ip_len = orig - 14
            if len(pkt) >= 34 and pkt[12:14] == b"\x08\x00":
                if pkt[30:34] == dst_target:
                    tx_pkts += 1; tx_ip += ip_len
                else:
                    rx_pkts += 1; rx_ip += ip_len
    return tx_pkts, rx_pkts, tx_ip, rx_ip

mss_rule = ["iptables", "-t", "mangle", "-I", "POSTROUTING", "1", "-p", "tcp",
            "-m", "multiport", "--dports", "40101:40106",
            "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1320"]

try:
    run(["ethtool", "-K", "enp0s3", "tso", "off", "gso", "off"])
    run(mss_rule)
    run(["ip", "link", "set", "dev", "wg_test", "mtu", "1360"])

    print("\n=== BULK TRANSFER (1,000,000 B payload, MTU=1360) ===")
    print(f"{'Protocol':14s} | {'TX':>5s} | {'RX':>5s} | {'MaxIP':>5s} | {'TX IP B':>9s} | {'Wire Ov%':>8s} | {'Proto+TLS Extra':>15s}")
    print("-" * 80)
    for name, mode, addr, wport in TESTS:
        try:
            pcap = capture(name, "bulk", mode, addr, wport)
            tp, rp, mip, ti, ovb, ovp, pex = analyze_bulk(pcap, is_tcp=(name != "wireguard"))
            print(f"{name:14s} | {tp:5d} | {rp:5d} | {mip:5d} | {ti:9d} | {ovp:7.2f}% | {pex:>15s}")
        except Exception as e:
            print(f"{name:14s} | ERROR: {e}")

    print("\n=== SMALL INTERACTIVE (10 x 64 B = 640 B + Handshake, MTU=1360) ===")
    print(f"{'Protocol':14s} | {'TX':>4s} | {'RX':>4s} | {'TX IP B':>8s} | {'RX IP B':>8s} | {'Total IP':>9s}")
    print("-" * 64)
    for name, mode, addr, wport in TESTS:
        try:
            pcap = capture(name, "small", mode, addr, wport)
            tp, rp, ti, ri = analyze_small(pcap)
            print(f"{name:14s} | {tp:4d} | {rp:4d} | {ti:8d} | {ri:8d} | {ti+ri:9d}")
        except Exception as e:
            print(f"{name:14s} | ERROR: {e}")
finally:
    subprocess.run(["iptables", "-t", "mangle", "-D", "POSTROUTING", "-p", "tcp",
                    "-m", "multiport", "--dports", "40101:40106",
                    "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1320"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["ethtool", "-K", "enp0s3", "tso", "on", "gso", "on"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
