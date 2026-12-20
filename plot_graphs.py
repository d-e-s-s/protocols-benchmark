import csv, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

os.makedirs("/root/coursetest/graphs", exist_ok=True)
plt.rcParams["font.sans-serif"] = ["DejaVu Sans"]
plt.rcParams["axes.grid"] = True
plt.rcParams["grid.alpha"] = 0.3

rows = []
with open("/root/coursetest/benchmark_results.csv") as f:
    for r in csv.DictReader(f):
        r["mtu"] = int(r["mtu"])
        for k in ["cold_setup_ms", "rtt_med_ms", "rtt_p95_ms", "jitter_ms", "rx_mbps", "stability_cv_pct", "cpu_pct"]:
            r[k] = float(r[k])
        rows.append(r)

order = ["baseline", "wireguard", "trojan_tls", "vless_tls", "vless_reality", "ss2022"]
labels = {
    "baseline": "Baseline (без VPN)",
    "wireguard": "WireGuard (Kernel L3/UDP)",
    "trojan_tls": "Trojan + TLS 1.3",
    "vless_tls": "VLESS + TLS 1.3",
    "vless_reality": "VLESS + Reality (Vision)",
    "ss2022": "Shadowsocks-2022",
}
colors = {
    "baseline": "#444444",
    "wireguard": "#d62728",
    "trojan_tls": "#1f77b4",
    "vless_tls": "#2ca02c",
    "vless_reality": "#9467bd",
    "ss2022": "#ff7f0e",
}
mtus = [576, 1000, 1280, 1360, 1420]

def get_series(proto, key):
    by_mtu = {r["mtu"]: r[key] for r in rows if r["protocol"] == proto}
    return [by_mtu[m] for m in mtus]

# 1. Пропускная способность vs MTU
plt.figure(figsize=(10, 5.5))
for p in order:
    ls = "--" if p == "baseline" else "-"
    plt.plot(mtus, get_series(p, "rx_mbps"), marker="o", linewidth=2.2, linestyle=ls, color=colors[p], label=labels[p])
plt.title("Зависимость пропускной способности от размера MTU (Москва ↔ Швеция)", fontsize=13, pad=12)
plt.xlabel("Размер MTU (байт)", fontsize=11)
plt.ylabel("Пропускная способность приемника (Мбит/с)", fontsize=11)
plt.xticks(mtus)
plt.ylim(0, 600)
plt.legend(loc="lower right", frameon=True)
plt.tight_layout()
plt.savefig("/root/coursetest/graphs/01_throughput_vs_mtu.png", dpi=200)
plt.close()

# 2. Время холодного старта и установившийся RTT (среднее по MTU 1000-1420)
plt.figure(figsize=(10, 5.5))
cold_vals, rtt_vals = [], []
for p in order:
    sub = [r for r in rows if r["protocol"] == p and r["mtu"] >= 1000]
    cold_vals.append(np.median([r["cold_setup_ms"] for r in sub]))
    rtt_vals.append(np.median([r["rtt_med_ms"] for r in sub]))

x = np.arange(len(order))
w = 0.36
b1 = plt.bar(x - w/2, cold_vals, w, label="Холодный старт (Handshake + 1-й RTT)", color="#1f77b4")
b2 = plt.bar(x + w/2, rtt_vals, w, label="Установившийся RTT (медиана)", color="#2ca02c")
for b in b1:
    plt.text(b.get_x() + b.get_width()/2, b.get_height() + 3, f"{b.get_height():.1f}", ha="center", va="bottom", fontsize=9)
for b in b2:
    plt.text(b.get_x() + b.get_width()/2, b.get_height() + 3, f"{b.get_height():.1f}", ha="center", va="bottom", fontsize=9)
plt.xticks(x, [labels[p] for p in order], rotation=18, ha="right", fontsize=9.5)
plt.ylabel("Задержка (мс)", fontsize=11)
plt.title("Сравнение задержки установки соединения и рабочего RTT", fontsize=13, pad=12)
plt.ylim(0, max(cold_vals) * 1.18)
plt.legend(frameon=True)
plt.tight_layout()
plt.savefig("/root/coursetest/graphs/02_latency_cold_vs_rtt.png", dpi=200)
plt.close()

# 3. Накладные расходы по дампам tcpdump (Step 11)
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2))
wire_ov = [5.50, 8.67, 5.73, 4.51, 9.40, 4.21]   # Измеренный Wire Overhead % (1 MB bulk)
proto_ov = [0.00, 4.66, 0.47, 0.47, 0.57, 0.19]  # Чистый оверхед протокола (для WG сверх TCP/IP)
small_tot = [2857, 5356, 7290, 7143, 13364, 4405] # Байт при 10x64B + Handshake

x = np.arange(len(order))
w = 0.36
bars1 = ax1.bar(x - w/2, wire_ov, w, label="Полный оверхед на проводе (%)", color="#4c72b0")
bars2 = ax1.bar(x + w/2, proto_ov, w, label="Оверхед инкапсуляции/TLS (%)", color="#dd8452")
for b in bars1:
    ax1.text(b.get_x() + b.get_width()/2, b.get_height() + 0.15, f"{b.get_height():.2f}%", ha="center", va="bottom", fontsize=8)
for b in bars2:
    ax1.text(b.get_x() + b.get_width()/2, b.get_height() + 0.15, f"{b.get_height():.2f}%", ha="center", va="bottom", fontsize=8)
ax1.set_xticks(x)
ax1.set_xticklabels([labels[p] for p in order], rotation=22, ha="right", fontsize=8.5)
ax1.set_ylabel("Накладные расходы (%)", fontsize=10.5)
ax1.set_title("Потоковая передача 1 МБ (MTU=1360)", fontsize=11.5)
ax1.set_ylim(0, 11.2)
ax1.legend(fontsize=8.5)

bars3 = ax2.bar(x, small_tot, 0.55, color=[colors[p] for p in order])
for b in bars3:
    ax2.text(b.get_x() + b.get_width()/2, b.get_height() + 220, f"{int(b.get_height())} Б", ha="center", va="bottom", fontsize=8.5)
ax2.set_xticks(x)
ax2.set_xticklabels([labels[p] for p in order], rotation=22, ha="right", fontsize=8.5)
ax2.set_ylabel("Суммарный трафик на проводе (байт)", fontsize=10.5)
ax2.set_title("Мелкие пакеты (10×64 Б + Handshake)", fontsize=11.5)
ax2.set_ylim(0, 15500)
fig.suptitle("Анализ накладных расходов протоколов (по дампам tcpdump)", fontsize=13, y=1.01)
plt.tight_layout()
plt.savefig("/root/coursetest/graphs/03_protocol_overhead.png", dpi=200, bbox_inches="tight")
plt.close()

# 4. Стабильность потока (CV%) и Джиттер vs MTU
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5))
for p in order:
    ls = "--" if p == "baseline" else "-"
    ax1.plot(mtus, get_series(p, "stability_cv_pct"), marker="s", linewidth=2, linestyle=ls, color=colors[p], label=labels[p])
    ax2.plot(mtus, get_series(p, "jitter_ms"), marker="^", linewidth=2, linestyle=ls, color=colors[p], label=labels[p])
ax1.set_title("Вариативность скорости (CV %, ниже = стабильнее)", fontsize=11.5)
ax1.set_xlabel("MTU (байт)")
ax1.set_ylabel("Коэффициент вариации CV (%)")
ax1.set_xticks(mtus)
ax1.legend(fontsize=8)

ax2.set_title("Джиттер задержки (Jitter)", fontsize=11.5)
ax2.set_xlabel("MTU (байт)")
ax2.set_ylabel("Джиттер (мс)")
ax2.set_xticks(mtus)
ax2.legend(fontsize=8)
plt.tight_layout()
plt.savefig("/root/coursetest/graphs/04_stability_and_jitter.png", dpi=200)
plt.close()

# 5. Нагрузка на CPU (1 vCPU) vs MTU
plt.figure(figsize=(10, 5.2))
for p in order:
    ls = "--" if p == "baseline" else "-"
    plt.plot(mtus, get_series(p, "cpu_pct"), marker="D", linewidth=2.2, linestyle=ls, color=colors[p], label=labels[p])
plt.title("Нагрузка на процессор клиента (1 vCPU) при разном размере MTU", fontsize=13, pad=12)
plt.xlabel("Размер MTU (байт)", fontsize=11)
plt.ylabel("Загрузка CPU (%)", fontsize=11)
plt.xticks(mtus)
plt.ylim(0, 50)
plt.legend(loc="upper right", frameon=True)
plt.tight_layout()
plt.savefig("/root/coursetest/graphs/05_cpu_usage_vs_mtu.png", dpi=200)
plt.close()

print("Generated graphs:")
for fn in sorted(os.listdir("/root/coursetest/graphs")):
    print(" -", fn)
