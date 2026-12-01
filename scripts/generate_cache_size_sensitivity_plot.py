#!/usr/bin/env python3
# ==============================================================================
# generate_cache_size_sensitivity_plot.py
#
# Gera gráficos com qualidade de publicação (300 DPI PNG & PDF vetorial)
# para o estudo de Sensibilidade ao Tamanho da Cache na SmartNIC (ates_hw)
# ==============================================================================

import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CSV_PATH = os.path.join(PROJECT_ROOT, "official_results/12_cache_size_sensitivity/raw_cache_size_sensitivity.csv")
OUT_DIR = os.path.join(PROJECT_ROOT, "figures_revision_final")
os.makedirs(OUT_DIR, exist_ok=True)

plt.rcParams.update({
    'font.family': 'serif',
    'font.size': 11,
    'axes.labelsize': 12,
    'axes.titlesize': 12,
    'xtick.labelsize': 10,
    'ytick.labelsize': 10,
    'legend.fontsize': 10,
    'figure.titlesize': 13,
    'grid.alpha': 0.4,
    'grid.linestyle': '--'
})

df = pd.read_csv(CSV_PATH)
grp = df.groupby(['cache_size', 'target_qps']).agg({
    'achieved_qps': ['mean', 'std'],
    'loss_pct': 'mean',
    'lat_p50_ms': 'mean',
    'lat_p90_ms': 'mean',
    'lat_p99_ms': 'mean'
}).reset_index()

grp.columns = ['cache_size', 'target_qps', 'qps_mean', 'qps_std', 'loss_pct', 'p50_ms', 'p90_ms', 'p99_ms']

sizes = sorted(grp['cache_size'].unique())
size_labels = [f"{s//1024}k" for s in sizes]
x_pos = np.arange(len(sizes))

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5))

# --- Panel 1: Median Latency (p50 in us) vs Cache Size ---
colors = {0: '#1b9e77', 4000000: '#d95f02', 2000000: '#7570b3'}
labels = {0: 'Unlimited (Line Rate)', 4000000: '4.0 MQPS Target', 2000000: '2.0 MQPS Target'}
markers = {0: 'o', 4000000: 's', 2000000: '^'}

for rate in [0, 4000000, 2000000]:
    sub = grp[grp['target_qps'] == rate].sort_values('cache_size')
    y_p50_us = sub['p50_ms'] * 1000.0
    ax1.plot(x_pos, y_p50_us, marker=markers[rate], color=colors[rate], linewidth=2.0,
             markersize=7, label=labels[rate])

ax1.set_xticks(x_pos)
ax1.set_xticklabels(size_labels)
ax1.set_xlabel('SmartNIC Onboard Cache Entries (L1 Table Size)')
ax1.set_ylabel('Median Latency $p_{50}$ ($\mu$s)')
ax1.set_title('(a) Response Latency Sensitivity ($p_{50}$)')
ax1.grid(True)
ax1.legend(framealpha=0.9)
ax1.set_ylim(70, 185)

# --- Panel 2: Achieved Throughput vs Cache Size ---
for rate in [0, 4000000, 2000000]:
    sub = grp[grp['target_qps'] == rate].sort_values('cache_size')
    y_mqps = sub['qps_mean'] / 1e6
    y_err = sub['qps_std'] / 1e6
    ax2.errorbar(x_pos, y_mqps, yerr=y_err, marker=markers[rate], color=colors[rate],
                 linewidth=2.0, markersize=7, capsize=4, label=labels[rate])

ax2.set_xticks(x_pos)
ax2.set_xticklabels(size_labels)
ax2.set_xlabel('SmartNIC Onboard Cache Entries (L1 Table Size)')
ax2.set_ylabel('Sustained Throughput (MQPS)')
ax2.set_title('(b) Throughput Scaling Across L1 Capacities')
ax2.grid(True)
ax2.legend(framealpha=0.9, loc='center right')
ax2.set_ylim(0, 8.0)

plt.tight_layout()
png_out = os.path.join(OUT_DIR, "08_cache_size_sensitivity_panel.png")
pdf_out = os.path.join(OUT_DIR, "08_cache_size_sensitivity_panel.pdf")
plt.savefig(png_out, dpi=300)
plt.savefig(pdf_out)
plt.close()

print(f"Generated: {png_out}")
print(f"Generated: {pdf_out}")
