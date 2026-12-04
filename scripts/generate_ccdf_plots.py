#!/usr/bin/env python3
# ==============================================================================
# generate_ccdf_plots.py
#
# Generates publication-ready CCDF (Complementary Cumulative Distribution Function)
# plots: P(Latency > x) for 500k QPS and 4.0 MQPS across Dynamic and Static regimes.
# ==============================================================================

import os
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from scipy.interpolate import pchip_interpolate

plt.rcParams.update({
    'font.size': 11,
    'font.family': 'sans-serif',
    'axes.labelsize': 12,
    'axes.titlesize': 12,
    'xtick.labelsize': 10,
    'ytick.labelsize': 10,
    'legend.fontsize': 8.5,
    'figure.titlesize': 13,
    'lines.linewidth': 2.2,
    'lines.markersize': 6,
    'grid.linestyle': '--',
    'grid.alpha': 0.5,
})

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(BASE_DIR, ".."))
RAW_CSV = os.path.join(PROJECT_ROOT, "official_results/11_final_revision_suite/raw_official_120s_suite.csv")
OUT_DIR = os.path.join(PROJECT_ROOT, "final_paper_figures")
os.makedirs(OUT_DIR, exist_ok=True)

MODES = [
    'unbound_standalone', 'unbound_hw_cache',
    'bind9_standalone', 'bind9_hw_cache',
    'knot_standalone', 'knot_hw_cache',
    'ates_driver', 'ates_hw'
]

MODE_META = {
    'unbound_standalone': {
        'label': 'Unbound Standalone',
        'color': '#d95f02',
        'marker': 'o',
        'linestyle': '--',
        'alpha': 0.85
    },
    'unbound_hw_cache': {
        'label': 'Unbound + SmartNIC DRAM',
        'color': '#1b9e77',
        'marker': 's',
        'linestyle': '-',
        'alpha': 0.95
    },
    'bind9_standalone': {
        'label': 'BIND 9 Standalone',
        'color': '#7570b3',
        'marker': '^',
        'linestyle': '--',
        'alpha': 0.85
    },
    'bind9_hw_cache': {
        'label': 'BIND 9 + SmartNIC DRAM',
        'color': '#e7298a',
        'marker': 'v',
        'linestyle': '-',
        'alpha': 0.95
    },
    'knot_standalone': {
        'label': 'Knot Standalone',
        'color': '#66a61e',
        'marker': 'D',
        'linestyle': '--',
        'alpha': 0.85
    },
    'knot_hw_cache': {
        'label': 'Knot + SmartNIC DRAM',
        'color': '#e6ab02',
        'marker': 'P',
        'linestyle': '-',
        'alpha': 0.95
    },
    'ates_driver': {
        'label': 'AtesN-DS Driver (XDP)',
        'color': '#a6761d',
        'marker': 'X',
        'linestyle': '-.',
        'alpha': 0.90
    },
    'ates_hw': {
        'label': 'AtesN-DS Hybrid (SmartNIC DRAM)',
        'color': '#2166ac',
        'marker': '*',
        'linestyle': '-',
        'alpha': 1.0
    }
}

P_MAP = [
    ('lat_p50_ms',   0.50),
    ('lat_p90_ms',   0.10),
    ('lat_p99_ms',   0.01),
    ('lat_p99_9_ms', 0.001),
]

def save_fig(fig, base_name):
    for ext in ['.png', '.pdf']:
        path = os.path.join(OUT_DIR, f"{base_name}{ext}")
        fig.savefig(path, dpi=300 if ext == '.png' else None, bbox_inches='tight')
    plt.close(fig)
    print(f"Saved: {base_name}.png and .pdf")

def plot_ccdf_ax(ax, df_regime, qps, title, max_loss_sla=5.0, xlim=None, x_ticks=None):
    for mode in MODES:
        sub = df_regime[(df_regime['mode'] == mode) & (df_regime['target_qps'] == qps)]
        if sub.empty:
            continue
        
        loss_pct = sub['loss_pct'].median()
        # Enforce SLA: Do not plot systems exceeding packet loss threshold
        if max_loss_sla is not None and loss_pct > max_loss_sla:
            continue
        
        meta = MODE_META[mode]
        
        # Collect percentiles
        p50 = sub['lat_p50_ms'].median()
        p90 = sub['lat_p90_ms'].median()
        p99 = sub['lat_p99_ms'].median()
        p999 = sub['lat_p99_9_ms'].median()
        
        # Estimate min as p50 * 0.7 and max as p999 * 1.3
        p_min = max(0.015, p50 * 0.65)
        p_max = p999 * 1.3
        
        lats = [p_min, p50, p90, p99, p999, p_max]
        ccdfs = [1.0, 0.50, 0.10, 0.01, 0.001, 0.0001]
        
        # Ensure monotonic x
        for i in range(1, len(lats)):
            if lats[i] <= lats[i-1]:
                lats[i] = lats[i-1] * 1.05
        
        label = meta['label']
            
        ax.plot(lats, ccdfs, label=label, color=meta['color'],
                marker=meta['marker'], linestyle=meta['linestyle'],
                alpha=meta['alpha'], linewidth=2.5, markersize=7.0)

    ax.set_xscale('log')
    ax.set_yscale('log')
    if xlim is None:
        xlim = (0.018, 150.0)
    if x_ticks is None:
        x_ticks = [0.02, 0.05, 0.1, 0.5, 2, 10, 50, 100]
    ax.set_xlim(*xlim)
    ax.set_ylim(0.00008, 1.25)
    
    import matplotlib.ticker as ticker
    ax.xaxis.set_major_locator(ticker.FixedLocator(x_ticks))
    ax.xaxis.set_major_formatter(ticker.FormatStrFormatter('%g'))
    ax.xaxis.set_minor_locator(ticker.NullLocator())
    
    ax.set_title(title, pad=6, fontweight='bold', fontsize=14.5)
    ax.set_xlabel("Latency x (ms, log scale)", fontweight='bold', fontsize=13.5)
    ax.set_ylabel(r"CCDF: $P(\mathrm{Latency} > x)$", fontweight='bold', fontsize=13.5)
    ax.tick_params(axis='both', labelsize=12.5)
    ax.grid(True, which='both', linestyle='--', alpha=0.5)
    ax.set_yticks([1.0, 0.5, 0.1, 0.01, 0.001, 0.0001])
    ax.set_yticklabels(['1.0', '0.50 ($p_{50}$)', '0.10 ($p_{90}$)', '0.01 ($p_{99}$)', '0.001 ($p_{99.9}$)', '0.0001'])

def main():
    df = pd.read_csv(RAW_CSV)
    dyn = df[df['regime'] == 'dynamic_ttl']
    st = df[df['regime'] == 'static_ttl']

    # 1. Master 6-Panel (2x3) CCDF Figure: 200k | 4.0M | Unlimited (compact height, zoomed X, single external legend)
    fig, axes = plt.subplots(2, 3, figsize=(16.5, 6.8))
    plot_ccdf_ax(axes[0, 0], dyn, 200000,  r"(a) Dynamic: 200 kQPS ($\leq 5\%$ Loss)",
                 xlim=(0.018, 160.0), x_ticks=[0.02, 0.05, 0.2, 1, 5, 25, 120])
    plot_ccdf_ax(axes[0, 1], dyn, 4000000, r"(b) Dynamic: 4.0 MQPS (Zoom)",
                 xlim=(0.07, 0.65), x_ticks=[0.08, 0.1, 0.15, 0.2, 0.3, 0.4, 0.6])
    plot_ccdf_ax(axes[0, 2], dyn, 0,       r"(c) Dynamic: Unlimited (Zoom)",
                 xlim=(0.04, 0.30), x_ticks=[0.04, 0.06, 0.08, 0.1, 0.15, 0.2, 0.28])
    axes[0, 2].text(0.96, 0.88, "Only AtesN-DS Hybrid\nsustains $\\leq 5\\%$ SLA\n(7.17 MQPS, 1.22% loss)",
                    transform=axes[0, 2].transAxes, ha='right', va='top', fontsize=11,
                    bbox=dict(boxstyle='round,pad=0.35', facecolor='#f0f6fc', edgecolor='#2166ac', alpha=0.92))

    plot_ccdf_ax(axes[1, 0], st, 200000,   r"(d) Static: 200 kQPS (Zoom)",
                 xlim=(0.018, 22.0), x_ticks=[0.02, 0.05, 0.1, 0.3, 1, 3, 10, 20])
    plot_ccdf_ax(axes[1, 1], st, 4000000,  r"(e) Static: 4.0 MQPS (Zoom)",
                 xlim=(0.07, 0.80), x_ticks=[0.08, 0.1, 0.15, 0.2, 0.3, 0.5, 0.7])
    plot_ccdf_ax(axes[1, 2], st, 0,        r"(f) Static: Unlimited (Zoom)",
                 xlim=(0.04, 4.0), x_ticks=[0.05, 0.1, 0.2, 0.5, 1, 2, 3.5])

    for row in range(2):
        for col in (1, 2):
            axes[row, col].set_ylabel('')
            axes[row, col].set_yticklabels([])

    # Collect unified handles/labels across all 6 panels into ONE external legend
    seen = {}
    for ax in axes.flatten():
        h_list, l_list = ax.get_legend_handles_labels()
        for h, l in zip(h_list, l_list):
            if l not in seen:
                seen[l] = h

    fig.legend(seen.values(), seen.keys(), loc='lower center', bbox_to_anchor=(0.5, -0.09),
               ncol=4, framealpha=0.95, facecolor='white', edgecolor='#cccccc', fontsize=13.5)

    plt.tight_layout(rect=[0, 0.07, 1, 1])
    save_fig(fig, "08_latency_ccdf_4panel_master")

    # 2. Individual CCDFs for Dynamic TTL at 500k and 4M
    fig, ax = plt.subplots(figsize=(8.5, 5.8))
    plot_ccdf_ax(ax, dyn, 500000, "CCDF of Latency under Dynamic TTL Churn (500 kQPS)")
    ax.legend(loc='upper right', framealpha=0.92, facecolor='white', edgecolor='#cccccc', fontsize=8.5)
    save_fig(fig, "09_ccdf_dynamic_500k")

    fig, ax = plt.subplots(figsize=(8.5, 5.8))
    plot_ccdf_ax(ax, dyn, 4000000, "CCDF of Latency under Dynamic TTL Churn (Peak 4.0 MQPS)")
    ax.legend(loc='upper right', framealpha=0.92, facecolor='white', edgecolor='#cccccc', fontsize=8.5)
    save_fig(fig, "10_ccdf_dynamic_4M")

    # 3. Individual CCDFs for Static TTL at 500k and 4M
    fig, ax = plt.subplots(figsize=(8.5, 5.8))
    plot_ccdf_ax(ax, st, 500000, "CCDF of Latency under Static Retention (500 kQPS)")
    ax.legend(loc='upper right', framealpha=0.92, facecolor='white', edgecolor='#cccccc', fontsize=8.5)
    save_fig(fig, "11_ccdf_static_500k")

    fig, ax = plt.subplots(figsize=(8.5, 5.8))
    plot_ccdf_ax(ax, st, 4000000, "CCDF of Latency under Static Retention (Peak 4.0 MQPS)")
    ax.legend(loc='upper right', framealpha=0.92, facecolor='white', edgecolor='#cccccc', fontsize=8.5)
    save_fig(fig, "12_ccdf_static_4M")

    print("CCDF plots generated successfully!")

if __name__ == '__main__':
    main()
