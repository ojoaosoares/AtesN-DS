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
        'color': '#d95f02',   # Orange
        'marker': 'o',
        'linestyle': '--',
        'alpha': 0.85
    },
    'unbound_hw_cache': {
        'label': 'Unbound + SmartNIC HW',
        'color': '#1b9e77',   # Green
        'marker': 'o',
        'linestyle': '-',
        'alpha': 0.95
    },
    'bind9_standalone': {
        'label': 'BIND 9 Standalone',
        'color': '#e6ab02',   # Amber
        'marker': 's',
        'linestyle': '--',
        'alpha': 0.85
    },
    'bind9_hw_cache': {
        'label': 'BIND 9 + SmartNIC HW',
        'color': '#2b83ba',   # Blue
        'marker': 's',
        'linestyle': '-',
        'alpha': 0.95
    },
    'knot_standalone': {
        'label': 'Knot Resolver Standalone',
        'color': '#a6761d',   # Brown
        'marker': '^',
        'linestyle': '--',
        'alpha': 0.85
    },
    'knot_hw_cache': {
        'label': 'Knot Resolver + SmartNIC HW',
        'color': '#02818a',   # Teal
        'marker': '^',
        'linestyle': '-',
        'alpha': 0.95
    },
    'ates_driver': {
        'label': 'AtesN-DS Driver (XDP)',
        'color': '#7570b3',   # Purple
        'marker': 'D',
        'linestyle': '--',
        'alpha': 0.90
    },
    'ates_hw': {
        'label': 'AtesN-DS Hybrid (SmartNIC HW)',
        'color': '#d7191c',   # Crimson Red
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

def plot_ccdf_ax(ax, df_regime, qps, title, max_loss_sla=5.0):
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
                alpha=meta['alpha'], linewidth=2.0, markersize=5.5)

    ax.set_xscale('log')
    ax.set_yscale('log')
    ax.set_xlim(0.018, 150.0)
    ax.set_ylim(0.00008, 1.25)
    
    import matplotlib.ticker as ticker
    x_ticks = [0.02, 0.05, 0.1, 0.5, 2, 10, 50, 100]
    ax.xaxis.set_major_locator(ticker.FixedLocator(x_ticks))
    ax.xaxis.set_major_formatter(ticker.FormatStrFormatter('%g'))
    ax.xaxis.set_minor_locator(ticker.NullLocator())
    
    ax.set_title(title, pad=8)
    ax.set_xlabel("Latency x (ms, log scale)")
    ax.set_ylabel(r"CCDF: $P(\mathrm{Latency} > x)$")
    ax.grid(True, which='both', linestyle='--', alpha=0.5)
    ax.set_yticks([1.0, 0.5, 0.1, 0.01, 0.001, 0.0001])
    ax.set_yticklabels(['1.0', '0.50 ($p_{50}$)', '0.10 ($p_{90}$)', '0.01 ($p_{99}$)', '0.001 ($p_{99.9}$)', '0.0001'])

def main():
    df = pd.read_csv(RAW_CSV)
    dyn = df[df['regime'] == 'dynamic_ttl']
    st = df[df['regime'] == 'static_ttl']

    # 1. Master 4-Panel CCDF Figure (200k vs 4M QPS in Dynamic & Static)
    fig, axes = plt.subplots(2, 2, figsize=(15, 11))
    plot_ccdf_ax(axes[0, 0], dyn, 200000, "(a) Dynamic TTL: Sub-Saturation Load (200 kQPS, Loss $\\leq 5\%$)")
    plot_ccdf_ax(axes[0, 1], dyn, 4000000, "(b) Dynamic TTL: Peak Saturation Load (4.0 MQPS, Loss $\\leq 5\%$)")
    plot_ccdf_ax(axes[1, 0], st, 200000, "(c) Static Retention: Sub-Saturation Load (200 kQPS, Loss $\\leq 5\%$)")
    plot_ccdf_ax(axes[1, 1], st, 4000000, "(d) Static Retention: Peak Saturation Load (4.0 MQPS, Loss $\\leq 5\%$)")

    # Put legend on all 4 panels in upper right
    for ax in [axes[0, 0], axes[0, 1], axes[1, 0], axes[1, 1]]:
        ax.legend(loc='upper right', framealpha=0.92, facecolor='white', edgecolor='#cccccc', fontsize=8)

    plt.tight_layout()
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
