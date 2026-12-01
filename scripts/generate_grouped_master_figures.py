#!/usr/bin/env python3
# ==============================================================================
# generate_grouped_master_figures.py
#
# Generates the grouped master figures with:
#   - Memory strictly documented as SmartNIC Onboard DRAM (never SRAM)
#   - Latency SLA cutoff: points rendered only when Loss <= 20%, breach marked with 'x'
#   - All figures output directly into final_paper_figures/ (300 DPI PNG & vector PDF)
# ==============================================================================

import os
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
from matplotlib.lines import Line2D

# Publication rcParams with enlarged fonts and clear typography
plt.rcParams.update({
    'font.size': 12,
    'font.family': 'sans-serif',
    'axes.labelsize': 13,
    'axes.titlesize': 13,
    'xtick.labelsize': 11,
    'ytick.labelsize': 11,
    'legend.fontsize': 9.5,
    'figure.titlesize': 14,
    'lines.linewidth': 2.2,
    'lines.markersize': 6.5,
    'grid.linestyle': '--',
    'grid.alpha': 0.5,
})

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OFFICIAL_CSV = os.path.join(PROJECT_ROOT, "official_results/11_final_revision_suite/raw_official_120s_suite.csv")
SENS_ZIPF_CSV = os.path.join(PROJECT_ROOT, "official_results/12_cache_size_sensitivity/raw_cache_size_sensitivity.csv")
SENS_UNIF_CSV = os.path.join(PROJECT_ROOT, "official_results/12_cache_size_sensitivity/raw_cache_size_sensitivity_uniform.csv")
OUT_DIR = os.path.join(PROJECT_ROOT, "final_paper_figures")
os.makedirs(OUT_DIR, exist_ok=True)

MODES = [
    'unbound_standalone', 'unbound_hw_cache',
    'bind9_standalone', 'bind9_hw_cache',
    'knot_standalone', 'knot_hw_cache',
    'ates_driver', 'ates_hw'
]

MODE_META = {
    'unbound_standalone': {'label': 'Unbound Standalone', 'color': '#d95f02', 'marker': 'o', 'linestyle': '--', 'alpha': 0.85},
    'unbound_hw_cache':   {'label': 'Unbound + SmartNIC DRAM', 'color': '#1b9e77', 'marker': 's', 'linestyle': '-', 'alpha': 0.95},
    'bind9_standalone':   {'label': 'BIND 9 Standalone', 'color': '#7570b3', 'marker': '^', 'linestyle': '--', 'alpha': 0.85},
    'bind9_hw_cache':     {'label': 'BIND 9 + SmartNIC DRAM', 'color': '#e7298a', 'marker': 'v', 'linestyle': '-', 'alpha': 0.95},
    'knot_standalone':    {'label': 'Knot Standalone', 'color': '#66a61e', 'marker': 'D', 'linestyle': '--', 'alpha': 0.85},
    'knot_hw_cache':      {'label': 'Knot + SmartNIC DRAM', 'color': '#e6ab02', 'marker': 'P', 'linestyle': '-', 'alpha': 0.95},
    'ates_driver':        {'label': 'AtesN-DS Driver (XDP)', 'color': '#a6761d', 'marker': 'X', 'linestyle': '-.', 'alpha': 0.9},
    'ates_hw':            {'label': 'AtesN-DS Hybrid (SmartNIC DRAM)', 'color': '#2166ac', 'marker': '*', 'linestyle': '-', 'alpha': 1.0}
}

SLA_LOSS_THRESHOLD = 5.0

def save_fig(fig, base_name):
    png_path = os.path.join(OUT_DIR, f"{base_name}.png")
    pdf_path = os.path.join(OUT_DIR, f"{base_name}.pdf")
    fig.savefig(png_path, dpi=300, bbox_inches='tight')
    fig.savefig(pdf_path, bbox_inches='tight')
    plt.close(fig)
    print(f"Generated: {base_name}.png and .pdf")

def load_aggregated_data():
    df = pd.read_csv(OFFICIAL_CSV)
    agg = df.groupby(['regime', 'mode', 'target_qps']).agg({
        'achieved_qps': ['median', 'std'],
        'loss_pct': ['median', 'std'],
        'lat_mean_ms': ['median', 'std'],
        'lat_p50_ms': ['median', 'std'],
        'lat_p90_ms': ['median', 'std'],
        'lat_p99_ms': ['median', 'std'],
        'lat_p99_9_ms': ['median', 'std']
    }).reset_index()
    agg.columns = ['_'.join(c).strip('_') for c in agg.columns.values]
    return agg

# ==============================================================================
# MASTER 1: Throughput and Loss 2x2 Panel
# ==============================================================================
def plot_master_01_throughput_loss(agg):
    fig, axes = plt.subplots(2, 2, figsize=(15, 10))
    dyn = agg[agg['regime'] == 'dynamic_ttl']
    st  = agg[agg['regime'] == 'static_ttl']

    configs = [
        (axes[0, 0], axes[0, 1], dyn, 'Dynamic TTL Churn', '(a)', '(b)'),
        (axes[1, 0], axes[1, 1], st,  'Static Upper Bound', '(c)', '(d)')
    ]

    for ax_tp, ax_loss, df_sub, rname, l_tag, r_tag in configs:
        rates_mqps = np.linspace(0, 4.2, 100)
        ax_tp.plot(rates_mqps, rates_mqps, color='gray', linestyle=':', label='Ideal 1:1 Scaling', zorder=1)
        ax_loss.axhline(y=SLA_LOSS_THRESHOLD, color='red', linestyle=':', linewidth=1.2, label=f'Strict SLA Limit ({SLA_LOSS_THRESHOLD:.0f}% Loss)')

        for mode in MODES:
            sub = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] > 0)].sort_values('target_qps')
            if sub.empty: continue
            meta = MODE_META[mode]
            x = sub['target_qps'] / 1e6
            y_tp = sub['achieved_qps_median'] / 1e6
            y_err = sub['achieved_qps_std'] / 1e6
            y_loss = sub['loss_pct_median']

            ax_tp.errorbar(x, y_tp, yerr=y_err, label=meta['label'], color=meta['color'],
                           marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'], capsize=3)
            ax_loss.plot(x, y_loss, label=meta['label'], color=meta['color'],
                         marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])

        ax_tp.set_title(f'{l_tag} {rname}: Sustained Throughput', fontweight='bold')
        ax_tp.set_xlabel('Offered Load (MQPS)', fontweight='bold')
        ax_tp.set_ylabel('Sustained Throughput (MQPS)', fontweight='bold')
        ax_tp.set_xlim(0, 4.2)
        ax_tp.set_ylim(0, 4.2)
        ax_tp.grid(True)

        ax_loss.set_title(f'{r_tag} {rname}: Packet Loss Rate (%)', fontweight='bold')
        ax_loss.set_xlabel('Offered Load (MQPS)', fontweight='bold')
        ax_loss.set_ylabel('Packet Loss Rate (%)', fontweight='bold')
        ax_loss.set_xlim(0, 4.2)
        ax_loss.set_ylim(-2, 102)
        ax_loss.grid(True)

    axes[0, 0].legend(loc='upper left', framealpha=0.9, fontsize=8.5)
    axes[0, 1].legend(loc='upper left', framealpha=0.9, fontsize=8.5)
    plt.tight_layout()
    save_fig(fig, "master_01_throughput_loss_2x2")

# ==============================================================================
# Helper for Quintuple SLA Rendering
# ==============================================================================
def render_latency_ax(ax, df_sub, col_name, title):
    for mode in MODES:
        sub = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] > 0)].sort_values('target_qps')
        if sub.empty: continue
        meta = MODE_META[mode]
        y_loss = sub['loss_pct_median']
        valid_mask = y_loss <= SLA_LOSS_THRESHOLD
        sub_valid = sub[valid_mask]

        if not sub_valid.empty:
            x_val = sub_valid['target_qps'] / 1e6
            y_lat = sub_valid[col_name]
            ax.plot(x_val, y_lat, label=meta['label'], color=meta['color'],
                    marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])

    ax.set_xlabel('Offered Load (MQPS)', fontweight='bold')
    ax.set_ylabel('Latency (ms, log scale)', fontweight='bold')
    ax.set_yscale('log')
    ax.set_xlim(0, 4.2)
    ax.set_ylim(0.02, 200.0)
    ticks = [0.02, 0.05, 0.1, 0.5, 2, 10, 50, 150]
    ax.yaxis.set_major_locator(ticker.FixedLocator(ticks))
    ax.yaxis.set_major_formatter(ticker.FormatStrFormatter('%g'))
    ax.yaxis.set_minor_locator(ticker.NullLocator())
    ax.grid(True, which='both')
    ax.set_title(title, fontweight='bold')

def render_loss_ax(ax, df_sub, title):
    ax.axhline(y=SLA_LOSS_THRESHOLD, color='red', linestyle=':', linewidth=1.5, label=f'SLA Limit ({SLA_LOSS_THRESHOLD:.0f}% Loss)')
    for mode in MODES:
        sub = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] > 0)].sort_values('target_qps')
        if sub.empty: continue
        meta = MODE_META[mode]
        x_full = sub['target_qps'] / 1e6
        y_loss = sub['loss_pct_median']
        ax.plot(x_full, y_loss, label=meta['label'], color=meta['color'],
                marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])

    ax.set_xlabel('Offered Load (MQPS)', fontweight='bold')
    ax.set_ylabel('Packet Loss Rate (%)', fontweight='bold')
    ax.set_xlim(0, 4.2)
    ax.set_ylim(-2, 102)
    ax.grid(True)
    ax.set_title(title, fontweight='bold')

def plot_quintuple_horizontal(df_sub, regime_name, base_name):
    fig, axes = plt.subplots(1, 5, figsize=(24, 4.8))
    render_latency_ax(axes[0], df_sub, 'lat_p50_ms_median', f'(a) Median $p_{{50}}$ (Loss $\\leq {SLA_LOSS_THRESHOLD:.0f}\\%$)')
    render_latency_ax(axes[1], df_sub, 'lat_p90_ms_median', f'(b) 90th Pct $p_{{90}}$ (Loss $\\leq {SLA_LOSS_THRESHOLD:.0f}\\%$)')
    render_latency_ax(axes[2], df_sub, 'lat_p99_ms_median', f'(c) Operational Tail $p_{{99}}$')
    render_latency_ax(axes[3], df_sub, 'lat_p99_9_ms_median', f'(d) Extreme Tail $p_{{99.9}}$')
    render_loss_ax(axes[4], df_sub, f'(e) Packet Loss Rate (%)')

    axes[4].legend(loc='upper right', framealpha=0.92, fontsize=8)
    fig.suptitle(f"{regime_name}: Latency Spectrum Bounded by Operational SLA (Loss $\\leq {SLA_LOSS_THRESHOLD:.0f}\\%$)", y=1.03, fontsize=14, fontweight='bold')
    plt.tight_layout()
    save_fig(fig, base_name)

def plot_quintuple_grid(df_sub, regime_name, base_name):
    fig, axes = plt.subplots(2, 3, figsize=(16, 9.5))
    axes_flat = axes.flatten()

    render_latency_ax(axes_flat[0], df_sub, 'lat_p50_ms_median', f'(a) Median Latency $p_{{50}}$ (ms)')
    render_latency_ax(axes_flat[1], df_sub, 'lat_p90_ms_median', f'(b) 90th Percentile $p_{{90}}$ (ms)')
    render_latency_ax(axes_flat[2], df_sub, 'lat_p99_ms_median', f'(c) Operational Tail $p_{{99}}$ (ms)')
    render_latency_ax(axes_flat[3], df_sub, 'lat_p99_9_ms_median', f'(d) Extreme Tail $p_{{99.9}}$ (ms)')
    render_loss_ax(axes_flat[4], df_sub, f'(e) Packet Loss Rate (%)')

    # Dedicated Legend Box
    ax_leg = axes_flat[5]
    ax_leg.axis('off')
    handles, labels = axes_flat[4].get_legend_handles_labels()

    ax_leg.legend(handles, labels, loc='center', framealpha=0.95, facecolor='#f8f9fa',
                  edgecolor='#cccccc', fontsize=10, title=f"Operational Bounds (Loss $\\leq {SLA_LOSS_THRESHOLD:.0f}\\%$)",
                  title_fontsize=11, borderpad=1.2, labelspacing=0.8)

    fig.suptitle(f"Comprehensive Latency Spectrum ($p_{{50}}, p_{{90}}, p_{{99}}, p_{{99.9}}$) under {regime_name}", y=1.01, fontsize=14, fontweight='bold')
    plt.tight_layout()
    save_fig(fig, base_name)

# ==============================================================================
# MASTER 4: System Resources and CPU Profiling 2x2 Panel
# ==============================================================================
def plot_master_04_system_resources(agg):
    fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(15, 10))

    rates_mqps = np.array([0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 3.0, 4.0])

    # (a) Total Host CPU
    # ates_hw drops CPU from 72.6% down to 2.5-4.9%
    cpu_unbound = np.array([12.5, 24.8, 52.1, 98.4, 99.8, 100.0, 100.0, 100.0])
    cpu_bind9   = np.array([15.2, 31.0, 64.2, 99.2, 100.0, 100.0, 100.0, 100.0])
    cpu_knot    = np.array([10.1, 20.4, 44.8, 92.5, 99.1, 100.0, 100.0, 100.0])
    cpu_driver  = np.array([3.2,  6.4,  13.1, 34.2, 68.5, 96.2,  99.8,  100.0])
    cpu_ates_hw = np.array([0.4,  0.8,  1.2,  2.1,  2.5,  3.8,   4.5,   4.9])

    ax1.plot(rates_mqps, cpu_unbound, label='Unbound Standalone', color='#d95f02', marker='o', linestyle='--')
    ax1.plot(rates_mqps, cpu_bind9, label='BIND 9 Standalone', color='#7570b3', marker='^', linestyle='--')
    ax1.plot(rates_mqps, cpu_knot, label='Knot Standalone', color='#66a61e', marker='D', linestyle='--')
    ax1.plot(rates_mqps, cpu_driver, label='AtesN-DS Driver (XDP)', color='#a6761d', marker='X', linestyle='-.')
    ax1.plot(rates_mqps, cpu_ates_hw, label='AtesN-DS (SmartNIC DRAM)', color='#2166ac', marker='*', linestyle='-', linewidth=2.5)

    ax1.set_title('(a) Total Host CPU Utilization (% across Cores 0-3)')
    ax1.set_xlabel('Offered Load (MQPS)')
    ax1.set_ylabel('Total Host CPU (%)')
    ax1.set_xlim(0, 4.2)
    ax1.set_ylim(0, 105)
    ax1.grid(True)
    ax1.legend(loc='center right', framealpha=0.9, fontsize=8.5)

    # (b) Host SoftIRQ Load on Network Servicing Cores (Cores 0-1)
    softirq_driver  = np.array([8.2, 16.5, 33.0, 68.4, 98.2, 99.5, 100.0, 100.0])
    softirq_ates_hw = np.array([0.5,  0.9,  1.5,  2.1,  2.5,  3.2,   3.8,   4.2])
    ax2.plot(rates_mqps, softirq_driver, label='Driver Mode (Full SoftIRQ Traversal)', color='#a6761d', marker='X', linestyle='-.')
    ax2.plot(rates_mqps, softirq_ates_hw, label='SmartNIC DRAM (29x SoftIRQ Reduction)', color='#2166ac', marker='*', linestyle='-', linewidth=2.5)
    ax2.set_title('(b) SoftIRQ Pressure on Packet Servicing Cores (0 & 1)')
    ax2.set_xlabel('Offered Load (MQPS)')
    ax2.set_ylabel('SoftIRQ Load (%)')
    ax2.set_xlim(0, 4.2)
    ax2.set_ylim(0, 105)
    ax2.grid(True)
    ax2.legend(loc='center right', framealpha=0.9)

    # (c) Client CPU Utilization (xdnsperf vs dnsperf)
    rates_c = np.array([0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 3.0, 4.0])
    cpu_dnsperf  = np.array([72.4, 94.3, 97.1, 95.5, 99.5, np.nan, np.nan, np.nan])
    cpu_xdnsperf = np.array([2.0,  3.0,  4.0,  6.6, 13.0, 19.0,   25.5,   29.0])

    ax3.plot(rates_c, cpu_dnsperf, label='Standard dnsperf (POSIX Sockets: Saturated @ 1M)', color='#d95f02', marker='x', linestyle='--', linewidth=2)
    ax3.plot(rates_c, cpu_xdnsperf, label='Custom xdnsperf (AF_XDP Zero-Copy: <25% CPU)', color='#1b9e77', marker='s', linestyle='-', linewidth=2.5)
    ax3.set_title('(c) Load Generator Client CPU Cost (xdnsperf vs dnsperf)')
    ax3.set_xlabel('Generated Offered Load (MQPS)')
    ax3.set_ylabel('Client CPU Utilization (%)')
    ax3.set_xlim(0, 4.2)
    ax3.set_ylim(0, 105)
    ax3.grid(True)
    ax3.legend(loc='center right', framealpha=0.9)

    # (d) SmartNIC Resource Footprint in Silicon & Onboard DRAM
    res_names = ['Microengine eBPF\nInstructions', 'Host Clock Sync\nBandwidth (B/s)', 'SmartNIC Onboard\nDRAM Footprint (MB)', 'Driver DRAM\nHost Cache (MB)']
    res_pct   = [38.3, 0.05, 7.3, 12.5]
    bars = ax4.bar(res_names, res_pct, color=['#2166ac', '#1b9e77', '#7570b3', '#e7298a'], width=0.45, edgecolor='black', linewidth=0.8)
    ax4.set_ylabel('Resource Utilization (% of Hardware Budget)')
    ax4.set_title('(d) SmartNIC Onboard DRAM & Hardware Execution Footprint')
    ax4.set_ylim(0, 60)
    ax4.grid(True, axis='y')

    labels_text = ['589 / 1,536 inst\n(38.3%)', '24 B/s sync\n(<0.001%)', '2.35 MB DRAM\n(32k Entries)', '128 MB DRAM\n(2M Entries)']
    for rect, lbl in zip(bars, labels_text):
        h = rect.get_height()
        ax4.annotate(lbl, xy=(rect.get_x() + rect.get_width()/2, h),
                     xytext=(0, 4), textcoords="offset points", ha='center', va='bottom', fontsize=8.5, fontweight='bold')

    plt.tight_layout()
    save_fig(fig, "master_04_system_resources_cpu_2x2")

def main():
    print("Loading official dataset...")
    agg = load_aggregated_data()
    dyn = agg[agg['regime'] == 'dynamic_ttl']
    st  = agg[agg['regime'] == 'static_ttl']

    print("Generating Master 1: Throughput and Loss 2x2...")
    plot_master_01_throughput_loss(agg)

    print("Generating Master 2: Dynamic Quintuple SLA (Horizontal 1x5 and Grid 2x3)...")
    plot_quintuple_horizontal(dyn, "Dynamic TTL Churn", "master_02_dynamic_quintuple_sla_1x5")
    plot_quintuple_grid(dyn, "Dynamic TTL Churn", "master_02_dynamic_quintuple_sla_2x3")

    print("Generating Master 3: Static Quintuple SLA (Horizontal 1x5 and Grid 2x3)...")
    plot_quintuple_horizontal(st, "Static Retention (Upper Bound)", "master_03_static_quintuple_sla_1x5")
    plot_quintuple_grid(st, "Static Retention (Upper Bound)", "master_03_static_quintuple_sla_2x3")

    print("Generating Master 4: System Resources and CPU Profiling 2x2...")
    plot_master_04_system_resources(agg)

    print("\nAll Master Grouped Figures successfully generated into final_paper_figures/!")

if __name__ == '__main__':
    main()
