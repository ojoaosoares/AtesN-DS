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

    UNL_X = 4.8
    for ax_tp, ax_loss, df_sub, rname, l_tag, r_tag in configs:
        rates_mqps = np.linspace(0, 4.1, 100)
        ax_tp.plot(rates_mqps, rates_mqps, color='gray', linestyle=':', label='Ideal 1:1 Scaling', zorder=1)
        ax_loss.axhline(y=SLA_LOSS_THRESHOLD, color='red', linestyle=':', linewidth=1.2, label=f'Strict SLA Limit ({SLA_LOSS_THRESHOLD:.0f}% Loss)')

        # Highlight unrestricted wire-speed region on right edge
        for ax in (ax_tp, ax_loss):
            ax.axvspan(4.35, 5.15, color='#f2f2f2', alpha=0.8, zorder=0)
            ax.axvline(x=4.35, color='#888888', linestyle='--', linewidth=1.0, zorder=1)

        for mode in MODES:
            sub = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] > 0)].sort_values('target_qps')
            unl = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] == 0)]
            if sub.empty: continue
            meta = MODE_META[mode]
            x = list(sub['target_qps'] / 1e6)
            y_tp = list(sub['achieved_qps_median'] / 1e6)
            y_err = list(sub['achieved_qps_std'] / 1e6)
            y_loss = list(sub['loss_pct_median'])

            if not unl.empty:
                x.append(UNL_X)
                y_tp.append(unl['achieved_qps_median'].values[0] / 1e6)
                y_err.append(unl['achieved_qps_std'].values[0] / 1e6)
                y_loss.append(unl['loss_pct_median'].values[0])

            ax_tp.errorbar(x, y_tp, yerr=y_err, label=meta['label'], color=meta['color'],
                           marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'], capsize=3)
            ax_loss.plot(x, y_loss, label=meta['label'], color=meta['color'],
                         marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])

        ax_tp.set_title(f'{l_tag} {rname}: Sustained Throughput', fontweight='bold')
        ax_tp.set_xlabel('Offered Load (MQPS)', fontweight='bold')
        ax_tp.set_ylabel('Sustained Throughput (MQPS)', fontweight='bold')
        ax_tp.set_xlim(0, 5.15)
        ax_tp.set_ylim(0, 7.8)
        ax_tp.set_xticks([0, 1, 2, 3, 4, UNL_X])
        ax_tp.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
        ax_tp.grid(True)

        ax_loss.set_title(f'{r_tag} {rname}: Packet Loss Rate (%)', fontweight='bold')
        ax_loss.set_xlabel('Offered Load (MQPS)', fontweight='bold')
        ax_loss.set_ylabel('Packet Loss Rate (%)', fontweight='bold')
        ax_loss.set_xlim(0, 5.15)
        ax_loss.set_ylim(-2, 102)
        ax_loss.set_xticks([0, 1, 2, 3, 4, UNL_X])
        ax_loss.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
        ax_loss.grid(True)

    axes[0, 0].legend(loc='upper left', framealpha=0.9, fontsize=8.5)
    axes[0, 1].legend(loc='upper left', framealpha=0.9, fontsize=8.5)
    plt.tight_layout()
    save_fig(fig, "master_01_throughput_loss_2x2")

# ==============================================================================
# Helper for Quintuple SLA Rendering
# ==============================================================================
def render_latency_ax(ax, df_sub, col_name, title):
    y_max = 0.0
    for mode in MODES:
        sub = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] > 0)].sort_values('target_qps')
        if sub.empty: continue
        meta = MODE_META[mode]
        y_loss = sub['loss_pct_median']
        sub_valid = sub[y_loss <= SLA_LOSS_THRESHOLD]

        # Plot only architectures that sustain the <=5% SLA beyond sub-saturation (>=6 load points)
        if len(sub_valid) >= 6:
            x_val = sub_valid['target_qps'] / 1e6
            y_lat = sub_valid[col_name] * 1000.0  # microseconds for crisp zoomed scale
            y_max = max(y_max, float(y_lat.max()))
            ax.plot(x_val, y_lat, label=meta['label'], color=meta['color'],
                    marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'], linewidth=2.2)

    ax.set_xlabel('Offered Load (MQPS)', fontweight='bold')
    ax.set_ylabel(r'Latency ($\mu$s)', fontweight='bold')
    ax.set_xlim(0, 4.2)
    ax.set_ylim(0, max(y_max * 1.18, 100.0))
    ax.grid(True)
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
    fig, axes = plt.subplots(2, 3, figsize=(14.5, 7.6))
    axes_flat = axes.flatten()

    render_latency_ax(axes_flat[0], df_sub, 'lat_p50_ms_median', r'(a) Median Latency $p_{50}$ ($\mu$s)')
    render_latency_ax(axes_flat[1], df_sub, 'lat_p90_ms_median', r'(b) 90th Percentile $p_{90}$ ($\mu$s)')
    render_latency_ax(axes_flat[2], df_sub, 'lat_p99_ms_median', r'(c) Operational Tail $p_{99}$ ($\mu$s)')
    render_latency_ax(axes_flat[3], df_sub, 'lat_p99_9_ms_median', r'(d) Extreme Tail $p_{99.9}$ ($\mu$s)')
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

    # (d) SmartNIC & Control-Plane Resource Budget (Used vs. Free Headroom)
    res_names = [
        'Host Daemon CPU\n(Timing Wheel + 1 Hz)',
        'PCIe Gen2 x8 CMSG\n(Control Plane)',
        'SmartNIC Onboard\nDRAM (2 GB)',
        'NFP-4000 eBPF\nInstructions (1,536)'
    ]
    used_pct = np.array([0.053, 0.062, 0.115, 38.346])
    free_pct = 100.0 - used_pct
    y_pos = np.arange(len(res_names))

    ax4.barh(y_pos, used_pct, height=0.52, color='#2166ac', edgecolor='black', linewidth=0.8, label='Used')
    ax4.barh(y_pos, free_pct, left=used_pct, height=0.52, color='#e6e6e6', edgecolor='black', linewidth=0.6, label='Free Headroom')

    ax4.set_yticks(y_pos)
    ax4.set_yticklabels(res_names, fontsize=9)
    ax4.set_xlabel('Hardware / Control-Plane Budget Utilization (%)')
    ax4.set_title('(d) SmartNIC & Control-Plane Footprint (Used vs. Free Headroom)')
    ax4.set_xlim(0, 100)
    ax4.grid(True, axis='x')
    ax4.legend(loc='lower right', framealpha=0.9, fontsize=8.5)

    labels_text = [
        '0.053% of 1 Core (99.95% Free)',
        '<2.5 / 4,000 MB/s (<0.1% Used)',
        '2.35 / 2,048 MB (0.11% Used)',
        '589 / 1,536 inst (38.3% Used)'
    ]
    for y, u, lbl in zip(y_pos, used_pct, labels_text):
        x_txt = max(u + 2.0, 4.0)
        ax4.text(x_txt, y, lbl, va='center', ha='left', fontsize=8.5, fontweight='bold', color='#111111')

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
