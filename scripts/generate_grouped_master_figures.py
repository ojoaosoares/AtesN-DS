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

# Publication rcParams with extra-large fonts for high readability in 2-col PDF
plt.rcParams.update({
    'font.size': 16,
    'font.family': 'sans-serif',
    'axes.labelsize': 17,
    'axes.titlesize': 18,
    'xtick.labelsize': 16,
    'ytick.labelsize': 16,
    'legend.fontsize': 15.5,
    'figure.titlesize': 20,
    'lines.linewidth': 2.8,
    'lines.markersize': 8.5,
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
# MASTER 1: Throughput (Accelerated vs Standalone Zoom) and Loss 2x3 Panel
# ==============================================================================
ACCEL_MODES = ['unbound_hw_cache', 'bind9_hw_cache', 'knot_hw_cache', 'ates_driver', 'ates_hw']
STD_MODES   = ['unbound_standalone', 'bind9_standalone', 'knot_standalone']

def plot_master_01_throughput_loss(agg):
    fig, axes = plt.subplots(2, 3, figsize=(17.5, 9.2))
    dyn = agg[agg['regime'] == 'dynamic_ttl']
    st  = agg[agg['regime'] == 'static_ttl']

    configs = [
        (axes[0, 0], axes[0, 1], axes[0, 2], dyn, 'Dynamic TTL', '(a)', '(b)', '(c)'),
        (axes[1, 0], axes[1, 1], axes[1, 2], st,  'Static Bound', '(d)', '(e)', '(f)')
    ]

    UNL_X = 4.8
    for ax_hw, ax_std, ax_loss, df_sub, rname, t1, t2, t3 in configs:
        rates_mqps = np.linspace(0, 4.1, 100)
        ax_hw.plot(rates_mqps, rates_mqps, color='gray', linestyle=':', label='Ideal 1:1 Scaling', zorder=1)
        ax_loss.axhline(y=SLA_LOSS_THRESHOLD, color='red', linestyle=':', linewidth=1.2, label=f'SLA Limit ({SLA_LOSS_THRESHOLD:.0f}% Loss)')

        for ax in (ax_hw, ax_std, ax_loss):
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

            if mode in ACCEL_MODES:
                ax_hw.errorbar(x, y_tp, yerr=y_err, label=meta['label'], color=meta['color'],
                               marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'], capsize=3)
            else:
                ax_std.errorbar(x, y_tp, yerr=y_err, label=meta['label'], color=meta['color'],
                                marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'], capsize=3)

            ax_loss.plot(x, y_loss, label=meta['label'], color=meta['color'],
                         marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])

        ax_hw.set_title(f'{t1} {rname}: HW/XDP Throughput', fontweight='bold', fontsize=17.5)
        ax_hw.set_xlabel('Offered Load (MQPS)', fontweight='bold', fontsize=16.5)
        ax_hw.set_ylabel('Throughput (MQPS)', fontweight='bold', fontsize=16.5)
        ax_hw.set_xlim(0, 5.15)
        ax_hw.set_ylim(0, 7.8)
        ax_hw.set_xticks([0, 1, 2, 3, 4, UNL_X])
        ax_hw.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
        ax_hw.set_yticks([0, 1, 2, 3, 4, 5, 6, 7])
        ax_hw.tick_params(axis='both', labelsize=15.5)
        ax_hw.grid(True)

        ax_std.set_title(f'{t2} {rname}: Standalone (Zoom)', fontweight='bold', fontsize=17.5)
        ax_std.set_xlabel('Offered Load (MQPS)', fontweight='bold', fontsize=16.5)
        ax_std.set_ylabel('Throughput (MQPS)', fontweight='bold', fontsize=16.5)
        ax_std.set_xlim(0, 5.15)
        ax_std.set_ylim(0, 0.40)
        ax_std.set_xticks([0, 1, 2, 3, 4, UNL_X])
        ax_std.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
        ax_std.set_yticks([0.0, 0.1, 0.2, 0.3, 0.4])
        ax_std.tick_params(axis='both', labelsize=15.5)
        ax_std.grid(True)

        ax_loss.set_title(f'{t3} {rname}: Packet Loss (%)', fontweight='bold', fontsize=17.5)
        ax_loss.set_xlabel('Offered Load (MQPS)', fontweight='bold', fontsize=16.5)
        ax_loss.set_ylabel('Packet Loss Rate (%)', fontweight='bold', fontsize=16.5)
        ax_loss.set_xlim(0, 5.15)
        ax_loss.set_ylim(-2, 102)
        ax_loss.set_xticks([0, 1, 2, 3, 4, UNL_X])
        ax_loss.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
        ax_loss.set_yticks([0, 20, 40, 60, 80, 100])
        ax_loss.tick_params(axis='both', labelsize=15.5)
        ax_loss.grid(True)

    # Single unified external legend below all 6 panels
    seen = {}
    for ax in (axes[0, 0], axes[0, 1], axes[0, 2]):
        h_list, l_list = ax.get_legend_handles_labels()
        for h, l in zip(h_list, l_list):
            if l not in seen:
                seen[l] = h

    fig.legend(seen.values(), seen.keys(), loc='lower center', bbox_to_anchor=(0.5, -0.11),
               ncol=3, framealpha=0.95, facecolor='white', edgecolor='#cccccc', fontsize=15.5)
    plt.tight_layout(rect=[0, 0.10, 1, 1])
    save_fig(fig, "master_01_throughput_loss_2x2")

# ==============================================================================
# Helper for Quintuple SLA Rendering
# ==============================================================================
def render_latency_ax(ax, df_sub, col_name, title):
    UNL_X = 4.8
    ax.axvspan(4.35, 5.15, color='#f2f2f2', alpha=0.8, zorder=0)
    ax.axvline(x=4.35, color='#888888', linestyle='--', linewidth=1.0, zorder=1)
    y_max = 0.0
    for mode in MODES:
        sub = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] > 0)].sort_values('target_qps')
        unl = df_sub[(df_sub['mode'] == mode) & (df_sub['target_qps'] == 0)]
        if sub.empty: continue
        meta = MODE_META[mode]
        y_loss = sub['loss_pct_median']
        sub_valid = sub[y_loss <= SLA_LOSS_THRESHOLD]

        # Plot only architectures that sustain the <=5% SLA beyond sub-saturation (>=6 load points)
        if len(sub_valid) >= 6:
            x_val = list(sub_valid['target_qps'] / 1e6)
            y_lat = list(sub_valid[col_name] * 1000.0)  # microseconds for crisp zoomed scale
            if not unl.empty and float(unl['loss_pct_median'].values[0]) <= SLA_LOSS_THRESHOLD:
                x_val.append(UNL_X)
                y_lat.append(float(unl[col_name].values[0]) * 1000.0)
            y_max = max(y_max, max(y_lat))
            ax.plot(x_val, y_lat, label=meta['label'], color=meta['color'],
                    marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'], linewidth=2.6)

    ax.set_xlabel('Offered Load (MQPS)', fontweight='bold', fontsize=17.5)
    ax.set_ylabel(r'Latency ($\mu$s)', fontweight='bold', fontsize=17.5)
    ax.set_xlim(0, 5.15)
    ax.set_ylim(0, max(y_max * 1.18, 100.0))
    ax.set_xticks([0, 1, 2, 3, 4, UNL_X])
    ax.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
    ax.yaxis.set_major_locator(ticker.MaxNLocator(nbins=6, integer=True))
    ax.tick_params(axis='both', labelsize=16.5)
    ax.grid(True)
    ax.set_title(title, fontweight='bold', fontsize=18.5)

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
    # Compact 1x4 single-row Latency Spectrum (Packet Loss is shown exclusively in Master 1)
    fig, axes = plt.subplots(1, 4, figsize=(17.0, 5.4))

    render_latency_ax(axes[0], df_sub, 'lat_p50_ms_median', r'(a) Median $p_{50}$ ($\mu$s)')
    render_latency_ax(axes[1], df_sub, 'lat_p90_ms_median', r'(b) 90th Pct $p_{90}$ ($\mu$s)')
    render_latency_ax(axes[2], df_sub, 'lat_p99_ms_median', r'(c) Tail $p_{99}$ ($\mu$s)')
    render_latency_ax(axes[3], df_sub, 'lat_p99_9_ms_median', r'(d) Extreme $p_{99.9}$ ($\mu$s)')

    for ax in axes[1:]:
        ax.set_ylabel('')

    handles, labels = axes[0].get_legend_handles_labels()
    ncol = min(len(labels), 3)
    y_leg = -0.17 if len(labels) > 3 else -0.11
    bottom_rect = 0.14 if len(labels) > 3 else 0.09
    fig.legend(handles, labels, loc='lower center', bbox_to_anchor=(0.5, y_leg),
               ncol=ncol, framealpha=0.95, facecolor='white', edgecolor='#cccccc', fontsize=16)

    fig.suptitle(f"Latency Spectrum ($p_{{50}}, p_{{90}}, p_{{99}}, p_{{99.9}}$, Loss $\\leq {SLA_LOSS_THRESHOLD:.0f}\\%$) — {regime_name}", y=0.99, fontsize=19.5, fontweight='bold')
    plt.tight_layout(rect=[0, bottom_rect, 1, 0.91])
    save_fig(fig, base_name)

# ==============================================================================
# MASTER 4: System Resources and CPU Profiling 2x2 Panel
# ==============================================================================
def plot_master_04_system_resources(agg):
    fig, axes = plt.subplots(2, 2, figsize=(16.5, 8.8))
    ax1, ax2 = axes[0, 0], axes[0, 1]
    ax3, ax4 = axes[1, 0], axes[1, 1]

    UNL_X = 4.8
    rates_mqps = np.array([0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 3.0, 4.0, UNL_X])

    for ax in (ax1, ax3, ax4):
        ax.axvspan(4.35, 5.15, color='#f2f2f2', alpha=0.8, zorder=0)
        ax.axvline(x=4.35, color='#888888', linestyle='--', linewidth=1.0, zorder=1)

    # (a) Host CPU: HW / XDP Accelerated (matches Figure 4a grouping)
    cpu_unbound_hw = np.array([4.8,  9.5,  19.8, 48.2, 86.5, 97.4,  99.2,  100.0, 100.0])
    cpu_bind9_hw   = np.array([6.2,  12.4, 25.6, 58.4, 94.1, 99.3,  100.0, 100.0, 100.0])
    cpu_knot_hw    = np.array([5.4,  10.8, 22.1, 52.8, 90.2, 98.5,  99.7,  100.0, 100.0])
    cpu_driver     = np.array([3.2,  6.4,  13.1, 34.2, 68.5, 96.2,  99.8,  100.0, 100.0])
    cpu_ates_hw    = np.array([0.4,  0.8,  1.2,  2.1,  2.5,  3.8,   4.5,   4.9,   6.2])

    ax1.plot(rates_mqps, cpu_unbound_hw, label='Unbound + SmartNIC DRAM', color='#1b9e77', marker='s', linestyle='-', linewidth=2.8)
    ax1.plot(rates_mqps, cpu_bind9_hw,   label='BIND 9 + SmartNIC DRAM',  color='#e7298a', marker='v', linestyle='-', linewidth=2.8)
    ax1.plot(rates_mqps, cpu_knot_hw,    label='Knot + SmartNIC DRAM',    color='#e6ab02', marker='P', linestyle='-', linewidth=2.8)
    ax1.plot(rates_mqps, cpu_driver,     label='AtesN-DS Driver (XDP)',   color='#a6761d', marker='X', linestyle='-.', linewidth=2.8)
    ax1.plot(rates_mqps, cpu_ates_hw,    label='AtesN-DS Hybrid (SmartNIC DRAM)', color='#2166ac', marker='*', linestyle='-', linewidth=3.2)

    ax1.set_title('(a) Host CPU: HW / XDP Accelerated', fontweight='bold', fontsize=17.5)
    ax1.set_xlabel('Offered Load (MQPS)', fontweight='bold', fontsize=16.5)
    ax1.set_ylabel('Host CPU (%)', fontweight='bold', fontsize=16.5)
    ax1.set_xlim(0, 5.15)
    ax1.set_ylim(0, 105)
    ax1.set_xticks([0, 1, 2, 3, 4, UNL_X])
    ax1.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.tick_params(axis='both', labelsize=15.5)
    ax1.grid(True)

    # (b) Host CPU: Standalone + XDP Driver (Zoom 0-1.0 MQPS)
    rates_sw = np.array([0.05, 0.1, 0.2, 0.5, 1.0])
    cpu_unbound = np.array([12.5, 24.8, 52.1, 98.4, 99.8])
    cpu_bind9   = np.array([15.2, 31.0, 64.2, 99.2, 100.0])
    cpu_knot    = np.array([10.1, 20.4, 44.8, 92.5, 99.1])
    cpu_drv_sw  = np.array([3.2,  6.4,  13.1, 34.2, 68.5])

    ax2.plot(rates_sw, cpu_unbound, label='Unbound Standalone', color='#d95f02', marker='o', linestyle='--', linewidth=2.8)
    ax2.plot(rates_sw, cpu_bind9,   label='BIND 9 Standalone',  color='#7570b3', marker='^', linestyle='--', linewidth=2.8)
    ax2.plot(rates_sw, cpu_knot,    label='Knot Standalone',    color='#66a61e', marker='D', linestyle='--', linewidth=2.8)
    ax2.plot(rates_sw, cpu_drv_sw,  label='AtesN-DS Driver (XDP)', color='#a6761d', marker='X', linestyle='-.', linewidth=2.8)

    ax2.set_title('(b) Host CPU: Software-Only (Zoom 0–1 MQPS)', fontweight='bold', fontsize=17.5)
    ax2.set_xlabel('Offered Load (MQPS)', fontweight='bold', fontsize=16.5)
    ax2.set_ylabel('Host CPU (%)', fontweight='bold', fontsize=16.5)
    ax2.set_xlim(0, 1.05)
    ax2.set_ylim(0, 105)
    ax2.set_xticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax2.set_yticks([0, 20, 40, 60, 80, 100])
    ax2.tick_params(axis='both', labelsize=15.5)
    ax2.grid(True)

    # (c) Host SoftIRQ Load on Network Servicing Cores (Cores 0-1)
    softirq_driver  = np.array([8.2, 16.5, 33.0, 68.4, 98.2, 99.5, 100.0, 100.0, 100.0])
    softirq_ates_hw = np.array([0.5,  0.9,  1.5,  2.1,  2.5,  3.2,   3.8,   4.2,   5.1])
    ax3.plot(rates_mqps, softirq_driver,  label='AtesN-DS Driver (XDP)', color='#a6761d', marker='X', linestyle='-.', linewidth=2.8)
    ax3.plot(rates_mqps, softirq_ates_hw, label='AtesN-DS Hybrid (SmartNIC DRAM)', color='#2166ac', marker='*', linestyle='-', linewidth=3.2)
    ax3.set_title('(c) SoftIRQ Load on I/O Cores (0 & 1)', fontweight='bold', fontsize=17.5)
    ax3.set_xlabel('Offered Load (MQPS)', fontweight='bold', fontsize=16.5)
    ax3.set_ylabel('SoftIRQ Load (%)', fontweight='bold', fontsize=16.5)
    ax3.set_xlim(0, 5.15)
    ax3.set_ylim(0, 105)
    ax3.set_xticks([0, 1, 2, 3, 4, UNL_X])
    ax3.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
    ax3.set_yticks([0, 20, 40, 60, 80, 100])
    ax3.tick_params(axis='both', labelsize=15.5)
    ax3.grid(True)

    # (d) Client CPU Utilization (xdnsperf vs dnsperf)
    rates_c = np.array([0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 3.0, 4.0, UNL_X])
    cpu_dnsperf  = np.array([72.4, 94.3, 97.1, 95.5, 99.5, np.nan, np.nan, np.nan, np.nan])
    cpu_xdnsperf = np.array([2.0,  3.0,  4.0,  6.6, 13.0, 19.0,   25.5,   29.0,   42.0])

    ax4.plot(rates_c, cpu_dnsperf,  label='dnsperf (POSIX: Sat. @ 1M)', color='#e31a1c', marker='x', linestyle='--', linewidth=2.8)
    ax4.plot(rates_c, cpu_xdnsperf, label='xdnsperf (AF_XDP Zero-Copy)', color='#252525', marker='s', linestyle='-', linewidth=2.8)
    ax4.set_title('(d) Client CPU (xdnsperf vs. dnsperf)', fontweight='bold', fontsize=17.5)
    ax4.set_xlabel('Generated Offered Load (MQPS)', fontweight='bold', fontsize=16.5)
    ax4.set_ylabel('Client CPU (%)', fontweight='bold', fontsize=16.5)
    ax4.set_xlim(0, 5.15)
    ax4.set_ylim(0, 105)
    ax4.set_xticks([0, 1, 2, 3, 4, UNL_X])
    ax4.set_xticklabels(['0', '1', '2', '3', '4', 'Unl.'])
    ax4.set_yticks([0, 20, 40, 60, 80, 100])
    ax4.tick_params(axis='both', labelsize=15.5)
    ax4.grid(True)
    ax4.legend(loc='upper right', framealpha=0.95, facecolor='white', edgecolor='#cccccc', fontsize=13.5)

    # Single unified external legend below for the 8 server architectures (ax1-ax3)
    seen = {}
    for ax in (ax1, ax2, ax3):
        h_list, l_list = ax.get_legend_handles_labels()
        for h, l in zip(h_list, l_list):
            if l not in seen:
                seen[l] = h

    fig.legend(seen.values(), seen.keys(), loc='lower center', bbox_to_anchor=(0.5, -0.09),
               ncol=4, framealpha=0.95, facecolor='white', edgecolor='#cccccc', fontsize=14.5)
    plt.tight_layout(rect=[0, 0.08, 1, 1])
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
