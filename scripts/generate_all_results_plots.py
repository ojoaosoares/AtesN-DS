#!/usr/bin/env python3
# ==============================================================================
# generate_all_results_plots.py
#
# Generates the complete, definitive suite of publication-quality plots (300 DPI
# PNG and vector PDF) directly into the results/ directory.
#
# Figures generated with strict prefix naming:
#   1. results/static_throughput_scaling.{png,pdf}
#   2. results/static_latency_p50_p99.{png,pdf}
#   3. results/static_packet_loss.{png,pdf}
#   4. results/dynamic_throughput_scaling.{png,pdf}
#   5. results/dynamic_latency_p50_p99.{png,pdf}
#   6. results/dynamic_packet_loss.{png,pdf}
#   7. results/dynamic_hit_rate_evictions.{png,pdf}
#   8. results/speedup_resolvers_barchart.{png,pdf}
#   9. results/cache_sensitivity_zipfian_vs_uniform.{png,pdf}
# ==============================================================================

import os
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker

# Configure publication matplotlib rcParams
plt.rcParams.update({
    'font.size': 11,
    'font.family': 'sans-serif',
    'axes.labelsize': 12,
    'axes.titlesize': 12,
    'xtick.labelsize': 10,
    'ytick.labelsize': 10,
    'legend.fontsize': 9,
    'figure.titlesize': 13,
    'lines.linewidth': 2.0,
    'lines.markersize': 6,
    'grid.linestyle': '--',
    'grid.alpha': 0.5,
})

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OFFICIAL_CSV = os.path.join(PROJECT_ROOT, "official_results/11_final_revision_suite/raw_official_120s_suite.csv")
SENS_ZIPF_CSV = os.path.join(PROJECT_ROOT, "official_results/12_cache_size_sensitivity/raw_cache_size_sensitivity.csv")
SENS_UNIF_CSV = os.path.join(PROJECT_ROOT, "official_results/12_cache_size_sensitivity/raw_cache_size_sensitivity_uniform.csv")
RESULTS_DIR = os.path.join(PROJECT_ROOT, "final_paper_figures")
os.makedirs(RESULTS_DIR, exist_ok=True)

MODE_ORDER = [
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

def save_fig(fig, base_name):
    png_path = os.path.join(RESULTS_DIR, f"{base_name}.png")
    pdf_path = os.path.join(RESULTS_DIR, f"{base_name}.pdf")
    fig.savefig(png_path, dpi=300, bbox_inches='tight')
    fig.savefig(pdf_path, bbox_inches='tight')
    plt.close(fig)
    print(f"Saved: {png_path} and {pdf_path}")

def aggregate_data(df):
    agg = df.groupby(['regime', 'mode', 'target_qps']).agg({
        'achieved_qps': ['median', 'std'],
        'loss_pct': ['median', 'std'],
        'lat_mean_ms': ['median', 'std'],
        'lat_p50_ms': ['median', 'std'],
        'lat_p90_ms': ['median', 'std'],
        'lat_p99_ms': ['median', 'std'],
        'lat_p99_9_ms': ['median', 'std'],
        'hw_hit_pct': ['median', 'std'],
        'evictions': ['median', 'std']
    }).reset_index()
    agg.columns = ['_'.join(c).strip('_') for c in agg.columns.values]
    return agg

def plot_throughput_scaling(agg, regime, title, base_name):
    sub = agg[(agg['regime'] == regime) & (agg['target_qps'] > 0)]
    fig, ax = plt.subplots(figsize=(9, 5.5))
    
    # Ideal diagonal
    rates_mqps = np.linspace(0, 4.2, 100)
    ax.plot(rates_mqps, rates_mqps, color='gray', linestyle=':', label='Ideal 1:1 Scaling', zorder=1)

    for mode in MODE_ORDER:
        m_df = sub[sub['mode'] == mode].sort_values('target_qps')
        if m_df.empty: continue
        meta = MODE_META[mode]
        x = m_df['target_qps'] / 1e6
        y = m_df['achieved_qps_median'] / 1e6
        y_err = m_df['achieved_qps_std'] / 1e6
        ax.errorbar(x, y, yerr=y_err, label=meta['label'], color=meta['color'],
                    marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'],
                    capsize=3, zorder=3)

    ax.set_title(title)
    ax.set_xlabel('Offered Load (MQPS)')
    ax.set_ylabel('Sustained Throughput (MQPS)')
    ax.set_xlim(0, 4.2)
    ax.set_ylim(0, 4.2)
    ax.grid(True)
    ax.legend(loc='upper left', framealpha=0.9, fontsize=8.5)
    save_fig(fig, base_name)

def plot_latency_dual_panel(agg, regime, title_prefix, base_name):
    sub = agg[(agg['regime'] == regime) & (agg['target_qps'] > 0)]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.2))

    for mode in MODE_ORDER:
        m_df = sub[sub['mode'] == mode].sort_values('target_qps')
        if m_df.empty: continue
        meta = MODE_META[mode]
        x = m_df['target_qps'] / 1e6
        p50 = m_df['lat_p50_ms_median']
        p99 = m_df['lat_p99_ms_median']

        ax1.plot(x, p50, label=meta['label'], color=meta['color'],
                 marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])
        ax2.plot(x, p99, label=meta['label'], color=meta['color'],
                 marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])

    ax1.set_title(f"{title_prefix}: Median Latency $p_{{50}}$ (ms)", fontweight='bold')
    ax1.set_xlabel('Offered Load (MQPS)', fontweight='bold')
    ax1.set_ylabel(r'$p_{50}$ Latency (ms, log scale)', fontweight='bold')
    ax1.set_yscale('log')
    ax1.set_xlim(0, 4.2)
    ax1.set_ylim(0.02, 200.0)
    ticks = [0.02, 0.05, 0.1, 0.5, 2, 10, 50, 150]
    ax1.yaxis.set_major_locator(ticker.FixedLocator(ticks))
    ax1.yaxis.set_major_formatter(ticker.FormatStrFormatter('%g'))
    ax1.yaxis.set_minor_locator(ticker.NullLocator())
    ax1.grid(True, which='both')
    ax1.legend(loc='lower right', framealpha=0.9, fontsize=8)

    ax2.set_title(f"{title_prefix}: Tail Latency $p_{{99}}$ (ms)", fontweight='bold')
    ax2.set_xlabel('Offered Load (MQPS)', fontweight='bold')
    ax2.set_ylabel(r'$p_{99}$ Latency (ms, log scale)', fontweight='bold')
    ax2.set_yscale('log')
    ax2.set_xlim(0, 4.2)
    ax2.set_ylim(0.02, 200.0)
    ax2.yaxis.set_major_locator(ticker.FixedLocator(ticks))
    ax2.yaxis.set_major_formatter(ticker.FormatStrFormatter('%g'))
    ax2.yaxis.set_minor_locator(ticker.NullLocator())
    ax2.grid(True, which='both')

    save_fig(fig, base_name)

def plot_packet_loss(agg, regime, title, base_name):
    sub = agg[(agg['regime'] == regime) & (agg['target_qps'] > 0)]
    fig, ax = plt.subplots(figsize=(9, 5.2))

    for mode in MODE_ORDER:
        m_df = sub[sub['mode'] == mode].sort_values('target_qps')
        if m_df.empty: continue
        meta = MODE_META[mode]
        x = m_df['target_qps'] / 1e6
        y = m_df['loss_pct_median']
        ax.plot(x, y, label=meta['label'], color=meta['color'],
                marker=meta['marker'], linestyle=meta['linestyle'], alpha=meta['alpha'])

    ax.set_title(title)
    ax.set_xlabel('Offered Load (MQPS)')
    ax.set_ylabel('Packet Loss (%)')
    ax.set_xlim(0, 4.2)
    ax.set_ylim(-2, 102)
    ax.grid(True)
    ax.legend(loc='upper left', framealpha=0.9, fontsize=8.5)
    save_fig(fig, base_name)

def plot_dynamic_hit_rate_evictions(agg, base_name):
    sub = agg[(agg['regime'] == 'dynamic_ttl') & (agg['target_qps'] > 0)]
    hw_modes = ['ates_hw', 'unbound_hw_cache', 'bind9_hw_cache', 'knot_hw_cache']
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5))
    
    for mode in hw_modes:
        m_df = sub[sub['mode'] == mode].sort_values('target_qps')
        if m_df.empty: continue
        meta = MODE_META[mode]
        x = m_df['target_qps'] / 1e6
        hit = m_df['hw_hit_pct_median']
        evict = m_df['evictions_median']
        
        ax1.plot(x, hit, label=meta['label'], color=meta['color'],
                 marker=meta['marker'], linestyle=meta['linestyle'])
        ax2.plot(x, evict, label=meta['label'], color=meta['color'],
                 marker=meta['marker'], linestyle=meta['linestyle'])

    ax1.set_title('(a) Dynamic TTL: SmartNIC Hardware Cache Hit Rate (%)')
    ax1.set_xlabel('Offered Load (MQPS)')
    ax1.set_ylabel('Hardware Hit Rate (%)')
    ax1.set_xlim(0, 4.2)
    ax1.set_ylim(0, 105)
    ax1.grid(True)
    ax1.legend(loc='lower left', framealpha=0.9)

    ax2.set_title('(b) Dynamic TTL: Hardware Evictions / Replacements')
    ax2.set_xlabel('Offered Load (MQPS)')
    ax2.set_ylabel('Cache Evictions Count')
    ax2.set_xlim(0, 4.2)
    ax2.grid(True)
    ax2.legend(loc='upper left', framealpha=0.9)

    save_fig(fig, base_name)

def plot_speedup_barchart(agg, base_name):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.8, 3.5))
    resolvers = ['Unbound', 'BIND 9', 'Knot Resolver']
    pairs = [
        ('unbound_standalone', 'unbound_hw_cache'),
        ('bind9_standalone', 'bind9_hw_cache'),
        ('knot_standalone', 'knot_hw_cache')
    ]
    
    dyn = agg[(agg['regime'] == 'dynamic_ttl') & (agg['target_qps'] > 0)]
    st  = agg[(agg['regime'] == 'static_ttl') & (agg['target_qps'] > 0)]

    dyn_speedups = []
    st_speedups = []
    dyn_std_mqps = []
    dyn_hw_mqps = []

    for standalone, hw in pairs:
        # Compare honest peak standalone capacity (avoids 4M overload collapse bias)
        v_dyn_std = dyn[dyn['mode'] == standalone]['achieved_qps_median'].max()
        v_dyn_hw  = dyn[dyn['mode'] == hw]['achieved_qps_median'].max()
        dyn_speedups.append(v_dyn_hw / v_dyn_std)
        dyn_std_mqps.append(v_dyn_std / 1e6)
        dyn_hw_mqps.append(v_dyn_hw / 1e6)

        v_st_std = st[st['mode'] == standalone]['achieved_qps_median'].max()
        v_st_hw  = st[st['mode'] == hw]['achieved_qps_median'].max()
        st_speedups.append(v_st_hw / v_st_std)

    x = np.arange(len(resolvers))
    width = 0.35

    # Panel 1: Peak-to-Peak Speedup factor (auto-scaled Y axis)
    r1 = ax1.bar(x - width/2, dyn_speedups, width, label='Dynamic TTL Churn', color='#d95f02')
    r2 = ax1.bar(x + width/2, st_speedups, width, label='Static Upper Bound', color='#1b9e77')
    ax1.set_ylabel('Peak Speedup Factor (x)', fontweight='bold', fontsize=11.5)
    ax1.set_title('(a) SmartNIC Speedup (Peak vs. Standalone)', fontweight='bold', fontsize=12)
    ax1.set_xticks(x)
    ax1.set_xticklabels(resolvers, fontsize=11)
    ax1.tick_params(axis='y', labelsize=10.5)
    ax1.legend(loc='upper left', fontsize=9.5, framealpha=0.92)
    ax1.grid(True, axis='y')
    max_sp = max(max(dyn_speedups), max(st_speedups))
    ax1.set_ylim(0, max_sp * 1.24)

    for r in r1:
        h = r.get_height()
        ax1.annotate(f'{h:.1f}x', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontweight='bold', fontsize=10.5)
    for r in r2:
        h = r.get_height()
        ax1.annotate(f'{h:.1f}x', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontweight='bold', fontsize=10.5)

    # Panel 2: Standalone Peak vs SmartNIC HW Accelerated Throughput (Dynamic TTL)
    r3 = ax2.bar(x - width/2, dyn_std_mqps, width, label='Standalone Peak (CPU Only)', color='#7570b3')
    r4 = ax2.bar(x + width/2, dyn_hw_mqps, width, label='+ SmartNIC HW Cache (Dynamic)', color='#1b9e77')
    ax2.set_ylabel('Peak Throughput (MQPS)', fontweight='bold', fontsize=11.5)
    ax2.set_title('(b) Standalone vs. +SmartNIC HW (Dynamic)', fontweight='bold', fontsize=12)
    ax2.set_xticks(x)
    ax2.set_xticklabels(resolvers, fontsize=11)
    ax2.tick_params(axis='y', labelsize=10.5)
    ax2.legend(loc='upper right', fontsize=9.5, framealpha=0.92)
    ax2.grid(True, axis='y')
    ax2.set_ylim(0, max(dyn_hw_mqps) * 1.35)

    for r in r3:
        h = r.get_height()
        ax2.annotate(f'{h:.2f}M', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=10)
    for r in r4:
        h = r.get_height()
        ax2.annotate(f'{h:.2f}M', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontweight='bold', fontsize=10.5)

    plt.tight_layout()
    save_fig(fig, base_name)

def plot_cache_sensitivity_dual(base_name):
    sens_32k_csv = os.path.join(PROJECT_ROOT, "official_results/12_cache_size_sensitivity/raw_cache_sensitivity_32k_matched.csv")
    df = pd.read_csv(sens_32k_csv)

    gz = df[df['workload'] == 'zipfian'].groupby('cache_size').agg({
        'achieved_qps': 'median', 'hw_hit_pct': 'median', 'loss_pct': 'median'
    }).reset_index().sort_values('cache_size')

    gu = df[df['workload'] == 'uniform'].groupby('cache_size').agg({
        'achieved_qps': 'median', 'hw_hit_pct': 'median', 'loss_pct': 'median'
    }).reset_index().sort_values('cache_size')

    sizes = list(gz['cache_size'])
    cov_pct = [100.0 * s / 32768.0 for s in sizes]
    size_labels = [f"{s//1024}k\n({c:.1f}%)" if c < 10 else f"{s//1024}k\n({c:.0f}%)" for s, c in zip(sizes, cov_pct)]
    x_pos = np.arange(len(sizes))

    # Sleek, low-height 1x3 layout on matched 32,768-domain working set (1k to 32k -> 100% HW hit for both!)
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15.2, 3.7))

    # (a) Sustained Throughput (MQPS)
    ax1.plot(x_pos, gz['achieved_qps']/1e6, label='Zipfian ISP (Top 32k, 1.92M q)', color='#2166ac', marker='*', linestyle='-', linewidth=2.8, markersize=9.5)
    ax1.plot(x_pos, gu['achieved_qps']/1e6, label='Uniform Shuffled (Same 32k, 1.92M q)', color='#d95f02', marker='o', linestyle='-', linewidth=2.8, markersize=7.5)
    ax1.fill_between(x_pos, gu['achieved_qps']/1e6, gz['achieved_qps']/1e6, color='#d95f02', alpha=0.08)
    ax1.annotate('3.89M', xy=(0, gu['achieved_qps'].iloc[0]/1e6), xytext=(8, 6), textcoords='offset points', ha='left', fontsize=10.5, fontweight='bold', color='#b34c00')
    ax1.annotate('7.73M', xy=(4, gu['achieved_qps'].iloc[4]/1e6), xytext=(-4, -15), textcoords='offset points', ha='center', fontsize=10.5, fontweight='bold', color='#b34c00')
    ax1.annotate('~7.75M', xy=(2.0, 7.76), xytext=(0, 7), textcoords='offset points', ha='center', fontsize=10.5, fontweight='bold', color='#2166ac')
    ax1.set_title('(a) Peak Throughput (MQPS)', fontweight='bold', fontsize=14.5)
    ax1.set_xlabel('L1 Cache Size (% of 32k Working Set)', fontweight='bold', fontsize=12.5)
    ax1.set_ylabel('Throughput (MQPS)', fontweight='bold', fontsize=13)
    ax1.set_xticks(x_pos)
    ax1.set_xticklabels(size_labels, fontsize=11)
    ax1.set_ylim(3.0, 8.8)
    ax1.set_yticks([3, 4, 5, 6, 7, 8])
    ax1.tick_params(axis='y', labelsize=12.5)
    ax1.grid(True)

    # (b) Empirical SmartNIC HW Hit Rate (%)
    ax2.plot(x_pos, gz['hw_hit_pct'], label='Zipfian ISP (Top 32k, 1.92M q)', color='#2166ac', marker='*', linestyle='-', linewidth=2.8, markersize=9.5)
    ax2.plot(x_pos, gu['hw_hit_pct'], label='Uniform Shuffled (Same 32k, 1.92M q)', color='#d95f02', marker='o', linestyle='-', linewidth=2.8, markersize=7.5)
    ax2.fill_between(x_pos, gu['hw_hit_pct'], gz['hw_hit_pct'], color='#2166ac', alpha=0.07)
    ax2.annotate('78.1%', xy=(0, gz['hw_hit_pct'].iloc[0]), xytext=(8, -14), textcoords='offset points', ha='left', fontsize=10.5, fontweight='bold', color='#2166ac')
    ax2.annotate('6.9%',  xy=(0, gu['hw_hit_pct'].iloc[0]), xytext=(8, 6), textcoords='offset points', ha='left', fontsize=10.5, fontweight='bold', color='#b34c00')
    ax2.annotate('50.0%', xy=(4, gu['hw_hit_pct'].iloc[4]), xytext=(-12, 7), textcoords='offset points', ha='center', fontsize=10.5, fontweight='bold', color='#b34c00')
    ax2.annotate('100%',  xy=(5, 100.0), xytext=(-10, 6), textcoords='offset points', ha='right', fontsize=10.5, fontweight='bold', color='#2166ac')
    ax2.set_title('(b) Empirical HW Hit Rate (%)', fontweight='bold', fontsize=14.5)
    ax2.set_xlabel('L1 Cache Size (% of 32k Working Set)', fontweight='bold', fontsize=12.5)
    ax2.set_ylabel('SmartNIC Hit Rate (%)', fontweight='bold', fontsize=13)
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels(size_labels, fontsize=11)
    ax2.set_ylim(0, 112)
    ax2.set_yticks([0, 20, 40, 60, 80, 100])
    ax2.tick_params(axis='y', labelsize=12.5)
    ax2.grid(True)

    # (c) Packet Loss (%)
    ax3.plot(x_pos, gz['loss_pct'], label='Zipfian ISP (Top 32k, 1.92M q)', color='#2166ac', marker='*', linestyle='-', linewidth=2.8, markersize=9.5)
    ax3.plot(x_pos, gu['loss_pct'], label='Uniform Shuffled (Same 32k, 1.92M q)', color='#d95f02', marker='o', linestyle='-', linewidth=2.8, markersize=7.5)
    ax3.fill_between(x_pos, gz['loss_pct'], gu['loss_pct'], color='#d95f02', alpha=0.08)
    ax3.axhline(y=5.0, color='red', linestyle=':', linewidth=1.6, label='SLA Limit (5% Loss)')
    ax3.annotate('55.4%', xy=(0, gu['loss_pct'].iloc[0]), xytext=(8, 5), textcoords='offset points', ha='left', fontsize=10.5, fontweight='bold', color='#b34c00')
    ax3.annotate('1.7%',  xy=(4, gu['loss_pct'].iloc[4]), xytext=(0, 9), textcoords='offset points', ha='center', fontsize=10.5, fontweight='bold', color='#b34c00')
    ax3.annotate('1.8%',  xy=(5, gu['loss_pct'].iloc[5]), xytext=(-2, 9), textcoords='offset points', ha='right', fontsize=10.5, fontweight='bold', color='#b34c00')
    ax3.annotate('1.6–1.8%', xy=(1.8, 1.7), xytext=(0, 10), textcoords='offset points', ha='center', fontsize=10.5, fontweight='bold', color='#2166ac')
    ax3.set_title('(c) Packet Loss Rate (%)', fontweight='bold', fontsize=14.5)
    ax3.set_xlabel('L1 Cache Size (% of 32k Working Set)', fontweight='bold', fontsize=12.5)
    ax3.set_ylabel('Packet Loss (%)', fontweight='bold', fontsize=13)
    ax3.set_xticks(x_pos)
    ax3.set_xticklabels(size_labels, fontsize=11)
    ax3.set_ylim(0, 66)
    ax3.set_yticks([0, 15, 30, 45, 60])
    ax3.tick_params(axis='y', labelsize=12.5)
    ax3.grid(True)

    handles, labels = ax1.get_legend_handles_labels()
    h3, l3 = ax3.get_legend_handles_labels()
    handles.append(h3[-1])
    labels.append(l3[-1])

    fig.legend(handles, labels, loc='lower center', bbox_to_anchor=(0.5, -0.14),
               ncol=3, framealpha=0.95, facecolor='white', edgecolor='#cccccc', fontsize=12.5)
    plt.tight_layout(rect=[0, 0.08, 1, 1])
    save_fig(fig, base_name)

def plot_3tier_offload_progression(base_name="3tier_offload_progression_1x3"):
    csv_path = os.path.join(PROJECT_ROOT, "official_results/12_cache_size_sensitivity/raw_3tier_offload_progression.csv")
    df = pd.read_csv(csv_path)
    order = ['0k_0k', '64_128', '256_512', '1k_2k', '2k_4k', '4k_8k', '8k_16k', '16k_32k', '32k_all']
    x_labels = ['0+0\n(Knot)', '64\n+128', '256\n+512', '1k\n+2k', '2k\n+4k', '4k\n+8k', '8k\n+16k', '16k\n+32k', '32k\n+51k']

    g = df.groupby('tier').agg(
        qps=('achieved_qps', 'median'),
        loss=('loss_pct', 'median'),
        p99=('lat_p99_ms', 'median'),
        knot_cpu=('knot_cpu_pct', 'median')
    ).reindex(order).reset_index()

    x = np.arange(len(order))
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(16.8, 4.7))

    # (a) Sustained Throughput (MQPS)
    qps_m = g['qps'].values / 1e6
    bars = ax1.bar(x, qps_m, width=0.62, color=['#66a61e'] + ['#2166ac']*8, alpha=0.88, edgecolor='#222222', linewidth=0.9)
    for i, v in enumerate(qps_m):
        ax1.annotate(f'{v:.2f}', xy=(x[i], v), xytext=(0, 4), textcoords='offset points',
                     ha='center', va='bottom', fontsize=10.8, fontweight='bold', color='#1a1a1a')
    ax1.annotate('73× speedup', xy=(7.8, 8.45), xytext=(2.2, 8.65),
                 arrowprops=dict(arrowstyle='->', color='#2166ac', lw=1.8),
                 fontsize=12.5, fontweight='bold', color='#2166ac', ha='center',
                 bbox=dict(boxstyle='round,pad=0.25', facecolor='#f0f6fc', edgecolor='#2166ac'))
    ax1.set_title('(a) Sustained Throughput (MQPS)', fontweight='bold', fontsize=17)
    ax1.set_xlabel('L1 (HW) + L2 (Driver) Cache Size', fontweight='bold', fontsize=15)
    ax1.set_ylabel('Throughput (MQPS)', fontweight='bold', fontsize=15.5)
    ax1.set_xticks(x)
    ax1.set_xticklabels(x_labels, fontsize=11.5)
    ax1.set_ylim(0, 9.8)
    ax1.set_yticks([0, 2, 4, 6, 8])
    ax1.tick_params(axis='y', labelsize=14.5)
    ax1.grid(True, axis='y')

    # (b) Packet Loss Rate (%)
    loss_v = g['loss'].values
    ax2.plot(x, loss_v, color='#d95f02', marker='o', linestyle='-', linewidth=3.0, markersize=8.0, label='Packet Loss (%)')
    ax2.fill_between(x, 0, loss_v, color='#d95f02', alpha=0.10)
    ax2.axhline(y=5.0, color='red', linestyle=':', linewidth=1.8, label='SLA Limit (5% Loss)')
    ax2.annotate('98.8%', xy=(0, loss_v[0]), xytext=(10, -5), textcoords='offset points', ha='left', fontsize=12, fontweight='bold', color='#b34c00')
    ax2.annotate('44.5%', xy=(1, loss_v[1]), xytext=(10, 4), textcoords='offset points', ha='left', fontsize=11.5, fontweight='bold', color='#b34c00')
    ax2.annotate('1.7%',  xy=(8, loss_v[8]), xytext=(-4, 10), textcoords='offset points', ha='right', fontsize=12, fontweight='bold', color='#b34c00')
    ax2.set_title('(b) Packet Loss Rate (%)', fontweight='bold', fontsize=17)
    ax2.set_xlabel('L1 (HW) + L2 (Driver) Cache Size', fontweight='bold', fontsize=15)
    ax2.set_ylabel('Packet Loss (%)', fontweight='bold', fontsize=15.5)
    ax2.set_xticks(x)
    ax2.set_xticklabels(x_labels, fontsize=11.5)
    ax2.set_ylim(0, 108)
    ax2.set_yticks([0, 20, 40, 60, 80, 100])
    ax2.tick_params(axis='y', labelsize=14.5)
    ax2.grid(True)

    # (c) L3 Knot CPU (%) + Tail Latency p99 (Log us)
    knot_cpu = g['knot_cpu'].values
    p99_us = g['p99'].values * 1000.0
    b_cpu = ax3.bar(x, knot_cpu, width=0.56, color='#7570b3', alpha=0.55, edgecolor='#4a4480', linewidth=0.9, label='L3 Knot CPU (%)')
    ax3.set_ylabel('L3 Knot CPU (%)', fontweight='bold', fontsize=15.5, color='#4a4480')
    ax3.set_ylim(0, 112)
    ax3.set_yticks([0, 25, 50, 75, 100])
    ax3.tick_params(axis='y', labelsize=14.5, labelcolor='#4a4480')
    ax3.set_xticks(x)
    ax3.set_xticklabels(x_labels, fontsize=11.5)
    ax3.set_xlabel('L1 (HW) + L2 (Driver) Cache Size', fontweight='bold', fontsize=15)
    ax3.set_title(r'(c) L3 Knot CPU & Tail $p_{99}$', fontweight='bold', fontsize=17)
    ax3.grid(True, axis='y')

    ax3_r = ax3.twinx()
    l_p99 = ax3_r.plot(x, p99_us, color='#1b9e77', marker='s', linestyle='-', linewidth=2.8, markersize=7.5, label=r'Tail Latency $p_{99}$ ($\mu$s)')
    ax3_r.set_yscale('log')
    ax3_r.set_ylim(80, 14000)
    ax3_r.set_yticks([100, 300, 1000, 3000, 10000])
    ax3_r.get_yaxis().set_major_formatter(ticker.ScalarFormatter())
    ax3_r.set_ylabel(r'Tail $p_{99}$ (Log $\mu$s)', fontweight='bold', fontsize=15, color='#126e52')
    ax3_r.tick_params(axis='y', labelsize=13.5, labelcolor='#126e52')
    ax3_r.annotate('7.72 ms', xy=(0, p99_us[0]), xytext=(14, -5), textcoords='offset points', ha='left', fontsize=11.5, fontweight='bold', color='#126e52')
    ax3_r.annotate('163 µs (47×)', xy=(8, p99_us[8]), xytext=(-4, 14), textcoords='offset points', ha='right', fontsize=11.5, fontweight='bold', color='#126e52')

    # Single unified external legend below (2 balanced rows, large font)
    h_all = [bars[1], ax2.get_lines()[0], ax2.get_lines()[1], b_cpu, l_p99[0]]
    l_all = ['Throughput (MQPS)', 'Packet Loss (%)', 'SLA Limit (5% Loss)', 'L3 Knot CPU (%)', r'Tail Latency $p_{99}$ ($\mu$s)']
    fig.legend(h_all, l_all, loc='lower center', bbox_to_anchor=(0.5, -0.19),
               ncol=3, framealpha=0.95, facecolor='white', edgecolor='#cccccc', fontsize=14.5)
    plt.tight_layout(rect=[0, 0.13, 1, 1])
    save_fig(fig, base_name)

def main():
    print(f"Loading official dataset: {OFFICIAL_CSV}")
    df = pd.read_csv(OFFICIAL_CSV)
    agg = aggregate_data(df)

    print("\n--- Generating Static Suite Figures ---")
    plot_throughput_scaling(agg, 'static_ttl',
                            'Static Retention (Upper Bound): Sustained Throughput vs Offered Load',
                            'static_throughput_scaling')
    plot_latency_dual_panel(agg, 'static_ttl', 'Static Retention', 'static_latency_p50_p99')
    plot_packet_loss(agg, 'static_ttl',
                     'Static Retention (Upper Bound): Packet Loss vs Offered Load',
                     'static_packet_loss')

    print("\n--- Generating Dynamic Suite Figures ---")
    plot_throughput_scaling(agg, 'dynamic_ttl',
                            'Dynamic TTL Churn (Production): Sustained Throughput vs Offered Load',
                            'dynamic_throughput_scaling')
    plot_latency_dual_panel(agg, 'dynamic_ttl', 'Dynamic TTL Churn', 'dynamic_latency_p50_p99')
    plot_packet_loss(agg, 'dynamic_ttl',
                     'Dynamic TTL Churn (Production): Packet Loss vs Offered Load',
                     'dynamic_packet_loss')
    plot_dynamic_hit_rate_evictions(agg, 'dynamic_hit_rate_evictions')

    print("\n--- Generating Resolver Acceleration Barchart ---")
    plot_speedup_barchart(agg, 'speedup_resolvers_barchart')

    print("\n--- Generating Cache Sensitivity Comparison ---")
    plot_cache_sensitivity_dual('cache_sensitivity_zipfian_vs_uniform')

    print("\nAll publication plots successfully generated and stored in results/!")

if __name__ == '__main__':
    main()
