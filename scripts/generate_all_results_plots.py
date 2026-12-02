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
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5))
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
    ax1.set_ylabel('Peak Throughput Speedup Factor (x)')
    ax1.set_title('(a) SmartNIC Hardware Acceleration (Peak vs. Standalone Peak)')
    ax1.set_xticks(x)
    ax1.set_xticklabels(resolvers)
    ax1.legend()
    ax1.grid(True, axis='y')
    max_sp = max(max(dyn_speedups), max(st_speedups))
    ax1.set_ylim(0, max_sp * 1.18)

    for r in r1:
        h = r.get_height()
        ax1.annotate(f'{h:.1f}x', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontweight='bold')
    for r in r2:
        h = r.get_height()
        ax1.annotate(f'{h:.1f}x', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontweight='bold')

    # Panel 2: Standalone Peak vs SmartNIC HW Accelerated Throughput (Dynamic TTL)
    r3 = ax2.bar(x - width/2, dyn_std_mqps, width, label='Standalone Peak (CPU Only)', color='#7570b3')
    r4 = ax2.bar(x + width/2, dyn_hw_mqps, width, label='+ SmartNIC HW Cache (Dynamic)', color='#1b9e77')
    ax2.set_ylabel('Peak Sustained Throughput (MQPS)')
    ax2.set_title('(b) Standalone Peak vs. SmartNIC HW Acceleration (Dynamic TTL)')
    ax2.set_xticks(x)
    ax2.set_xticklabels(resolvers)
    ax2.legend()
    ax2.grid(True, axis='y')
    ax2.set_ylim(0, max(dyn_hw_mqps) * 1.25)

    for r in r3:
        h = r.get_height()
        ax2.annotate(f'{h:.2f}M', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom')
    for r in r4:
        h = r.get_height()
        ax2.annotate(f'{h:.2f}M', xy=(r.get_x() + r.get_width()/2, h),
                     xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontweight='bold')

    save_fig(fig, base_name)

def plot_cache_sensitivity_dual(base_name):
    df_zipf = pd.read_csv(SENS_ZIPF_CSV)
    df_unif = pd.read_csv(SENS_UNIF_CSV)

    gz = df_zipf.groupby(['cache_size', 'target_qps']).agg({
        'achieved_qps': 'mean', 'lat_p50_ms': 'mean'
    }).reset_index()

    gu = df_unif.groupby(['cache_size', 'target_qps']).agg({
        'achieved_qps': 'mean', 'lat_p50_ms': 'mean'
    }).reset_index()

    sizes = sorted(gz['cache_size'].unique())
    size_labels = [f"{s//1024}k" for s in sizes]
    x_pos = np.arange(len(sizes))

    fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(14, 9.5))

    colors = {0: '#1b9e77', 4000000: '#d95f02', 2000000: '#7570b3'}
    labels = {0: 'Unlimited (Line Rate)', 4000000: '4.0 MQPS Target', 2000000: '2.0 MQPS Target'}
    markers = {0: 'o', 4000000: 's', 2000000: '^'}

    # (a) Zipf Throughput
    for r in [0, 4000000, 2000000]:
        sub = gz[gz['target_qps'] == r].sort_values('cache_size')
        ax1.plot(x_pos, sub['achieved_qps']/1e6, marker=markers[r], color=colors[r], label=labels[r], linewidth=2)
    ax1.set_xticks(x_pos)
    ax1.set_xticklabels(size_labels)
    ax1.set_ylabel('Throughput (MQPS)')
    ax1.set_title('(a) Zipfian Workload: Throughput Scaling')
    ax1.grid(True)
    ax1.legend(loc='center right', framealpha=0.9)
    ax1.set_ylim(0, 8.5)

    # (b) Zipf Latency
    for r in [0, 4000000, 2000000]:
        sub = gz[gz['target_qps'] == r].sort_values('cache_size')
        ax2.plot(x_pos, sub['lat_p50_ms']*1000.0, marker=markers[r], color=colors[r], label=labels[r], linewidth=2)
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels(size_labels)
    ax2.set_ylabel(r'Median Latency $p_{50}$ ($\mu$s)')
    ax2.set_title('(b) Zipfian Workload: Median Latency $p_{50}$')
    ax2.grid(True)
    ax2.legend(loc='upper right', framealpha=0.9)

    # (c) Uniform Throughput
    for r in [0, 4000000, 2000000]:
        sub = gu[gu['target_qps'] == r].sort_values('cache_size')
        ax3.plot(x_pos, sub['achieved_qps']/1e6, marker=markers[r], color=colors[r], label=labels[r], linewidth=2)
    ax3.set_xticks(x_pos)
    ax3.set_xticklabels(size_labels)
    ax3.set_xlabel('SmartNIC Hardware Cache Entries (L1 Table Size)')
    ax3.set_ylabel('Throughput (MQPS)')
    ax3.set_title('(c) Uniform Stress Workload: Throughput (3.1% to 100% Hits)')
    ax3.grid(True)
    ax3.legend(loc='upper left', framealpha=0.9)
    ax3.set_ylim(0, 8.5)

    # (d) Uniform Latency
    for r in [0, 4000000, 2000000]:
        sub = gu[gu['target_qps'] == r].sort_values('cache_size')
        ax4.plot(x_pos, sub['lat_p50_ms']*1000.0, marker=markers[r], color=colors[r], label=labels[r], linewidth=2)
    ax4.set_xticks(x_pos)
    ax4.set_xticklabels(size_labels)
    ax4.set_xlabel('SmartNIC Hardware Cache Entries (L1 Table Size)')
    ax4.set_ylabel(r'Median Latency $p_{50}$ ($\mu$s, log scale)')
    ax4.set_yscale('log')
    ax4.set_title('(d) Uniform Stress Workload: Median Latency ($27\\times$ Drop)')
    ax4.grid(True, which='both')
    ax4.legend(loc='upper right', framealpha=0.9)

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
