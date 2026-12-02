#!/bin/bash
# ==============================================================================
# retest_dynamic_ates_driver.sh
#
# Re-runs dynamic_ttl for ates_driver across all 8 rates (50k-4M QPS, 120s, n=5)
# using the real 2M ISP trace and TTL=128 driver tagging, then merges into
# raw_official_120s_suite.csv, regenerates all figures, and recompiles main.pdf.
# ==============================================================================

set -euo pipefail
export LC_ALL=C

SERVER_BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
OUT_DIR="${SERVER_BASE_DIR}/official_results/11_final_revision_suite"
TARGET_CSV="${OUT_DIR}/raw_dynamic_ates_driver.csv"

SERVER_IFACE="enp1s0np1"
SERVER_IP="192.168.0.1"
CLIENT_USER="soares"
CLIENT_MGMT_IP="150.164.2.81"
CLIENT_IFACE="enp1s0f0"
CLIENT_CLIENTS=5
CLIENT_XDNSPERF_DIR="/home/soares/Documentos/xdnsperf"
CLIENT_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_queries_2m_dnsperf.txt"

DURATION=120
WARMUP=10
REPS=5
RATES=(4000000 3000000 2000000 1000000 500000 200000 100000 50000)
REGIME="dynamic_ttl"
MODE="ates_driver"
TTL_VAL=30
HW_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_top32k_domain_ttl_map_min30_synced.txt"
HOST_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/domain_ttl_map_min30.txt"

echo "=========================================================================="
echo "DYNAMIC ATES_DRIVER RETEST (2M TRACE): ${REGIME} (${MODE}) @ ${RATES[*]}"
echo "Duration: ${DURATION}s | Reps: ${REPS} | Output: ${TARGET_CSV}"
echo "=========================================================================="

if [ ! -f "${TARGET_CSV}" ]; then
    echo "regime,mode,target_qps,rep,queries_sent,queries_completed,queries_lost,loss_pct,achieved_qps,lat_mean_ms,lat_p50_ms,lat_p90_ms,lat_p99_ms,lat_p99_9_ms,hw_hits,drv_hits,usr_hits,hw_hit_pct,evictions" > "${TARGET_CSV}"
fi

ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
    for s in /sys/devices/system/cpu/cpu*/cpuidle/state[1-9]/disable; do echo 1 | sudo -n tee \$s >/dev/null 2>&1 || true; done
    for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo -n tee \$c >/dev/null 2>&1 || true; done
    sudo -n ethtool -C ${CLIENT_IFACE} adaptive-rx off adaptive-tx off rx-usecs 0 tx-usecs 0 2>/dev/null || true
    sudo -n ethtool -L ${CLIENT_IFACE} combined ${CLIENT_CLIENTS} 2>/dev/null || true
    IRQS=(\$(grep 'i40e-${CLIENT_IFACE}-TxRx-' /proc/interrupts | awk -F: '{print \$1}' | tr -d ' '))
    for q in \"\${!IRQS[@]}\"; do
        irq=\"\${IRQS[\$q]}\"
        if [ \"\$q\" -lt ${CLIENT_CLIENTS} ]; then
            mask=\$((1 << q))
            printf \"%x\" \"\${mask}\" | sudo -n tee \"/proc/irq/\${irq}/smp_affinity\" >/dev/null || true
        fi
    done
    sudo -n killall -9 mock_dns_server xdnsperf 2>/dev/null || true
    sudo -n taskset -c 11 /home/soares/Documentos/mock_dns_server 192.168.0.2 53 >/dev/null 2>&1 &
"

cleanup() {
    sudo -n killall -9 atesnds atesnds_daemon 2>/dev/null || true
    sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for RATE in "${RATES[@]}"; do
    for REP in $(seq 1 "${REPS}"); do
        if grep -q "^${REGIME},${MODE},${RATE},${REP}," "${TARGET_CSV}" 2>/dev/null; then
            echo "   • [Skip] ${MODE} ${RATE} QPS Rep ${REP} ja concluido."
            continue
        fi

        cleanup
        sleep 1

        sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/dev/null 2>&1 &
        sleep 2
        sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HW_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
        sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
        sleep 1

        echo -n "   • [Rep ${REP}/${REPS}] Taxa ${RATE} QPS por ${DURATION}s (+${WARMUP}s warmup)... "

        OUT=$(ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
            cd ${CLIENT_XDNSPERF_DIR}
            sudo -n ./bin/xdnsperf -i ${CLIENT_IFACE} -s ${SERVER_IP} -c ${CLIENT_CLIENTS} -r ${RATE} -w ${WARMUP} -d ${DURATION} -f ${CLIENT_TRACE} -b 16 2>&1
        " || true)

        PARSED=$(echo "${OUT}" | python3 "${SERVER_BASE_DIR}/scripts/parse_xdnsperf.py" || echo "0,0,0,0.00,0,0,0,0,0,0,0,0,0,0.00")
        IFS=',' read -r SENT COMP LOST LOSS_PCT ACHIEVED LAT_MEAN LAT_P50 LAT_P90 LAT_P99 LAT_P99_9 HW_HITS_RAW DRV_HITS_RAW USR_HITS_RAW HW_HIT_PCT_RAW <<< "${PARSED}"

        echo "Concluido: Achieved: ${ACHIEVED:-0} QPS | Loss: ${LOSS_PCT:-0}% | p50: ${LAT_P50:-0} ms | p99: ${LAT_P99:-0} ms | p99.9: ${LAT_P99_9:-0} ms | DrvHits: ${DRV_HITS_RAW:-0}"
        echo "${REGIME},${MODE},${RATE},${REP},${SENT:-0},${COMP:-0},${LOST:-0},${LOSS_PCT:-0},${ACHIEVED:-0},${LAT_MEAN:-0},${LAT_P50:-0},${LAT_P90:-0},${LAT_P99:-0},${LAT_P99_9:-0},${HW_HITS_RAW:-0},${DRV_HITS_RAW:-0},${USR_HITS_RAW:-0},${HW_HIT_PCT_RAW:-0.00},0" >> "${TARGET_CSV}"
    done
done

cleanup

cd "${SERVER_BASE_DIR}"
echo "🔄 Integrando dynamic_ttl ates_driver ao dataset oficial..."
python3 - << 'EOF'
import pandas as pd
raw_path = "official_results/11_final_revision_suite/raw_official_120s_suite.csv"
drv_path = "official_results/11_final_revision_suite/raw_dynamic_ates_driver.csv"
raw_df = pd.read_csv(raw_path)
drv_df = pd.read_csv(drv_path)

keys = ["regime", "mode", "target_qps", "rep"]
combos = drv_df[keys].drop_duplicates()
merged = raw_df.merge(combos, on=keys, how="left", indicator=True)
cleaned = merged[merged["_merge"] == "left_only"].drop(columns=["_merge"])
final_df = pd.concat([cleaned, drv_df], ignore_index=True)
final_df = final_df.drop_duplicates(subset=keys, keep="last").sort_values(by=keys)
final_df.to_csv(raw_path, index=False)
print(f"✓ Dataset oficial atualizado ({len(final_df)} linhas)!")
EOF

echo "📊 Regenerando todos os gráficos e recompilando main.pdf..."
python3 "${SERVER_BASE_DIR}/scripts/generate_grouped_master_figures.py"
python3 "${SERVER_BASE_DIR}/scripts/generate_ccdf_plots.py"
python3 "${SERVER_BASE_DIR}/scripts/generate_all_results_plots.py"
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true

echo "=========================================================================="
echo "🎉 RETESTE DYNAMIC ATES_DRIVER + GRÁFICOS + PDF FINALIZADOS!"
echo "=========================================================================="
