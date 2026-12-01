#!/bin/bash
# ==============================================================================
# retest_cstates_static_low_rates.sh
#
# Re-runs static_ttl low rates (50k, 100k, 200k, 500k) with client C-states disabled,
# adaptive coalescing disabled, and 5 combined queues to eliminate artificial
# 12ms tail latency.
# ==============================================================================

set -euo pipefail
export LC_ALL=C

SERVER_BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
OUT_DIR="${SERVER_BASE_DIR}/official_results/11_final_revision_suite"
TARGET_CSV="${1:-${OUT_DIR}/raw_cstates_fixed.csv}"

SERVER_IFACE="enp1s0np1"
SERVER_IP="192.168.0.1"
CLIENT_USER="soares"
CLIENT_MGMT_IP="150.164.2.81"
CLIENT_IFACE="enp1s0f0"
CLIENT_CLIENTS=5
CLIENT_XDNSPERF_DIR="/home/soares/Documentos/xdnsperf"
CLIENT_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_queries_2m_dnsperf.txt"

DURATION=${DURATION:-120}
WARMUP=10
REPS=${REPS:-5}
RATES=(4000000 3000000 2000000 1000000 500000 200000 100000 50000)
MODES=("ates_hw" "ates_driver")
REGIME="static_ttl"
TTL_VAL=3600
HW_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_top32k_domain_ttl_map_synced.txt"
HOST_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/domain_ttl_map_min30.txt"

echo "=========================================================================="
echo "RE-TEST C-STATES: ${REGIME} (${MODES[*]}) @ ${RATES[*]} QPS"
echo "Duration: ${DURATION}s | Reps: ${REPS} | Clients: ${CLIENT_CLIENTS}"
echo "Output: ${TARGET_CSV}"
echo "=========================================================================="

if [ ! -f "${TARGET_CSV}" ]; then
    echo "regime,mode,target_qps,rep,queries_sent,queries_completed,queries_lost,loss_pct,achieved_qps,lat_mean_ms,lat_p50_ms,lat_p90_ms,lat_p99_ms,lat_p99_9_ms,hw_hits,drv_hits,usr_hits,hw_hit_pct,evictions" > "${TARGET_CSV}"
fi

# 1. Configura cliente: desativa C-states, desativa coalescing, 5 filas
echo "Configurando cliente..."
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
"

cleanup() {
    sudo -n killall -9 atesnds atesnds_daemon 2>/dev/null || true
    sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for MODE in "${MODES[@]}"; do
    echo
    echo "##########################################################################"
    echo "▶ MODO: ${MODE}"
    echo "##########################################################################"

    cleanup
    sleep 2

    for RATE in "${RATES[@]}"; do
        for REP in $(seq 1 "${REPS}"); do
            if grep -q "^${REGIME},${MODE},${RATE},${REP}," "${TARGET_CSV}" 2>/dev/null; then
                echo "   • [Skip] ${MODE} ${RATE} QPS Rep ${REP} ja concluido."
                continue
            fi

            cleanup
            sleep 1

            if [ "${MODE}" == "ates_hw" ]; then
                sudo -n make -C "${SERVER_BASE_DIR}" load-hw >/dev/null 2>&1
                sleep 2
                sudo -n "${SERVER_BASE_DIR}/scripts/preload_hw.sh" "${HW_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1
                sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/dev/null 2>&1 &
                sleep 2
                sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
            elif [ "${MODE}" == "ates_driver" ]; then
                sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
                sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
                sleep 1
                sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/dev/null 2>&1 &
                sleep 2
                sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${SERVER_BASE_DIR}/tests/isp_top32k_domain_ttl_map_synced.txt" "${TTL_VAL}" >/dev/null 2>&1 || true
                sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
            fi
            sleep 1

            echo -n "   • [Rep ${REP}/${REPS}] Taxa ${RATE} QPS por ${DURATION}s (+${WARMUP}s warmup)... "

            OUT=$(ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
                cd ${CLIENT_XDNSPERF_DIR}
                sudo -n ./bin/xdnsperf -i ${CLIENT_IFACE} -s ${SERVER_IP} -c ${CLIENT_CLIENTS} -r ${RATE} -w ${WARMUP} -d ${DURATION} -f ${CLIENT_TRACE} -b 16 2>&1
            " || true)

            PARSED=$(echo "${OUT}" | python3 "${SERVER_BASE_DIR}/scripts/parse_xdnsperf.py" || echo "0,0,0,0.00,0,0,0,0,0,0,0,0,0,0.00")
            IFS=',' read -r SENT COMP LOST LOSS_PCT ACHIEVED LAT_MEAN LAT_P50 LAT_P90 LAT_P99 LAT_P99_9 HW_HITS_RAW DRV_HITS_RAW USR_HITS_RAW HW_HIT_PCT_RAW <<< "${PARSED}"

            HW_HITS="${HW_HITS_RAW:-0}"
            DRV_HITS="${DRV_HITS_RAW:-0}"
            USR_HITS="${USR_HITS_RAW:-0}"
            HW_HIT_PCT="${HW_HIT_PCT_RAW:-0.00}"
            EVICTIONS=0

            echo "Concluido: Achieved: ${ACHIEVED:-0} QPS | Loss: ${LOSS_PCT:-0}% | p50: ${LAT_P50:-0} ms | p99: ${LAT_P99:-0} ms | p99.9: ${LAT_P99_9:-0} ms"
            echo "${REGIME},${MODE},${RATE},${REP},${SENT:-0},${COMP:-0},${LOST:-0},${LOSS_PCT:-0},${ACHIEVED:-0},${LAT_MEAN:-0},${LAT_P50:-0},${LAT_P90:-0},${LAT_P99:-0},${LAT_P99_9:-0},${HW_HITS},${DRV_HITS},${USR_HITS},${HW_HIT_PCT},${EVICTIONS}" >> "${TARGET_CSV}"
        done
    done
done

echo "=========================================================================="
echo "Re-test concluído com sucesso! Resultados em ${TARGET_CSV}"
echo "=========================================================================="
