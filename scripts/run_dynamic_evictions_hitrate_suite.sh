#!/bin/bash
# ==============================================================================
# run_dynamic_evictions_hitrate_suite.sh
#
# Runs dynamic_ttl suite across hardware cache modes to accurately capture
# real-time hardware hit rates and active eviction counts via atesnds_daemon.
# ==============================================================================

set -euo pipefail
export LC_ALL=C

SERVER_BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
OUT_DIR="${SERVER_BASE_DIR}/official_results/11_final_revision_suite"
TARGET_CSV="${1:-${OUT_DIR}/raw_dynamic_evictions_hitrate.csv}"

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
MODES=("ates_hw" "unbound_hw_cache" "knot_hw_cache" "bind9_hw_cache")
REGIME="dynamic_ttl"
TTL_VAL=30
HW_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_top32k_domain_ttl_map_min30_synced.txt"
HOST_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/domain_ttl_map_min30.txt"

echo "=========================================================================="
echo "DYNAMIC EVICTIONS & HIT-RATE SUITE: ${REGIME} (${MODES[*]})"
echo "Duration: ${DURATION}s | Reps: ${REPS} | Clients: ${CLIENT_CLIENTS}"
echo "Output: ${TARGET_CSV}"
echo "=========================================================================="

if [ ! -f "${TARGET_CSV}" ]; then
    echo "regime,mode,target_qps,rep,queries_sent,queries_completed,queries_lost,loss_pct,achieved_qps,lat_mean_ms,lat_p50_ms,lat_p90_ms,lat_p99_ms,lat_p99_9_ms,hw_hits,drv_hits,usr_hits,hw_hit_pct,evictions" > "${TARGET_CSV}"
fi

echo "Configurando cliente para Dynamic..."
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
    sudo -n systemctl stop unbound named knot 2>/dev/null || true
    sudo -n killall -9 unbound named knotd kresd atesnds atesnds_daemon 2>/dev/null || true
    sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for MODE in "${MODES[@]}"; do
    echo
    echo "##########################################################################"
    echo "▶ MODO: ${MODE}"
    echo "##########################################################################"

    for RATE in "${RATES[@]}"; do
        for REP in $(seq 1 "${REPS}"); do
            if grep -q "^${REGIME},${MODE},${RATE},${REP}," "${TARGET_CSV}" 2>/dev/null; then
                echo "   • [Skip] ${MODE} ${RATE} QPS Rep ${REP} ja concluido."
                continue
            fi

            cleanup
            sleep 1

            # Carrega HW SmartNIC
            sudo -n make -C "${SERVER_BASE_DIR}" load-hw >/dev/null 2>&1
            sleep 2

            case "${MODE}" in
                "ates_hw")
                    sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/dev/null 2>&1 &
                    sleep 2
                    sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" -w "${HW_PRELOAD_FILE}" --ttl "${TTL_VAL}" --ingest-core 2 --gov-core 3 -v > /tmp/atesnds_daemon.log 2>&1 &
                    ;;
                "unbound_hw_cache")
                    sudo -n systemctl restart unbound
                    sleep 1
                    pgrep -x unbound | xargs -r -n1 sudo -n taskset -acp "2,3" >/dev/null 2>&1 || true
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "unbound" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" -w "${HW_PRELOAD_FILE}" --ttl "${TTL_VAL}" --ingest-core 2 --gov-core 3 -v > /tmp/atesnds_daemon.log 2>&1 &
                    ;;
                "knot_hw_cache")
                    sudo -n rm -rf /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && mkdir -p /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && chmod 777 /tmp/kresd_rundir_1 /tmp/kresd_rundir_2
                    cp /tmp/kresd.conf /tmp/kresd_rundir_1/config && cp /tmp/kresd.conf /tmp/kresd_rundir_2/config
                    sudo -n taskset -c 2 kresd -n /tmp/kresd_rundir_1 >/dev/null 2>&1 &
                    sudo -n taskset -c 3 kresd -n /tmp/kresd_rundir_2 >/dev/null 2>&1 &
                    sleep 1
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "knot" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" -w "${HW_PRELOAD_FILE}" --ttl "${TTL_VAL}" --ingest-core 2 --gov-core 3 -v > /tmp/atesnds_daemon.log 2>&1 &
                    ;;
                "bind9_hw_cache")
                    sudo -n taskset -c 2,3 /usr/sbin/named -u bind -c /etc/bind/named_test.conf -n 2
                    sleep 1
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "bind9" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" -w "${HW_PRELOAD_FILE}" --ttl "${TTL_VAL}" --ingest-core 2 --gov-core 3 -v > /tmp/atesnds_daemon.log 2>&1 &
                    ;;
            esac
            sleep 3

            echo -n "   • [Rep ${REP}/${REPS}] Taxa ${RATE} QPS por ${DURATION}s (+${WARMUP}s warmup)... "

            OUT=$(ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
                cd ${CLIENT_XDNSPERF_DIR}
                sudo -n ./bin/xdnsperf -i ${CLIENT_IFACE} -s ${SERVER_IP} -c ${CLIENT_CLIENTS} -r ${RATE} -w ${WARMUP} -d ${DURATION} -f ${CLIENT_TRACE} -b 16 2>&1
            " || true)

            # Para o daemon com SIGINT para descarregar o resumo final com flush
            sudo -n killall -SIGINT atesnds_daemon 2>/dev/null || true
            sleep 2

            FINAL_LINE=$(grep "\[FINAL STATS\]" /tmp/atesnds_daemon.log 2>/dev/null | tail -n1 || true)
            INGESTED=$(echo "${FINAL_LINE}" | awk -F'Ingested: ' '{print $2}' | awk '{print $1}' || echo "0")
            EVICTIONS=$(echo "${FINAL_LINE}" | awk -F'Evictions: ' '{print $2}' | awk '{print $1}' || echo "0")
            REMAINING=$(echo "${FINAL_LINE}" | awk -F'Remaining: ' '{print $2}' | awk '{print $1}' || echo "0")
            INGESTED="${INGESTED:-0}"
            EVICTIONS="${EVICTIONS:-0}"
            REMAINING="${REMAINING:-0}"

            DAEMON_CSV="${OUT_DIR}/raw_dynamic_daemon_stats.csv"
            if [ ! -f "${DAEMON_CSV}" ]; then
                echo "regime,mode,target_qps,rep,ingested,evictions,remaining" > "${DAEMON_CSV}"
            fi
            echo "${REGIME},${MODE},${RATE},${REP},${INGESTED},${EVICTIONS},${REMAINING}" >> "${DAEMON_CSV}"

            PARSED=$(echo "${OUT}" | python3 "${SERVER_BASE_DIR}/scripts/parse_xdnsperf.py" || echo "0,0,0,0.00,0,0,0,0,0,0,0,0,0,0,0.00")
            IFS=',' read -r SENT COMP LOST LOSS_PCT ACHIEVED LAT_MEAN LAT_P50 LAT_P90 LAT_P99 LAT_P99_9 HW_HITS_RAW DRV_HITS_RAW USR_HITS_RAW HW_HIT_PCT_RAW <<< "${PARSED}"

            HW_HITS="${HW_HITS_RAW:-0}"
            DRV_HITS="${DRV_HITS_RAW:-0}"
            USR_HITS="${USR_HITS_RAW:-0}"
            HW_HIT_PCT="${HW_HIT_PCT_RAW:-0.00}"

            echo "Concluido: Achieved: ${ACHIEVED:-0} QPS | Loss: ${LOSS_PCT:-0}% | HW Hit: ${HW_HIT_PCT}% | Ingested: ${INGESTED} | Evictions: ${EVICTIONS}"
            echo "${REGIME},${MODE},${RATE},${REP},${SENT:-0},${COMP:-0},${LOST:-0},${LOSS_PCT:-0},${ACHIEVED:-0},${LAT_MEAN:-0},${LAT_P50:-0},${LAT_P90:-0},${LAT_P99:-0},${LAT_P99_9:-0},${HW_HITS},${DRV_HITS},${USR_HITS},${HW_HIT_PCT},${EVICTIONS}" >> "${TARGET_CSV}"
        done
    done
done

echo "=========================================================================="
echo "Dynamic Evictions & Hit-rate Suite concluído com sucesso! Resultados em ${TARGET_CSV}"
echo "=========================================================================="
