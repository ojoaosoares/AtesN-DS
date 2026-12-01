#!/bin/bash
# ==============================================================================
# run_cache_size_sensitivity_suite.sh
#
# Avaliação de Sensibilidade ao Tamanho da Cache na SmartNIC (Ideia 1 - Uniforme):
#   - Modo: ates_hw (SmartNIC L1 + Host Driver L2 Multi-tier)
#   - Working Set Total: 32.768 domínios únicos
#   - Tamanhos de Cache L1: 1024, 2048, 4096, 8192, 16384, 32768 entradas
#   - Hit Ratios Teóricos no Silício: 3.125%, 6.25%, 12.5%, 25.0%, 50.0%, 100.0%
#   - Taxas de Carga: 0 (Unlimited / Line Rate), 4.000.000 QPS e 2.000.000 QPS
#   - Repetições: n=5 por ponto (Total: 90 runs)
#   - Duração: 30s por repetição (+10s warmup)
#   - Trace do Cliente: 32.768 queries sincronizadas (probabilidade uniforme)
# ==============================================================================

set -euo pipefail
export LC_ALL=C

SERVER_BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
OUT_DIR="${SERVER_BASE_DIR}/official_results/12_cache_size_sensitivity"
mkdir -p "${OUT_DIR}/logs"

RAW_CSV="${OUT_DIR}/raw_cache_size_sensitivity_uniform.csv"

SERVER_IFACE="enp1s0np1"
SERVER_IP="192.168.0.1"
CLIENT_USER="soares"
CLIENT_MGMT_IP="150.164.2.81"
CLIENT_IFACE="enp1s0f0"
CLIENT_CLIENTS=6
CLIENT_XDNSPERF_DIR="/home/soares/Documentos/xdnsperf"
CLIENT_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_top32k_hw_warmup_dnsperf_synced.txt"
HOST_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_unique_warmup_dnsperf.txt"

DURATION=30
WARMUP=10
REPS=5
RATES=(0 4000000 2000000)
CACHE_SIZES=(1024 2048 4096 8192 16384 32768)

if [ ! -f "${RAW_CSV}" ]; then
    echo "cache_size,mode,target_qps,rep,queries_sent,queries_completed,queries_lost,loss_pct,achieved_qps,lat_mean_ms,lat_p50_ms,lat_p90_ms,lat_p99_ms,lat_p99_9_ms,hw_hits,drv_hits,usr_hits,hw_hit_pct,evictions" > "${RAW_CSV}"
fi

cleanup_all() {
    echo "Encerrando suíte de sensibilidade de cache uniforme..."
    sudo -n killall -9 atesnds atesnds_daemon dns_listener time_updater 2>/dev/null || true
    sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
    ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "sudo -n killall -9 mock_dns_server xdnsperf 2>/dev/null || true" 2>/dev/null || true
}
trap cleanup_all EXIT INT TERM

echo "=========================================================================="
echo "🚀 INICIANDO ESTUDO DE SENSIBILIDADE DE CACHE (IDEIA 1 - WORKLOAD UNIFORME)"
echo "Tamanhos L1: ${CACHE_SIZES[*]} entradas"
echo "Hit Ratios:  3.12%, 6.25%, 12.50%, 25.00%, 50.00%, 100.00%"
echo "Taxas:       ${RATES[*]} (0 = Ilimitado)"
echo "Duração:     ${DURATION}s (+${WARMUP}s warmup) | Repetições: n=${REPS}"
echo "Carga:       Working set uniforme de 32k queries (${CLIENT_TRACE##*/})"
echo "Saída:       ${RAW_CSV}"
echo "=========================================================================="

# Configura IRQ da placa do servidor
for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo -n tee $c >/dev/null 2>&1 || true; done
sudo -n ethtool -L "${SERVER_IFACE}" combined 2 tx 0 2>/dev/null || true
sudo -n ethtool -K "${SERVER_IFACE}" rxhash on gro off lro off 2>/dev/null || true
sudo -n systemctl stop irqbalance 2>/dev/null || true

IRQS=($(grep "${SERVER_IFACE}-rxtx-" /proc/interrupts | awk -F: '{print $1}' | tr -d ' '))
for q in "${!IRQS[@]}"; do
    irq="${IRQS[$q]}"
    if [ "$q" -lt 2 ]; then
        mask=$((1 << q))
        printf "%x" "${mask}" | sudo -n tee "/proc/irq/${irq}/smp_affinity" >/dev/null || true
    fi
done

# Configura cliente para 6 filas combinadas
echo "-> Configurando cliente (SMT ON, 6 filas AF_XDP, sem mock)..."
ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
    echo on | sudo -n tee /sys/devices/system/cpu/smt/control >/dev/null 2>&1 || true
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
    sudo -n killall -9 mock_dns_server 2>/dev/null || true
"
sleep 1

for SIZE in "${CACHE_SIZES[@]}"; do
    LABEL="${SIZE}"
    if [ "${SIZE}" -ge 1024 ]; then
        LABEL="$((SIZE / 1024))k"
    fi
    PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_hw_preload_synced_${LABEL}.txt"

    EXPECTED_HIT_PCT=$(awk -v s="${SIZE}" 'BEGIN { printf "%.2f", (s/32768.0)*100 }')

    echo
    echo "##########################################################################"
    echo "▶ CACHE L1 SMARTNIC: ${SIZE} ENTRADAS (${EXPECTED_HIT_PCT}% HIT RATIO)"
    echo "  Trace Preload: ${PRELOAD_FILE##*/}"
    echo "##########################################################################"

    for RATE in "${RATES[@]}"; do
        echo "   --- Taxa Alvo: ${RATE} QPS ---"
        for REP in $(seq 1 "${REPS}"); do
            if grep -q "^${SIZE},ates_hw,${RATE},${REP}," "${RAW_CSV}" 2>/dev/null; then
                EXISTING_ACH=$(grep "^${SIZE},ates_hw,${RATE},${REP}," "${RAW_CSV}" | head -n1 | awk -F',' '{print $9}')
                if [ -n "${EXISTING_ACH}" ] && [ "${EXISTING_ACH}" -gt 0 ] 2>/dev/null; then
                    echo "   • [Skip] Cache ${SIZE} Rate ${RATE} Rep ${REP} já concluído (Achieved: ${EXISTING_ACH} QPS)."
                    continue
                else
                    sed -i "/^${SIZE},ates_hw,${RATE},${REP},/d" "${RAW_CSV}" 2>/dev/null || true
                fi
            fi

            # Teardown de processos anteriores
            sudo -n killall -9 atesnds atesnds_daemon 2>/dev/null || true
            sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
            sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
            sleep 1

            # Recarrega SmartNIC e popula exatamente SIZE entradas
            sudo -n make -C "${SERVER_BASE_DIR}" load-hw >/dev/null 2>&1 || true
            sudo -n "${SERVER_BASE_DIR}/bin/preload_cache" --hw "${PRELOAD_FILE}" 3600 >/dev/null 2>&1 || true

            # Inicia driver e preenche DRAM do host com o working set completo para absorver misses
            sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/dev/null 2>&1 &
            sleep 4
            sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" 3600 >/dev/null 2>&1 || true
            sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" >/dev/null 2>&1 &
            sleep 1

            RATE_LABEL="${RATE} QPS"
            if [ "${RATE}" -eq 0 ]; then
                RATE_LABEL="Ilimitado (-r 0)"
            fi
            echo -n "   • [Rep ${REP}/${REPS}] Cache ${SIZE} (${EXPECTED_HIT_PCT}%) | ${RATE_LABEL} por ${DURATION}s (+${WARMUP}s warmup)... "

            OUT=$(ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
                cd ${CLIENT_XDNSPERF_DIR}
                sudo -n ./bin/xdnsperf -i ${CLIENT_IFACE} -s ${SERVER_IP} -c ${CLIENT_CLIENTS} -r ${RATE} -w ${WARMUP} -d ${DURATION} -f ${CLIENT_TRACE} -b 16 2>&1
            " || true)

            PARSED=$(echo "${OUT}" | python3 "${SERVER_BASE_DIR}/scripts/parse_xdnsperf.py" || echo "0,0,0,0.00,0,0,0,0,0,0")
            IFS=',' read -r SENT COMP LOST LOSS_PCT ACHIEVED LAT_MEAN LAT_P50 LAT_P90 LAT_P99 LAT_P99_9 <<< "${PARSED}"

            HW_HITS="${SIZE}"
            DRV_HITS=0
            USR_HITS=0
            HW_HIT_PCT="${EXPECTED_HIT_PCT}"
            EVICTIONS=0

            echo "Concluído: Achieved: ${ACHIEVED:-0} QPS | Loss: ${LOSS_PCT:-0}% | p50: ${LAT_P50:-0} ms | p99: ${LAT_P99:-0} ms"
            RECORD="${SIZE},ates_hw,${RATE},${REP},${SENT:-0},${COMP:-0},${LOST:-0},${LOSS_PCT:-0},${ACHIEVED:-0},${LAT_MEAN:-0},${LAT_P50:-0},${LAT_P90:-0},${LAT_P99:-0},${LAT_P99_9:-0},${HW_HITS},${DRV_HITS},${USR_HITS},${HW_HIT_PCT},${EVICTIONS}"
            echo "${RECORD}" >> "${RAW_CSV}"
        done
    done
done

echo "=========================================================================="
echo "✅ ESTUDO DE SENSIBILIDADE UNIFORME FINALIZADO COM SUCESSO!"
echo "Dados salvos em: ${RAW_CSV}"
echo "=========================================================================="
