#!/bin/bash
# ==============================================================================
# run_cache_sensitivity_83k_suite.sh
#
# Full 83,659-Domain SmartNIC L1 Cache Sensitivity Study (1k to 128k entries):
#   - Mode: ates_hw (SmartNIC L1 + Host XDP Driver L2 Multi-tier)
#   - Workloads:
#       1) zipfian : Real 2M ISP trace (isp_queries_2m_dnsperf.txt, 83,659 unique)
#       2) uniform : All 83,659 unique ISP domains equally weighted (isp_unique_warmup_dnsperf.txt)
#   - L1 Map Sizes: 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072
#     (compiled with -DHW_CACHE_MAX_ENTRIES=${SIZE} so BPF hash table sizing is authentic,
#      including 64k transition and 128k over-provisioned headroom)
#   - Rate: Unlimited (-r 0) | Duration: 30s (+10s warmup) | Reps: n=5 (Total: 80 runs)
#   - Captures real empirical 3-tier TTL counts (hw_hits, drv_hits, hw_hit_pct)
# ==============================================================================

set -euo pipefail
export LC_ALL=C

SERVER_BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
OUT_DIR="${SERVER_BASE_DIR}/official_results/12_cache_size_sensitivity"
mkdir -p "${OUT_DIR}/logs"

RAW_CSV="${OUT_DIR}/raw_cache_sensitivity_83k.csv"

SERVER_IFACE="enp1s0np1"
SERVER_IP="192.168.0.1"
CLIENT_USER="soares"
CLIENT_MGMT_IP="150.164.2.81"
CLIENT_IFACE="enp1s0f0"
CLIENT_CLIENTS=6
CLIENT_XDNSPERF_DIR="/home/soares/Documentos/xdnsperf"
ZIPF_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_queries_2m_dnsperf.txt"
UNIF_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_unique_warmup_dnsperf.txt"
HOST_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_unique_warmup_dnsperf.txt"

DURATION=30
WARMUP=10
REPS=5
CACHE_SIZES=(1024 2048 4096 8192 16384 32768 46000)

if [ ! -f "${RAW_CSV}" ]; then
    echo "workload,cache_size,mode,target_qps,rep,queries_sent,queries_completed,queries_lost,loss_pct,achieved_qps,lat_mean_ms,lat_p50_ms,lat_p90_ms,lat_p99_ms,lat_p99_9_ms,hw_hits,drv_hits,usr_hits,hw_hit_pct,evictions" > "${RAW_CSV}"
fi

cleanup_all() {
    echo "Encerrando suite de sensibilidade 83k..."
    sudo -n killall -9 atesnds atesnds_daemon dns_listener time_updater 2>/dev/null || true
    sudo -n bpftool net detach xdpoffload dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n bpftool net detach xdp dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
    sudo -n rm -f /sys/fs/bpf/xdp_prog /sys/fs/bpf/time_map /sys/fs/bpf/level_one_cache 2>/dev/null || true
    ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "sudo -n killall -9 mock_dns_server xdnsperf 2>/dev/null || true" 2>/dev/null || true
}
trap cleanup_all EXIT INT TERM

echo "=========================================================================="
echo "INICIANDO ESTUDO DE SENSIBILIDADE L1 (83.659 DOMINIOS | 1k A 128k)"
echo "Tamanhos L1: ${CACHE_SIZES[*]}"
echo "Workloads:   zipfian (2M ISP) & uniform (83,659 unique) | Unlimited (-r 0)"
echo "Duracao:     ${DURATION}s (+${WARMUP}s warmup) | Reps: n=${REPS} (80 runs)"
echo "Saida:       ${RAW_CSV}"
echo "=========================================================================="

# Configure server NIC & CPU
for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo -n tee "$c" >/dev/null 2>&1 || true; done
sudo -n ip addr replace "${SERVER_IP}/24" dev "${SERVER_IFACE}" 2>/dev/null || true
sudo -n ip link set dev "${SERVER_IFACE}" up 2>/dev/null || true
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

# Configure client NIC & CPU
echo "-> Configurando cliente (SMT ON, 6 filas AF_XDP)..."
ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
    echo on | sudo -n tee /sys/devices/system/cpu/smt/control >/dev/null 2>&1 || true
    for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo -n tee \$c >/dev/null 2>&1 || true; done
    sudo -n ip addr replace 192.168.0.2/24 dev ${CLIENT_IFACE} 2>/dev/null || true
    sudo -n ip link set dev ${CLIENT_IFACE} up 2>/dev/null || true
    sudo -n ethtool -K ${CLIENT_IFACE} gro off lro off 2>/dev/null || true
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
sleep 1

for SIZE in "${CACHE_SIZES[@]}"; do
    if [ "${SIZE}" -eq 46000 ]; then
        LABEL="46k"
    else
        LABEL="$((SIZE / 1024))k"
    fi
    PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_hw_preload_83k_${LABEL}.txt"
    HW_OBJ="/tmp/dns_xdp_hw_${LABEL}.o"

    # Check if all 10 runs (5 zipfian + 5 uniform) for this SIZE are already done
    DONE_CNT=$(awk -F',' -v sz="${SIZE}" '$2==sz && $10+0 > 0 {c++} END{print c+0}' "${RAW_CSV}")
    if [ "${DONE_CNT}" -ge $((REPS * 2)) ]; then
        echo "[Skip] Cache ${SIZE} (${LABEL}) ja possui ${DONE_CNT}/$((REPS * 2)) runs validos."
        continue
    fi

    echo
    echo "##########################################################################"
    echo "▶ CACHE L1 SMARTNIC: ${SIZE} ENTRADAS (${LABEL}) | Preload: ${PRELOAD_FILE##*/}"
    echo "##########################################################################"

    # Compile SmartNIC eBPF object (use 65536 buckets for 46k so NFP hash has clean headroom)
    MAP_ENTRIES="${SIZE}"
    if [ "${SIZE}" -eq 46000 ]; then
        MAP_ENTRIES=65536
    elif [ "${SIZE}" -ge 65536 ]; then
        MAP_ENTRIES=$((SIZE * 2))
    fi
    clang -O2 -target bpf -c "${SERVER_BASE_DIR}/src/dns_filter.c" -o "${HW_OBJ}" -g \
        -I "${SERVER_BASE_DIR}/include/" -D __TARGET_ARCH_x86 -D HW_MODE -DHW_CACHE_MAX_ENTRIES="${MAP_ENTRIES}"

    # Teardown previous state
    sudo -n killall -9 atesnds atesnds_daemon 2>/dev/null || true
    sudo -n bpftool net detach xdpoffload dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n bpftool net detach xdp dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
    sudo -n rm -f /sys/fs/bpf/xdp_prog /sys/fs/bpf/time_map /sys/fs/bpf/level_one_cache 2>/dev/null || true
    sleep 1

    # Load SmartNIC XDP offload (if 2x map fails to allocate, fall back to 131072)
    if ! sudo -n bpftool prog load "${HW_OBJ}" /sys/fs/bpf/xdp_prog type xdp dev "${SERVER_IFACE}"; then
        echo "   [WARN] max_entries=${MAP_ENTRIES} falhou; tentando fallback max_entries=131072..."
        clang -O2 -target bpf -c "${SERVER_BASE_DIR}/src/dns_filter.c" -o "${HW_OBJ}" -g \
            -I "${SERVER_BASE_DIR}/include/" -D __TARGET_ARCH_x86 -D HW_MODE -DHW_CACHE_MAX_ENTRIES=131072
        sudo -n bpftool prog load "${HW_OBJ}" /sys/fs/bpf/xdp_prog type xdp dev "${SERVER_IFACE}"
    fi
    sudo -n bpftool net attach xdpoffload pinned /sys/fs/bpf/xdp_prog dev "${SERVER_IFACE}"
    HW_CACHE_ID=$(sudo -n bpftool map show | grep "name level_one_cache" | head -n1 | cut -d: -f1)
    TIME_ID=$(sudo -n bpftool map show | grep "name time_map" | head -n1 | cut -d: -f1)
    sudo -n bpftool map pin id "${HW_CACHE_ID}" /sys/fs/bpf/level_one_cache
    sudo -n bpftool map pin id "${TIME_ID}" /sys/fs/bpf/time_map

    # Populate SmartNIC L1 map (TTL=3600s static retention for clean capacity sensitivity)
    sudo -n "${SERVER_BASE_DIR}/bin/preload_cache" --hw "${PRELOAD_FILE}" 3600

    # Start host XDP driver and verify it is alive before populating L2 map
    for TRY in 1 2 3; do
        sudo -n killall -9 atesnds 2>/dev/null || true
        sleep 1
        sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/tmp/atesnds_sens.log 2>&1 &
        sleep 5
        if pgrep -x atesnds >/dev/null 2>&1; then
            break
        fi
        echo "   [WARN] atesnds nao subiu (tentativa ${TRY}/3), tentando novamente..."
    done
    if ! pgrep -x atesnds >/dev/null 2>&1; then
        echo "   [ERROR] atesnds falhou ao iniciar para ${LABEL}! Log:"
        cat /tmp/atesnds_sens.log || true
        exit 1
    fi
    sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" 3600 >/dev/null 2>&1 || true
    sleep 1

    for WORKLOAD in zipfian uniform; do
        if [ "${WORKLOAD}" = "zipfian" ]; then
            TRACE_FILE="${ZIPF_TRACE}"
        else
            TRACE_FILE="${UNIF_TRACE}"
        fi
        echo "   --- Workload: ${WORKLOAD} | Cache: ${LABEL} | Unlimited (-r 0) ---"

        for REP in $(seq 1 "${REPS}"); do
            if grep -q "^${WORKLOAD},${SIZE},ates_hw,0,${REP}," "${RAW_CSV}" 2>/dev/null; then
                EXISTING_ACH=$(grep "^${WORKLOAD},${SIZE},ates_hw,0,${REP}," "${RAW_CSV}" | head -n1 | awk -F',' '{print $10}')
                if [ -n "${EXISTING_ACH}" ] && [ "${EXISTING_ACH}" -gt 0 ] 2>/dev/null; then
                    echo "   • [Skip] ${WORKLOAD} ${LABEL} Rep ${REP} ja concluido (${EXISTING_ACH} QPS)."
                    continue
                else
                    sed -i "/^${WORKLOAD},${SIZE},ates_hw,0,${REP},/d" "${RAW_CSV}" 2>/dev/null || true
                fi
            fi

            echo -n "   • [Rep ${REP}/${REPS}] ${WORKLOAD} | ${LABEL} | ${DURATION}s (+${WARMUP}s)... "
            OUT=$(ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
                cd ${CLIENT_XDNSPERF_DIR}
                sudo -n ./bin/xdnsperf -i ${CLIENT_IFACE} -s ${SERVER_IP} -c ${CLIENT_CLIENTS} -r 0 -w ${WARMUP} -d ${DURATION} -f ${TRACE_FILE} -b 16 2>&1
            " || true)

            PARSED=$(echo "${OUT}" | python3 "${SERVER_BASE_DIR}/scripts/parse_xdnsperf.py" || echo "0,0,0,0.00,0,0,0,0,0,0,0,0,0,0.00")
            IFS=',' read -r SENT COMP LOST LOSS_PCT ACHIEVED LAT_MEAN LAT_P50 LAT_P90 LAT_P99 LAT_P99_9 HW_HITS DRV_HITS USR_HITS HW_HIT_PCT <<< "${PARSED}"

            echo "${WORKLOAD},${SIZE},ates_hw,0,${REP},${SENT},${COMP},${LOST},${LOSS_PCT},${ACHIEVED},${LAT_MEAN},${LAT_P50},${LAT_P90},${LAT_P99},${LAT_P99_9},${HW_HITS},${DRV_HITS},${USR_HITS},${HW_HIT_PCT},0" >> "${RAW_CSV}"
            echo "QPS=${ACHIEVED} | Loss=${LOSS_PCT}% | p50=${LAT_P50}ms | p99=${LAT_P99}ms | HW_Hit=${HW_HIT_PCT}%"
            sleep 1
        done
    done
done

echo
echo "=========================================================================="
echo "CONCLUIDO! Resultados salvos em: ${RAW_CSV}"
echo "=========================================================================="
