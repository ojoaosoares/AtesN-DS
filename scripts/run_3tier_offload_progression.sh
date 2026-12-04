#!/bin/bash
# ==============================================================================
# run_3tier_offload_progression.sh
#
# 3-Tier Progressive Offload Relief Study (L1 SmartNIC + L2 XDP Driver -> L3 Knot):
#   - Demonstrates how scaling L1 (SmartNIC DRAM) and L2 (Host XDP Driver)
#     progressively relieves the worst-performing user-space resolver (Knot Resolver).
#   - Workload: Real 2M ISP trace (isp_queries_2m_dnsperf.txt, 83,659 unique domains)
#   - 7 Tiers: 0k+0k -> 1k+2k -> 2k+4k -> 4k+8k -> 8k+16k -> 16k+32k -> 32k+51k
#   - Rate: Unlimited (-r 0) | Duration: 30s (+10s warmup) | Reps: n=5 (35 runs)
#   - Captures: QPS, Loss, Latencies, empirical 3-tier hits (HW/DRV/USR), and L3 Knot CPU%
# ==============================================================================

set -euo pipefail
export LC_ALL=C

SERVER_BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
OUT_DIR="${SERVER_BASE_DIR}/official_results/12_cache_size_sensitivity"
mkdir -p "${OUT_DIR}/logs"

RAW_CSV="${OUT_DIR}/raw_3tier_offload_progression.csv"

SERVER_IFACE="enp1s0np1"
SERVER_IP="192.168.0.1"
CLIENT_USER="soares"
CLIENT_MGMT_IP="150.164.2.81"
CLIENT_IFACE="enp1s0f0"
CLIENT_CLIENTS=6
CLIENT_XDNSPERF_DIR="/home/soares/Documentos/xdnsperf"
CLIENT_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_queries_2m_dnsperf.txt"
HOST_PRELOAD_ALL="${SERVER_BASE_DIR}/tests/isp_unique_warmup_dnsperf.txt"
KRESD_CONF="${SERVER_BASE_DIR}/configs/kresd.conf"

DURATION=30
WARMUP=10
REPS=5

TIERS=(
    "0k_0k:0:0"
    "64_128:64:128"
    "256_512:256:512"
    "1k_2k:1024:2048"
    "2k_4k:2048:4096"
    "4k_8k:4096:8192"
    "8k_16k:8192:16384"
    "16k_32k:16384:32768"
    "32k_all:32768:50891"
)

if [ ! -f "${RAW_CSV}" ]; then
    echo "tier,l1_size,l2_size,rep,queries_sent,queries_completed,queries_lost,loss_pct,achieved_qps,lat_mean_ms,lat_p50_ms,lat_p90_ms,lat_p99_ms,lat_p99_9_ms,hw_hits,drv_hits,usr_hits,hw_hit_pct,knot_cpu_pct" > "${RAW_CSV}"
fi

cleanup_all() {
    echo "Encerrando suite 3-tier offload progression..."
    sudo -n killall -9 atesnds atesnds_daemon kresd unbound named mpstat 2>/dev/null || true
    sudo -n bpftool net detach xdpoffload dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n bpftool net detach xdp dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
    sudo -n rm -f /sys/fs/bpf/xdp_prog /sys/fs/bpf/time_map /sys/fs/bpf/level_one_cache 2>/dev/null || true
    ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "sudo -n killall -9 mock_dns_server xdnsperf 2>/dev/null || true" 2>/dev/null || true
}
trap cleanup_all EXIT INT TERM

echo "=========================================================================="
echo "ESTUDO 3-TIER PROGRESSIVE OFFLOAD (L1 HW + L2 XDP -> L3 KNOT RESOLVER)"
echo "Trace:   2M ISP (83,659 dominios) | Unlimited (-r 0) | ${DURATION}s x n=${REPS}"
echo "Saida:   ${RAW_CSV}"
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

# Compile 64k-bucket SmartNIC eBPF object once (safely holds 0..32768 entries with 0 collisions)
HW_OBJ="/tmp/dns_xdp_hw_3tier_64k.o"
clang -O2 -target bpf -c "${SERVER_BASE_DIR}/src/dns_filter.c" -o "${HW_OBJ}" -g \
    -I "${SERVER_BASE_DIR}/include/" -D __TARGET_ARCH_x86 -D HW_MODE -DHW_CACHE_MAX_ENTRIES=65536

for SPEC in "${TIERS[@]}"; do
    IFS=':' read -r TIER_NAME L1_SZ L2_SZ <<< "${SPEC}"
    L1_FILE="/tmp/tier_preloads/l1_${TIER_NAME}.txt"
    L2_FILE="/tmp/tier_preloads/l2_${TIER_NAME}.txt"

    DONE_CNT=$(awk -F',' -v t="${TIER_NAME}" '$1==t && $9+0 > 0 {c++} END{print c+0}' "${RAW_CSV}")
    if [ "${DONE_CNT}" -ge "${REPS}" ]; then
        echo "[Skip] Tier ${TIER_NAME} ja possui ${DONE_CNT}/${REPS} runs validos."
        continue
    fi

    echo
    echo "##########################################################################"
    echo "▶ TIER ${TIER_NAME} | L1 HW=${L1_SZ} | L2 Driver=${L2_SZ} | L3 Knot=83,659"
    echo "##########################################################################"

    # Full teardown
    sudo -n killall -9 atesnds atesnds_daemon kresd unbound named 2>/dev/null || true
    sudo -n bpftool net detach xdpoffload dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n bpftool net detach xdp dev "${SERVER_IFACE}" 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
    sudo -n rm -f /sys/fs/bpf/xdp_prog /sys/fs/bpf/time_map /sys/fs/bpf/level_one_cache 2>/dev/null || true
    sleep 1

    # 1. Start L3 Knot Resolver on Cores 2 & 3 and preload ALL 83,659 domains
    sudo -n rm -rf /tmp/kresd_rundir_1 /tmp/kresd_rundir_2
    mkdir -p /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && chmod 777 /tmp/kresd_rundir_1 /tmp/kresd_rundir_2
    cp "${KRESD_CONF}" /tmp/kresd_rundir_1/config
    cp "${KRESD_CONF}" /tmp/kresd_rundir_2/config
    sudo -n taskset -c 2 kresd -n /tmp/kresd_rundir_1 >/dev/null 2>&1 &
    sudo -n taskset -c 3 kresd -n /tmp/kresd_rundir_2 >/dev/null 2>&1 &
    sleep 2
    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "knot" "${HOST_PRELOAD_ALL}" 3600 >/dev/null 2>&1 || true

    # 2. If L1 > 0, load SmartNIC XDP offload and preload L1_FILE
    if [ "${L1_SZ}" -gt 0 ]; then
        sudo -n bpftool prog load "${HW_OBJ}" /sys/fs/bpf/xdp_prog type xdp dev "${SERVER_IFACE}"
        sudo -n bpftool net attach xdpoffload pinned /sys/fs/bpf/xdp_prog dev "${SERVER_IFACE}"
        HW_CACHE_ID=$(sudo -n bpftool map show | grep "name level_one_cache" | head -n1 | cut -d: -f1)
        TIME_ID=$(sudo -n bpftool map show | grep "name time_map" | head -n1 | cut -d: -f1)
        sudo -n bpftool map pin id "${HW_CACHE_ID}" /sys/fs/bpf/level_one_cache
        sudo -n bpftool map pin id "${TIME_ID}" /sys/fs/bpf/time_map
        sudo -n "${SERVER_BASE_DIR}/bin/preload_cache" --hw "${L1_FILE}" 3600
    fi

    # 3. If L2 > 0, start host XDP driver (atesnds) on Cores 0 & 1 and preload L2_FILE
    if [ "${L2_SZ}" -gt 0 ]; then
        for TRY in 1 2 3; do
            sudo -n killall -9 atesnds 2>/dev/null || true
            sleep 1
            sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/tmp/atesnds_3tier.log 2>&1 &
            sleep 5
            if pgrep -x atesnds >/dev/null 2>&1; then
                break
            fi
        done
        if ! pgrep -x atesnds >/dev/null 2>&1; then
            echo "   [ERROR] atesnds falhou ao iniciar para ${TIER_NAME}!"
            cat /tmp/atesnds_3tier.log || true
            exit 1
        fi
        sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${L2_FILE}" 3600 >/dev/null 2>&1 || true
    fi
    sleep 2

    for REP in $(seq 1 "${REPS}"); do
        if grep -q "^${TIER_NAME},${L1_SZ},${L2_SZ},${REP}," "${RAW_CSV}" 2>/dev/null; then
            EXISTING_ACH=$(grep "^${TIER_NAME},${L1_SZ},${L2_SZ},${REP}," "${RAW_CSV}" | head -n1 | awk -F',' '{print $9}')
            if [ -n "${EXISTING_ACH}" ] && [ "${EXISTING_ACH}" -gt 0 ] 2>/dev/null; then
                echo "   • [Skip] ${TIER_NAME} Rep ${REP} ja concluido (${EXISTING_ACH} QPS)."
                continue
            else
                sed -i "/^${TIER_NAME},${L1_SZ},${L2_SZ},${REP},/d" "${RAW_CSV}" 2>/dev/null || true
            fi
        fi

        echo -n "   • [Rep ${REP}/${REPS}] ${TIER_NAME} | Unlimited ${DURATION}s (+${WARMUP}s)... "
        # Sample Knot cores (2 & 3) CPU during the steady-state measurement window
        (sleep "${WARMUP}" && mpstat -P 2,3 1 25 > /tmp/mpstat_3tier.txt 2>/dev/null) &
        MP_PID=$!

        OUT=$(ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
            cd ${CLIENT_XDNSPERF_DIR}
            sudo -n ./bin/xdnsperf -i ${CLIENT_IFACE} -s ${SERVER_IP} -c ${CLIENT_CLIENTS} -r 0 -w ${WARMUP} -d ${DURATION} -f ${CLIENT_TRACE} -b 16 2>&1
        " || true)

        wait "${MP_PID}" 2>/dev/null || true
        KNOT_CPU=$(awk '/Average:/ && ($2=="2" || $2=="3") {sum += (100.0 - $NF); n++} END {if(n>0) printf "%.2f", sum/n; else print "0.00"}' /tmp/mpstat_3tier.txt 2>/dev/null || echo "0.00")

        PARSED=$(echo "${OUT}" | python3 "${SERVER_BASE_DIR}/scripts/parse_xdnsperf.py" || echo "0,0,0,0.00,0,0,0,0,0,0,0,0,0,0.00")
        IFS=',' read -r SENT COMP LOST LOSS_PCT ACHIEVED LAT_MEAN LAT_P50 LAT_P90 LAT_P99 LAT_P99_9 HW_HITS DRV_HITS USR_HITS HW_HIT_PCT <<< "${PARSED}"

        echo "${TIER_NAME},${L1_SZ},${L2_SZ},${REP},${SENT},${COMP},${LOST},${LOSS_PCT},${ACHIEVED},${LAT_MEAN},${LAT_P50},${LAT_P90},${LAT_P99},${LAT_P99_9},${HW_HITS},${DRV_HITS},${USR_HITS},${HW_HIT_PCT},${KNOT_CPU}" >> "${RAW_CSV}"
        echo "QPS=${ACHIEVED} | Loss=${LOSS_PCT}% | p50=${LAT_P50}ms | HW=${HW_HITS} DRV=${DRV_HITS} USR=${USR_HITS} | KnotCPU=${KNOT_CPU}%"
        sleep 1
    done
done

echo "=========================================================================="
echo "CONCLUIDO! Resultados salvos em: ${RAW_CSV}"
echo "=========================================================================="
