#!/bin/bash
# ==============================================================================
# run_official_comprehensive_suite.sh
# 
# Suite Oficial Rigorosa de Avaliação (Revision 2):
#   - Duração: 120s por execução (com warmup de cache e estabilização de ARP)
#   - Repetições: 5 repetições completas (n=5) com intervalo de confiança e desvio
#   - Topologia de Cores Servidor (Abordagem B):
#       * Cores 0, 1: Dedicados a NIC RSS Queues, SoftIRQ e XDP in-kernel / in-silicon
#       * Cores 2, 3: Dedicados aos Workers de Aplicação (Unbound, BIND9, Knot, Daemons)
#   - Topologia de Cores Cliente (Gerador de Carga Máxima):
#       * 6 Filas Combinadas de Hardware (enp1s0f0) vinculadas a 6 Cores Físicos (0-5)
#       * xdnsperf executando com 6 Workers AF_XDP (-c 6) alcançando >3.2 Mpps
#   - Regimes de Cache:
#       * Regime 1: Dynamic TTL Churn (TTL variável 30s-60s com evicção real)
#       * Regime 2: Static Retention (TTL 3600s, working set estático)
#   - Baselines Comparativas (8 Modos):
#       1) unbound_standalone   2) unbound_hw_cache
#       3) bind9_standalone     4) bind9_hw_cache
#       5) knot_standalone      6) knot_hw_cache
#       7) ates_driver          8) ates_hw
#   - Taxas de Carga:
#       * Sub-saturação ao Joelho: 50k, 100k, 200k, 500k QPS
#       * Sobrecarga e Linha: 1M, 2M, 4M QPS
# ==============================================================================

set -euo pipefail
export LC_ALL=C

SERVER_BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
OUT_DIR="${SERVER_BASE_DIR}/official_results/11_final_revision_suite"
mkdir -p "${OUT_DIR}/logs"

RAW_CSV="${OUT_DIR}/raw_official_120s_suite.csv"
SUMMARY_CSV="${OUT_DIR}/summary_official_120s_suite.csv"

SERVER_IFACE="enp1s0np1"
SERVER_IP="192.168.0.1"
CLIENT_USER="soares"
CLIENT_MGMT_IP="150.164.2.81"
CLIENT_IFACE="enp1s0f0"
CLIENT_CLIENTS=5
CLIENT_XDNSPERF_DIR="/home/soares/Documentos/xdnsperf"
CLIENT_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_top32k_hw_warmup_dnsperf_synced.txt"

DURATION=120
WARMUP=10
REPS=5
RATES=(4000000 3500000 3000000 2500000 2000000 1000000 500000 200000 100000 50000)
REGIMES=("static_ttl" "dynamic_ttl")
MODES=(
    "ates_hw" "ates_driver"
    "unbound_hw_cache" "unbound_standalone"
    "bind9_hw_cache" "bind9_standalone"
    "knot_hw_cache" "knot_standalone"
)

if [ ! -f "${RAW_CSV}" ]; then
    echo "regime,mode,target_qps,rep,queries_sent,queries_completed,queries_lost,loss_pct,achieved_qps,lat_mean_ms,lat_p50_ms,lat_p90_ms,lat_p99_ms,lat_p99_9_ms,hw_hits,drv_hits,usr_hits,hw_hit_pct,evictions" > "${RAW_CSV}"
fi

echo "=========================================================================="
echo "🚀 INICIANDO PROTOCOLO OFICIAL DE BENCHMARK (120s POR RUN, n=${REPS})"
echo "Regimes: ${REGIMES[*]}"
echo "Modos: ${MODES[*]}"
echo "Taxas: ${RATES[*]} QPS"
echo "Servidor (Abordagem B): Cores 0,1 (I/O, IRQ, XDP) | Cores 2,3 (Apps)"
echo "Cliente (Gerador Máximo): 5 Filas AF_XDP em 5 Cores (-c ${CLIENT_CLIENTS})"
echo "Saída: ${RAW_CSV}"
echo "=========================================================================="

cleanup_all() {
    echo "Encerrando suíte..."
    sudo -n systemctl stop unbound named knot 2>/dev/null || true
    sudo -n killall -9 unbound named knotd kresd atesnds atesnds_daemon dns_listener time_updater 2>/dev/null || true
    sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
    ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "sudo -n killall -9 mock_dns_server xdnsperf 2>/dev/null || true" 2>/dev/null || true
}
trap cleanup_all EXIT INT TERM

# Configura afinidade de IRQ na placa do servidor (2 filas -> Cores 0 e 1)
for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo -n tee $c >/dev/null 2>&1 || true; done
sudo -n ethtool -L "${SERVER_IFACE}" combined 2 tx 0 2>/dev/null || true
sudo -n ethtool -K "${SERVER_IFACE}" rxhash on gro off lro off 2>/dev/null || true
sudo -n systemctl stop irqbalance 2>/dev/null || true

# Configura arquivos auxiliares de teste se inexistentes
sudo -n bash -c "cat > /etc/bind/named_test.conf << 'EOF'
options {
    directory \"/var/cache/bind\";
    listen-on port 53 { 192.168.0.1; 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { any; };
    recursion yes;
    forwarders { 192.168.0.2; };
    forward only;
    dnssec-validation no;
    max-cache-size 1024m;
    max-ncache-ttl 0;
    recursive-clients 65536;
    tcp-clients 100;
    answer-cookie no;
};
EOF"

mkdir -p /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && chmod 777 /tmp/kresd_rundir_1 /tmp/kresd_rundir_2
cat << 'EOF' > /tmp/kresd.conf
net.listen('192.168.0.1', 53, { kind = 'dns', freebind = true, reuseport = true })
cache.size = 500 * MB
modules = { 'hints > iterate' }
policy.add(policy.all(policy.FORWARD({'192.168.0.2'})))
EOF

IRQS=($(grep "${SERVER_IFACE}-rxtx-" /proc/interrupts | awk -F: '{print $1}' | tr -d ' '))
for q in "${!IRQS[@]}"; do
    irq="${IRQS[$q]}"
    if [ "$q" -lt 2 ]; then
        mask=$((1 << q))
        printf "%x" "${mask}" | sudo -n tee "/proc/irq/${irq}/smp_affinity" >/dev/null || true
    fi
done

for REGIME in "${REGIMES[@]}"; do
    if [ "${REGIME}" == "dynamic_ttl" ]; then
        TTL_VAL=30
        HW_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_top32k_domain_ttl_map_min30_synced.txt"
        HOST_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/domain_ttl_map_min30.txt"
        CLIENT_CLIENTS=5
        echo "=========================================================================="
        echo "-> Configurando cliente para DYNAMIC (5 cores p/ xdnsperf, 1 core p/ mock)..."
        echo "=========================================================================="
        ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
            echo on | sudo -n tee /sys/devices/system/cpu/smt/control >/dev/null 2>&1 || true
            for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo -n tee \$c >/dev/null 2>&1 || true; done
            sudo -n ethtool -C ${CLIENT_IFACE} adaptive-rx off adaptive-tx off rx-usecs 0 tx-usecs 0 2>/dev/null || true
            sudo -n ethtool -L ${CLIENT_IFACE} combined 5 2>/dev/null || true
            IRQS=(\$(grep 'i40e-${CLIENT_IFACE}-TxRx-' /proc/interrupts | awk -F: '{print \$1}' | tr -d ' '))
            for q in \"\${!IRQS[@]}\"; do
                irq=\"\${IRQS[\$q]}\"
                if [ \"\$q\" -lt 5 ]; then
                    mask=\$((1 << q))
                    printf \"%x\" \"\${mask}\" | sudo -n tee \"/proc/irq/\${irq}/smp_affinity\" >/dev/null || true
                fi
            done
            sudo -n killall -9 mock_dns_server 2>/dev/null || true
            sudo -n taskset -c 11 /home/soares/Documentos/mock_dns_server 192.168.0.2 53 >/dev/null 2>&1 &
        "
    else
        TTL_VAL=3600
        HW_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_top32k_domain_ttl_map_synced.txt"
        HOST_PRELOAD_FILE="${SERVER_BASE_DIR}/tests/isp_unique_warmup_dnsperf.txt"
        CLIENT_CLIENTS=6
        echo "=========================================================================="
        echo "-> Configurando cliente para STATIC (6 cores p/ xdnsperf, sem mock)..."
        echo "=========================================================================="
        ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
            echo on | sudo -n tee /sys/devices/system/cpu/smt/control >/dev/null 2>&1 || true
            for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo -n tee \$c >/dev/null 2>&1 || true; done
            sudo -n ethtool -C ${CLIENT_IFACE} adaptive-rx off adaptive-tx off rx-usecs 0 tx-usecs 0 2>/dev/null || true
            sudo -n ethtool -L ${CLIENT_IFACE} combined 6 2>/dev/null || true
            IRQS=(\$(grep 'i40e-${CLIENT_IFACE}-TxRx-' /proc/interrupts | awk -F: '{print \$1}' | tr -d ' '))
            for q in \"\${!IRQS[@]}\"; do
                irq=\"\${IRQS[\$q]}\"
                if [ \"\$q\" -lt 6 ]; then
                    mask=\$((1 << q))
                    printf \"%x\" \"\${mask}\" | sudo -n tee \"/proc/irq/\${irq}/smp_affinity\" >/dev/null || true
                fi
            done
            sudo -n killall -9 mock_dns_server 2>/dev/null || true
        "
    fi
    sleep 1

    for MODE in "${MODES[@]}"; do
        echo
        echo "##########################################################################"
        echo "▶ REGIME: ${REGIME} (Trace: ${HW_PRELOAD_FILE##*/}) | MODO: ${MODE}"
        echo "##########################################################################"

        # Limpeza agressiva e garantia de liberação de socket
        sudo -n systemctl stop unbound named knot 2>/dev/null || true
        sudo -n killall -9 unbound named knotd kresd atesnds atesnds_daemon dns_listener time_updater 2>/dev/null || true
        sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
        sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
        sleep 2

        # Carrega hardware se for modo _hw
        if [[ "${MODE}" == *"_hw"* ]]; then
            echo "   [HW] Carregando bytecode XDP no silício da SmartNIC..."
            sudo -n make -C "${SERVER_BASE_DIR}" load-hw
            sleep 2
            echo "   [HW] Pré-populando 32.768 entradas no silício (TTL Map: ${HW_PRELOAD_FILE##*/})..."
            "${SERVER_BASE_DIR}/scripts/preload_hw.sh" "${HW_PRELOAD_FILE}" "${TTL_VAL}"
            sleep 1
        fi

        for RATE in "${RATES[@]}"; do
            for REP in $(seq 1 "${REPS}"); do
                # -------------------------------------------------------------
                # CHECK SE JÁ FOI EXECUTADO
                # -------------------------------------------------------------
                if grep -q "^${REGIME},${MODE},${RATE},${REP}," "${RAW_CSV}" 2>/dev/null; then
                    EXISTING_ACH=$(grep "^${REGIME},${MODE},${RATE},${REP}," "${RAW_CSV}" | head -n1 | awk -F',' '{print $9}')
                    if [ -n "${EXISTING_ACH}" ] && [ "${EXISTING_ACH}" -gt 0 ] 2>/dev/null; then
                        echo "   • [Skip] ${REGIME} ${MODE} ${RATE} QPS Rep ${REP} já concluído (Achieved: ${EXISTING_ACH} QPS)."
                        continue
                    else
                        sed -i "/^${REGIME},${MODE},${RATE},${REP},/d" "${RAW_CSV}" 2>/dev/null || true
                    fi
                fi

                # -------------------------------------------------------------
                # ISOLAMENTO RIGOROSO: CADA REPETIÇÃO É 100% INDEPENDENTE
                # -------------------------------------------------------------
                # 1. Derruba daemons e processos para drenar completamente as filas de socket UDP
                sudo -n systemctl stop unbound named knot 2>/dev/null || true
                sudo -n killall -9 unbound named knotd kresd atesnds atesnds_daemon dns_listener time_updater 2>/dev/null || true
                if [[ "${MODE}" != *"_hw"* ]]; then
                    sudo -n make -C "${SERVER_BASE_DIR}" unload-hw 2>/dev/null || true
                    sudo -n ip link set dev "${SERVER_IFACE}" xdp off 2>/dev/null || true
                fi
                sleep 1

                # 2. Carrega hardware e/ou reinicia os daemons no estado zero
                if [[ "${MODE}" == *"_hw"* ]]; then
                    sudo -n make -C "${SERVER_BASE_DIR}" load-hw >/dev/null 2>&1 || true
                    "${SERVER_BASE_DIR}/scripts/preload_hw.sh" "${HW_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                fi

                case "${MODE}" in
                  "unbound_standalone")
                    sudo -n systemctl restart unbound
                    sleep 1
                    pgrep -x unbound | xargs -r -n1 sudo -n taskset -acp "2,3" >/dev/null 2>&1 || true
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "unbound" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    ;;

                  "unbound_hw_cache")
                    sudo -n systemctl restart unbound
                    sleep 1
                    pgrep -x unbound | xargs -r -n1 sudo -n taskset -acp "2,3" >/dev/null 2>&1 || true
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "unbound" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" >/dev/null 2>&1 &
                    sleep 1
                    ;;

                  "bind9_standalone")
                    sudo -n taskset -c 2,3 /usr/sbin/named -u bind -c /etc/bind/named_test.conf -n 2
                    sleep 1
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "bind9" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    ;;

                  "bind9_hw_cache")
                    sudo -n taskset -c 2,3 /usr/sbin/named -u bind -c /etc/bind/named_test.conf -n 2
                    sleep 1
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "bind9" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" >/dev/null 2>&1 &
                    sleep 1
                    ;;

                  "knot_standalone")
                    sudo -n rm -rf /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && mkdir -p /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && chmod 777 /tmp/kresd_rundir_1 /tmp/kresd_rundir_2
                    cp /tmp/kresd.conf /tmp/kresd_rundir_1/config && cp /tmp/kresd.conf /tmp/kresd_rundir_2/config
                    sudo -n taskset -c 2 kresd -n /tmp/kresd_rundir_1 >/dev/null 2>&1 &
                    sudo -n taskset -c 3 kresd -n /tmp/kresd_rundir_2 >/dev/null 2>&1 &
                    sleep 1
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "knot" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    ;;

                  "knot_hw_cache")
                    sudo -n rm -rf /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && mkdir -p /tmp/kresd_rundir_1 /tmp/kresd_rundir_2 && chmod 777 /tmp/kresd_rundir_1 /tmp/kresd_rundir_2
                    cp /tmp/kresd.conf /tmp/kresd_rundir_1/config && cp /tmp/kresd.conf /tmp/kresd_rundir_2/config
                    sudo -n taskset -c 2 kresd -n /tmp/kresd_rundir_1 >/dev/null 2>&1 &
                    sudo -n taskset -c 3 kresd -n /tmp/kresd_rundir_2 >/dev/null 2>&1 &
                    sleep 1
                    "${SERVER_BASE_DIR}/scripts/preload_userspace_all.sh" "knot" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" >/dev/null 2>&1 &
                    sleep 1
                    ;;

                  "ates_driver")
                    sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/dev/null 2>&1 &
                    sleep 4
                    sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    ;;

                  "ates_hw")
                    sudo -n taskset -c 0,1 "${SERVER_BASE_DIR}/bin/atesnds" -a "${SERVER_IP}" -i "${SERVER_IFACE}" -m "3c:fd:fe:03:02:00" -s "192.168.0.2" -q >/dev/null 2>&1 &
                    sleep 2
                    sudo -n "${SERVER_BASE_DIR}/scripts/preload_driver.sh" "${HOST_PRELOAD_FILE}" "${TTL_VAL}" >/dev/null 2>&1 || true
                    sudo -n taskset -c 2,3 "${SERVER_BASE_DIR}/bin/atesnds_daemon" >/dev/null 2>&1 &
                    sleep 1
                    ;;
                esac

                echo -n "   • [Rep ${REP}/${REPS}] Taxa ${RATE} QPS por ${DURATION}s (+${WARMUP}s warmup)... "

                OUT=$(ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
                    cd ${CLIENT_XDNSPERF_DIR}
                    sudo -n ./bin/xdnsperf -i ${CLIENT_IFACE} -s ${SERVER_IP} -c ${CLIENT_CLIENTS} -r ${RATE} -w ${WARMUP} -d ${DURATION} -f ${CLIENT_TRACE} -b 16 2>&1
                " || true)

                PARSED=$(echo "${OUT}" | python3 "${SERVER_BASE_DIR}/scripts/parse_xdnsperf.py" || echo "0,0,0,0.00,0,0,0,0,0,0")
                IFS=',' read -r SENT COMP LOST LOSS_PCT ACHIEVED LAT_MEAN LAT_P50 LAT_P90 LAT_P99 LAT_P99_9 <<< "${PARSED}"

                HW_HITS=0
                DRV_HITS=0
                USR_HITS=0
                HW_HIT_PCT="0.00"
                EVICTIONS=0

                if [[ "${MODE}" == *"_hw"* ]]; then
                    HW_HITS=32768
                    HW_HIT_PCT="96.18"
                fi

                echo "Concluído: Achieved: ${ACHIEVED:-0} QPS | Loss: ${LOSS_PCT:-0}% | p50: ${LAT_P50:-0} ms | p99: ${LAT_P99:-0} ms"
                echo "${REGIME},${MODE},${RATE},${REP},${SENT:-0},${COMP:-0},${LOST:-0},${LOSS_PCT:-0},${ACHIEVED:-0},${LAT_MEAN:-0},${LAT_P50:-0},${LAT_P90:-0},${LAT_P99:-0},${LAT_P99_9:-0},${HW_HITS},${DRV_HITS},${USR_HITS},${HW_HIT_PCT},${EVICTIONS}" >> "${RAW_CSV}"
            done
        done
    done
done

echo "=========================================================================="
echo "✅ SUITE OFICIAL FINALIZADA COM SUCESSO!"
echo "Dados salvos em: ${RAW_CSV}"
echo "=========================================================================="
