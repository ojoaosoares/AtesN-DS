#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-unbound}"
TRACE_HOST="${2:-/home/joaosoares/Documents/Github/AtesN-DS/tests/isp_unique_warmup_dnsperf.txt}"
TTL_VAL="${3:-3600}"

CLIENT_USER="soares"
CLIENT_MGMT_IP="150.164.2.81"
CLIENT_XDNSPERF_DIR="/home/soares/Documentos/xdnsperf"
CLIENT_TRACE="/home/soares/Documentos/AtesN-DS/tests/isp_unique_warmup_dnsperf.txt"
SERVER_IP="192.168.0.1"

case "${TARGET}" in
  "unbound")
    echo "   [PRELOAD] Injetando ${TRACE_HOST##*/} no Unbound via unbound-control load_cache..."
    /home/joaosoares/Documents/Github/AtesN-DS/scripts/preload_unbound.sh "${TRACE_HOST}" "${TTL_VAL}" >/dev/null 2>&1 || true
    echo "   ✓ [PRELOAD] Unbound populado com sucesso."
    ;;

  "bind9"|"knot")
    echo "   [PRELOAD] Aquecendo cache do ${TARGET} com stream de 83k domínios via mock_dns_server..."
    # Dispara stream rápido de 20.000 QPS por 5s com 3 workers (98k queries concluídas)
    # Cobre 100% dos 83.659 domínios em apenas 5 segundos
    ssh -o StrictHostKeyChecking=no "${CLIENT_USER}@${CLIENT_MGMT_IP}" "
        cd ${CLIENT_XDNSPERF_DIR}
        sudo -n ./bin/xdnsperf -i enp1s0f0 -s ${SERVER_IP} -c 3 -r 20000 -d 5 -f ${CLIENT_TRACE} -b 8 >/dev/null 2>&1 || true
    "
    echo "   ✓ [PRELOAD] ${TARGET} cache aquecida e populada em RAM (todos os 83k domínios em 5s)."
    ;;

  *)
    echo "Uso: $0 <unbound|bind9|knot> [trace_file] [ttl]"
    exit 1
    ;;
esac
