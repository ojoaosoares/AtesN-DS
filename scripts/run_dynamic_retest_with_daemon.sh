#!/bin/bash
# ==============================================================================
# run_dynamic_retest_with_daemon.sh
#
# Full Option B re-execution of dynamic_ttl (120s, n=5, 8 rates, 4 hybrid modes)
# with bin/atesnds_daemon active (-w warmup + 1Hz time_map + Timing Wheel).
# Automatically merges into raw_official_120s_suite.csv, regenerates all
# figures, and recompiles main.pdf.
# ==============================================================================

set -euo pipefail
export LC_ALL=C

BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
cd "${BASE_DIR}"

LOG_FILE="${BASE_DIR}/official_results/11_final_revision_suite/dynamic_daemon_pipeline.log"
exec > >(tee -a "${LOG_FILE}") 2>&1

echo "=========================================================================="
echo "🚀 INICIANDO SUÍTE DINÂMICA COM ATESNDS_DAEMON ATIVO (OPÇÃO B, 120s, n=5)"
echo "Data/Hora de Início: $(date)"
echo "=========================================================================="

"${BASE_DIR}/scripts/run_dynamic_evictions_hitrate_suite.sh"

echo
echo "🔄 Integrando resultados dinâmicos com evicções reais ao dataset oficial..."
python3 - << 'EOF'
import pandas as pd
raw_path = "official_results/11_final_revision_suite/raw_official_120s_suite.csv"
dyn_path = "official_results/11_final_revision_suite/raw_dynamic_evictions_hitrate.csv"
raw_df = pd.read_csv(raw_path)
dyn_df = pd.read_csv(dyn_path)

keys = ["regime", "mode", "target_qps", "rep"]
dyn_combos = dyn_df[keys].drop_duplicates()

merged = raw_df.merge(dyn_combos, on=keys, how="left", indicator=True)
cleaned = merged[merged["_merge"] == "left_only"].drop(columns=["_merge"])
final_df = pd.concat([cleaned, dyn_df], ignore_index=True)
final_df = final_df.drop_duplicates(subset=keys, keep="last").sort_values(by=keys)
final_df.to_csv(raw_path, index=False)
print(f"✓ Dataset oficial atualizado ({len(final_df)} linhas) com evicções reais!")
EOF

echo "📊 Regenerando figuras master e recompilando PDF..."
python3 "${BASE_DIR}/scripts/generate_grouped_master_figures.py"
python3 "${BASE_DIR}/scripts/generate_ccdf_plots.py"
python3 "${BASE_DIR}/scripts/generate_all_results_plots.py" || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true

echo "=========================================================================="
echo "🎉 PIPELINE DINÂMICO COM DAEMON FINALIZADO COM SUCESSO!"
echo "Data/Hora de Término: $(date)"
echo "=========================================================================="
