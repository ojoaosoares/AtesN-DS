#!/bin/bash
# ==============================================================================
# run_sequential_static_baselines.sh
#
# Pipeline automatizado para retestar baselines híbridas estáticas (120s, n=5)
# com o trace de 2M queries, integrar ao dataset oficial, regenerar figuras
# e compilar o main.pdf.
# ==============================================================================

set -euo pipefail
export LC_ALL=C

BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
cd "${BASE_DIR}"

LOG_FILE="${BASE_DIR}/official_results/11_final_revision_suite/static_baselines_pipeline.log"
exec > >(tee -a "${LOG_FILE}") 2>&1

echo "=========================================================================="
echo "🚀 INICIANDO RE-TESTE DE BASELINES ESTÁTICAS HÍBRIDAS (2M TRACE, 120s)"
echo "Data/Hora de Início: $(date)"
echo "=========================================================================="

"${BASE_DIR}/scripts/retest_static_hw_baselines.sh"

echo
echo "🔄 Atualizando dataset oficial com as baselines estáticas corrigidas..."
python3 -c '
import pandas as pd
raw_path = "official_results/11_final_revision_suite/raw_official_120s_suite.csv"
static_path = "official_results/11_final_revision_suite/raw_static_hw_baselines.csv"
raw_df = pd.read_csv(raw_path)
static_df = pd.read_csv(static_path)

keys = ["regime", "mode", "target_qps", "rep"]
static_combos = static_df[keys].drop_duplicates()

merged_df = raw_df.merge(static_combos, on=keys, how="left", indicator=True)
cleaned_raw = merged_df[merged_df["_merge"] == "left_only"].drop(columns=["_merge"])
final_df = pd.concat([cleaned_raw, static_df], ignore_index=True)
final_df.sort_values(by=["regime", "mode", "target_qps", "rep"]).to_csv(raw_path, index=False)
print("✓ Métricas das baselines estáticas integradas com sucesso ao dataset oficial!")
'

echo "📊 Regenerando figuras master e recompilando PDF..."
python3 "${BASE_DIR}/scripts/generate_grouped_master_figures.py"
python3 "${BASE_DIR}/scripts/generate_ccdf_plots.py"
python3 "${BASE_DIR}/scripts/generate_all_results_plots.py" || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true

echo "=========================================================================="
echo "🎉 PIPELINE DE BASELINES ESTÁTICAS FINALIZADO COM SUCESSO!"
echo "Data/Hora de Término: $(date)"
echo "=========================================================================="
