#!/bin/bash
# ==============================================================================
# run_sequential_retests.sh
#
# Sequential master pipeline:
# 1. Stage 1: Static low rates C-states re-test (120s, n=5)
#    - Merges data into official CSV and updates figures & PDF
# 2. Stage 2: Dynamic TTL hit-rate and eviction metrics suite (120s, n=5)
#    - Merges data into official CSV and updates figures & PDF
# ==============================================================================

set -euo pipefail
export LC_ALL=C

BASE_DIR="/home/joaosoares/Documents/Github/AtesN-DS"
cd "${BASE_DIR}"

echo "=========================================================================="
echo "🚀 INICIANDO PIPELINE SEQUENCIAL COMPLETO (Oficial 120s)"
echo "Data/Hora de Início: $(date)"
echo "=========================================================================="

# -----------------------------------------------------------------------------
# ETAPA 1: Reteste C-States no Estático (50k, 100k, 200k, 500k QPS)
# -----------------------------------------------------------------------------
echo
echo "=========================================================================="
echo "▶ ETAPA 1: Executando reteste C-States (Static TTL, 120s, n=5)..."
echo "=========================================================================="
"${BASE_DIR}/scripts/retest_cstates_static_low_rates.sh"

echo
echo "🔄 Atualizando dataset oficial com as métricas corrigidas de C-States..."
python3 -c '
import pandas as pd
raw_path = "official_results/11_final_revision_suite/raw_official_120s_suite.csv"
fix_path = "official_results/11_final_revision_suite/raw_cstates_fixed.csv"
raw_df = pd.read_csv(raw_path)
fix_df = pd.read_csv(fix_path)

# Remover linhas antigas que foram re-testadas
keys = ["regime", "mode", "target_qps", "rep"]
fixed_combos = fix_df[keys].drop_duplicates()

merged_df = raw_df.merge(fixed_combos, on=keys, how="left", indicator=True)
cleaned_raw = merged_df[merged_df["_merge"] == "left_only"].drop(columns=["_merge"])
final_df = pd.concat([cleaned_raw, fix_df], ignore_index=True)
final_df.sort_values(by=["regime", "mode", "target_qps", "rep"]).to_csv(raw_path, index=False)
print("✓ Linhas substituídas com sucesso no dataset oficial!")
'

echo "📊 Regenerando figuras master e recompilando PDF..."
python3 "${BASE_DIR}/scripts/generate_grouped_master_figures.py"
python3 "${BASE_DIR}/scripts/generate_ccdf_plots.py"
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true
echo "✓ Etapa 1 finalizada com sucesso! main.pdf atualizado."

# -----------------------------------------------------------------------------
# ETAPA 2: Reteste Dinâmico (Hit Rate e Evicções Reais)
# -----------------------------------------------------------------------------
echo
echo "=========================================================================="
echo "▶ ETAPA 2: Executando suíte dinâmica de hit rate e evicções (120s, n=5)..."
echo "=========================================================================="
"${BASE_DIR}/scripts/run_dynamic_evictions_hitrate_suite.sh"

echo
echo "🔄 Atualizando dataset oficial com métricas dinâmicas de evicção..."
python3 -c '
import pandas as pd
raw_path = "official_results/11_final_revision_suite/raw_official_120s_suite.csv"
dyn_path = "official_results/11_final_revision_suite/raw_dynamic_evictions_hitrate.csv"
raw_df = pd.read_csv(raw_path)
dyn_df = pd.read_csv(dyn_path)

keys = ["regime", "mode", "target_qps", "rep"]
dyn_combos = dyn_df[keys].drop_duplicates()

merged_df = raw_df.merge(dyn_combos, on=keys, how="left", indicator=True)
cleaned_raw = merged_df[merged_df["_merge"] == "left_only"].drop(columns=["_merge"])
final_df = pd.concat([cleaned_raw, dyn_df], ignore_index=True)
final_df.sort_values(by=["regime", "mode", "target_qps", "rep"]).to_csv(raw_path, index=False)
print("✓ Métricas dinâmicas integradas ao dataset oficial!")
'

echo "📊 Regenerando figuras master e recompilando PDF..."
python3 "${BASE_DIR}/scripts/generate_grouped_master_figures.py"
python3 "${BASE_DIR}/scripts/generate_ccdf_plots.py"
python3 "${BASE_DIR}/scripts/generate_all_results_plots.py" || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true
pdflatex -interaction=nonstopmode main.tex >/dev/null 2>&1 || true

echo "=========================================================================="
echo "🎉 PIPELINE SEQUENCIAL COMPLETO FINALIZADO COM SUCESSO!"
echo "Data/Hora de Término: $(date)"
echo "=========================================================================="
