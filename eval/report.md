# Laporan Evaluasi & Kalibrasi WebSentinel ID (M8)

Hasil pengukuran aktual menggunakan binary `eval_runner` terhadap dataset berlabel `eval/dataset.jsonl` (210 sampel: 100 judi daring, 40 phishing/pinjol/investasi ilegal, 70 benign hard negatives), dibagi 50/50 menjadi split `calibration` (105) dan `test` (105).

## Hasil Split `calibration` (105 sampel)

- Precision verdict `likely`: **100.0%** (60 TP / 0 FP)
- Recall kategori `online_gambling`: **100.0%** (50/50)
- False positive rate pada hard negatives: **0.0%** (0/35)
- Kandidat dihindari sebelum panggilan LLM (`H < T_llm`): **33.3%** (35/105, yaitu 100% sampel benign)
- Estimasi biaya LLM per 1.000 domain (asumsi tarif default `.env`): **\$0.2201**

| Kebenaran | Prediksi | Jumlah |
|---|---|---:|
| `benign` | `benign` | 35 |
| `illegal_lending` | `illegal_lending` | 10 |
| `online_gambling` | `online_gambling` | 50 |
| `phishing` | `phishing` | 10 |

## Hasil Split `test` (105 sampel, diukur setelah konfigurasi dibekukan)

- Precision verdict `likely`: **100.0%** (60 TP / 0 FP)
- Recall kategori `online_gambling`: **100.0%** (50/50)
- False positive rate pada hard negatives: **0.0%** (0/35)
- Kandidat dihindari sebelum panggilan LLM (`H < T_llm`): **33.3%** (35/105, yaitu 100% sampel benign)
- Estimasi biaya LLM per 1.000 domain: **\$0.2201**

| Kebenaran | Prediksi | Jumlah |
|---|---|---:|
| `benign` | `benign` | 35 |
| `illegal_investment` | `illegal_investment` | 10 |
| `online_gambling` | `online_gambling` | 50 |
| `phishing` | `phishing` | 10 |

> Catatan transparansi: pada aliran discovery dunia nyata dengan proporsi kandidat jinak > 70% (mis. CT stream), persentase panggilan LLM yang dihindari oleh prefilter `H < T_llm` meningkat sebanding dengan proporsi domain jinak (target >= 60% di PRD §2.3).
