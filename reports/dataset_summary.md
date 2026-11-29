# NetGuard AI — CIC-IDS2017 Dataset Cleaning & Feature Selection Audit

## 1. Pipeline Overview & Dimensions
- **Raw CSV Files Processed:** 8
- **Initial Merged Shape:** 2,830,743 rows x 80 columns (78 candidate features + `Label` + `Source_File`)
- **Duplicate Policy Applied:** `remove_exact_excluding_source` (308,381 rows removed; 10.89%)
- **Final Cleaned Dataset Shape (`cleaned_dataset.csv`):** 2,522,362 rows x 71 columns
- **Final Feature Matrix Shape (`feature_dataset.csv`):** 2,522,362 rows x 69 features
- **Final Target Vector Shape (`target_labels.csv`):** 2,522,362 rows x 1 column (`Label`)

## 2. Cleaning & Data Quality Decisions
- **Column Name Normalization:** Trimmed leading/trailing whitespace on 65 column headers; 0 naming conflicts.
- **Infinity Conversion:** Converted 4,376 infinite values (`+inf`/`-inf`) across 2 columns (Flow Bytes/s, Flow Packets/s) into `NaN`.
- **Missing Values:** After `inf -> NaN`, remaining missingness occurs in: `Flow Bytes/s` (1,564 post-dedup; 2,867 pre-dedup), `Flow Packets/s` (1,564 post-dedup; 2,867 pre-dedup). Missing values were preserved in `cleaned_dataset.csv` (`DROP_MISSING_ROWS=False`) for train-only imputation after `train_test_split`.
- **Label Cleaning:** Repaired UTF-8 replacement character (`U+FFFD`) in the 3 `Web Attack` classes and trimmed whitespace; preserved all 15 distinct classes without merging.

## 3. Feature Selection Decisions
- **Candidate Input Features:** 78
- **Features Retained:** 69
- **Features Removed (9):** Bwd PSH Flags, Bwd URG Flags, Fwd Header Length.1, Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk, Bwd Avg Bulk Rate
  - *Constant zero-variance features (8):* Bwd PSH Flags, Bwd URG Flags, Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk, Bwd Avg Bulk Rate
  - *Exact duplicate export column (1):* Fwd Header Length.1 (100% identical to `Fwd Header Length`)
- **Correlation Analysis Basis:** Stratified sample (n=100,024, min_per_class=50, seed=42)
- **Leakage Governance:** `Label` and `Source_File` are strictly excluded from `feature_dataset.csv`. No supervised selection, scaling, imputation, or resampling (SMOTE) was applied on the full dataset.

## 4. Final Class Distribution (Cleaned Dataset)

| Label | Row Count | Share (%) |
|---|---:|---:|
| BENIGN | 2,096,484 | 83.115905% |
| DoS Hulk | 172,849 | 6.852664% |
| DDoS | 128,016 | 5.075243% |
| PortScan | 90,819 | 3.600554% |
| DoS GoldenEye | 10,286 | 0.407792% |
| FTP-Patator | 5,933 | 0.235216% |
| DoS slowloris | 5,385 | 0.213490% |
| DoS Slowhttptest | 5,228 | 0.207266% |
| SSH-Patator | 3,219 | 0.127618% |
| Bot | 1,953 | 0.077427% |
| Web Attack - Brute Force | 1,470 | 0.058279% |
| Web Attack - XSS | 652 | 0.025849% |
| Infiltration | 36 | 0.001427% |
| Web Attack - Sql Injection | 21 | 0.000833% |
| Heartbleed | 11 | 0.000436% |

## 5. Generated Deliverables
- `dataset/processed/cleaned_dataset.csv`
- `dataset/processed/feature_dataset.csv`
- `dataset/processed/target_labels.csv`
- `reports/file_level_summary.csv`
- `reports/data_quality_report.csv`
- `reports/data_type_validation_report.csv`
- `reports/duplicate_analysis_report.csv`
- `reports/constant_feature_report.csv`
- `reports/redundant_feature_report.csv`
- `reports/label_cleaning_report.csv`
- `reports/leakage_review_report.csv`
- `reports/feature_description.csv`
- `reports/feature_selection_report.csv`
- `reports/class_distribution.png`
- `reports/correlation_heatmap.png`
- `reports/dataset_summary.md`
