# NetGuard AI: Project Context

> **Read this file first.** It is the single source of truth for what NetGuard AI is, what we are building, and how the AI assistant should work with us. It is built from our approved MCA Mini Project synopsis (KCA 353) and our presentation deck.
> If anything in a chat conflicts with this file, ask before acting.

---

## 1. Project at a glance

| Item | Details |
|---|---|
| **Title** | NetGuard AI: AI-Driven Deep Packet Inspection and Network Anomaly Detection |
| **Type** | Academic project, MCA 2nd Year, 3rd Semester, session 2026-27 |
| **Course** | Mini Project (KCA 353) |
| **Institute** | Institute of Engineering and Technology (IET), Lucknow, Dr. APJ Abdul Kalam Technical University, Uttar Pradesh |
| **Department** | Computer Science and Engineering |
| **Guides** | Dr. Natthan Singh, Ms. Mala Chaturvedi |
| **Team** | Aryan Tiwari (2500520140014), Anuj Uttam (2500520140012), Divyanshu Tiwari (2500520140025) |
| **GitHub repo** | https://github.com/Div70-07/NetGuard-AI |
| **Primary dataset** | CIC-IDS2017 (flow-level CSVs) |
| **Core algorithm** | Isolation Forest (unsupervised anomaly detection) |

**One-line summary:** a web-based, defensive network traffic intelligence platform that analyses authorized traffic or imported PCAP files, extracts flow features, flags anomalous behaviour with machine learning, shows results on a dashboard, and explains alerts in plain language using an AI layer.

---

## 2. Problem and objectives

### Problem
Packet analysers such as Wireshark and tshark show detailed packet data, but the analyst must interpret it manually. Capture, analysis, alerting and visualisation live in separate tools. Normal behaviour is not learned automatically, and alerts come without readable explanations. Most modern traffic is encrypted (TLS/HTTPS), so payload-based inspection is limited and **flow-level behaviour** (duration, packet count, byte count, rates) becomes the main signal.

### Objectives
1. Study and analyse authorized network traffic and PCAP files.
2. Extract information from packets and group related packets into flows.
3. Explore machine learning techniques for identifying unusual network behaviour.
4. Build a web dashboard for traffic statistics and detected anomalies.
5. Provide simple, evidence-based explanations of alerts using an AI-assisted component.
6. Evaluate the system using suitable datasets and performance metrics.

---

## 3. Scope and boundaries (important)

These are commitments we made in the synopsis and deck. Do not drift from them.

- **Defensive and academic only.** Designed for authorized, isolated lab environments.
- **An anomaly is not a confirmed attack.** Detections are alerts for investigation, never proof of malicious intent. Wording in code, UI and reports must reflect this.
- **The ML model is the detector.** The AI/LLM layer only explains structured detection evidence. It must stay grounded in that evidence and must never replace the detector or invent facts.
- **No payload decryption.** We work with headers, protocol info and flow metadata.
- **Synthetic data must be labelled as synthetic** wherever it is used or reported.
- **Dataset usage conditions** must be checked before the final subset is confirmed.

---

## 4. System design

### 4.1 Six-stage pipeline

| Stage | Name | What happens |
|---|---|---|
| 1 | Traffic input | Authorized network traffic or imported PCAP files |
| 2 | Packet analysis (DPI) | Examine headers, IPs, ports, protocols, flags and metadata (Scapy / PyShark) |
| 3 | Flow aggregation and feature extraction | Group packets into flows, compute flow features |
| 4 | Dataset preparation and anomaly detection | Prepare a labelled IDS dataset, learn a baseline, score anomalies (Isolation Forest) |
| 5 | Database and dashboard | Store results in PostgreSQL, show stats, scores and alerts in a React dashboard via FastAPI |
| 6 | AI-assisted explanation and testing | LLM explains alert evidence in analyst-friendly language; system is tested and evaluated |

The build is layered: prove ingestion first, then features, ML, dashboard, and finally AI explanations.

### 4.2 Architecture flow

```
Authorized Network / PCAP
   -> Packet Capture
   -> DPI + Protocol Parsing
   -> Flow Aggregation
   -> Feature Extraction
   -> ML / Baseline Engine
   -> Alert & Incident Service
   -> FastAPI Backend
   -> PostgreSQL
   -> React Web Dashboard
```

### 4.3 Technology stack

| Technology | Purpose |
|---|---|
| Python | Packet analysis and machine learning |
| Scapy / PyShark | Packet inspection and PCAP processing |
| Scikit-learn | Machine learning and anomaly detection |
| FastAPI | Backend API |
| React.js + Tailwind CSS | Web dashboard and styling |
| PostgreSQL | Storage of traffic records, flows and alerts |
| Docker | Consistent development and deployment |
| Pandas, NumPy, Matplotlib, Seaborn, Joblib | Data work, plots, saving models and preprocessing objects |

The stack is the proposed one. Integration happens progressively, not all at once.

---

## 5. Machine learning plan

### 5.1 Models
- **Unsupervised (primary):** Isolation Forest scores traffic that differs from the learned baseline.
- **Supervised (optional, where labels exist):** Random Forest, Logistic Regression or XGBoost. Useful as a baseline or for hybrid detection.
- **Explainability:** SHAP-based feature attribution (listed as future scope in the deck, and planned for the ML evaluation work).

Keep **binary anomaly detection** (BENIGN vs ATTACK) and **multi-class attack classification** as separate tasks. Final scope must be decided before model evaluation begins.

### 5.2 Target flow features (from the deck)

| Feature | Meaning |
|---|---|
| flow_duration | Flow lifetime |
| packet_count | Packets in flow |
| byte_count | Total bytes |
| packet_rate / byte_rate | Per-second rates |
| dst_port / protocol | Service and traffic type |
| tcp_flag_counts | TCP flag pattern |
| unique_destinations | Distinct hosts per window |
| connection_rate | New connections per window |

### 5.3 Evaluation
Precision, recall, F1-score and confusion matrix. Report limitations honestly.

### 5.4 Evaluation rules (no data leakage)
- Train the primary Isolation Forest on **benign traffic only**. Keep attack samples for evaluation.
- Never use test labels to set contamination or influence model fitting.
- Any transformation that learns from data (scaler, feature selection) is fitted on training data only.
- Evaluate on unseen data. Prefer a **day-based split**, since the ML CSVs have no timestamps.
- Use fixed random seeds so results are reproducible.
- Preserve the original attack labels.

### 5.5 Design constraint to keep in mind
CIC-IDS2017's features were produced by CICFlowMeter. Our live pipeline will extract features with Scapy/PyShark. A model trained on CIC-IDS2017 only works on our own captured traffic if our extractor can compute **the same features with the same definitions**. So when selecting features from CIC-IDS2017, prefer ones we can reproduce ourselves, and record any that we cannot. This is exactly the "feature compatibility" check promised in the synopsis.

---

## 6. Datasets

| Dataset | Source | Role |
|---|---|---|
| **CIC-IDS2017** (finalized, primary) | Canadian Institute for Cybersecurity | Realistic benign background traffic, labelled attack scenarios, flow-level features for training and evaluating anomaly detection |
| **C-DAC C-ADAR** | C-DAC, MeitY, Govt. of India | Indigenous Indian attack dataset reference for domain benchmarking (reference only for now) |
| Authorized lab PCAPs | Our own lab | Planned, for testing packet parsing and flow extraction. Not collected yet |
| Synthetic traffic | Generated by us | Planned for testing only. Must be clearly marked synthetic. Not created yet |

### CIC-IDS2017 local setup
- Official page: https://www.unb.ca/cic/datasets/ids-2017.html
- We use the **MachineLearningCSV** package (pre-extracted CICFlowMeter features), not raw PCAPs.
- 8 CSV files in `dataset/raw/`, one per capture session (Monday to Friday).
- Raw files are **read-only**. Never edit, rename or delete them.
- Known quirks to handle in cleaning: leading spaces in column names, duplicate `Fwd Header Length` column, NaN and Infinity in rate columns, many duplicate rows, `latin1` encoding on some files.
- The detailed cleaning and feature-selection plan is in `docs/DATA_PIPELINE_PLAN.md`.

---

## 7. Related work (base papers)

| Source | Technique | Why it matters to us |
|---|---|---|
| Bhikule and Ahirao (2026), **base paper** | Isolation Forest on flow-level metadata for encrypted traffic | Core foundation for encrypted-traffic metadata and anomaly scoring |
| C-DAC C-ADAR | Indian attack dataset and analysis repository | Indigenous dataset reference |
| Singh et al. (2025) | Interpretable ML (SHAP) for encrypted-traffic anomaly detection | Supports evidence-based explanations |
| Chaudhari and Sarkar (2025) | AI/ML flow-based traffic anomaly detection | Recent Indian study aligned with our approach |

Also cited: Liu, Ting and Zhou, "Isolation Forest" (ICDM 2008), and Sharafaldin, Lashkari and Ghorbani, the CIC-IDS2017 paper (ICISSP 2018). The full IEEE reference list is in the synopsis. The synopsis "Related works" section is still to be written.

A GitHub project, `rajadityaaa/dpi-network-intelligence-platform`, is used as a **reference only**. We study it, verify its actual code before making claims about it, and build our own improved pipeline. We do not copy it.

---

## 8. Current status

**Done**
- Problem definition and system boundaries finalized.
- Literature review completed.
- CIC-IDS2017 chosen as primary dataset. Architecture and 6-stage pipeline designed.
- Synopsis written. Presentation prepared.
- GitHub repo created, connected, and first commit pushed. `.gitignore` protects the dataset.
- CIC-IDS2017 `MachineLearningCSV` downloaded and extracted.

**Not done yet**
- No inspection, cleaning, feature engineering or feature selection has been run on the data.
- No model has been trained or evaluated.
- Packet parsing, flow extraction, backend, database, dashboard and AI explainer are not started.
- Plan-of-work timeline in the synopsis is still blank.

**Do not assume anything in the "not done" list has been completed.**

---

## 9. Roadmap

**Semester 3 (this mini project): prove the core**
1. Dataset inspection, cleaning, feature engineering, feature selection (CIC-IDS2017).
2. Isolation Forest baseline with leakage-free evaluation, optional supervised baseline.
3. Basic packet parsing and flow feature extraction on sample PCAPs.
4. Initial evaluation report with limitations.

**Semester 4 (major project, future scope)**
- Full end-to-end build: ingestion, DPI, ML, PostgreSQL, React dashboard, evidence-grounded AI explanations.
- Docker deployment and live authorized traffic monitoring alongside PCAP upload.
- Hybrid detection (unsupervised plus supervised), adaptive baselines, WebSocket real-time streaming, SHAP attribution, TLS/HTTPS metadata analysis, SIEM/webhook export.

---

## 10. Repository structure

```text
NetGuard_AI/
├── dataset/                 (git-ignored, do NOT touch its contents)
│   ├── raw/
│   └── processed/
├── ml/
│   ├── notebooks/
│   ├── preprocessing/
│   ├── models/
│   └── evaluation/
├── backend/
│   ├── app/
│   └── tests/
├── frontend/
├── llm/
├── outputs/
│   ├── reports/
│   └── visualizations/
├── docs/
├── requirements.txt
└── .gitignore
```

---

## 11. Working rules for the AI assistant

The team members are **beginners in ML and data preprocessing**. They must be able to explain and defend every decision in their presentation and viva.

1. **Explain first.** Before each step, say in simple English what we are doing and why. Explain why a library or algorithm is chosen.
2. **Small steps.** Never build the whole pipeline at once. Give manageable code, then stop and wait for confirmation of the output.
3. **Protect raw data.** Never modify, rename or delete anything in `dataset/raw/`. Write outputs only to `dataset/processed/`, `outputs/` or `models/`.
4. **Log everything.** Record row counts before and after every cleaning step.
5. **No silent decisions.** Do not drop rows, columns or features without stating the reason. Prefer removal vs imputation decisions to be explained.
6. **No leakage.** Follow section 5.4 strictly.
7. **No model training** until the team confirms preprocessing is finished and verified.
8. **Verify before claiming.** When referring to the reference GitHub repo or any paper, check the actual source rather than assuming.
9. **Reproducibility.** Fixed seeds, saved configs, saved preprocessing objects so the same transforms apply to future traffic.
10. **Never commit data.** Check `git status` shows no CSV or dataset folder before any commit.
11. **Stay within scope** (section 3). Keep anomaly wording honest: "unusual behaviour flagged for investigation", not "attack confirmed".
12. **Be honest about uncertainty.** If a result looks too good (for example near-perfect scores), investigate for leakage before celebrating.

---

## 12. Glossary

- **DPI (Deep Packet Inspection):** examining packet headers, protocols and available metadata.
- **Flow:** a group of related packets between two endpoints, summarised by features.
- **CICFlowMeter:** the tool that generated CIC-IDS2017's flow features.
- **Isolation Forest:** tree-based model that isolates unusual points quickly. Fewer splits needed means more anomalous.
- **Anomaly score:** how unusual a flow is relative to the learned baseline.
- **Baseline:** the model of "normal" traffic learned from benign data.
- **Data leakage:** information from test data influencing training, which makes results look better than they really are.
- **PCAP:** packet capture file format.
- **SHAP:** method that shows which features pushed a prediction up or down.