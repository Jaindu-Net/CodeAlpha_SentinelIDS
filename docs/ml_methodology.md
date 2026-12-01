# Supplementary ML Anomaly Layer Methodology

> **Important Scope Notice:** The `ml_anomaly/` Isolation Forest layer is strictly a **supplementary heuristic detector**, not a replacement for deterministic Suricata signature rules. Signature rules detect known malicious patterns with explainable predicates; the ML layer flags statistical traffic deviations that signatures may not explicitly match.

---

## 1. Feature Engineering (`ml_anomaly/feature_extractor.py`)

Features are aggregated per source IP (`src_ip`) across fixed **10-second event-time windows** from Suricata `eve.json` `flow` records (supplemented by deduplicated immediate `http`/`dns`/`alert` events if a flow has not yet timed out):

1. `packets_per_sec` — total bi-directional packets divided by window length
2. `bytes_per_sec` — total bi-directional bytes divided by window length
3. `unique_dest_ports` — count of distinct destination ports contacted in the window
4. `unique_dest_ips` — count of distinct destination IPs contacted in the window
5. `flows_per_sec` — distinct flows initiated per second
6. `avg_bytes_per_packet` — helps separate tiny SYN probes (~60B) from normal web downloads
7. `unestablished_flow_ratio` — proportion of flows failing to reach `established` state

Windows with fewer than `min_packets_per_window` (`3`) are skipped to avoid scoring background single-packet keep-alives.

---

## 2. Baseline Collection & Training Workflow

1. Start Suricata capture on your lab interface and generate normal traffic (or run the benign generator):
   ```powershell
   .\.venv\Scripts\python.exe scripts\sim_traffic_baseline.py --duration 120 --interval 0.5
   ```
2. Train `StandardScaler + IsolationForest(n_estimators=200, contamination=0.02, random_state=42)`:
   ```powershell
   .\.venv\Scripts\python.exe sentinel.py train-ml --eve logs\eve.json
   ```
3. Artifacts written to `ml_anomaly/models/`:
   - `iforest_pipeline.joblib`
   - `baseline_metrics.json` (contains holdout validation False-Positive Rate and feature statistics)

---

## 3. Empirical False-Positive Rate (FPR) Reporting

- **Synthetic Baseline Validation (`tests/test_ml_anomaly.py`)**:
  - Trained on 40 benign 10-second flow windows (`contamination=0.03`, `n_estimators=150`), holdout validation FPR stayed `<= 15%` (typically `0%–4%` on regular HTTP flows), and successfully flagged an injected 10-port unestablished probe window (`192.168.56.99`) that fell **below** Suricata's 15-port signature threshold (`CORR-004` candidate).
- **Live Workstation Note**: Once Suricata MSI is installed and you run live baseline capture, `baseline_metrics.json` and the Streamlit sidebar automatically display the exact measured holdout FPR against your own workstation traffic.
