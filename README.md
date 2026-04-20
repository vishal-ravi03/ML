# GEMINI.md: Hybrid IDS Pro + AI

## Project Overview
**Hybrid IDS Pro** is a high-fidelity, real-time network Intrusion Detection System. It leverages a hybrid machine learning approach, combining supervised classification (Random Forest) with unsupervised anomaly detection (Isolation Forest) to identify both known attack signatures and zero-day threats.

### Core Technologies
- **Backend:** FastAPI (Async Python Framework)
- **Real-time Comms:** Socket.IO (ASGI)
- **Network Engine:** Scapy (Packet Sniffing & Analysis)
- **Machine Learning:** Scikit-learn, SHAP (XAI), Imbalanced-learn (SMOTE)
- **Frontend:** HTML5, CSS3 (Tailwind), JavaScript (Chart.js, Lucide Icons)
- **Database:** SQLite (Traffic log persistence)

---

## Architecture & Key Files

### 1. Backend Central (`app.py`)
The heart of the system. It handles:
- **Model Loading:** Loads the `hybrid_ids_model_ULTRA.pkl` bundle.
- **Live Sniffer:** A background thread using Scapy to capture live packets from WiFi/Ethernet.
- **Inference Pipeline:** Converts raw packets into 20 behavioral features, enriches them with an unsupervised anomaly score, and runs the final classification.
- **AI Analyst:** A heuristic engine that generates security insights and remediation commands (`iptables` rules) for high-severity alerts.

### 2. Frontend Dashboard (`index.html`)
A modern, Apple-style "glassmorphism" dashboard served directly by FastAPI.
- **SOC Overview:** Real-time threat velocity maps, KPI metrics (Attacks, Anomalies, Safe traffic), and live event telemetry.
- **Threat Intelligence:** A dedicated tab for tracking repeated offenders, high-severity registries, and persistent threat patterns.
- **Neural Forensics:** Displays SHAP attribution bars to explain *why* the AI flagged a specific packet.

### 3. Training Pipeline (`train_ids_ultra.py`)
A professional-grade training script implementing the **Ultra Roadmap**:
- Ingests the full **CIC-IDS-2017** dataset.
- Uses **SMOTE** to handle class imbalance (making the model sensitive to rare attacks).
- **Feature Enrichment:** Trains an Isolation Forest first, then feeds its "weirdness" score as a 21st feature into the Random Forest.
- Optimizes for **AUPRC** (Area Under Precision-Recall Curve) instead of simple accuracy.

### 4. Traffic Simulator (`simulator.py`)
Generates mock network traffic (Normal, DDoS, and Anomalous) to test the system without requiring live network permissions or Npcap.

---

## Building and Running

### ⚙️ Prerequisites
- **Python 3.12** (Recommended for pre-compiled wheel compatibility).
- **Npcap** (Windows only - required for Live Capture mode. Must be installed in "WinPcap API-compatible mode").
- **Admin Privileges:** Required to run the sniffer on raw sockets.

### 🚀 Execution Steps
1. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Train the Model (Optional):**
   ```bash
   py train_ids_ultra.py
   ```
3. **Start the IDS Backend:**
   ```bash
   # Run as Administrator
   py app.py
   ```
4. **Access the Dashboard:**
   Open **`http://localhost:8000`** in your browser.
5. **Generate Test Traffic:**
   ```bash
   py simulator.py
   ```

---

## Development Conventions
- **Feature Set:** All components (Sniffer, Simulator, Model) must strictly adhere to the **20-feature schema** defined in `app.py`.
- **Thread Safety:** Live data emission from Scapy must use `asyncio.run_coroutine_threadsafe` to interact with the main server loop.
- **XAI (Explainability):** High-severity detections should always include a SHAP analysis to provide transparency to the security analyst.
- **Heuristic Overrides:** Heuristic rules in `app.py` serve as a safety layer and simulation trigger alongside the ML model.
