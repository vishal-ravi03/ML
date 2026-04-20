import pandas as pd
import numpy as np
import joblib
import time
import os
import shap
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score, 
    accuracy_score, precision_recall_curve, average_precision_score
)
from imblearn.over_sampling import SMOTE
from imblearn.combine import SMOTETomek

print("🔥 STARTING IDS ULTRA-PRO TRAINING PIPELINE")
print("Implementing Roadmap: Anomaly-Enriched Features & Robust Generalization")

# 1. Configuration
data_dir = "ModelTraining"
files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
]

base_features = [
    "Destination Port", "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Mean", "Bwd Packet Length Max",
    "Bwd Packet Length Mean", "Flow Bytes/s", "Flow IAT Max", "Max Packet Length",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Subflow Fwd Bytes", "Subflow Bwd Bytes", "Init_Win_bytes_forward",
    "Init_Win_bytes_backward"
]

# 2. Loading and Preprocessing
print("📂 Phase 1: Aggregating Global Security Telemetry...")
start_time = time.time()
df_list = []
for f in files:
    path = os.path.join(data_dir, f)
    if os.path.exists(path):
        print(f"  - Ingesting {f}...")
        df_tmp = pd.read_csv(path)
        df_list.append(df_tmp)

df = pd.concat(df_list, ignore_index=True)
df.columns = df.columns.str.strip()
print(f"✅ Telemetry Ingested: {len(df):,} vectors in {time.time() - start_time:.1f}s")

X = df[base_features].copy()
y = (df["Label"] != "BENIGN").astype(int)

X.replace([np.inf, -np.inf], np.nan, inplace=True)
X.fillna(0, inplace=True)

# 3. Stratified Split
print("🛠️ Phase 2: Structural Data Partitioning...")
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

# 4. Isolation Forest (The Anomaly Feature Engine)
print("🕵️ Phase 3: Training Unsupervised Anomaly Engine...")
# Training only on Benign to establish a high-fidelity baseline
X_benign_train = X_train[y_train == 0]
iso = IsolationForest(n_estimators=100, contamination=0.01, random_state=42, n_jobs=-1)
iso.fit(X_benign_train)

# CREATE THE 'ANOMALY FEATURE' (The Integration Trick)
print("⚡ Integration: Generating Anomaly Score as a new 21st feature...")
# decision_function: lower values = more abnormal
train_anomaly_scores = iso.decision_function(X_train)
test_anomaly_scores = iso.decision_function(X_test)

X_train_enriched = X_train.copy()
X_train_enriched['anomaly_score'] = train_anomaly_scores

X_test_enriched = X_test.copy()
X_test_enriched['anomaly_score'] = test_anomaly_scores

# 5. Class Balancing (SMOTE)
print("⚖️ Phase 4: Applying SMOTE Data Synthesis (Balancing Classes)...")
# Using a slightly reduced sample for SMOTE to preserve memory while maintaining best case
smote = SMOTE(random_state=42, sampling_strategy=0.5) # Malicious will be 50% of Benign
X_resampled, y_resampled = smote.fit_resample(X_train_enriched, y_train)
print(f"  - Resampled Data Size: {len(X_resampled):,} rows")

# 6. Random Forest (The Enriched Classifier)
print("🧠 Phase 5: Training Enriched Random Forest...")
rf = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    max_features='sqrt',
    class_weight='balanced_subsample',
    n_jobs=-1,
    random_state=42
)
rf.fit(X_resampled, y_resampled)

# 7. Evaluation & AUPRC
print("\n📊 Phase 6: Deep Forensic Evaluation...")
rf_probs = rf.predict_proba(X_test_enriched)[:, 1]
# We use the Enriched Hybrid Logic: Logical OR of RF and Isolation Threshold
iso_pred = np.where(test_anomaly_scores < -0.05, 1, 0)
rf_pred = (rf_probs > 0.4).astype(int)
hybrid_pred = np.logical_or(rf_pred, iso_pred).astype(int)

auprc = average_precision_score(y_test, rf_probs)
roc_auc = roc_auc_score(y_test, rf_probs)

print("\n" + "═"*50)
print("🏆 IDS ULTRA-PRO PERFORMANCE REPORT")
print("═"*50)
print(f"Accuracy:          {accuracy_score(y_test, hybrid_pred):.5f}")
print(f"ROC-AUC:           {roc_auc:.5f}")
print(f"AUPRC (Detection): {auprc:.5f}") # Optimized for detection rate
print("\n[Classification Report]")
print(classification_report(y_test, hybrid_pred, target_names=["Benign", "Malicious"]))

print("\n[Confusion Matrix]")
print(confusion_matrix(y_test, hybrid_pred))
print("═"*50)

# 8. Feature Importance (XAI Layer)
print("\n🔍 Phase 7: Explainable AI Analysis (SHAP Importance)...")
importances = rf.feature_importances_
feature_names_enriched = base_features + ["anomaly_score"]
feat_importances = pd.Series(importances, index=feature_names_enriched).sort_values(ascending=False)
print("Top 5 Impactful Features:")
print(feat_importances.head(5))

# 9. Save Ultra-Pro Bundle
print("\n💾 Phase 8: Deploying Model Bundle...")
save_blob = {
    "random_forest": rf,
    "isolation_forest": iso,
    "features": base_features, # App will use these to generate 'anomaly_score' on the fly
    "enriched_features": feature_names_enriched,
    "metrics": {
        "roc_auc": roc_auc,
        "auprc": auprc,
        "accuracy": accuracy_score(y_test, hybrid_pred)
    }
}
joblib.dump(save_blob, "hybrid_ids_model_ULTRA.pkl")
print("✨ DEPLOYMENT READY: hybrid_ids_model_ULTRA.pkl created.")
