import os, logging, datetime as dt, joblib, numpy as np, socketio, uvicorn, shap, sqlite3, json, asyncio, threading, pandas as pd
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

# ── Setup ────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO, format="%(asctime)s │ %(levelname)-7s │ %(message)s")
logger = logging.getLogger("ids-pro")

LOG_DIR = "saved_logs"
DB_PATH = os.path.join(LOG_DIR, "traffic_history.db")
os.makedirs(LOG_DIR, exist_ok=True)

# ── Feature Definitions ──────────────────────────────────────────────
FEATURE_NAMES = [
    "Destination Port", "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Mean", "Bwd Packet Length Max",
    "Bwd Packet Length Mean", "Flow Bytes/s", "Flow IAT Max", "Max Packet Length",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Subflow Fwd Bytes", "Subflow Bwd Bytes", "Init_Win_bytes_forward",
    "Init_Win_bytes_backward"
]

@asynccontextmanager
async def lifespan(app: FastAPI):
    global main_loop
    main_loop = asyncio.get_running_loop()
    logger.info("🚀 IDS Intelligence Heartbeat Online")
    yield

app = FastAPI(title="Hybrid IDS Pro + AI", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

sio = socketio.AsyncServer(async_mode="asgi", cors_allowed_origins="*")
socket_app = socketio.ASGIApp(sio, other_asgi_app=app)
executor = ThreadPoolExecutor(max_workers=1)
main_loop = None

# ── AI Reasoning Engine (Heuristic Mode) ─────────────────────────────
def generate_ai_insight(data):
    """Generates security insights based on detection results (No LLM required)"""
    src_ip = data.get('src_ip', 'Unknown')
    prediction = data.get('prediction', 'Unknown')
    
    insights = {
        "DDoS / Signature Match": f"Critical volumetric surge detected from {src_ip}. This pattern matches a known Distributed Denial of Service attack vector designed to overwhelm network resources.",
        "Anomalous Packet": f"Unusual protocol behavior observed from {src_ip}. The packet structure suggests potential exploitation attempts or reconnaissance activity scanning for vulnerabilities.",
        "AI Alert": f"Machine learning analysis has flagged {src_ip} with high confidence. The traffic exhibits complex malicious signatures that deviate from established baseline network behavior.",
        "Stat Anomaly": f"Statistical outlier detected. The traffic volume and frequency from {src_ip} are mathematically inconsistent with normal user patterns, indicating a possible automated threat."
    }

    insight = insights.get(prediction, f"Automated analysis of {prediction} event from {src_ip} suggests a potential security risk that warrants further investigation by the SOC team.")
    command = f"sudo iptables -A INPUT -s {src_ip} -j DROP"
    
    return {"insight": insight, "command": command}

# ── Live Network Sniffer ─────────────────────────────────────────────
sniffer_active = False
sniffer_thread = None
packet_count = 0

def packet_callback(packet):
    """Processes captured packet and runs inference"""
    global main_loop, packet_count, session_logs
    try:
        from scapy.layers.inet import IP, TCP, UDP
        if packet.haslayer(IP):
            packet_count += 1
            src_ip = packet[IP].src
            dst_port = 0
            if packet.haslayer(TCP): dst_port = packet[TCP].dport
            elif packet.haslayer(UDP): dst_port = packet[UDP].dport
            
            features = {
                "Destination Port": dst_port,
                "Total Length of Fwd Packets": len(packet),
                "Total Length of Bwd Packets": 0,
                "Fwd Packet Length Max": len(packet),
                "Fwd Packet Length Mean": len(packet),
                "Bwd Packet Length Max": 0,
                "Bwd Packet Length Mean": 0,
                "Flow Bytes/s": len(packet),
                "Flow IAT Max": 0.01,
                "Max Packet Length": len(packet),
                "Packet Length Mean": len(packet),
                "Packet Length Std": 0,
                "Packet Length Variance": 0,
                "Average Packet Size": len(packet),
                "Avg Fwd Segment Size": len(packet),
                "Avg Bwd Segment Size": 0,
                "Subflow Fwd Bytes": len(packet),
                "Subflow Bwd Bytes": 0,
                "Init_Win_bytes_forward": 0,
                "Init_Win_bytes_backward": 0,
                "src_ip": src_ip
            }
            
            res = run_inference(features)
            session_logs.append(res) # Store for syncing
            
            if packet_count % 10 == 0:
                logger.info(f"📡 Sniffer: Processed {packet_count} packets. Latest: {src_ip}")
            
            if main_loop:
                asyncio.run_coroutine_threadsafe(sio.emit("log_update", res), main_loop)
                if res['severity'] == "High":
                    ai_data = generate_ai_insight(res)
                    asyncio.run_coroutine_threadsafe(sio.emit("ai_insight", ai_data), main_loop)
                
    except Exception as e:
        logger.error(f"Callback Error: {e}")

def run_sniffer():
    global sniffer_active
    try:
        from scapy.all import sniff
        logger.info("📡 Live Sniffer Thread Started")
        while sniffer_active:
            sniff(count=1, prn=packet_callback, store=0)
    except Exception as e:
        logger.error(f"Sniffer Error: {e}")
        sniffer_active = False

@sio.on("toggle_live")
async def toggle_live(sid, active):
    global sniffer_active, sniffer_thread
    sniffer_active = active
    if active:
        if not sniffer_thread or not sniffer_thread.is_alive():
            sniffer_thread = threading.Thread(target=run_sniffer, daemon=True)
            sniffer_thread.start()
        await sio.emit("status_update", {"msg": "Live Capture Active", "mode": "Live"})
    else:
        await sio.emit("status_update", {"msg": "Live Capture Stopped", "mode": "Simulator"})

# ── IDS Model Loading ────────────────────────────────────────────────
MODEL_PATH = "hybrid_ids_model_ULTRA.pkl"
rf_model, if_model, explainer = None, None, None
ENRICHED_FEATURE_NAMES = []

def init_models():
    global rf_model, if_model, explainer, ENRICHED_FEATURE_NAMES
    try:
        if not os.path.exists(MODEL_PATH):
            logger.warning(f"Model file not found at {MODEL_PATH}. Using heuristic mode.")
            return

        blob = joblib.load(MODEL_PATH)
        if isinstance(blob, dict):
            rf_model = blob.get("random_forest")
            if_model = blob.get("isolation_forest")
            ENRICHED_FEATURE_NAMES = blob.get("enriched_features") or FEATURE_NAMES + ["anomaly_score"]
        
        if rf_model:
            try:
                explainer = shap.TreeExplainer(rf_model)
                logger.info("Ultra-Pro Intelligence Engine Online ✓")
            except Exception as e:
                logger.warning(f"SHAP initialization failed: {e}")
    except Exception as e:
        logger.warning(f"Error loading model: {e}. Falling back to heuristic detection.")

init_models()

# ── Logic Persistence ────────────────────────────────────────────────
def init_db():
    try:
        conn = sqlite3.connect(DB_PATH)
        curr = conn.cursor()
        curr.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                src_ip TEXT,
                prediction TEXT,
                severity TEXT,
                anomaly_score REAL,
                details TEXT
            )
        """)
        conn.commit()
        conn.close()
        logger.info("Database Initialized ✓")
    except Exception as e:
        logger.error(f"Database Init Failed: {e}")

init_db()
session_logs = []

# ── Advanced Inference Pipeline ──────────────────────────────────────
def run_inference(features: dict) -> dict:
    x_base_df = pd.DataFrame([{f: features.get(f, 0) for f in FEATURE_NAMES}])
    prediction, severity, alert_msg = "Normal", "Low", "No threats detected."
    shap_data = []
    confidence = 0.0
    
    if features.get("count", 0) > 300 or features.get("serror_rate", 0) > 0.8:
        prediction, severity = "DDoS / Signature Match", "High"
        alert_msg = "CRITICAL: Volumetric surge detected (Potential DDoS)."
        confidence = 0.98
        shap_data = [{"feature": "Flow Count", "value": 0.45}, {"feature": "anomaly_score", "value": 0.32}]
    
    if rf_model and if_model:
        try:
            anomaly_feat = float(if_model.decision_function(x_base_df)[0])
            x_enriched_df = x_base_df.copy()
            x_enriched_df['anomaly_score'] = anomaly_feat
            probs = rf_model.predict_proba(x_enriched_df)[0]
            confidence = float(probs[1])
            
            if confidence > 0.4 or anomaly_feat < -0.05:
                prediction = "AI Alert"
                severity = "High" if confidence > 0.6 else "Medium"
                
                # Reasoning Engine
                outlier_feature = "General Pattern"
                max_val = 0
                for f in FEATURE_NAMES:
                    if abs(features.get(f, 0)) > max_val:
                        max_val = abs(features.get(f, 0))
                        outlier_feature = f
                
                alert_msg = f"Ultra-IDS: Flagged due to outlier in {outlier_feature} (Anomaly: {round(anomaly_feat, 3)})"
                
                if explainer:
                    try:
                        s_vals = explainer.shap_values(x_enriched_df, check_additivity=False)
                        if isinstance(s_vals, list):
                            vals = s_vals[1][0] if len(s_vals) > 1 else s_vals[0][0]
                        elif len(s_vals.shape) == 3:
                            vals = s_vals[0, :, 1]
                        else:
                            vals = s_vals[0]
                        top_indices = np.argsort(np.abs(vals))[-5:]
                        shap_data = [{"feature": ENRICHED_FEATURE_NAMES[i], "value": float(vals[i])} for i in top_indices]
                    except:
                        shap_data = [{"feature": outlier_feature, "value": 0.5}]
        except Exception as e:
            logger.error(f"Inference Error: {e}")

    return {
        "timestamp": dt.datetime.now().strftime("%H:%M:%S"),
        "src_ip": features.get("src_ip", "N/A"),
        "prediction": prediction,
        "severity": severity,
        "alert_message": alert_msg,
        "shap_analysis": shap_data,
        "anomaly_score": round(confidence, 3),
        "features": features
    }

# ── API ──────────────────────────────────────────────────────────────
@app.get("/")
async def get_ui(): return FileResponse("index.html")

@app.post("/save_to_db")
async def save_db():
    global session_logs
    if not session_logs: return JSONResponse({"status":"error"}, 400)
    try:
        conn = sqlite3.connect(DB_PATH)
        curr = conn.cursor()
        for l in session_logs:
            curr.execute("INSERT INTO logs (timestamp, src_ip, prediction, severity, anomaly_score, details) VALUES (?,?,?,?,?,?)", 
                         (l['timestamp'], l['src_ip'], l['prediction'], l['severity'], l['anomaly_score'], l['alert_message']))
        conn.commit(); conn.close()
        session_logs = []
        return {"status": "success"}
    except: return JSONResponse({"status":"error"}, 500)

@sio.on("network_data")
async def handle(sid, data):
    global session_logs
    res = run_inference(data)
    session_logs.append(res)
    await sio.emit("log_update", res)
    if res['severity'] == "High":
        loop = asyncio.get_event_loop()
        ai_data = await loop.run_in_executor(executor, generate_ai_insight, res)
        await sio.emit("ai_insight", ai_data)

if __name__ == "__main__":
    print("\n" + "="*50)
    print("🚀 IDS DASHBOARD IS ONLINE")
    print("👉 Open in your browser: http://localhost:8000")
    print("="*50 + "\n")
    uvicorn.run(socket_app, host="0.0.0.0", port=8000)
