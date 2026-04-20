
import time, random, logging, socketio
from collections import deque

logging.basicConfig(level=logging.INFO, format="%(asctime)s │ %(message)s")
logger = logging.getLogger("simulator")

BACKEND_URL = "http://localhost:8000"
IP_POOL = [f"192.168.1.{i}" for i in range(10, 60)]
ATTACK_IPS = [f"203.0.113.{i}" for i in range(1, 20)]

def get_base_packet():
    return {
        "Destination Port": 80,
        "Total Length of Fwd Packets": 64,
        "Total Length of Bwd Packets": 64,
        "Fwd Packet Length Max": 64,
        "Fwd Packet Length Mean": 64,
        "Bwd Packet Length Max": 64,
        "Bwd Packet Length Mean": 64,
        "Flow Bytes/s": 1280,
        "Flow IAT Max": 0.05,
        "Max Packet Length": 64,
        "Packet Length Mean": 64,
        "Packet Length Std": 0,
        "Packet Length Variance": 0,
        "Average Packet Size": 64,
        "Avg Fwd Segment Size": 64,
        "Avg Bwd Segment Size": 64,
        "Subflow Fwd Bytes": 64,
        "Subflow Bwd Bytes": 64,
        "Init_Win_bytes_forward": 255,
        "Init_Win_bytes_backward": 255
    }

def generate_traffic():
    r = random.random()
    pkt = get_base_packet()
    
    if r < 0.15: # 15% High Severity Attack (DDoS Signature)
        pkt["src_ip"] = random.choice(ATTACK_IPS)
        pkt["Destination Port"] = 80
        pkt["Total Length of Fwd Packets"] = 1500
        pkt["Flow Bytes/s"] = 500000
        pkt["count"] = 500 # Triggers Heuristic DDoS
        type_lbl = "🔴 ATTACK (DDoS)"
    elif r < 0.30: # 15% Medium Severity Anomaly
        pkt["src_ip"] = random.choice(IP_POOL)
        pkt["Destination Port"] = random.choice([22, 443, 3389])
        pkt["Total Length of Fwd Packets"] = 2500
        pkt["hot"] = 10 # Triggers Heuristic Anomaly
        type_lbl = "🟡 ANOMALY"
    else: # 70% Normal Traffic
        pkt["src_ip"] = random.choice(IP_POOL)
        pkt["Destination Port"] = 443
        pkt["count"] = random.randint(1, 10)
        type_lbl = "🟢 NORMAL"
        
    return pkt, type_lbl

def main():
    sio = socketio.Client()
    try:
        sio.connect(BACKEND_URL)
        logger.info("Simulator Connected to Backend.")
        while True:
            pkt, lbl = generate_traffic()
            sio.emit("network_data", pkt)
            logger.info(f"Sent {lbl} from {pkt['src_ip']}")
            time.sleep(1)
    except Exception as e:
        logger.error(f"Simulator Error: {e}")

if __name__ == "__main__":
    main()
