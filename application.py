from datetime import datetime, timedelta
import os
from pathlib import Path
from random import choice, randint, random
from threading import Event, Lock, Thread
from time import sleep
import warnings

import numpy as np
from flask import Flask, abort, render_template, request
from flask_socketio import SocketIO

warnings.filterwarnings("ignore")

MPL_CONFIG_DIR = Path(".mplconfig")
MPL_CONFIG_DIR.mkdir(exist_ok=True)
os.environ.setdefault("MPLCONFIGDIR", str(MPL_CONFIG_DIR.resolve()))

try:
    from scapy.sendrecv import sniff
except Exception:
    sniff = None

try:
    from flow.Flow import Flow
    from flow.PacketInfo import PacketInfo
except Exception:
    Flow = None
    PacketInfo = None

try:
    import dill
    import joblib
    import pickle
    from tensorflow import keras
except Exception:
    dill = None
    joblib = None
    pickle = None
    keras = None


app = Flask(__name__)
app.config["SECRET_KEY"] = "secret!"
app.config["DEBUG"] = True

socketio = SocketIO(app, async_mode="threading")

thread = Thread()
thread_stop_event = Event()
thread_lock = Lock()

flow_history = []
ip_activity = {}
flow_counter = 0
MAX_FLOWS = 60

current_flows = {}
FLOW_TIMEOUT = 600

MODEL_DIR = Path("models")

REAL_MODE_STATUS = {
    "enabled": False,
    "label": "Demo stream",
    "reason": "Legacy ML environment not loaded",
}

flow_columns = [
    "FlowDuration",
    "BwdPacketLenMax",
    "BwdPacketLenMin",
    "BwdPacketLenMean",
    "BwdPacketLenStd",
    "FlowIATMean",
    "FlowIATStd",
    "FlowIATMax",
    "FlowIATMin",
    "FwdIATTotal",
    "FwdIATMean",
    "FwdIATStd",
    "FwdIATMax",
    "FwdIATMin",
    "BwdIATTotal",
    "BwdIATMean",
    "BwdIATStd",
    "BwdIATMax",
    "BwdIATMin",
    "FwdPSHFlags",
    "FwdPackets_s",
    "MaxPacketLen",
    "PacketLenMean",
    "PacketLenStd",
    "PacketLenVar",
    "FINFlagCount",
    "SYNFlagCount",
    "PSHFlagCount",
    "ACKFlagCount",
    "URGFlagCount",
    "AvgPacketSize",
    "AvgBwdSegmentSize",
    "InitWinBytesFwd",
    "InitWinBytesBwd",
    "ActiveMin",
    "IdleMean",
    "IdleStd",
    "IdleMax",
    "IdleMin",
]

ae_features = np.array(
    [
        "FlowDuration",
        "BwdPacketLengthMax",
        "BwdPacketLengthMin",
        "BwdPacketLengthMean",
        "BwdPacketLengthStd",
        "FlowIATMean",
        "FlowIATStd",
        "FlowIATMax",
        "FlowIATMin",
        "FwdIATTotal",
        "FwdIATMean",
        "FwdIATStd",
        "FwdIATMax",
        "FwdIATMin",
        "BwdIATTotal",
        "BwdIATMean",
        "BwdIATStd",
        "BwdIATMax",
        "BwdIATMin",
        "FwdPSHFlags",
        "FwdPackets/s",
        "PacketLengthMax",
        "PacketLengthMean",
        "PacketLengthStd",
        "PacketLengthVariance",
        "FINFlagCount",
        "SYNFlagCount",
        "PSHFlagCount",
        "ACKFlagCount",
        "URGFlagCount",
        "AveragePacketSize",
        "BwdSegmentSizeAvg",
        "FWDInitWinBytes",
        "BwdInitWinBytes",
        "ActiveMin",
        "IdleMean",
        "IdleStd",
        "IdleMax",
        "IdleMin",
    ]
)

MODEL_STATE = {
    "classifier": None,
    "predict_fn_rf": None,
    "ae_scaler": None,
    "ae_model": None,
    "explainer": None,
}

demo_sources = [
    "192.168.1.10",
    "10.0.0.14",
    "172.16.0.8",
    "203.76.112.45",
    "185.199.108.153",
    "45.33.32.156",
]
demo_destinations = [
    "192.168.1.1",
    "8.8.8.8",
    "1.1.1.1",
    "104.18.32.7",
    "13.107.42.16",
    "140.82.121.4",
]
protocols = ["TCP", "UDP", "HTTPS", "DNS"]
applications = ["Chrome", "VSCode", "Python", "Teams", "System", "Node"]
classifications = [
    ("Benign", 0.06),
    ("Suspicious", 0.38),
    ("Port Scan", 0.57),
    ("DDoS", 0.84),
    ("Botnet", 0.91),
]


def risk_level(score):
    if score >= 0.85:
        return "Very High"
    if score >= 0.65:
        return "High"
    if score >= 0.4:
        return "Medium"
    if score >= 0.2:
        return "Low"
    return "Minimal"


def risk_color(level):
    return {
        "Very High": "#ef4444",
        "High": "#f97316",
        "Medium": "#f59e0b",
        "Low": "#22c55e",
        "Minimal": "#14b8a6",
    }.get(level, "#64748b")


def confidence_label(probability):
    if probability >= 0.85:
        return "Critical attention"
    if probability >= 0.65:
        return "Needs review"
    if probability >= 0.4:
        return "Monitor closely"
    return "Normal traffic"


def serialise_ip_activity():
    ranked = sorted(ip_activity.items(), key=lambda item: item[1], reverse=True)[:8]
    return [{"SourceIP": ip, "count": count} for ip, count in ranked]


def store_flow(record):
    global flow_counter

    flow_counter += 1
    record["flow_id"] = flow_counter
    flow_history.append(record)

    if len(flow_history) > MAX_FLOWS:
        del flow_history[0]

    ip_activity[record["src"]] = ip_activity.get(record["src"], 0) + 1
    return record


def build_frontend_row(record):
    return [
        record["flow_id"],
        record["src"],
        record["src_port"],
        record["dest"],
        record["dest_port"],
        record["protocol"],
        record["flow_start_time"],
        record["flow_last_seen"],
        record["app_name"],
        record["pid"],
        record["classification"],
        f'{record["probability"]:.2f}',
        record["risk"],
    ]


def emit_flow(record):
    socketio.emit(
        "newresult",
        {
            "result": build_frontend_row(record),
            "ips": serialise_ip_activity(),
            "summary": {
                "flow_id": record["flow_id"],
                "classification": record["classification"],
                "probability": record["probability"],
                "risk": record["risk"],
                "risk_color": record["risk_color"],
                "source": record["src"],
                "destination": record["dest"],
                "mode": record["mode"],
            },
        },
        namespace="/test",
    )


def build_metric_summary(values, strings):
    return {
        "Duration": f"{int(values[0])} us",
        "Packets/s": round(float(values[20]), 2),
        "Max Packet Length": round(float(values[21]), 2),
        "Average Packet Size": round(float(values[30]), 2),
        "Source Port": strings[1],
        "Destination Port": strings[3],
        "Protocol": strings[4],
    }


def build_factor_summary(values):
    factors = []
    predict_fn_rf = MODEL_STATE["predict_fn_rf"]
    explainer = MODEL_STATE["explainer"]
    ae_scaler = MODEL_STATE["ae_scaler"]
    ae_model = MODEL_STATE["ae_model"]

    if predict_fn_rf is not None and explainer is not None:
        try:
            probabilities = predict_fn_rf([values])[0]
            label_index = int(np.argmax(probabilities))
            explanation = explainer.explain_instance(values, predict_fn_rf, num_features=4, top_labels=1)
            for feature, weight in explanation.as_list(label=label_index):
                factors.append({"label": feature, "value": min(100, max(8, int(abs(weight) * 100)))})
        except Exception:
            pass

    if ae_scaler is not None and ae_model is not None and len(factors) < 4:
        try:
            transformed = ae_scaler.transform([values])
            reconstructed = ae_model.predict(transformed, verbose=0)
            errors = np.abs(reconstructed[0] - transformed[0])
            top_indexes = np.argsort(errors)[-4:][::-1]
            for idx in top_indexes:
                label = ae_features[idx]
                score = min(100, max(10, int(errors[idx] * 100)))
                if not any(item["label"] == label for item in factors):
                    factors.append({"label": label, "value": score})
        except Exception:
            pass

    if not factors:
        top_indexes = np.argsort(np.abs(values))[-4:][::-1]
        factors = [{"label": flow_columns[idx], "value": 50} for idx in top_indexes]

    return factors[:4]


def build_demo_flow():
    src = choice(demo_sources)
    dest = choice([candidate for candidate in demo_destinations if candidate != src])
    classification, base_probability = choice(classifications)
    probability = min(0.99, max(0.03, base_probability + (random() - 0.5) * 0.12))
    now = datetime.now()
    start_time = now - timedelta(seconds=randint(1, 45))
    risk = risk_level(probability)

    metrics = {
        "Duration": f"{randint(1, 900)} ms",
        "Packets": randint(4, 1200),
        "Bytes": randint(512, 65535),
        "Avg Packet Size": randint(96, 1450),
        "Source Port": randint(1024, 65000),
        "Destination Port": choice([53, 80, 123, 443, 8080]),
        "Protocol": choice(protocols),
    }

    factors = [
        {"label": "Packet burst rate", "value": randint(20, 96)},
        {"label": "Connection persistence", "value": randint(15, 92)},
        {"label": "Port rarity", "value": randint(10, 88)},
        {"label": "Destination spread", "value": randint(8, 84)},
    ]

    record = {
        "src": src,
        "src_port": metrics["Source Port"],
        "dest": dest,
        "dest_port": metrics["Destination Port"],
        "protocol": metrics["Protocol"],
        "flow_start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
        "flow_last_seen": now.strftime("%Y-%m-%d %H:%M:%S"),
        "app_name": choice(applications),
        "pid": randint(1000, 9999),
        "classification": classification,
        "probability": round(probability, 2),
        "risk": risk,
        "risk_color": risk_color(risk),
        "status_label": confidence_label(probability),
        "mode": REAL_MODE_STATUS["label"],
        "metrics": metrics,
        "factors": factors,
    }
    return store_flow(record)


def load_ml_artifacts():
    if not all([joblib, dill, pickle, keras, Flow, PacketInfo]):
        REAL_MODE_STATUS["reason"] = "Required ML or flow modules are unavailable"
        return

    required_files = [
        MODEL_DIR / "preprocess_pipeline_AE_39ft.save",
        MODEL_DIR / "autoencoder_39ft.hdf5",
        MODEL_DIR / "model.pkl",
        MODEL_DIR / "explainer",
    ]
    if not all(path.exists() for path in required_files):
        REAL_MODE_STATUS["reason"] = "One or more trained model files are missing"
        return

    try:
        MODEL_STATE["ae_scaler"] = joblib.load(required_files[0])
        MODEL_STATE["ae_model"] = keras.models.load_model(required_files[1])
        with open(required_files[2], "rb") as file:
            MODEL_STATE["classifier"] = pickle.load(file)
        with open(required_files[3], "rb") as file:
            MODEL_STATE["explainer"] = dill.load(file)
        MODEL_STATE["predict_fn_rf"] = lambda x: MODEL_STATE["classifier"].predict_proba(x).astype(float)
        REAL_MODE_STATUS["enabled"] = True
        REAL_MODE_STATUS["label"] = "Real capture"
        REAL_MODE_STATUS["reason"] = "Original RF + AE models loaded"
    except Exception as exc:
        REAL_MODE_STATUS["reason"] = f"Model load failed: {exc}"


def classify(features):
    numeric_values = np.array(
        [np.nan if value in [np.inf, -np.inf] else float(value) for value in features[:39]],
        dtype=float,
    )
    if np.isnan(numeric_values).any():
        return None

    strings = list(features[39:])
    classifier = MODEL_STATE["classifier"]
    predict_fn_rf = MODEL_STATE["predict_fn_rf"]
    if classifier is None or predict_fn_rf is None:
        return None

    try:
        prediction = str(classifier.predict([numeric_values])[0])
        probabilities = predict_fn_rf([numeric_values])[0]
    except Exception:
        return None

    probability = float(np.max(probabilities))
    risk_score = float(np.sum(probabilities[1:])) if len(probabilities) > 1 else probability
    risk = risk_level(risk_score)
    metrics = build_metric_summary(numeric_values, strings)
    factors = build_factor_summary(numeric_values)

    record = {
        "src": str(strings[0]),
        "src_port": int(strings[1]),
        "dest": str(strings[2]),
        "dest_port": int(strings[3]),
        "protocol": str(strings[4]),
        "flow_start_time": str(strings[5]),
        "flow_last_seen": str(strings[6]),
        "app_name": str(strings[7]),
        "pid": int(strings[8]) if str(strings[8]).isdigit() else strings[8],
        "classification": prediction,
        "probability": round(probability, 2),
        "risk": risk,
        "risk_color": risk_color(risk),
        "status_label": confidence_label(probability),
        "mode": REAL_MODE_STATUS["label"],
        "metrics": metrics,
        "factors": factors,
    }
    return store_flow(record)


def new_packet(packet):
    try:
        packet_info = PacketInfo()
        packet_info.setDest(packet)
        packet_info.setSrc(packet)
        packet_info.setSrcPort(packet)
        packet_info.setDestPort(packet)
        packet_info.setProtocol(packet)
        packet_info.setTimestamp(packet)
        packet_info.setPSHFlag(packet)
        packet_info.setFINFlag(packet)
        packet_info.setSYNFlag(packet)
        packet_info.setACKFlag(packet)
        packet_info.setURGFlag(packet)
        packet_info.setRSTFlag(packet)
        packet_info.setPayloadBytes(packet)
        packet_info.setHeaderBytes(packet)
        packet_info.setPacketSize(packet)
        packet_info.setWinBytes(packet)
        packet_info.setFwdID()
        packet_info.setBwdID()
    except Exception:
        return

    if packet_info.getFwdID() in current_flows:
        flow = current_flows[packet_info.getFwdID()]
        if (packet_info.getTimestamp() - flow.getFlowLastSeen()) > FLOW_TIMEOUT:
            record = classify(flow.terminated())
            if record:
                emit_flow(record)
            del current_flows[packet_info.getFwdID()]
            current_flows[packet_info.getFwdID()] = Flow(packet_info)
            return

        if packet_info.getFINFlag() or packet_info.getRSTFlag():
            flow.new(packet_info, "fwd")
            record = classify(flow.terminated())
            if record:
                emit_flow(record)
            del current_flows[packet_info.getFwdID()]
            return

        flow.new(packet_info, "fwd")
        current_flows[packet_info.getFwdID()] = flow
        return

    if packet_info.getBwdID() in current_flows:
        flow = current_flows[packet_info.getBwdID()]
        if (packet_info.getTimestamp() - flow.getFlowLastSeen()) > FLOW_TIMEOUT:
            record = classify(flow.terminated())
            if record:
                emit_flow(record)
            del current_flows[packet_info.getBwdID()]
            current_flows[packet_info.getFwdID()] = Flow(packet_info)
            return

        if packet_info.getFINFlag() or packet_info.getRSTFlag():
            flow.new(packet_info, "bwd")
            record = classify(flow.terminated())
            if record:
                emit_flow(record)
            del current_flows[packet_info.getBwdID()]
            return

        flow.new(packet_info, "bwd")
        current_flows[packet_info.getBwdID()] = flow
        return

    current_flows[packet_info.getFwdID()] = Flow(packet_info)


def demo_stream():
    while not thread_stop_event.is_set():
        with thread_lock:
            record = build_demo_flow()
        emit_flow(record)
        sleep(2)


def real_stream():
    try:
        sniff(prn=new_packet, store=False)
    except Exception as exc:
        REAL_MODE_STATUS["label"] = "Demo stream"
        REAL_MODE_STATUS["reason"] = f"Packet capture unavailable: {exc}"
        demo_stream()


def start_stream():
    if REAL_MODE_STATUS["enabled"] and sniff is not None:
        real_stream()
    else:
        demo_stream()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/flow-detail")
def flow_detail():
    flow_id = request.args.get("flow_id", default=-1, type=int)
    record = next((item for item in flow_history if item["flow_id"] == flow_id), None)
    if record is None:
        abort(404)
    return render_template("detail.html", flow=record)


@socketio.on("connect", namespace="/test")
def test_connect():
    global thread

    for record in flow_history[-10:]:
        emit_flow(record)

    if not thread.is_alive():
        thread_stop_event.clear()
        thread = socketio.start_background_task(start_stream)


@socketio.on("disconnect", namespace="/test")
def test_disconnect():
    return None


load_ml_artifacts()


if __name__ == "__main__":
    try:
        socketio.run(app, host="127.0.0.1", port=5000, allow_unsafe_werkzeug=True)
    except TypeError:
        socketio.run(app, host="127.0.0.1", port=5000)
