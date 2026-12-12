import asyncio, os, re, shutil, subprocess, threading, time
from collections import Counter, defaultdict, deque
from datetime import datetime
import numpy as np
import pyshark
from pyshark.capture.capture import Capture, StopCapture
from pyshark.tshark.tshark import get_process_path
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO
from sklearn.ensemble import IsolationForest

app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")
BASELINE_SECONDS = int(os.environ.get("BASELINE_SECONDS", 60))
MIN_SAMPLES, WINDOW = 20, 5
lock = threading.RLock()

def reset_model():
    global model, samples, learn_start
    model, samples, learn_start = None, [], None

def reset_session():
    global packets, pending, alerts, stats, history, window, scans, syns, pings, cooldown
    packets, pending, alerts = deque(maxlen=1000), [], deque(maxlen=100)
    stats = Counter()
    history, window = deque([0] * 60, maxlen=60), defaultdict(list)
    scans, syns, pings, cooldown = defaultdict(deque), defaultdict(deque), defaultdict(deque), {}

reset_session(); reset_model()
status = {"running": False, "interface": None, "message": "Capture stopped", "error": False}
job = {"thread": None, "loop": None, "task": None, "stop": False, "interface": None}

def set_status(running, message, error=False):
    status.update(running=running, message=message, error=error, interface=job["interface"])
    socketio.emit("capture_status", dict(status))

def tshark_path():
    for p in (os.environ.get("TSHARK_PATH"), shutil.which("tshark"), r"C:\Program Files\Wireshark\tshark.exe"):
        if p and os.path.isfile(p):
            return p

def interfaces():
    exe = tshark_path()
    if not exe:
        return [], "TShark not found. Install Wireshark (with TShark and Npcap) or set TSHARK_PATH."
    r = subprocess.run([exe, "-D"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    found = []
    for line in r.stdout.splitlines():
        m = re.match(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?", line.strip())
        if m:
            found.append({"id": m[1], "name": m[3] or m[2], "device": m[2]})
    return found, None if found else (r.stderr.strip() or "No interfaces. Check Npcap and permissions.")

class Live(pyshark.LiveCapture):
    """PyShark 0.6 keeps both pipe ends open, so a dead dumpcap is never noticed. Close them and keep its errors."""
    errors = None

    async def _get_tshark_process(self, packet_count=None, stdin=None):
        self.errors = deque(maxlen=8)
        read, write = os.pipe()
        try:
            params = [get_process_path(self.tshark_path, "dumpcap")] + self._get_dumpcap_parameters()
            proc = await asyncio.create_subprocess_exec(*params, stdout=write, stderr=subprocess.PIPE)
            self._create_stderr_handling_task(proc.stderr)
            self._created_new_process(params, proc, process_name="Dumpcap")
            os.close(write); write = None
            tshark = await Capture._get_tshark_process(self, packet_count=packet_count, stdin=read)
            set_status(True, "Live capture running")
            return tshark
        finally:
            os.close(read)
            if write is not None:
                os.close(write)

    async def _handle_process_stderr_forever(self, stderr):
        while line := await stderr.readline():
            self._last_error_line = line.decode(errors="replace").strip()
            self.errors.append(self._last_error_line)

def parse(p):
    def get(layer, name, default=None):
        return getattr(getattr(p, layer, None), name, default)
    ip = "ip" if hasattr(p, "ip") else "ipv6" if hasattr(p, "ipv6") else "arp"
    src = get(ip, "src") or get(ip, "src_proto_ipv4") or get("eth", "src", "Unknown")
    dst = get(ip, "dst") or get(ip, "dst_proto_ipv4") or get("eth", "dst", "Unknown")
    sport = dport = None
    flags, info = 0, p.highest_layer
    # ICMP first: ICMP errors quote the original TCP/UDP header.
    if hasattr(p, "icmp") or hasattr(p, "icmpv6"):
        transport = "ICMP"
        layer = "icmp" if hasattr(p, "icmp") else "icmpv6"
        kind = str(get(layer, "type", ""))
        info = "Echo request" if kind in ("8", "128") else "Echo reply" if kind in ("0", "129") else f"ICMP type {kind}"
    elif hasattr(p, "tcp") or hasattr(p, "udp"):
        transport = "TCP" if hasattr(p, "tcp") else "UDP"
        sport = int(get(transport.lower(), "srcport", 0))
        dport = int(get(transport.lower(), "dstport", 0))
        if transport == "TCP":
            flags = int(str(get("tcp", "flags", "0")), 16)
            names = [n for bit, n in ((2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH")) if flags & bit]
            info = ", ".join(names)
    else:
        transport = "OTHER"
    proto = "DNS" if hasattr(p, "dns") else "HTTP" if hasattr(p, "http") else transport
    return {"time": datetime.fromtimestamp(float(p.sniff_timestamp)).strftime("%H:%M:%S.%f")[:-3],
            "src": str(src), "dst": str(dst), "protocol": proto, "transport": transport,
            "sport": sport, "dport": dport, "len": int(p.length), "info": info, "flags": flags}

def alert(severity, title, source, description, evidence):
    now = time.time()
    if now - cooldown.get((title, source), 0) < 30:
        return
    cooldown[(title, source)] = now
    item = {"severity": severity, "title": title, "source": source, "description": description,
            "evidence": evidence, "time": datetime.now().strftime("%H:%M:%S")}
    alerts.appendleft(item)
    stats["alerts"] += 1
    socketio.emit("alert", item)

def recent(bucket, value):
    now = time.time()
    bucket.append((now, value))
    while now - bucket[0][0] > 10:
        bucket.popleft()
    return bucket

def process(pkt):
    with lock:
        stats["total"] += 1
        pkt["no"] = stats["total"]
        stats[pkt["protocol"]] += 1
        stats["t_" + pkt["transport"]] += 1
        history[-1] += 1
        packets.append(pkt); pending.append(pkt); window[pkt["src"]].append(pkt)
        src, dst, port = pkt["src"], pkt["dst"], pkt["dport"]
        syn = pkt["transport"] == "TCP" and pkt["flags"] & 18 == 2
        probe = pkt["transport"] == "UDP" and port and port < 1024 and pkt["sport"] >= 1024
        if syn or probe:
            n = len({v for _, v in recent(scans[src, dst], port)})
            if n >= 8:
                alert("HIGH", "Possible port scanning", src, f"{src} probed several ports on {dst}.",
                      f"{n} different ports in 10 seconds")
        if syn and len(recent(syns[src, dst, port], 1)) >= 30:
            alert("HIGH", "Repeated connection attempts", src, f"Many TCP SYNs to {dst}:{port}.", "30+ SYNs in 10 seconds")
        if pkt["info"] == "Echo request" and len(recent(pings[src, dst], 1)) >= 50:
            alert("MEDIUM", "Possible ICMP flood", src, f"Many echo requests to {dst}.", "50+ requests in 10 seconds")

def features(items):
    n = len(items)
    return np.log1p([n, sum(p["len"] for p in items) / n, len({p["dst"] for p in items}),
                     len({p["dport"] for p in items}), 10 * sum(p["flags"] & 18 == 2 for p in items) / n,
                     10 * sum(p["transport"] == "UDP" for p in items) / n,
                     10 * sum(p["transport"] == "ICMP" for p in items) / n])

def analyse_window():
    """Isolation Forest on per-source 5 s windows, trained only on this network's real traffic."""
    global model, window
    with lock:
        current, window = window, defaultdict(list)
        if model is None:
            samples.extend(features(v) for v in current.values())
            if learn_start and time.time() - learn_start >= BASELINE_SECONDS and len(samples) >= MIN_SAMPLES:
                model = IsolationForest(n_estimators=200, contamination=0.02, random_state=42).fit(samples)
            return
        peak = np.expm1(np.max(samples, axis=0))
        for src, items in current.items():
            x = [features(items)]
            now = np.expm1(x[0])
            # Isolation Forest cannot judge values far outside its training range, so check those directly.
            if len(items) >= 100 and any(now[i] > 3 * max(peak[i], 3) for i in (0, 2, 3)):
                stats["anomalies"] += 1
                alert("MEDIUM", "Traffic spike above baseline", src, "Statistical rule (not the AI model).",
                      f"{len(items)} packets in {WINDOW}s; baseline peak {peak[0]:.0f}")
            if len(items) >= 20 and model.predict(x)[0] == -1:
                stats["anomalies"] += 1
                alert("MEDIUM", "Unusual traffic pattern (AI)", src,
                      "Behaviour differs from the learned baseline. Not proof of an attack.",
                      f"{len(items)} packets in {WINDOW}s, {len({p['dport'] for p in items})} destination ports, "
                      f"score {model.decision_function(x)[0]:.3f}")

def snapshot():
    with lock:
        if model is not None:
            learning = 100
        else:
            elapsed = (time.time() - learn_start) / max(BASELINE_SECONDS, 1) if learn_start else 0
            learning = int(99 * min(elapsed, len(samples) / MIN_SAMPLES, 1))
        devices = {p[k] for p in packets for k in ("src", "dst")
                   if re.match(r"(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", p[k]) and not p[k].endswith(".255")}
        return {"counts": dict(stats), "history": list(history), "learning": learning, "devices": len(devices)}

def publisher():
    ticks = 0
    while True:
        time.sleep(0.5)
        ticks += 1
        if not status["running"]:
            continue
        with lock:
            batch = pending[-200:]; pending.clear()
        if batch:
            socketio.emit("packets", batch)
        if ticks % (WINDOW * 2) == 0:
            analyse_window()
        socketio.emit("stats", snapshot())
        if ticks % 2 == 0:
            with lock:
                history.append(0)

def on_packet(packet):
    if job["stop"]:  # also stops while a backlog is being drained
        raise StopCapture
    process(parse(packet))

def capture_worker(interface):
    global learn_start
    loop = asyncio.new_event_loop()  # the fix: PyShark needs a loop in this thread
    asyncio.set_event_loop(loop)
    capture, error = None, None
    try:
        capture = Live(interface=interface, tshark_path=tshark_path(), eventloop=loop)
        learn_start = time.time()
        with lock:
            job["loop"] = loop
            job["task"] = loop.create_task(capture.packets_from_tshark(on_packet))
            if job["stop"]:
                job["task"].cancel()
        loop.run_until_complete(job["task"])
        if not job["stop"]:
            error = "Capture ended unexpectedly."
    except asyncio.CancelledError:
        pass
    except Exception as e:
        if not job["stop"]:
            error = f"{type(e).__name__}: {e}"
    finally:
        if capture is not None:  # an empty capture is falsy (it defines __len__)
            try:
                if capture._stderr_handling_tasks:
                    loop.run_until_complete(asyncio.wait(capture._stderr_handling_tasks, timeout=2))
                loop.run_until_complete(capture.close_async())
            except Exception: pass
            capture._running_processes.clear()
            loop.run_until_complete(asyncio.sleep(0.2))  # let pipes close
            if error and capture.errors:
                error = " ".join(capture.errors) + " | " + error
        with lock:
            job.update(loop=None, task=None)
        loop.close()
        if model is None:
            samples.clear()
        set_status(False, error or "Capture stopped", bool(error))

@app.get("/")
def home():
    return jsonify(name="AI Powered Anomaly Detector Backend", status="online", tshark=tshark_path())

@app.get("/api/interfaces")
def api_interfaces():
    items, error = interfaces()
    return jsonify(interfaces=items, error=error)

@app.post("/api/start")
def start():
    wanted = str((request.get_json(silent=True) or {}).get("interface", "")).strip()
    items, error = interfaces()
    match = next((i for i in items if wanted in (i["id"], i["name"], i["device"])), None)
    if not match:
        return jsonify(error=error or f"Interface '{wanted}' not found. Pick one from the list."), 400
    with lock:
        if job["thread"] and job["thread"].is_alive():
            return jsonify(error="Capture is already running or still stopping."), 409
        if job["interface"] != match["name"]:
            reset_model()
        reset_session()
        job.update(stop=False, interface=match["name"])
        set_status(True, "Starting capture")
        job["thread"] = threading.Thread(target=capture_worker, args=(match["id"],), daemon=True)
        job["thread"].start()
    return jsonify(message="Capture starting", status=dict(status))

@app.post("/api/stop")
def stop():
    with lock:
        job["stop"] = True
        if job["task"]:
            job["loop"].call_soon_threadsafe(job["task"].cancel)
        thread = job["thread"]
    if thread:
        thread.join(timeout=10)
    return jsonify(status=dict(status))

@app.get("/api/status")
def api_status():
    return jsonify(capture=dict(status), stats=snapshot())

@app.get("/api/packets")
def api_packets():
    with lock:
        return jsonify(packets=list(packets)[-500:])

@app.get("/api/alerts")
def api_alerts():
    with lock:
        return jsonify(alerts=list(alerts))

socketio.start_background_task(publisher)

if __name__ == "__main__":
    print("Backend running at http://127.0.0.1:5000")
    socketio.run(app, host="127.0.0.1", port=5000, debug=False, allow_unsafe_werkzeug=True)
