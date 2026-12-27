"""Real health test: run Xray-core and fetch a 204 page THROUGH each proxy.

Many configs share one Xray process (one local SOCKS port per config), so
thousands of configs can be tested in a few minutes. A config is "healthy"
only if it succeeds in ALL rounds. Result is sorted by median latency.
"""
import ipaddress, json, os, re, shutil, socket, statistics, subprocess, tempfile, time
import urllib.parse as up
from concurrent.futures import ThreadPoolExecutor

XRAY = os.getenv("XRAY_BIN") or shutil.which("xray")
ROUNDS = int(os.getenv("TEST_ROUNDS", "2"))
TIMEOUT = float(os.getenv("TEST_TIMEOUT", "6"))
BATCH = int(os.getenv("TEST_BATCH", "150"))
BASE_PORT = int(os.getenv("TEST_BASE_PORT", "20000"))
BUDGET = float(os.getenv("TEST_BUDGET", "1800"))     # seconds
MAX_TEST = int(os.getenv("TEST_MAX", "5000"))
T_HOST = os.getenv("TEST_HOST", "cp.cloudflare.com")
T_PORT = int(os.getenv("TEST_PORT", "80"))
T_PATH = os.getenv("TEST_PATH", "/cdn-cgi/trace")   # body has loc=<exit country>
CANARY = os.getenv("TEST_CANARY", "1") == "1"      # proxy-less sanity check before testing configs
DEBUG_PROBE = os.getenv("DEBUG_PROBE", "0") == "1"   # log why single probes fail
DEBUG_CONFIG = os.getenv("DEBUG_CONFIG", "0") == "1" # log first outbound (contains secrets: public logs!)


def log(*a):
    print(*a, flush=True)


def _q(query):
    return {k: v[0] for k, v in up.parse_qs(query or "", keep_blank_values=True).items()}


def _flag(p, *names):
    return any(p.get(n) in ("1", "true", "True") for n in names)


def _is_private(host):
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def _stream(proto, p, host):
    net = p.get("type", "tcp") or "tcp"
    if net == "raw":
        net = "tcp"                       # newer name of tcp
    sec = p.get("security", "tls" if proto == "trojan" else "none") or "none"
    if net in ("kcp", "quic", "h2", "http", "mkcp"):
        return None
    if net == "tcp" and p.get("headerType", "none") not in ("none", ""):
        return None
    s = {"network": net, "security": sec}
    if sec == "tls" and _flag(p, "allowInsecure", "insecure"):
        return None                       # certificate checks disabled = MITM risk (removed in new Xray)
    if sec == "reality" and net not in ("tcp", "xhttp", "splithttp", "grpc"):
        return None                       # REALITY only supports RAW, XHTTP and gRPC
    if sec == "tls":
        t = {"serverName": p.get("sni") or p.get("host") or host,
             }
        if p.get("fp"):
            t["fingerprint"] = p["fp"]
        if p.get("alpn"):
            t["alpn"] = p["alpn"].split(",")
        s["tlsSettings"] = t
    elif sec == "reality":
        if not p.get("pbk"):
            return None
        s["realitySettings"] = {"serverName": p.get("sni", ""), "fingerprint": p.get("fp") or "chrome",
                                "publicKey": p["pbk"], "shortId": p.get("sid", ""),
                                "spiderX": p.get("spx", "")}
    elif sec != "none":
        return None
    path, hh = p.get("path", "/") or "/", p.get("host", "")
    if net == "ws":
        s["wsSettings"] = {"path": path, "headers": {"Host": hh} if hh else {}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": p.get("serviceName", ""), "multiMode": p.get("mode") == "multi"}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": path, "host": hh}
    elif net in ("xhttp", "splithttp"):
        s["network"] = "xhttp"
        s["xhttpSettings"] = {"path": path, "host": hh, "mode": p.get("mode", "auto")}
    elif net != "tcp":
        return None
    return s


FLAT = False   # set by detect_flat(): newer Xray wants flat outbound "settings"


def _flatten(ob):
    st = ob["settings"]
    if ob["protocol"] in ("shadowsocks", "trojan"):
        flat = dict(st["servers"][0])
    else:                                    # vless
        v = st["vnext"][0]
        flat = {"address": v["address"], "port": v["port"], **v["users"][0]}
    return dict(ob, settings=flat)


def build_outbound(it, tag):
    ob = _build_nested(it, tag)
    return _flatten(ob) if (ob and FLAT) else ob


def _build_nested(it, tag):
    p, proto, host, port = _q(it.get("query")), it["proto"], it["host"], it["port"]
    ui = it["userinfo"]
    if proto == "ss":
        if "plugin" in p or ":" not in ui:
            return None
        method, _, pw = ui.partition(":")
        if method.startswith("2022-"):
            pw = up.unquote(pw)              # SS-2022 keys are sometimes percent-encoded
        return {"tag": tag, "protocol": "shadowsocks", "settings": {"servers": [
            {"address": host, "port": port, "method": method, "password": pw}]}}
    st = _stream(proto, p, host)
    if not st:
        return None
    if st["security"] == "none" and not _is_private(host):
        if proto == "trojan" or (p.get("encryption") or "none") == "none":
            return None                   # no TLS/REALITY/encryption: Xray refuses it, and it is plaintext anyway
    ui = up.unquote(ui)
    if proto == "vless":
        user = {"id": ui, "encryption": p.get("encryption") or "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        return {"tag": tag, "protocol": "vless", "streamSettings": st,
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}}
    if proto == "trojan":
        return {"tag": tag, "protocol": "trojan", "streamSettings": st,
                "settings": {"servers": [{"address": host, "port": port, "password": ui}]}}
    return None


def _recvn(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise OSError("closed")
        buf += c
    return buf


def probe(port):
    """(latency_ms, exit_country|None) of one request through the SOCKS port, or None."""
    t0 = time.time()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            s.sendall(b"\x05\x01\x00")
            if _recvn(s, 2) != b"\x05\x00":
                return None
            h = T_HOST.encode()
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + T_PORT.to_bytes(2, "big"))
            head = _recvn(s, 4)
            if head[1] != 0:
                return None
            _recvn(s, {1: 4, 4: 16}.get(head[3], 0) + 2) if head[3] != 3 else _recvn(s, _recvn(s, 1)[0] + 2)
            s.sendall(f"GET {T_PATH} HTTP/1.1\r\nHost: {T_HOST}\r\nConnection: close\r\n\r\n".encode())
            data = s.recv(2048)
            ms = (time.time() - t0) * 1000          # latency = time to first response bytes
            s.settimeout(1.5)
            try:
                while len(data) < 4096 and b"loc=" not in data and not data.startswith(b"HTTP/1.1 204"):
                    c = s.recv(2048)
                    if not c:
                        break
                    data += c
            except OSError:
                pass                                 # body is optional; tunnel already proven
            ok = re.match(rb"HTTP/1\.[01] (200|204|301|302|307|308)", data)  # any of these = tunnel works
            if not ok:
                return None
            m = re.search(rb"loc=([A-Z]{2})", data)
            return ms, (m.group(1).decode() if m else None)
    except Exception as e:
        if DEBUG_PROBE:
            log(f"    p{port}: {type(e).__name__}: {e}")
        return None


STATS = {"convertible": 0, "xray_refused": 0, "round1_fail": 0, "round2_fail": 0, "healthy": 0}
SAMPLES = []          # first few reasons Xray refused a config


def _start(cfg):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
    err_path = f.name + ".err"
    errf = open(err_path, "wb")
    proc = subprocess.Popen([XRAY, "run", "-c", f.name], stdout=errf, stderr=subprocess.STDOUT)
    errf.close()
    return proc, f.name, err_path


def _stop(proc, *paths):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    for p in paths:
        try:
            os.unlink(p)
        except OSError:
            pass


def _read_err(path, n=400):
    try:
        with open(path, "rb") as f:
            lines = [l for l in f.read().decode("utf-8", "ignore").splitlines() if "deprecated" not in l and not l.startswith(("Xray ", "A unified"))]
        return " | ".join(lines)[:n]
    except Exception:
        return ""


def _wait_ready(proc, port, limit=10):
    end = time.time() + limit
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def detect_flat():
    """Ask the installed Xray whether it still accepts the nested outbound format."""
    global FLAT
    cfg = {"outbounds": [{"protocol": "shadowsocks", "settings": {"servers": [
        {"address": "127.0.0.1", "port": 1, "method": "aes-256-gcm", "password": "x"}]}}]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
    try:
        r = subprocess.run([XRAY, "run", "-test", "-c", f.name], capture_output=True, text=True, timeout=20)
        out = r.stdout + r.stderr
        FLAT = r.returncode != 0 and "flat" in out
        log(f"xray outbound format: {'flat (new)' if FLAT else 'nested (classic)'}")
    except Exception as ex:
        log("detect_flat failed:", ex)
    finally:
        os.unlink(f.name)


def canary():
    """Proxy-less test (SOCKS -> freedom -> target). Separates 'network/target problem' from 'bad configs'."""
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"tag": "i", "listen": "127.0.0.1", "port": BASE_PORT, "protocol": "socks",
                         "settings": {"auth": "noauth", "udp": False}}],
           "outbounds": [{"protocol": "freedom"}]}
    proc, cp, ep = _start(cfg)
    try:
        if not _wait_ready(proc, BASE_PORT):
            log("canary: Xray failed to start:", _read_err(ep))
            return False
        r = probe(BASE_PORT)
        log(f"canary (direct, {T_HOST}:{T_PORT}{T_PATH}): " + (f"OK {round(r[0])}ms loc={r[1]}" if r else "FAILED"))
        return r is not None
    finally:
        _stop(proc, cp, ep)


def run_batch(batch, deadline):
    """batch: list of (item, outbound). Returns list of (item, [latencies], [exit countries])."""
    if not batch or time.time() > deadline:
        return []
    inb, outs, rules = [], [], []
    for n, (_, ob) in enumerate(batch):
        outs.append(dict(ob, tag=f"o{n}"))
        inb.append({"tag": f"i{n}", "listen": "127.0.0.1", "port": BASE_PORT + n, "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": False}})
        rules.append({"type": "field", "inboundTag": [f"i{n}"], "outboundTag": f"o{n}"})
    cfg = {"log": {"loglevel": "warning"}, "inbounds": inb,
           "outbounds": outs + [{"tag": "direct", "protocol": "freedom"}],
           "routing": {"domainStrategy": "AsIs", "rules": rules}}
    proc, cp, ep = _start(cfg)
    try:
        if not _wait_ready(proc, BASE_PORT + len(batch) - 1):
            err = _read_err(ep)
            proc.kill()
            proc.wait()
            if len(batch) == 1:                      # Xray refuses this single config -> drop
                STATS["xray_refused"] += 1
                if len(SAMPLES) < 5:
                    ob = batch[0][1]
                    SAMPLES.append(f"{ob['protocol']}/{ob.get('streamSettings', {}).get('network')}/"
                                   f"{ob.get('streamSettings', {}).get('security')}: {err}")
                return []
            mid = len(batch) // 2                    # bisect to isolate the bad one(s)
            return run_batch(batch[:mid], deadline) + run_batch(batch[mid:], deadline)
        alive = list(range(len(batch)))
        lat = {i: [] for i in alive}
        loc = {i: [] for i in alive}
        for rnd in range(ROUNDS):
            with ThreadPoolExecutor(max(1, len(alive))) as ex:
                res = list(ex.map(lambda i: probe(BASE_PORT + i), alive))
            nxt = []
            for i, r in zip(alive, res):
                if r is not None:
                    lat[i].append(r[0])
                    if r[1]:
                        loc[i].append(r[1])
                    nxt.append(i)
            STATS[f"round{min(rnd + 1, 2)}_fail"] += len(alive) - len(nxt)
            alive = nxt
            if not alive:
                break
        return [(batch[i][0], lat[i], loc[i]) for i in alive]
    finally:
        _stop(proc, cp, ep)


def run(items):
    if not XRAY or not os.path.exists(XRAY):
        raise SystemExit("REAL_TEST=1 but Xray binary not found (set XRAY_BIN)")
    try:
        log("xray:", subprocess.run([XRAY, "version"], capture_output=True, text=True, timeout=10).stdout.splitlines()[0])
    except Exception as ex:
        log("xray version check failed:", ex)
    detect_flat()
    if CANARY and not canary():
        raise SystemExit(f"canary failed: the runner cannot fetch http://{T_HOST}:{T_PORT}{T_PATH} even without a "
                         "proxy, so every config would fail. Change TEST_HOST/TEST_PATH or check the Xray log above.")
    cand = []
    for it in items:
        ob = build_outbound(it, "x")
        if ob:
            cand.append((it, ob))
    STATS["convertible"] = len(cand)
    log(f"real test: {len(cand)}/{len(items)} convertible to Xray")
    if DEBUG_CONFIG and cand:
        log("first outbound (secrets!): " + json.dumps(cand[0][1]))
    cand = cand[:MAX_TEST]
    deadline = time.time() + BUDGET
    healthy = []
    for k in range(0, len(cand), BATCH):
        if time.time() > deadline:
            log("real test: time budget reached, stopping")
            break
        got = run_batch(cand[k:k + BATCH], deadline)
        for it, lat, loc in got:
            it["latency"] = round(statistics.median(lat))
            if loc:
                it["exit_cc"] = max(set(loc), key=loc.count)   # real exit country
            healthy.append(it)
        tried = k + len(cand[k:k + BATCH])
        log(f"  batch {k // BATCH + 1}: +{len(got)} healthy (total {len(healthy)}/{tried})")
        if k == 0 and STATS["xray_refused"] > 0.9 * len(cand[:BATCH]):
            raise SystemExit("Xray refuses almost every config (schema change in this Xray version?). "
                             "Samples:\n  " + "\n  ".join(SAMPLES))
    STATS["healthy"] = len(healthy)
    log("real test summary: " + json.dumps(STATS))
    if SAMPLES:
        log("xray refused, e.g.:\n  " + "\n  ".join(SAMPLES))
    healthy.sort(key=lambda x: x["latency"])
    return healthy
