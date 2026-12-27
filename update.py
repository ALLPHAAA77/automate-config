#!/usr/bin/env python3
"""Aggregate free V2Ray configs (GitHub feeds + public Telegram channels),
test them, then split by protocol / country / country+protocol."""
import base64, bisect, csv, gzip, hashlib, html, io, json, os, re, socket, sys
import urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COUNTRIES = ["NL", "FI", "DE", "US", "NO"]      # edit to taste (ISO 3166-1 alpha-2)
PROTOCOLS = ["vless", "trojan", "ss"]
MAX_PER_FILE = int(os.getenv("MAX_PER_FILE", "300"))  # bigger lists are split: NL.txt, NL_2.txt ...
TCP_CHECK = os.getenv("TCP_CHECK", "1") == "1"  # drop servers whose port is closed
TCP_TIMEOUT = float(os.getenv("TCP_TIMEOUT", "3"))
REAL_TEST = os.getenv("REAL_TEST", "0") == "1"  # needs Xray-core (see healthcheck.py)
WORKERS = int(os.getenv("WORKERS", "200"))
MIN_TOTAL = int(os.getenv("MIN_TOTAL", "50"))   # abort (keep old files) if fewer survive
UA = {"User-Agent": "Mozilla/5.0 (v2ray-subs)"}
LINK_RE = re.compile(r"(?<![A-Za-z0-9])(?:vless|trojan|ss)://[^\s\"'<>]+")   # not inside https://
SS_METHODS = {"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
              "xchacha20-ietf-poly1305", "chacha20-poly1305", "xchacha20-poly1305", "none", "plain",
              "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}
WRITTEN = {}                                    # relative path -> number of configs


def log(*a):
    print(*a, flush=True)


def fetch(url, timeout=40):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def b64decode(s):
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode("utf-8", errors="ignore")


def decode_blob(raw):
    text = raw.decode("utf-8", errors="ignore").strip()
    if "://" in text[:3000]:
        return text
    try:
        return b64decode(text)
    except Exception:
        return text


def split_hostport(hp):
    if hp.startswith("["):
        host, _, rest = hp[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = hp.rpartition(":")
    return host, int(port)


def parse(link):
    """Return dict(proto, host, port, key, base, remark, userinfo, query) or None."""
    try:
        if "&amp;" in link:
            link = html.unescape(link)               # some feeds are HTML-escaped
        scheme, body = link.split("://", 1)
        main, _, frag = body.partition("#")
        remark = urllib.parse.unquote(frag)
        base = f"{scheme}://{main}"
        if scheme == "ss":
            core = main.split("?", 1)[0].split("/", 1)[0]
            if "@" not in core:
                dec = b64decode(core)
                userinfo, _, hostport = dec.rpartition("@")
            else:
                userinfo, _, hostport = core.rpartition("@")
                if ":" not in userinfo:            # base64(method:pass)@host:port
                    userinfo = b64decode(userinfo)
        else:
            core = main.split("?", 1)[0].split("/", 1)[0]
            userinfo, _, hostport = core.rpartition("@")
        host, port = split_hostport(hostport)
        if not host or not (0 < port < 65536) or not userinfo:
            return None
        if scheme == "ss" and userinfo.partition(":")[0].lower() not in SS_METHODS:
            return None        # vmess JSON / vless mislabeled as ss:// -> garbage
        if host.lower() in ("localhost", "0.0.0.0", "127.0.0.1", "::1"):
            return None
        query = main.split("?", 1)[1] if "?" in main else ""
        return dict(proto=scheme, host=host.lower(), port=port,
                    key=f"{scheme}|{userinfo}|{host.lower()}|{port}",
                    base=base, remark=remark, userinfo=userinfo, query=query)
    except Exception:
        return None


def is_ip(h):
    try:
        socket.inet_pton(socket.AF_INET, h)
        return True
    except OSError:
        return False


def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc)


def cc_from_remark(r):
    m = re.search(r"([\U0001F1E6-\U0001F1FF]{2})", r)
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group(1)) if m else None


class GeoDB:
    """DB-IP 'country lite' (free, no key). IPv4 only. Fallback when the real exit country is unknown."""

    def __init__(self):
        self.s, self.e, self.c = [], [], []
        now = datetime.now(timezone.utc)
        for back in range(3):
            y, m = now.year, now.month - back
            while m <= 0:
                m, y = m + 12, y - 1
            url = f"https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02d}.csv.gz"
            try:
                data = gzip.decompress(fetch(url, 120)).decode()
                break
            except Exception as ex:
                log("geo db miss:", url, ex)
        else:
            raise SystemExit("could not download GeoIP database")
        for row in csv.reader(io.StringIO(data)):
            if len(row) < 3 or ":" in row[0]:
                continue
            self.s.append(int.from_bytes(socket.inet_aton(row[0]), "big"))
            self.e.append(int.from_bytes(socket.inet_aton(row[1]), "big"))
            self.c.append(row[2])
        log(f"geo db: {len(self.s)} ranges")

    def lookup(self, ip):
        n = int.from_bytes(socket.inet_aton(ip), "big")
        i = bisect.bisect_right(self.s, n) - 1
        return self.c[i] if i >= 0 and n <= self.e[i] else None


def resolve(host):
    if is_ip(host):
        return host
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except Exception:
        return None


def tcp_ok(addr):
    try:
        with socket.create_connection(addr, timeout=TCP_TIMEOUT):
            return True
    except Exception:
        return False


def write_chunked(base, links):
    """Write <base>.txt (+_base64) with at most MAX_PER_FILE lines; overflow -> <base>_2.txt ...
    Stale parts are removed. Nothing is written for an empty list (404 > empty subscription)."""
    pat = re.compile(rf"^{re.escape(base.name)}(_\d+)?(_base64)?\.txt$")
    if base.parent.exists():
        for f in base.parent.iterdir():
            if f.is_file() and pat.match(f.name):
                f.unlink()
    if not links:
        return
    base.parent.mkdir(parents=True, exist_ok=True)
    for n in range(0, len(links), MAX_PER_FILE):
        part = links[n:n + MAX_PER_FILE]
        stem = base.name if n == 0 else f"{base.name}_{n // MAX_PER_FILE + 1}"
        text = "\n".join(part) + "\n"
        (base.parent / f"{stem}.txt").write_text(text, encoding="utf-8")
        (base.parent / f"{stem}_base64.txt").write_text(base64.b64encode(text.encode()).decode())
        WRITTEN[(base.parent / f"{stem}.txt").relative_to(ROOT).as_posix()] = len(part)


def write_links_md():
    repo = os.getenv("GITHUB_REPOSITORY", "USER/REPO")
    raw = f"https://raw.githubusercontent.com/{repo}/main"
    out = [f"# Subscription links\n\nAuto-generated. Updated: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n",
           "Use the `_base64` URL if your client prefers it (v2rayNG/Hiddify accept both).\n",
           "| File | Configs | Plain URL | Base64 URL |", "|---|---:|---|---|"]
    for path in sorted(WRITTEN):
        b = path[:-4] + "_base64.txt"
        out.append(f"| `{path}` | {WRITTEN[path]} | {raw}/{path} | {raw}/{b} |")
    (ROOT / "LINKS.md").write_text("\n".join(out) + "\n", encoding="utf-8")


def main():
    urls = [l.strip() for l in (ROOT / "sources.txt").read_text().splitlines()
            if l.strip() and not l.startswith("#")]

    def grab(u):
        try:
            links = LINK_RE.findall(decode_blob(fetch(u)))
            log(f"ok   {len(links):6d}  {u}")
            return links
        except Exception as ex:
            log(f"FAIL {u}: {ex}")
            return []

    with ThreadPoolExecutor(8) as ex:
        raw = [l for part in ex.map(grab, urls) for l in part]

    import tgscrape
    tg = tgscrape.scrape_all(str(ROOT / "telegram_channels.txt"))
    log(f"telegram: {len(tg)} links")
    raw += tg

    items = {}
    for l in raw:
        p = parse(l)
        if p and p["proto"] in PROTOCOLS:
            items.setdefault(p["key"], p)
    items = list(items.values())
    log(f"raw {len(raw)} -> unique {len(items)}")

    geo = GeoDB()
    hosts = sorted({i["host"] for i in items})
    with ThreadPoolExecutor(WORKERS) as ex:
        ips = dict(zip(hosts, ex.map(resolve, hosts)))
    items = [i for i in items if ips.get(i["host"])]
    for i in items:
        i["ip"] = ips[i["host"]]

    if TCP_CHECK:
        addrs = sorted({(i["ip"], i["port"]) for i in items})
        with ThreadPoolExecutor(WORKERS) as ex:
            alive = {a for a, ok in zip(addrs, ex.map(tcp_ok, addrs)) if ok}
        items = [i for i in items if (i["ip"], i["port"]) in alive]
        log(f"alive after TCP check: {len(items)}")

    if REAL_TEST:
        import healthcheck
        items = healthcheck.run(items)
        log(f"healthy after real test: {len(items)}")

    if len(items) < MIN_TOTAL:
        raise SystemExit(f"only {len(items)} configs survived (< {MIN_TOTAL}); keeping old files")

    by_proto = {p: [] for p in PROTOCOLS}
    by_cc = {c: [] for c in COUNTRIES}
    by_cc_proto = {c: {p: [] for p in PROTOCOLS} for c in COUNTRIES}
    everything = []
    for i in sorted(items, key=lambda x: (x.get("latency", 0), x["key"])):
        # country priority: real exit country (seen through the proxy) > GeoIP of server IP > remark flag
        cc = i.get("exit_cc") or geo.lookup(i["ip"]) or cc_from_remark(i["remark"]) or "XX"
        tag = hashlib.sha1(i["key"].encode()).hexdigest()[:6]
        name = f"{cc} {flag(cc) if cc != 'XX' else ''} | {i['proto'].upper()} | {tag}".replace("  ", " ")
        link = f"{i['base']}#{urllib.parse.quote(name)}"
        everything.append(link)
        by_proto[i["proto"]].append(link)
        if cc in by_cc:
            by_cc[cc].append(link)
            by_cc_proto[cc][i["proto"]].append(link)

    WRITTEN.clear()
    write_chunked(ROOT / "all" / "all", everything)
    write_chunked(ROOT / "top100", everything[:100])
    for p, v in by_proto.items():
        write_chunked(ROOT / "protocols" / p, v)
    for c in COUNTRIES:
        write_chunked(ROOT / "countries" / c, by_cc[c])
        for p in PROTOCOLS:
            write_chunked(ROOT / "countries" / c / p, by_cc_proto[c][p])
    write_links_md()

    stats = {
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "real_test": REAL_TEST,
        "total": len(everything),
        "protocols": {p: len(v) for p, v in by_proto.items()},
        "countries": {c: len(v) for c, v in by_cc.items()},
        "files": WRITTEN,
    }
    (ROOT / "stats.json").write_text(json.dumps(stats, indent=2))
    log(json.dumps({k: v for k, v in stats.items() if k != "files"}, indent=2))


if __name__ == "__main__":
    main()
