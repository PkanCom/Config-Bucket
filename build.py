#!/usr/bin/env python3
"""Build one filtered subscription file from many public config sources.

Pipeline (in order):
  1. Fetch enabled sources from sources.json (disabled ones are skipped).
  2. Decode base64 subscriptions; drop http/https lines and protocols
     disabled in filters.json (vmess is off by default).
  3. PattNG-style validity filter (bad UUID, empty host, bad port,
     legacy Shadowsocks ciphers, malformed lines).
  4. Deep parameter validation (allowInsecure, Reality without public
     key/SNI, flow without TLS/Reality, trojan without TLS).
  5. DNS check: unresolvable hosts and private/local/reserved IPs dropped.
  6. Exact dedupe within and across sources, ignoring the remark.
  7. TCP ping: one connection per unique host:port; no answer = dropped.
     hysteria2/tuic run over UDP and are exempt from the TCP ping.
  8. Cap of 10 variants per server+port+credential, keeping diverse
     security/transport/SNI combinations. No per-IP or per-subnet cap.
  9. Remarks are rebuilt as "<flag> CC | PROTOCOL | source" with an emoji
     flag from the server country (🌐 when unknown).
"""

import argparse
import asyncio
import base64
import binascii
import collections
import concurrent.futures
import datetime
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.parse
import urllib.request

USER_AGENT = "config-aggregator/1.0 (+https://github.com/)"
FETCH_TIMEOUT = 30
PING_TIMEOUT = 3.0
PING_CONCURRENCY = 250
VARIANT_CAP = 10
MIN_FINAL = 1000  # refuse to publish a suspiciously small result

ALL_SCHEMES = {"vless", "vmess", "ss", "trojan", "hysteria2", "hy2",
               "tuic", "socks", "ssr"}

DEFAULT_FILTERS = {
    "protocols": {name: name != "vmess" for name in ALL_SCHEMES},
    "filters": {
        "drop_http_https": True,
        "validity": True,
        "deep_validation": {"enabled": True, "drop_allow_insecure": True,
                            "reality_require_pbk_sni": True,
                            "flow_requires_tls": True,
                            "trojan_requires_tls": True},
        "dns_check": True,
        "drop_private_ip": True,
        "dedupe": True,
        "tcp_ping": {"enabled": True, "timeout_seconds": PING_TIMEOUT,
                     "concurrency": PING_CONCURRENCY,
                     "exempt_udp_protocols": True},
        "variant_cap": {"enabled": True, "max_per_server": VARIANT_CAP},
        "naming": {"enabled": True, "emoji_flag": True, "geoip_lookup": True},
    },
    "min_final_configs": MIN_FINAL,
}


def load_filters(path):
    """Load filters.json over the defaults (missing keys keep defaults)."""
    cfg = json.loads(json.dumps(DEFAULT_FILTERS))
    try:
        with open(path, encoding="utf-8") as fh:
            user = json.load(fh)
    except FileNotFoundError:
        return cfg
    def merge(dst, src):
        for key, value in src.items():
            if isinstance(value, dict) and isinstance(dst.get(key), dict):
                merge(dst[key], value)
            else:
                dst[key] = value
    merge(cfg, user)
    return cfg
UDP_SCHEMES = {"hysteria2", "hy2", "tuic"}
SS_METHODS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "none",
}
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")


def b64decode_loose(text):
    text = text.strip().replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text, validate=False)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
        return resp.read().decode("utf-8", "replace")


def extract_lines(text):
    """Return config lines, decoding a whole-file base64 subscription."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if lines and not any("://" in ln for ln in lines[:5]):
        try:
            decoded = b64decode_loose("".join(lines)).decode("utf-8", "replace")
            if "://" in decoded:
                lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
        except (binascii.Error, ValueError):
            pass
    return lines


class Config:
    __slots__ = ("raw", "scheme", "host", "port", "credential", "params",
                 "source", "remark", "ips", "country")

    def __init__(self, raw, source):
        self.raw = raw
        self.source = source
        self.ips = []
        self.country = None
        body, _, frag = raw.partition("#")
        self.remark = urllib.parse.unquote(frag)
        self.scheme = body.split("://", 1)[0].lower()
        self.params = {}
        self.host = ""
        self.port = 0
        self.credential = ""
        if self.scheme == "ssr":
            self._parse_ssr(body)
        elif self.scheme == "vmess":
            self._parse_vmess(body)
        else:
            self._parse_url(body)

    def _parse_url(self, body):
        parts = urllib.parse.urlsplit(body)
        self.host = (parts.hostname or "").strip().lower()
        self.port = parts.port or 0
        self.params = {k.lower(): v[0] for k, v in
                       urllib.parse.parse_qs(parts.query).items()}
        userinfo = urllib.parse.unquote(parts.username or "")
        password = urllib.parse.unquote(parts.password or "")
        if self.scheme == "ss":
            method = userinfo
            if not password:  # userinfo may be base64(method:password)
                try:
                    decoded = b64decode_loose(userinfo).decode("utf-8", "replace")
                    if ":" in decoded:
                        method, password = decoded.split(":", 1)
                except (binascii.Error, ValueError):
                    pass
            self.credential = f"{method}:{password}"
            self.params["_ss_method"] = method.lower()
        elif password:
            self.credential = f"{userinfo}:{password}"
        else:
            self.credential = userinfo

    def _parse_ssr(self, body):
        payload = body.split("://", 1)[1]
        decoded = b64decode_loose(payload).decode("utf-8", "replace")
        main = decoded.split("/?", 1)[0]
        fields = main.rsplit(":", 5)
        if len(fields) != 6:
            raise ValueError("bad ssr")
        self.host = fields[0].strip().lower()
        self.port = int(fields[1])
        self.credential = ":".join(fields[2:])

    def _parse_vmess(self, body):
        payload = body.split("://", 1)[1]
        data = json.loads(b64decode_loose(payload).decode("utf-8", "replace"))
        self.host = str(data.get("add", "")).strip().lower()
        self.port = int(data.get("port") or 0)
        self.credential = str(data.get("id", ""))
        if not self.remark:
            self.remark = str(data.get("ps", ""))
        self.params = {
            "type": str(data.get("net", "")),
            "security": "tls" if str(data.get("tls", "")).lower() == "tls" else "",
            "sni": str(data.get("sni") or data.get("host") or ""),
        }

    @property
    def identity(self):
        """Exact-dedupe key: the whole config without its remark."""
        return self.raw.split("#", 1)[0].strip()

    @property
    def endpoint(self):
        return (self.host, self.port)

    @property
    def variant_key(self):
        return (self.scheme, self.host, self.port, self.credential)


def is_valid(cfg, F):
    """PattNG-style validity plus deep parameter checks."""
    if cfg.scheme not in ALL_SCHEMES:
        return False
    if not F["filters"]["validity"]:
        return bool(cfg.host and cfg.port)
    if not cfg.host or not (1 <= cfg.port <= 65535):
        return False
    p = cfg.params
    deep = F["filters"]["deep_validation"]
    if deep["enabled"] and deep["drop_allow_insecure"] and (
            p.get("allowinsecure") in ("1", "true")
            or p.get("insecure") in ("1", "true")):
        return False
    security = p.get("security", "").lower()
    if cfg.scheme in ("vless", "vmess"):
        if not UUID_RE.match(cfg.credential):
            return False
        if p.get("encryption", "none").lower() not in ("", "none"):
            return False
        if deep["enabled"] and deep["flow_requires_tls"] and p.get("flow") \
                and security not in ("tls", "reality"):
            return False
    elif cfg.scheme == "trojan":
        if not cfg.credential:
            return False
        if deep["enabled"] and deep["trojan_requires_tls"] and security == "none":
            return False
    elif cfg.scheme == "ss":
        if p.get("_ss_method") not in SS_METHODS:
            return False
    elif cfg.scheme in ("hysteria2", "hy2"):
        if not cfg.credential:
            return False
    elif cfg.scheme == "tuic":
        uuid = cfg.credential.split(":", 1)[0]
        if not UUID_RE.match(uuid):
            return False
    if security == "reality" and deep["enabled"] \
            and deep["reality_require_pbk_sni"]:
        if len(p.get("pbk", "")) < 20 or not p.get("sni"):
            return False
    return True


def resolve_hosts(hosts, drop_private=True):
    """Resolve hostnames; return {host: [public IPs]} (empty = drop)."""
    def one(host):
        try:
            ip = ipaddress.ip_address(host)
            return host, [str(ip)] if ip.is_global or not drop_private else []
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError):
            return host, []
        ips = []
        for info in infos:
            addr = info[4][0]
            try:
                if (ipaddress.ip_address(addr).is_global or not drop_private) and addr not in ips:
                    ips.append(addr)
            except ValueError:
                continue
        return host, ips

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        return dict(pool.map(one, hosts))


async def tcp_ping(endpoints, timeout=PING_TIMEOUT, concurrency=PING_CONCURRENCY):
    """One TCP connection per unique endpoint; return the answering set."""
    sem = asyncio.Semaphore(concurrency)
    alive = set()

    async def probe(host, ips, port):
        async with sem:
            for ip in ips or [host]:
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), timeout)
                    writer.close()
                    alive.add((host, port))
                    return
                except (OSError, asyncio.TimeoutError):
                    continue

    await asyncio.gather(*(probe(h, ips, p) for (h, p), ips in endpoints.items()))
    return alive


def flag_emoji(country_code):
    if not country_code or len(country_code) != 2:
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in country_code.upper())


def lookup_countries(ips):
    """Batch GeoIP lookup via ip-api.com (free, no key). Best effort."""
    result = {}
    unique = sorted(set(ips))
    for i in range(0, len(unique), 100):
        chunk = unique[i:i + 100]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode",
                data=json.dumps(chunk).encode(),
                headers={"Content-Type": "application/json",
                         "User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=20) as resp:
                for row in json.loads(resp.read()):
                    if row.get("countryCode"):
                        result[row["query"]] = row["countryCode"]
        except Exception as exc:  # GeoIP is cosmetic; never fail the build
            print(f"geoip batch failed: {exc}", file=sys.stderr)
            break
        if i + 100 < len(unique):
            time.sleep(4.5)  # stay under the free batch rate limit
    return result


def security_rank(cfg):
    return {"reality": 0, "tls": 1}.get(cfg.params.get("security", "").lower(), 2)


def apply_variant_cap(configs, cap=VARIANT_CAP):
    groups = collections.defaultdict(list)
    for cfg in configs:
        groups[cfg.variant_key].append(cfg)
    kept = []
    for group in groups.values():
        if len(group) <= cap:
            kept.extend(group)
            continue
        group.sort(key=security_rank)
        chosen, seen_shapes = [], set()
        for cfg in group:  # first pass: diverse transport/security/SNI
            shape = (cfg.params.get("type", ""), cfg.params.get("security", ""),
                     cfg.params.get("sni", ""))
            if shape not in seen_shapes:
                seen_shapes.add(shape)
                chosen.append(cfg)
            if len(chosen) == cap:
                break
        if len(chosen) < cap:
            for cfg in group:
                if cfg not in chosen:
                    chosen.append(cfg)
                if len(chosen) == cap:
                    break
        kept.extend(chosen)
    return kept


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="sources.json")
    ap.add_argument("--filters", default="filters.json")
    ap.add_argument("--output", default="sub.txt")
    ap.add_argument("--stats", default="stats.json")
    ap.add_argument("--skip-dns", action="store_true")
    ap.add_argument("--skip-ping", action="store_true")
    ap.add_argument("--skip-geoip", action="store_true")
    args = ap.parse_args()

    with open(args.sources, encoding="utf-8") as fh:
        sources = json.load(fh)
    F = load_filters(args.filters)
    FLT = F["filters"]

    stats = {"generated_at": datetime.datetime.now(datetime.timezone.utc)
             .isoformat(timespec="seconds"), "sources": {}}
    configs = []
    for src in sources:
        if not src["enabled"]:
            continue
        kept = 0
        for url in src["urls"]:
            try:
                lines = extract_lines(fetch(url))
            except Exception as exc:
                print(f"fetch failed {url}: {exc}", file=sys.stderr)
                continue
            for line in lines:
                scheme = line.split("://", 1)[0].lower() if "://" in line else ""
                if scheme == "":
                    continue
                if scheme in ("http", "https"):
                    if FLT["drop_http_https"]:
                        continue
                    scheme = "http"  # kept only if explicitly allowed below
                if not F["protocols"].get(scheme, False):
                    continue
                try:
                    cfg = Config(line, src["name"])
                except Exception:
                    continue
                if is_valid(cfg, F):
                    configs.append(cfg)
                    kept += 1
        stats["sources"][src["name"]] = kept
        print(f"{src['name']}: {kept}")
    stats["after_validity"] = len(configs)

    # Exact dedupe within and across sources, ignoring remarks.
    if FLT["dedupe"]:
        seen, unique = set(), []
        for cfg in configs:
            if cfg.identity not in seen:
                seen.add(cfg.identity)
                unique.append(cfg)
        configs = unique
    stats["after_dedupe"] = len(configs)

    # DNS / private-IP filter.
    if FLT["dns_check"] and not args.skip_dns:
        resolved = resolve_hosts({c.host for c in configs},
                                 drop_private=FLT["drop_private_ip"])
        configs = [c for c in configs if resolved.get(c.host)]
        for cfg in configs:
            cfg.ips = resolved[cfg.host]
        stats["after_dns"] = len(configs)

    # TCP ping, once per unique endpoint. UDP protocols are exempt.
    ping = FLT["tcp_ping"]
    if ping["enabled"] and not args.skip_ping:
        exempt = UDP_SCHEMES if ping["exempt_udp_protocols"] else set()
        endpoints = {}
        for cfg in configs:
            if cfg.scheme not in exempt:
                endpoints.setdefault(cfg.endpoint, cfg.ips)
        alive = asyncio.run(tcp_ping(
            endpoints, timeout=float(ping["timeout_seconds"]),
            concurrency=int(ping["concurrency"])))
        configs = [c for c in configs
                   if c.scheme in exempt or c.endpoint in alive]
        stats["after_tcp_ping"] = len(configs)

    if FLT["variant_cap"]["enabled"]:
        configs = apply_variant_cap(
            configs, cap=int(FLT["variant_cap"]["max_per_server"]))
    stats["after_variant_cap"] = len(configs)

    # Country flags: prefer a flag already in the remark, else GeoIP.
    naming = FLT["naming"]
    if naming["enabled"] and naming["geoip_lookup"] and not args.skip_geoip:
        need = [c.ips[0] for c in configs if c.ips and not FLAG_RE.search(c.remark)]
        countries = lookup_countries(need)
        for cfg in configs:
            if cfg.ips:
                cfg.country = countries.get(cfg.ips[0])

    lines = []
    for i, cfg in enumerate(configs, 1):
        match = FLAG_RE.search(cfg.remark)
        if match:
            flag = match.group(0)
            cc = "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in flag)
        else:
            cc = cfg.country or "??"
            flag = flag_emoji(cfg.country)
        if naming["enabled"]:
            prefix = f"{flag} " if naming["emoji_flag"] else ""
            name = f"{prefix}{cc} | {cfg.scheme.upper()} | {cfg.source} | {i}"
            lines.append(cfg.identity + "#" + urllib.parse.quote(name))
        else:
            lines.append(cfg.raw)

    stats["final"] = len(lines)
    stats["protocols"] = dict(collections.Counter(c.scheme for c in configs))
    min_final = int(F["min_final_configs"])
    if len(lines) < min_final and not (args.skip_ping or args.skip_dns):
        print(f"final count {len(lines)} below {min_final}; not publishing",
              file=sys.stderr)
        return 1
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(args.stats, "w", encoding="utf-8") as fh:
        json.dump(stats, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"final: {len(lines)} configs -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
