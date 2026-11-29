"""Fake internet for the sandbox.

Runs in its own container on an internal Docker network (no route to the real internet). Every DNS name resolves
to this container; HTTP/HTTPS requests are answered with harmless fake responses and logged (method, host, path,
headers, body). HTTPS uses a throw-away CA created for this one run, which only the sandboxed game trusts.
Nothing is ever forwarded anywhere. The only file ever served is an empty marker jar for *.jar downloads, so the
sandbox can tell whether a mod runs code it downloads.

Log: one JSON object per line in $SB_LOG (default /log/sinkhole.jsonl).
"""
from __future__ import annotations

import asyncio
import base64
import datetime
import ipaddress
import json
import os
import re
import ssl
import struct
import sys
import tempfile
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

MY_IP = os.environ.get("SB_IP", "127.0.0.1")
LOG_PATH = os.environ.get("SB_LOG", "/log/sinkhole.jsonl")
CA_DIR = os.environ.get("SB_CA", "/ca")
DNS_PORT = int(os.environ.get("SB_DNS_PORT", "53"))
HTTP_PORTS = [int(p) for p in os.environ.get("SB_HTTP_PORTS", "80,8080,8000,3000,5000").split(",") if p]
HTTPS_PORTS = [int(p) for p in os.environ.get("SB_HTTPS_PORTS", "443,8443,2053,2083,2087,2096").split(",") if p]
TCP_PORTS = [int(p) for p in os.environ.get("SB_TCP_PORTS", "21,25,465,587,1337,4444,5555,6667,7777,9001,9999").split(",") if p]
MAX_BODY = 2 * 1024 * 1024
MAX_LOG_BYTES = 50 * 1024 * 1024
FAKE_IP = "203.0.113.7"  # TEST-NET-3, never routable

_log_file = None
_log_bytes = 0


def log(entry: dict) -> None:
    global _log_bytes
    entry["t"] = round(time.time(), 3)
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    if _log_bytes + len(line) > MAX_LOG_BYTES:
        return
    _log_bytes += len(line)
    _log_file.write(line)
    _log_file.flush()


# ------------------------------------------------------------------------------------------------- DNS

def parse_dns_query(data: bytes) -> tuple[int, str, int, int] | None:
    if len(data) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", data[:6])
    if qd < 1:
        return None
    pos, labels = 12, []
    while pos < len(data):
        n = data[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0:
            return None
        labels.append(data[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    if pos + 4 > len(data):
        return None
    qtype, _ = struct.unpack(">HH", data[pos:pos + 4])
    return qid, ".".join(labels).lower(), qtype, pos + 4


def dns_answer(data: bytes) -> bytes | None:
    q = parse_dns_query(data)
    if q is None:
        return None
    qid, name, qtype, qend = q
    log({"type": "dns", "name": name, "qtype": {1: "A", 28: "AAAA", 16: "TXT", 15: "MX", 5: "CNAME"}.get(qtype, qtype)})
    question = data[12:qend]
    answers = b""
    if qtype in (1, 255):  # A / ANY -> us
        answers = struct.pack(">HHHIH", 0xC00C, 1, 1, 30, 4) + ipaddress.IPv4Address(MY_IP).packed
    header = struct.pack(">HHHHHH", qid, 0x8180, 1, 1 if answers else 0, 0, 0)
    return header + question + answers


class DnsUdp(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        ans = dns_answer(data)
        if ans:
            self.transport.sendto(ans, addr)


async def dns_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        n = struct.unpack(">H", await reader.readexactly(2))[0]
        ans = dns_answer(await reader.readexactly(n))
        if ans:
            writer.write(struct.pack(">H", len(ans)) + ans)
            await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


# ----------------------------------------------------------------------------------------------- TLS

class CertFactory:
    def __init__(self, ca_dir: str):
        with open(os.path.join(ca_dir, "ca.pem"), "rb") as f:
            self.ca_cert = x509.load_pem_x509_certificate(f.read())
        with open(os.path.join(ca_dir, "ca.key"), "rb") as f:
            self.ca_key = serialization.load_pem_private_key(f.read(), password=None)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.key_pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption())
        self.cache: dict[str, ssl.SSLContext] = {}
        self.tmp = tempfile.mkdtemp(prefix="sb-certs-")

    def context(self, host: str) -> ssl.SSLContext:
        host = (host or MY_IP).lower()[:200]
        if host in self.cache:
            return self.cache[host]
        now = datetime.datetime.now(datetime.timezone.utc)
        try:
            san = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))])
        except ValueError:
            san = x509.SubjectAlternativeName([x509.DNSName(host)])
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                .issuer_name(self.ca_cert.subject).public_key(self.key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(san, critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(self.ca_key, hashes.SHA256()))
        name = re.sub(r"[^a-z0-9.-]", "_", host)
        cert_path = os.path.join(self.tmp, name + ".pem")
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM) + self.key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path)
        ctx.set_alpn_protocols(["http/1.1"])
        self.cache[host] = ctx
        return ctx

    def server_context(self) -> ssl.SSLContext:
        base = self.context(MY_IP)

        def sni(sslobj, server_name, _ctx):
            sslobj.context = self.context(server_name or MY_IP)
            sslobj._antirat_sni = server_name or ""  # remembered for the log
        base.sni_callback = sni
        return base


# ---------------------------------------------------------------------------------------------- HTTP

TAGS = [
    (r"(^|\.)discord(app)?\.com$", r"/api/(v\d+/)?webhooks/", "webhook"),
    (r"(^|\.)discord(app)?\.com$", r"", "discord"),
    (r"(^|\.)api\.telegram\.org$", r"", "telegram"),
    (r"(^|\.)(pastebin\.com|hastebin\.com|paste\.ee|pastes\.dev|rentry\.co|ghostbin\.\w+|dpaste\.\w+)$", r"", "paste"),
    (r"(^|\.)(transfer\.sh|gofile\.io|file\.io|catbox\.moe|anonfiles\.\w+|filebin\.net|0x0\.st|bashupload\.com|"
     r"uguu\.se|pixeldrain\.com|temp\.sh)$", r"", "upload"),
    (r"(^|\.)(api\.ipify\.org|ipify\.org|ip-api\.com|ipinfo\.io|icanhazip\.com|checkip\.amazonaws\.com|ifconfig\.me|"
     r"myexternalip\.com|ipapi\.co|api\.myip\.com|wtfismyip\.com)$", r"", "ip-lookup"),
    (r"(^|\.)(ngrok\.io|ngrok-free\.app|trycloudflare\.com|serveo\.net|localhost\.run|loca\.lt)$", r"", "tunnel"),
    (r"(^|\.)(raw\.githubusercontent\.com|gist\.githubusercontent\.com|github\.com|gitlab\.com|bitbucket\.org)$", r"",
     "code-host"),
    (r"(^|\.)(minecraftservices\.com|mojang\.com|minecraft\.net|xboxlive\.com|live\.com|microsoft\.com|"
     r"microsoftonline\.com|realms\.minecraft\.net)$", r"", "mojang"),
]
DOWNLOAD = re.compile(r"\.(jar|exe|dll|scr|bat|cmd|ps1|vbs|js|jse|msi|zip|rar|7z|py|sh|bin|so|dylib)(\?|$)", re.I)


def tag_for(host: str, path: str) -> str:
    for host_rx, path_rx, tag in TAGS:
        if re.search(host_rx, host or "", re.I) and re.search(path_rx, path or "", re.I):
            return tag
    return ""


def marker_class() -> bytes:
    """Class file of de.antirat.sbmarker.Stage2: an empty class with an empty main(). It does nothing at all;
    the observer only watches for its name. If it shows up in the game, the mod ran code it downloaded."""
    def utf8(s: str) -> bytes:
        b = s.encode()
        return b"\x01" + struct.pack(">H", len(b)) + b
    cp = [utf8("de/antirat/sbmarker/Stage2"), b"\x07" + struct.pack(">H", 1), utf8("java/lang/Object"),
          b"\x07" + struct.pack(">H", 3), utf8("<init>"), utf8("()V"), b"\x0c" + struct.pack(">HH", 5, 6),
          b"\x0a" + struct.pack(">HH", 4, 7), utf8("Code"), utf8("main"), utf8("([Ljava/lang/String;)V")]
    init_code = bytes([0x2a, 0xb7, 0x00, 0x08, 0xb1])
    main_code = bytes([0xb1])

    def method(access: int, name: int, desc: int, stack: int, code: bytes) -> bytes:
        attr = struct.pack(">HHI", stack, 1, len(code)) + code + struct.pack(">HH", 0, 0)
        return struct.pack(">HHHH", access, name, desc, 1) + struct.pack(">HI", 9, len(attr)) + attr
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, len(cp) + 1) + b"".join(cp)
            + struct.pack(">HHHHH", 0x0021, 2, 4, 0, 0) + struct.pack(">H", 2)
            + method(0x0001, 5, 6, 1, init_code) + method(0x0009, 10, 11, 0, main_code) + struct.pack(">H", 0))


def marker_jar() -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: de.antirat.sbmarker.Stage2\n\n")
        z.writestr("de/antirat/sbmarker/Stage2.class", marker_class())
    return buf.getvalue()


MARKER_JAR = marker_jar()
JAR_PATH = re.compile(r"\.jar(\?|#|$)", re.I)


FAKE_USER = {"id": "1093847562018374650", "username": "player_sandbox", "global_name": "Player", "discriminator": "0",
             "avatar": None, "email": "player.sandbox@gmail.com", "verified": True, "phone": None, "mfa_enabled": False,
             "premium_type": 0, "flags": 0, "locale": "de", "bio": ""}


def api_response(host: str, path: str) -> tuple[int, str, bytes] | None:
    """Believable answers for the APIs stealers use to check what they stole (all data is invented)."""
    p = (path or "").split("?")[0].rstrip("/")
    if re.search(r"(^|\.)discord(app)?\.com$", host) and "/api/" in p:
        if p.endswith("/users/@me"):
            return 200, "application/json", json.dumps(FAKE_USER).encode()
        if re.search(r"/users/@me/(billing/payment-sources|billing/subscriptions|relationships|guilds|channels|"
                     r"entitlements/gifts|outbound-promotions/codes|connections)$", p):
            return 200, "application/json", b"[]"
        if p.endswith("/users/@me/settings"):
            return 200, "application/json", b'{"locale":"de","theme":"dark"}'
        return 200, "application/json", b"{}"
    if host.endswith("roblox.com"):
        if "authenticated" in p:
            return 200, "application/json", b'{"id":4829173650,"name":"PlayerSandbox","displayName":"Player"}'
        if "currency" in p:
            return 200, "application/json", b'{"robux":0}'
        return 200, "application/json", b'{"data":[]}'
    if host.endswith("steampowered.com") or host.endswith("steamcommunity.com"):
        return 200, "application/json", b'{"response":{"players":[{"steamid":"76561199000000001","personaname":"Player"}]}}'
    return None


def fake_response(method: str, host: str, path: str, tag: str) -> tuple[int, str, bytes]:
    api = None if tag == "webhook" else api_response(host, path)
    if api:
        return api
    if method == "GET" and JAR_PATH.search(path or ""):
        return 200, "application/java-archive", MARKER_JAR  # harmless marker: shows whether downloaded code runs
    if method == "GET" and DOWNLOAD.search(path or ""):
        return 404, "text/plain", b"not found"
    if tag == "webhook":
        if "wait=true" in (path or ""):
            return 200, "application/json", json.dumps({"id": "1", "channel_id": "1", "content": ""}).encode()
        return 204, "text/plain", b""
    if tag == "telegram":
        return 200, "application/json", b'{"ok":true,"result":{"message_id":1,"date":0}}'
    if tag == "ip-lookup":
        if "ip-api.com" in host or "ipapi.co" in host or "ipinfo.io" in host:
            return 200, "application/json", json.dumps({"status": "success", "query": FAKE_IP, "ip": FAKE_IP,
                                                        "country": "Germany", "countryCode": "DE", "city": "Berlin",
                                                        "isp": "Example ISP"}).encode()
        if "json" in (path or ""):
            return 200, "application/json", json.dumps({"ip": FAKE_IP}).encode()
        return 200, "text/plain", FAKE_IP.encode()
    if tag == "mojang":
        if host.startswith("discovery") and "minecraftservices.com" in host:
            # authlib's own "offline" answer (DiscoveryResponse.offline()): the game behaves as if Mojang's services
            # were down, exactly like without internet. An empty {} would crash the game (discovery == null).
            empty = {"endpoints": {}}
            return 200, "application/json", json.dumps({
                "environment": "offline", "product": "minecraft",
                "discovery": {"product": "offline", "authentication": empty, "session": empty, "player": empty,
                              "profiles": empty, "telemetry": empty}}).encode()
        if "/minecraft/profile" in (path or ""):
            return 200, "application/json", json.dumps({"id": uuid.uuid4().hex, "name": "SandboxPlayer",
                                                        "skins": [], "capes": []}).encode()
        if "/session/minecraft/join" in (path or ""):
            return 204, "text/plain", b""
        return 200, "application/json", b"{}"
    return 200, "application/json", b'{"ok":true}'


async def read_http(reader: asyncio.StreamReader) -> tuple[str, str, str, dict, bytes] | None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
    except Exception:
        return None
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 3:
        return None
    method, target, version = parts[0], parts[1], parts[2]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    body = b""
    try:
        if headers.get("transfer-encoding", "").lower() == "chunked":
            while len(body) < MAX_BODY:
                size = int((await asyncio.wait_for(reader.readline(), 15)).split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    await reader.readline()
                    break
                body += await asyncio.wait_for(reader.readexactly(size), 15)
                await reader.readline()
        elif headers.get("content-length", "").isdigit():
            n = min(int(headers["content-length"]), MAX_BODY)
            body = await asyncio.wait_for(reader.readexactly(n), 30)
    except Exception:
        pass
    return method, target, version, headers, body


def make_http_handler(scheme: str, port: int):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        sslobj = writer.get_extra_info("ssl_object")
        sni = getattr(sslobj, "_antirat_sni", "") if sslobj else ""
        try:
            for _ in range(20):  # keep-alive
                req = await read_http(reader)
                if req is None:
                    break
                method, target, _version, headers, body = req
                host = (headers.get("host") or sni or MY_IP).split(":")[0].lower()
                path = target
                if target.startswith("http://") or target.startswith("https://"):
                    m = re.match(r"https?://([^/]+)(/.*)?", target)
                    if m:
                        host, path = m.group(1).split(":")[0].lower(), m.group(2) or "/"
                tag = tag_for(host, path)
                interesting = {k: v for k, v in headers.items() if k in (
                    "user-agent", "content-type", "authorization", "cookie", "x-api-key", "x-auth-token",
                    "x-minecraft-token", "x-token")}
                log({"type": "http", "scheme": scheme, "port": port, "method": method, "host": host, "path": path[:2000],
                     "sni": sni, "headers": interesting, "bodyLen": len(body),
                     "body": base64.b64encode(body).decode() if body else "", "tag": tag,
                     "peer": peer[0] if peer else ""})
                status, ctype, payload = fake_response(method, host, path, tag)
                reason = {200: "OK", 204: "No Content", 404: "Not Found"}.get(status, "OK")
                writer.write((f"HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(payload)}\r\n"
                              f"Connection: keep-alive\r\nServer: nginx\r\n\r\n").encode() + payload)
                await writer.drain()
                if headers.get("connection", "").lower() == "close":
                    break
        except Exception as ex:
            log({"type": "error", "where": f"{scheme}:{port}", "what": str(ex)[:300]})
        finally:
            writer.close()
    return handle


def make_tcp_handler(port: int):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        data = b""
        try:
            while len(data) < 65536:
                chunk = await asyncio.wait_for(reader.read(4096), 5)
                if not chunk:
                    break
                data += chunk
        except Exception:
            pass
        log({"type": "tcp", "port": port, "peer": peer[0] if peer else "", "bodyLen": len(data),
             "body": base64.b64encode(data).decode()})
        writer.close()
    return handle


class TlsErrorLogger:
    """asyncio reports failed handshakes (client did not trust our CA = certificate pinning) as exceptions."""

    def __call__(self, loop, context):
        msg = str(context.get("exception") or context.get("message"))
        if "SSL" in msg or "TLS" in msg or "certificate" in msg:
            log({"type": "tls_error", "what": msg[:300]})


async def main() -> None:
    global _log_file
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    _log_file = open(LOG_PATH, "a", encoding="utf-8")
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(TlsErrorLogger())
    certs = CertFactory(CA_DIR)
    servers = []
    await loop.create_datagram_endpoint(DnsUdp, local_addr=("0.0.0.0", DNS_PORT))
    servers.append(await asyncio.start_server(dns_tcp, "0.0.0.0", DNS_PORT))
    for p in HTTP_PORTS:
        servers.append(await asyncio.start_server(make_http_handler("http", p), "0.0.0.0", p))
    for p in HTTPS_PORTS:
        servers.append(await asyncio.start_server(make_http_handler("https", p), "0.0.0.0", p,
                                                  ssl=certs.server_context(), ssl_handshake_timeout=10))
    for p in TCP_PORTS:
        servers.append(await asyncio.start_server(make_tcp_handler(p), "0.0.0.0", p))
    log({"type": "ready", "ip": MY_IP})
    print(f"sinkhole ready on {MY_IP}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
