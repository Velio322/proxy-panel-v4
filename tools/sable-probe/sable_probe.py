#!/usr/bin/env python3
"""
sable-probe: Zero-dependency network path & allowlist diagnostic CLI.

Measures IPv4/IPv6 TCP reachability, TLS SNI handshake behavior, CDN/Object-Storage
chunk transfer stability (detecting mid-stream stalls), DNS resolver recursion,
and UDP:443 connectivity using only the Python 3 standard library.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import random
import socket
import ssl
import struct
import sys
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_TIMEOUT = 3.5
READ_TARGET_BYTES = 65536
CHUNK_SIZE = 4096

RU_BASELINES = [
    ("ya.ru", 443),
    ("vk.com", 443),
    ("gosuslugi.ru", 443),
]

GLOBAL_BASELINES = [
    ("cloudflare.com", 443),
    ("google.com", 443),
]

CDN_S3_TARGETS = [
    ("Yandex Object Storage", "https://storage.yandexcloud.net/"),
    ("Yandex Cloud Functions", "https://functions.yandexcloud.net/"),
    ("Yandex Static CDN", "https://yastatic.net/"),
    ("VK Cloud S3", "https://hb.vkcs.cloud/"),
    ("Timeweb S3", "https://s3.twcstorage.ru/"),
    ("Selectel S3", "https://s3.storage.selcloud.ru/"),
    ("VK Web", "https://vk.com/"),
]

DECOY_SNIS = [
    None,
    "ya.ru",
    "vk.com",
    "gosuslugi.ru",
    "ozon.ru",
    "sberbank.ru",
    "storage.yandexcloud.net",
]

QUIC_TARGETS = [
    ("ya.ru", 443),
    ("vk.com", 443),
    ("cloudflare.com", 443),
]


@dataclass
class ProbeResult:
    group: str
    target: str
    status: str
    rtt_ms: Optional[float] = None
    bytes_read: int = 0
    detail: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


class Ansi:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def dim(self, text: str) -> str:
        return self._wrap("90", text)

    def bold(self, text: str) -> str:
        return self._wrap("1", text)


def parse_host_port(raw: str, default_port: int = 443) -> Tuple[str, int]:
    s = raw.strip()
    if s.startswith("[") and "]" in s:
        end = s.index("]")
        host = s[1:end]
        rest = s[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, default_port
    if s.count(":") == 1:
        host, port_s = s.split(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return s, default_port


def make_permissive_tls_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def resolve_family(host: str, port: int, family: int) -> Optional[Tuple[str, int]]:
    try:
        infos = socket.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
        if not infos:
            return None
        sa = infos[0][4]
        return sa[0], sa[1]
    except OSError:
        return None


def probe_tcp_tls_endpoint(
    host: str,
    port: int,
    family: int,
    timeout: float,
    sni: Optional[str] = None,
) -> Tuple[str, Optional[float], str]:
    fam_name = "IPv6" if family == socket.AF_INET6 else "IPv4"
    addr = resolve_family(host, port, family)
    if not addr:
        return "NO_DNS", None, f"{fam_name} address unavailable"

    ip, dst_port = addr
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.connect((ip, dst_port))
        tcp_ms = (time.perf_counter() - t0) * 1000.0
    except socket.timeout:
        sock.close()
        return "L3_DROP", None, f"{fam_name} {ip}:{dst_port} connect timeout"
    except ConnectionRefusedError:
        sock.close()
        return "TCP_REFUSED", None, f"{fam_name} {ip}:{dst_port} connection refused"
    except OSError as exc:
        sock.close()
        return "NET_ERR", None, f"{fam_name} {ip}: {exc}"

    try:
        ctx = make_permissive_tls_ctx()
        tls_sock = ctx.wrap_socket(sock, server_hostname=sni)
        tls_ms = (time.perf_counter() - t0) * 1000.0
        cipher = tls_sock.cipher()
        proto = tls_sock.version() or "TLS"
        tls_sock.close()
        cipher_name = cipher[0] if cipher else ""
        return "PASS", round(tls_ms, 1), f"{ip} · {proto} {cipher_name} (TCP {tcp_ms:.0f}ms)"
    except socket.timeout:
        return "L7_FREEZE", round(tcp_ms, 1), f"{ip} TLS ServerHello timeout"
    except ConnectionResetError:
        return "L7_RST", round(tcp_ms, 1), f"{ip} TCP RST during TLS handshake"
    except ssl.SSLError as exc:
        return "TLS_ERR", round(tcp_ms, 1), f"{ip} SSL error: {exc.reason or exc}"
    except OSError as exc:
        return "TLS_ERR", round(tcp_ms, 1), f"{ip} TLS OS error: {exc}"


def probe_http_stream(label: str, url: str, timeout: float) -> ProbeResult:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    addr = resolve_family(host, port, socket.AF_INET) or resolve_family(host, port, socket.AF_INET6)
    if not addr:
        return ProbeResult(group="cdn_s3", target=f"{label} ({host})", status="NO_DNS", detail="DNS resolution failed")

    ip, dst_port = addr
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(fam, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.connect((ip, dst_port))
    except socket.timeout:
        sock.close()
        return ProbeResult(group="cdn_s3", target=f"{label} ({host})", status="L3_DROP", detail=f"{ip}:{dst_port} timeout")
    except OSError as exc:
        sock.close()
        return ProbeResult(group="cdn_s3", target=f"{label} ({host})", status="NET_ERR", detail=f"{ip}: {exc}")

    try:
        if parsed.scheme == "https":
            ctx = make_permissive_tls_ctx()
            conn: socket.socket = ctx.wrap_socket(sock, server_hostname=host)
        else:
            conn = sock
    except socket.timeout:
        return ProbeResult(group="cdn_s3", target=f"{label} ({host})", status="L7_FREEZE", detail=f"{ip} TLS handshake timeout")
    except ConnectionResetError:
        return ProbeResult(group="cdn_s3", target=f"{label} ({host})", status="L7_RST", detail=f"{ip} TLS RST")
    except OSError as exc:
        return ProbeResult(group="cdn_s3", target=f"{label} ({host})", status="TLS_ERR", detail=f"{ip}: {exc}")

    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="replace")

    total = 0
    chunks: List[bytes] = []
    try:
        conn.settimeout(timeout)
        conn.sendall(req)
        while total < READ_TARGET_BYTES:
            chunk = conn.recv(CHUNK_SIZE)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except socket.timeout:
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        kb = total / 1024.0
        conn.close()
        return ProbeResult(
            group="cdn_s3",
            target=f"{label} ({host})",
            status=f"L7_FREEZE@{kb:.1f}KB",
            rtt_ms=rtt_ms,
            bytes_read=total,
            detail=f"{ip} stalled after {total} bytes",
        )
    except ConnectionResetError:
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        conn.close()
        return ProbeResult(
            group="cdn_s3",
            target=f"{label} ({host})",
            status="L7_RST",
            rtt_ms=rtt_ms,
            bytes_read=total,
            detail=f"{ip} reset after {total} bytes",
        )
    except OSError as exc:
        conn.close()
        return ProbeResult(group="cdn_s3", target=f"{label} ({host})", status="NET_ERR", bytes_read=total, detail=str(exc))

    rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    conn.close()
    raw = b"".join(chunks)
    status_line = raw.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    http_code = status_line.split(" ")[1] if len(status_line.split(" ")) >= 2 else "?"
    return ProbeResult(
        group="cdn_s3",
        target=f"{label} ({host})",
        status="PASS",
        rtt_ms=rtt_ms,
        bytes_read=total,
        detail=f"{ip} · HTTP {http_code} · {total} B",
        extra={"http_status": http_code, "ip": ip},
    )


def encode_dns_query(qname: str, qtype: int) -> Tuple[int, bytes]:
    txid = random.randint(1000, 65000)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 1)  # RD=1, EDNS0 OPT=1
    labels = b"".join(
        bytes([len(p)]) + p.encode("ascii") for p in qname.strip(".").split(".") if p
    ) + b"\x00"
    question = labels + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return txid, header + question + opt


def decode_dns_rcode(resp: bytes, expected_txid: int) -> Tuple[bool, str]:
    if len(resp) < 12:
        return False, "truncated DNS header"
    txid, flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", resp[:12])
    if txid != expected_txid:
        return False, "txid mismatch"
    rcode = flags & 0x0F
    rcode_names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
    return rcode in (0, 3), f"{rcode_names.get(rcode, f'RCODE={rcode}')}, answers={ancount}"


def get_system_resolvers() -> List[str]:
    resolvers: List[str] = []
    if os.path.exists("/etc/resolv.conf"):
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.strip().split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        ip = parts[1].split("%")[0]
                        if ip not in resolvers:
                            resolvers.append(ip)
        except OSError:
            pass
    return resolvers


def probe_dns_udp(resolver_ip: str, qname: str, qtype: int, timeout: float) -> ProbeResult:
    qtype_name = "TXT" if qtype == 16 else "A"
    label = f"{resolver_ip} -> {qname} ({qtype_name})"
    fam = socket.AF_INET6 if ":" in resolver_ip else socket.AF_INET
    txid, packet = encode_dns_query(qname, qtype)
    sock = socket.socket(fam, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(packet, (resolver_ip, 53))
        data, _ = sock.recvfrom(4096)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        ok, info = decode_dns_rcode(data, txid)
        return ProbeResult(
            group="dns",
            target=label,
            status="PASS" if ok else "DNS_ERR",
            rtt_ms=rtt_ms,
            bytes_read=len(data),
            detail=info,
        )
    except socket.timeout:
        return ProbeResult(group="dns", target=label, status="L3_DROP", detail="UDP:53 timeout")
    except OSError as exc:
        return ProbeResult(group="dns", target=label, status="NET_ERR", detail=str(exc))
    finally:
        sock.close()


def probe_quic_udp(host: str, port: int, timeout: float) -> ProbeResult:
    addr = resolve_family(host, port, socket.AF_INET)
    if not addr:
        return ProbeResult(group="udp_intra", target=f"QUIC {host}:{port}", status="NO_DNS", detail="No IPv4 address")
    ip, dst_port = addr

    # RFC 9000 Version Negotiation trigger packet (unsupported version 0x0a0a0a0a, 1200B padded)
    dcid = os.urandom(8)
    scid = os.urandom(8)
    pkt = bytearray()
    pkt.append(0xC0)
    pkt.extend(b"\x0a\x0a\x0a\x0a")
    pkt.append(len(dcid))
    pkt.extend(dcid)
    pkt.append(len(scid))
    pkt.extend(scid)
    pkt.extend(b"\x00" * (1200 - len(pkt)))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(bytes(pkt), (ip, dst_port))
        data, _ = sock.recvfrom(2048)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return ProbeResult(
            group="udp_intra",
            target=f"QUIC {host}:{dst_port}",
            status="PASS",
            rtt_ms=rtt_ms,
            bytes_read=len(data),
            detail=f"{ip} replied ({len(data)} B UDP)",
        )
    except socket.timeout:
        return ProbeResult(
            group="udp_intra",
            target=f"QUIC {host}:{dst_port}",
            status="UDP_DROP",
            detail=f"{ip} no UDP:443 response",
        )
    except OSError as exc:
        return ProbeResult(group="udp_intra", target=f"QUIC {host}:{dst_port}", status="NET_ERR", detail=str(exc))
    finally:
        sock.close()


def probe_intra_asn(target: str, timeout: float) -> List[ProbeResult]:
    host, port = parse_host_port(target, 443)
    results: List[ProbeResult] = []
    status, rtt, detail = probe_tcp_tls_endpoint(host, port, socket.AF_INET, timeout, sni=host)
    if status == "TLS_ERR":
        # Non-TLS custom port where TCP connect succeeded counts as TCP PASS
        status = "TCP_OPEN"
    results.append(ProbeResult(group="udp_intra", target=f"Intra-ASN TCP {host}:{port}", status=status, rtt_ms=rtt, detail=detail))

    addr = resolve_family(host, port, socket.AF_INET)
    if addr:
        ip, dst_port = addr
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            sock.sendto(b"sable-probe-udp", (ip, dst_port))
            data, _ = sock.recvfrom(512)
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            results.append(ProbeResult(group="udp_intra", target=f"Intra-ASN UDP {host}:{port}", status="PASS", rtt_ms=rtt_ms, bytes_read=len(data), detail=f"{ip} replied"))
        except socket.timeout:
            results.append(ProbeResult(group="udp_intra", target=f"Intra-ASN UDP {host}:{port}", status="UDP_NO_REPLY", detail="No echo (normal unless echo server runs)"))
        except ConnectionRefusedError:
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            results.append(ProbeResult(group="udp_intra", target=f"Intra-ASN UDP {host}:{port}", status="UDP_REACHABLE", rtt_ms=rtt_ms, detail=f"{ip} reached (ICMP Port Unreachable received)"))
        except OSError as exc:
            results.append(ProbeResult(group="udp_intra", target=f"Intra-ASN UDP {host}:{port}", status="NET_ERR", detail=str(exc)))
        finally:
            sock.close()
    return results


def color_status(ansi: Ansi, status: str) -> str:
    if status in ("PASS", "TCP_OPEN", "UDP_REACHABLE"):
        return ansi.green(status)
    if status.startswith("L7_FREEZE") or status in ("TLS_ERR", "DNS_ERR", "UDP_NO_REPLY", "NO_DNS"):
        return ansi.yellow(status)
    return ansi.red(status)


def print_section(ansi: Ansi, title: str, items: List[ProbeResult]) -> None:
    if not items:
        return
    print(f"\n{ansi.bold(ansi.cyan(f'=== {title} ==='))}")
    for r in items:
        rtt_s = f"{r.rtt_ms:>6.1f} ms" if r.rtt_ms is not None else "       -"
        st_colored = color_status(ansi, r.status)
        pad = max(1, 20 - len(r.status))
        print(f"  {r.target:<42} {st_colored}{' ' * pad} {rtt_s}  {ansi.dim(r.detail)}")


def build_verdict(results: List[ProbeResult]) -> Dict[str, Any]:
    by_group: Dict[str, List[ProbeResult]] = {}
    for r in results:
        by_group.setdefault(r.group, []).append(r)

    baseline = by_group.get("baseline", [])
    ru_ok = any(r.status == "PASS" and any(b[0] in r.target for b in RU_BASELINES) for r in baseline)
    glob_ok = any(r.status == "PASS" and any(g[0] in r.target for g in GLOBAL_BASELINES) for r in baseline)
    v6_ok = any("IPv6" in r.target and r.status == "PASS" for r in baseline)

    if glob_ok and ru_ok:
        regime = "OPEN_OR_BLACKLIST"
    elif ru_ok and not glob_ok:
        regime = "STRICT_WHITELIST_ACTIVE"
    elif not ru_ok and not glob_ok:
        regime = "OFFLINE_OR_TOTAL_BLOCK"
    else:
        regime = "PARTIAL_FILTERING"

    carriers: List[str] = []
    if any(r.status == "PASS" and ("S3" in r.target or "Storage" in r.target or "CDN" in r.target or "Custom" in r.target) for r in by_group.get("cdn_s3", [])):
        carriers.append("CDN / Object Storage Dead-Drop")
    if any(r.status == "PASS" and "Functions" in r.target for r in by_group.get("cdn_s3", [])):
        carriers.append("Serverless Cloud Functions")
    if any(r.status == "PASS" for r in by_group.get("sni_matrix", [])):
        carriers.append("White-CIDR + Decoy SNI Relay")
    if any(r.group == "dns" and "TXT" in r.target and r.status == "PASS" for r in results):
        carriers.append("Recursive DNS Bootstrap / Tunnel")
    if v6_ok:
        carriers.append("IPv6 Transport")
    if any("QUIC" in r.target and r.status == "PASS" for r in by_group.get("udp_intra", [])):
        carriers.append("UDP / QUIC")
    if any("Intra-ASN" in r.target and r.status in ("PASS", "TCP_OPEN", "UDP_REACHABLE") for r in by_group.get("udp_intra", [])):
        carriers.append("Intra-ASN Fixed-Line Shunt")

    return {
        "regime": regime,
        "ru_baselines_ok": ru_ok,
        "global_baselines_ok": glob_ok,
        "ipv6_ok": v6_ok,
        "viable_carriers": carriers,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="sable-probe",
        description="Diagnostic matrix for network allowlists, SNI filtering, CDN freeze thresholds, DNS recursion, and UDP/QUIC.",
    )
    parser.add_argument("--exit-host", help="Foreign exit host[:port] to test direct reachability")
    parser.add_argument("--target-ip", help="RU cloud/relay IP[:port] to test CIDR x Decoy SNI matrix")
    parser.add_argument("--intra-asn", help="Same-ISP home/fixed IP[:port] for Intra-ASN reachability test")
    parser.add_argument("--dns-domain", help="Domain with authoritative NS to test uncached recursive TXT lookup")
    parser.add_argument("--custom-url", action="append", default=[], help="Custom HTTPS URL (e.g., S3 .webp or Cloud Function) to probe")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-step timeout in seconds (default {DEFAULT_TIMEOUT})")
    parser.add_argument("--json", metavar="PATH", help="Write full JSON report to file")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    args = parser.parse_args()

    ansi = Ansi(enabled=(not args.no_color and sys.stdout.isatty()))
    print(ansi.bold("sable-probe") + ansi.dim(f" · timeout={args.timeout}s · read_window={READ_TARGET_BYTES // 1024}KB"))

    all_results: List[ProbeResult] = []
    futures = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        # 1. Baseline IPv4 & IPv6
        for host, port in RU_BASELINES + GLOBAL_BASELINES:
            for fam, fam_tag in ((socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
                def _run_base(h: str = host, p: int = port, f: int = fam, ft: str = fam_tag) -> ProbeResult:
                    st, rtt, det = probe_tcp_tls_endpoint(h, p, f, args.timeout, sni=h)
                    return ProbeResult(group="baseline", target=f"{ft} {h}:{p}", status=st, rtt_ms=rtt, detail=det)
                futures.append(pool.submit(_run_base))

        if args.exit_host:
            eh, ep = parse_host_port(args.exit_host, 443)
            futures.append(pool.submit(
                lambda: ProbeResult("baseline", f"Exit {eh}:{ep}", *probe_tcp_tls_endpoint(eh, ep, socket.AF_INET, args.timeout, sni=eh))
            ))

        # 2. CDN / S3 / Serverless + Freeze Threshold
        for label, url in CDN_S3_TARGETS:
            futures.append(pool.submit(probe_http_stream, label, url, args.timeout))
        for idx, curl_url in enumerate(args.custom_url, 1):
            futures.append(pool.submit(probe_http_stream, f"Custom#{idx}", curl_url, args.timeout))

        # 3. Target IP x Decoy SNI matrix
        if args.target_ip:
            tip, tport = parse_host_port(args.target_ip, 443)
            for sni in DECOY_SNIS:
                sni_label = sni or "<no-sni>"
                def _run_sni(ip: str = tip, p: int = tport, s: Optional[str] = sni, lbl: str = sni_label) -> ProbeResult:
                    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                    st, rtt, det = probe_tcp_tls_endpoint(ip, p, fam, args.timeout, sni=s)
                    return ProbeResult(group="sni_matrix", target=f"{ip}:{p} [SNI={lbl}]", status=st, rtt_ms=rtt, detail=det)
                futures.append(pool.submit(_run_sni))

        # 4. DNS diagnostics
        sys_resolvers = get_system_resolvers()
        for res_ip in sys_resolvers[:2]:
            futures.append(pool.submit(probe_dns_udp, res_ip, "ya.ru", 1, args.timeout))
            futures.append(pool.submit(probe_dns_udp, res_ip, "example.com", 1, args.timeout))
            if args.dns_domain:
                nonce = f"sp{random.randint(100000, 999999)}.{args.dns_domain.strip('.')}"
                futures.append(pool.submit(probe_dns_udp, res_ip, nonce, 16, args.timeout))
        for pub_dns in ("8.8.8.8", "1.1.1.1"):
            if pub_dns not in sys_resolvers[:2]:
                futures.append(pool.submit(probe_dns_udp, pub_dns, "example.com", 1, args.timeout))

        # 5. UDP/QUIC + Intra-ASN
        for qh, qp in QUIC_TARGETS:
            futures.append(pool.submit(probe_quic_udp, qh, qp, args.timeout))
        if args.target_ip:
            tip, _ = parse_host_port(args.target_ip, 443)
            futures.append(pool.submit(probe_quic_udp, tip, 443, args.timeout))

        for fut in concurrent.futures.as_completed(futures):
            all_results.append(fut.result())

    if args.intra_asn:
        all_results.extend(probe_intra_asn(args.intra_asn, args.timeout))

    # Preserve deterministic group display order
    order_groups = [
        ("baseline", "1. Baseline Connectivity (IPv4 / IPv6)"),
        ("cdn_s3", "2. RU Cloud / CDN / S3 / Serverless & Freeze Check (<=64KB)"),
        ("sni_matrix", "3. Target IP x Decoy SNI Matrix"),
        ("dns", "4. DNS Resolvers & Recursive NS Check"),
        ("udp_intra", "5. UDP / QUIC & Intra-ASN Path Check"),
    ]
    for gkey, gtitle in order_groups:
        items = sorted([r for r in all_results if r.group == gkey], key=lambda x: x.target)
        print_section(ansi, gtitle, items)

    verdict = build_verdict(all_results)
    print(f"\n{ansi.bold(ansi.cyan('=== Diagnostic Verdict ==='))}")
    print(f"  Network regime : {ansi.bold(verdict['regime'])}")
    print(f"  IPv6 reachable : {'YES' if verdict['ipv6_ok'] else 'NO'}")
    carriers_str = ", ".join(verdict["viable_carriers"]) if verdict["viable_carriers"] else "None detected in tested set"
    print(f"  Open paths     : {ansi.green(carriers_str) if verdict['viable_carriers'] else ansi.red(carriers_str)}")

    if args.json:
        report = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "args": {k: v for k, v in vars(args).items() if k != "json"},
            "verdict": verdict,
            "results": [asdict(r) for r in all_results],
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
        print(ansi.dim(f"\n  Saved JSON report -> {args.json}"))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
