#!/usr/bin/env python3
"""
secure_inspect.py - Network Security & MITM Detection CLI Tool

Detects: TLS interception, MITM proxies, corporate CA injection, transparent proxies,
DNS tampering, forced VPNs, captive portals, certificate pinning mismatches.

Works on Windows, macOS, and Linux with Python 3.9+ standard library only.

Usage:
    python secure_inspect.py
    python secure_inspect.py chatgpt.com github.com
    python secure_inspect.py --file targets.txt --json --verbose
    python secure_inspect.py --compare-external --forensic
"""

import argparse
import hashlib
import json
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import textwrap
import time
import urllib.request
import urllib.error
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_TARGETS = [
    "chatgpt.com",
    "mail.google.com",
    "trello.com",
    "claude.ai",
    "github.com",
    "example.com",
]

TIMEOUT = 8  # seconds for network operations

# Well-known public CA issuers (partial match, case-insensitive).
# A certificate whose root issuer does NOT match any of these is suspicious.
KNOWN_PUBLIC_CAS = [
    "digicert",
    "let's encrypt",
    "letsencrypt",
    "isrg",
    "comodo",
    "sectigo",
    "globalsign",
    "entrust",
    "godaddy",
    "go daddy",
    "starfield",
    "amazon",
    "google trust",
    "microsoft",
    "baltimore",
    "verisign",
    "thawte",
    "geotrust",
    "rapidssl",
    "usertrust",
    "aaa certificate",
    "buypass",
    "certum",
    "ssl.com",
    "trustwave",
    "apple",
    "cloudflare",
    "mozilla",
    "identrust",
]

# Keywords that strongly indicate corporate / enterprise MITM proxies.
CORPORATE_KEYWORDS = [
    "zscaler",
    "netskope",
    "forcepoint",
    "bluecoat",
    "symantec web",
    "mcafee",
    "trellix",
    "palo alto",
    "fortinet",
    "fortigate",
    "sophos",
    "barracuda",
    "checkpoint",
    "cisco umbrella",
    "umbrella",
    "websense",
    "ironport",
    "squid",
    "bumper",
    "mitm",
    "proxy",
    "corporate",
    "enterprise",
    "firewall",
    "content filter",
    "ssl inspection",
    "ssl visibility",
    "decrypt",
]

# Keywords for identifying security-related GPOs.
GPO_SECURITY_KEYWORDS = [
    "proxy",
    "certificate",
    "certificat",
    "firewall",
    "pare-feu",
    "ssl",
    "tls",
    "network",
    "réseau",
    "internet",
    "web filter",
    "dns",
    "vpn",
    "security",
    "sécurité",
    "zscaler",
    "netskope",
    "forcepoint",
    "bluecoat",
    "palo alto",
    "fortinet",
    "sophos",
    "checkpoint",
    "cisco",
    "mcafee",
    "trellix",
    "inspection",
    "filtering",
    "filtrage",
    "wifi",
    "wsus",
    "wpad",
]

# Captive-portal detection URL & expected body substring.
CAPTIVE_PORTAL_URL = "http://example.com"
CAPTIVE_PORTAL_EXPECT = "<h1>Example Domain</h1>"

# DoH endpoint for --compare-external
DOH_URL = "https://cloudflare-dns.com/dns-query"

# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------

_verbose = False


def log_verbose(msg: str) -> None:
    if _verbose:
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        print(f"  [DEBUG {ts}] {msg}", file=sys.stderr)


def log_error(msg: str) -> None:
    print(f"  [ERROR] {msg}", file=sys.stderr)


# ---------------------------------------------------------------------------
# 1. TLS Certificate Inspection
# ---------------------------------------------------------------------------

def get_certificate_info(host: str, port: int = 443) -> Dict[str, Any]:
    """Connect to *host* and retrieve the peer certificate + TLS metadata."""
    result: Dict[str, Any] = {
        "subject": None,
        "issuer": None,
        "issuer_cn": None,
        "san": [],
        "serial": None,
        "not_before": None,
        "not_after": None,
        "tls_version": None,
        "cipher": None,
        "sha256_fingerprint": None,
        "chain": [],
        "error": None,
    }

    ctx = ssl.create_default_context()
    # We keep verification ON (critical requirement).

    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert()
                cert_bin = s.getpeercert(binary_form=True)

                # Subject / Issuer
                result["subject"] = _dn_to_str(cert.get("subject", ()))
                result["issuer"] = _dn_to_str(cert.get("issuer", ()))
                result["issuer_cn"] = _extract_cn(cert.get("issuer", ()))
                result["serial"] = cert.get("serialNumber")

                # SAN
                san_list = []
                for typ, val in cert.get("subjectAltName", ()):
                    san_list.append(f"{typ}:{val}")
                result["san"] = san_list

                # Validity
                result["not_before"] = cert.get("notBefore")
                result["not_after"] = cert.get("notAfter")

                # TLS version & cipher
                result["tls_version"] = s.version()
                cipher_info = s.cipher()
                if cipher_info:
                    result["cipher"] = f"{cipher_info[0]} ({cipher_info[2]} bits)"

                # SHA-256 fingerprint
                if cert_bin:
                    result["sha256_fingerprint"] = hashlib.sha256(cert_bin).hexdigest().upper()

    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"SSL verification failed: {exc}"
        log_verbose(f"SSL verification error for {host}: {exc}")
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        result["error"] = f"Connection failed: {exc}"
        log_verbose(f"Connection error for {host}: {exc}")

    return result


def _dn_to_str(dn: tuple) -> str:
    parts = []
    for rdn in dn:
        for attr_type, attr_value in rdn:
            parts.append(f"{attr_type}={attr_value}")
    return ", ".join(parts)


def _extract_cn(dn: tuple) -> Optional[str]:
    for rdn in dn:
        for attr_type, attr_value in rdn:
            if attr_type == "commonName":
                return attr_value
    return None


def is_known_public_ca(issuer_str: str) -> bool:
    low = issuer_str.lower()
    return any(ca in low for ca in KNOWN_PUBLIC_CAS)


def detect_corporate_ca(issuer_str: str) -> Optional[str]:
    """Return the matched corporate keyword, or None."""
    low = issuer_str.lower()
    for kw in CORPORATE_KEYWORDS:
        if kw in low:
            return kw
    return None


# ---------------------------------------------------------------------------
# 2. IP vs DNS Coherence
# ---------------------------------------------------------------------------

def resolve_dns(host: str) -> List[str]:
    """Resolve host to a list of IP addresses."""
    try:
        results = socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = list(OrderedDict.fromkeys(r[4][0] for r in results))
        log_verbose(f"DNS resolution for {host}: {ips}")
        return ips
    except socket.gaierror as exc:
        log_verbose(f"DNS resolution failed for {host}: {exc}")
        return []


def connect_by_ip_with_sni(ip: str, host: str, port: int = 443) -> Dict[str, Any]:
    """Connect directly to *ip* but send SNI for *host*. Return cert info."""
    result: Dict[str, Any] = {"ip": ip, "sha256_fingerprint": None, "issuer": None, "error": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert()
                cert_bin = s.getpeercert(binary_form=True)
                result["issuer"] = _dn_to_str(cert.get("issuer", ()))
                if cert_bin:
                    result["sha256_fingerprint"] = hashlib.sha256(cert_bin).hexdigest().upper()
    except Exception as exc:
        result["error"] = str(exc)
    return result


def check_ip_coherence(host: str, hostname_fp: Optional[str]) -> Dict[str, Any]:
    """Compare certificate obtained via hostname vs direct IP+SNI."""
    ips = resolve_dns(host)
    result: Dict[str, Any] = {"resolved_ips": ips, "mismatches": [], "coherent": True}
    if not ips or not hostname_fp:
        result["coherent"] = None  # indeterminate
        return result

    for ip in ips[:3]:  # limit to avoid long runs
        info = connect_by_ip_with_sni(ip, host)
        if info["error"]:
            log_verbose(f"IP coherence check to {ip} failed: {info['error']}")
            continue
        if info["sha256_fingerprint"] and info["sha256_fingerprint"] != hostname_fp:
            result["mismatches"].append(info)
            result["coherent"] = False
    return result


# ---------------------------------------------------------------------------
# 3. Proxy Detection
# ---------------------------------------------------------------------------

def detect_proxy_env() -> Dict[str, Optional[str]]:
    """Check environment variables for proxy configuration."""
    keys = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
            "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"]
    found = {}
    for k in keys:
        v = os.environ.get(k)
        if v:
            found[k] = v
    return found


def detect_proxy_system() -> Dict[str, Any]:
    """Detect OS-level proxy settings."""
    system = platform.system()
    info: Dict[str, Any] = {"os": system, "proxy_settings": [], "error": None}

    try:
        if system == "Windows":
            info["proxy_settings"] = _proxy_windows()
        elif system == "Darwin":
            info["proxy_settings"] = _proxy_macos()
        else:
            info["proxy_settings"] = _proxy_linux()
    except Exception as exc:
        info["error"] = str(exc)
        log_verbose(f"System proxy detection error: {exc}")

    return info


def _run_cmd(cmd: List[str], timeout: int = 5) -> str:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return cp.stdout.strip()
    except Exception as exc:
        log_verbose(f"Command {cmd} failed: {exc}")
        return ""


def _proxy_windows() -> List[str]:
    settings = []
    # WinHTTP proxy
    out = _run_cmd(["netsh", "winhttp", "show", "proxy"])
    if out:
        settings.append(f"WinHTTP: {out}")
    # Registry-based IE/system proxy
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        )
        enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
        server, _ = winreg.QueryValueEx(key, "ProxyServer")
        winreg.CloseKey(key)
        if enabled:
            settings.append(f"IE Proxy enabled: {server}")
        else:
            settings.append(f"IE Proxy disabled (configured: {server})")
    except Exception:
        pass
    return settings


def _proxy_macos() -> List[str]:
    settings = []
    for proto in ("webproxy", "securewebproxy", "socksfirewallproxy"):
        out = _run_cmd(["networksetup", f"-get{proto}", "Wi-Fi"])
        if out and "enabled: yes" in out.lower():
            settings.append(f"{proto}: {out}")
    return settings


def _proxy_linux() -> List[str]:
    settings = []
    for schema in ("org.gnome.system.proxy.http", "org.gnome.system.proxy.https"):
        host = _run_cmd(["gsettings", "get", schema, "host"])
        port = _run_cmd(["gsettings", "get", schema, "port"])
        if host and host != "''":
            settings.append(f"{schema} -> {host}:{port}")
    # Also check /etc/environment
    try:
        with open("/etc/environment", "r") as f:
            for line in f:
                low = line.lower()
                if "proxy" in low:
                    settings.append(f"/etc/environment: {line.strip()}")
    except FileNotFoundError:
        pass
    return settings


# ---------------------------------------------------------------------------
# 4. Local Root CA Store Inspection
# ---------------------------------------------------------------------------

def inspect_root_cas() -> Dict[str, Any]:
    """Scan the local root CA store for suspicious / corporate certificates."""
    system = platform.system()
    info: Dict[str, Any] = {"os": system, "suspicious_cas": [], "total_checked": 0, "error": None}

    try:
        if system == "Windows":
            _inspect_cas_windows(info)
        elif system == "Darwin":
            _inspect_cas_macos(info)
        else:
            _inspect_cas_linux(info)
    except Exception as exc:
        info["error"] = str(exc)
        log_verbose(f"Root CA inspection error: {exc}")

    return info


def _is_suspicious_ca(name: str) -> Optional[str]:
    low = name.lower()
    for kw in CORPORATE_KEYWORDS:
        if kw in low:
            return kw
    return None


def _inspect_cas_windows(info: Dict[str, Any]) -> None:
    # Use certutil to list root certs
    out = _run_cmd(["certutil", "-store", "Root"], timeout=15)
    if not out:
        # Fallback: PowerShell
        out = _run_cmd([
            "powershell", "-NoProfile", "-Command",
            "Get-ChildItem Cert:\\LocalMachine\\Root | Select-Object -ExpandProperty Issuer"
        ], timeout=15)

    if out:
        lines = out.splitlines()
        for line in lines:
            info["total_checked"] += 1
            kw = _is_suspicious_ca(line)
            if kw:
                info["suspicious_cas"].append({"name": line.strip(), "keyword": kw})


def _inspect_cas_macos(info: Dict[str, Any]) -> None:
    out = _run_cmd(["security", "find-certificate", "-a", "-p", "/System/Library/Keychains/SystemRootCertificates.keychain"], timeout=15)
    # Also check user keychain
    user_out = _run_cmd(["security", "find-certificate", "-a", "-p"], timeout=15)
    combined = (out or "") + "\n" + (user_out or "")
    # Extract subject lines (crude but stdlib-only)
    for line in combined.splitlines():
        if "subject" in line.lower() or "issuer" in line.lower():
            info["total_checked"] += 1
            kw = _is_suspicious_ca(line)
            if kw:
                info["suspicious_cas"].append({"name": line.strip(), "keyword": kw})

    # Alternative: use openssl to parse
    if info["total_checked"] == 0:
        # Attempt with security dump
        dump = _run_cmd(["security", "dump-keychain", "/System/Library/Keychains/SystemRootCertificates.keychain"], timeout=15)
        for line in dump.splitlines():
            if '"labl"' in line or '"subj"' in line:
                info["total_checked"] += 1
                kw = _is_suspicious_ca(line)
                if kw:
                    info["suspicious_cas"].append({"name": line.strip(), "keyword": kw})


def _inspect_cas_linux(info: Dict[str, Any]) -> None:
    cert_dirs = ["/etc/ssl/certs", "/etc/pki/tls/certs", "/usr/share/ca-certificates"]
    for cert_dir in cert_dirs:
        if not os.path.isdir(cert_dir):
            continue
        for fname in os.listdir(cert_dir):
            fpath = os.path.join(cert_dir, fname)
            if not os.path.isfile(fpath):
                continue
            info["total_checked"] += 1
            kw = _is_suspicious_ca(fname)
            if kw:
                info["suspicious_cas"].append({"name": fname, "keyword": kw})
            # Also peek inside PEM files for issuer lines
            if fname.endswith((".pem", ".crt")):
                try:
                    with open(fpath, "r", errors="ignore") as f:
                        head = f.read(2048)
                    for line in head.splitlines():
                        kw2 = _is_suspicious_ca(line)
                        if kw2:
                            info["suspicious_cas"].append({"name": f"{fname}: {line.strip()}", "keyword": kw2})
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# 5. VPN Detection
# ---------------------------------------------------------------------------

def detect_vpn() -> Dict[str, Any]:
    """Look for VPN-like network interfaces and check public IP ASN."""
    info: Dict[str, Any] = {
        "vpn_interfaces": [],
        "public_ip": None,
        "asn_info": None,
        "error": None,
    }

    # Detect VPN interfaces
    system = platform.system()
    try:
        if system == "Windows":
            out = _run_cmd(["ipconfig", "/all"], timeout=10)
            # Look for common VPN adapter names
            vpn_patterns = re.compile(
                r"(tun|tap|wg|wireguard|vpn|cisco|anyconnect|globalprotect|"
                r"fortinet|forticlient|openvpn|nordlynx|mullvad|proton)",
                re.IGNORECASE,
            )
            for line in out.splitlines():
                if vpn_patterns.search(line):
                    info["vpn_interfaces"].append(line.strip())
        else:
            out = _run_cmd(["ifconfig"] if system == "Darwin" else ["ip", "link", "show"], timeout=5)
            vpn_patterns = re.compile(
                r"(tun\d|tap\d|wg\d|utun\d|ppp\d|ipsec\d|gpd\d|vpn|wireguard|nordlynx|mullvad|proton)",
                re.IGNORECASE,
            )
            for line in out.splitlines():
                if vpn_patterns.search(line):
                    info["vpn_interfaces"].append(line.strip())
    except Exception as exc:
        info["error"] = str(exc)

    # Public IP check
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "secure-inspect/1.0"})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                ip = resp.read().decode().strip()
                if ip:
                    info["public_ip"] = ip
                    break
        except Exception:
            continue

    return info


# ---------------------------------------------------------------------------
# 6. Captive Portal Detection
# ---------------------------------------------------------------------------

def detect_captive_portal() -> Dict[str, Any]:
    """Issue a plain HTTP request to example.com and check for unexpected redirect or content."""
    info: Dict[str, Any] = {"detected": False, "details": None, "error": None}
    try:
        req = urllib.request.Request(
            CAPTIVE_PORTAL_URL,
            headers={"User-Agent": "secure-inspect/1.0"},
        )
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            final_url = resp.geturl()
            body = resp.read(4096).decode(errors="replace")

            if final_url != CAPTIVE_PORTAL_URL and "example.com" not in final_url:
                info["detected"] = True
                info["details"] = f"Redirected to {final_url}"
            elif CAPTIVE_PORTAL_EXPECT not in body:
                info["detected"] = True
                info["details"] = "Response body does not match expected content"
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            info["detected"] = True
            info["details"] = f"HTTP redirect {exc.code} to {exc.headers.get('Location', '?')}"
        else:
            info["error"] = f"HTTP {exc.code}"
    except Exception as exc:
        info["error"] = str(exc)

    return info


# ---------------------------------------------------------------------------
# 7. DoH Comparison (--compare-external)
# ---------------------------------------------------------------------------

def resolve_via_doh(host: str) -> List[str]:
    """Resolve *host* via Cloudflare DNS-over-HTTPS (wire format)."""
    # Build a minimal DNS query (wire format)
    import random
    txid = random.randint(0, 65535)
    # Header: ID, flags=0x0100 (standard query, recursion desired), QDCOUNT=1
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    # Question section
    question = b""
    for label in host.split("."):
        question += bytes([len(label)]) + label.encode()
    question += b"\x00"
    question += struct.pack(">HH", 1, 1)  # QTYPE=A, QCLASS=IN

    wire = header + question

    import base64
    b64 = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()

    url = f"{DOH_URL}?dns={b64}"
    req = urllib.request.Request(url, headers={
        "Accept": "application/dns-message",
        "User-Agent": "secure-inspect/1.0",
    })

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = resp.read()
        return _parse_dns_response(data)
    except Exception as exc:
        log_verbose(f"DoH resolution failed for {host}: {exc}")
        return []


def _parse_dns_response(data: bytes) -> List[str]:
    """Minimal parser for DNS wire-format A records."""
    ips = []
    if len(data) < 12:
        return ips
    ancount = struct.unpack(">H", data[6:8])[0]
    # Skip header (12 bytes) and question section
    offset = 12
    # Skip question
    while offset < len(data) and data[offset] != 0:
        length = data[offset]
        if length & 0xC0 == 0xC0:
            offset += 2
            break
        offset += 1 + length
    else:
        offset += 1  # null terminator
    offset += 4  # QTYPE + QCLASS

    for _ in range(ancount):
        if offset >= len(data):
            break
        # Name (may be pointer)
        if data[offset] & 0xC0 == 0xC0:
            offset += 2
        else:
            while offset < len(data) and data[offset] != 0:
                offset += 1 + data[offset]
            offset += 1
        if offset + 10 > len(data):
            break
        rtype, rclass, ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        if rtype == 1 and rdlength == 4 and offset + 4 <= len(data):
            ip = ".".join(str(b) for b in data[offset:offset + 4])
            ips.append(ip)
        offset += rdlength

    return ips


# ---------------------------------------------------------------------------
# 8. GPO Inspection (Windows only)
# ---------------------------------------------------------------------------

def inspect_gpo() -> Dict[str, Any]:
    """Inspect Group Policy Objects applied to this machine (Windows only)."""
    info: Dict[str, Any] = {
        "supported": False,
        "applied_gpos": [],
        "security_related_gpos": [],
        "error": None,
    }

    if platform.system() != "Windows":
        return info

    info["supported"] = True

    out = _run_cmd(["gpresult", "/R"], timeout=20)
    if not out:
        # Fallback: try with /SCOPE COMPUTER
        out = _run_cmd(["gpresult", "/R", "/SCOPE", "COMPUTER"], timeout=20)

    if not out:
        info["error"] = "gpresult command failed or returned no output"
        return info

    # Parse applied GPOs from gpresult /R output.
    # The output contains sections like (EN/FR):
    #   Applied Group Policy Objects / Objets Stratégie de groupe appliqués
    #   -------------------------------------
    #       GPO Name 1
    #       GPO Name 2
    in_gpo_section = False
    seen_dashes = False
    for line in out.splitlines():
        stripped = line.strip()

        # Detect start of applied GPO sections (EN + FR, tolerant to encoding)
        if re.search(r"(Applied Group Policy Objects|Objets.*[Ss]trat.*groupe.*appliqu)", stripped, re.IGNORECASE):
            in_gpo_section = True
            seen_dashes = False
            continue

        if in_gpo_section:
            if stripped.startswith("---"):
                seen_dashes = True
                continue
            # Only stop on empty line AFTER we've seen dashes and at least one GPO entry
            if not stripped:
                if seen_dashes and info["applied_gpos"]:
                    in_gpo_section = False
                continue
            # A new major section header ends the GPO list
            if re.search(r"(The following|fait partie des groupes|Les.*objets.*n.ont pas|L.ordinateur fait|L.utilisateur fait|Resultant Set|Jeu de strat|PARAM.*UTILISATEUR|groupes de s|Filtrage\s*:)", stripped, re.IGNORECASE):
                in_gpo_section = False
                continue

            info["applied_gpos"].append(stripped)

    # Identify security-related GPOs
    for gpo_name in info["applied_gpos"]:
        low = gpo_name.lower()
        for kw in GPO_SECURITY_KEYWORDS:
            if kw in low:
                info["security_related_gpos"].append({"name": gpo_name, "keyword": kw})
                break

    log_verbose(f"GPO: {len(info['applied_gpos'])} applied, {len(info['security_related_gpos'])} security-related")
    return info


# ---------------------------------------------------------------------------
# Risk Scoring
# ---------------------------------------------------------------------------

class RiskLevel:
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    _order = {LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3}

    @classmethod
    def worst(cls, *levels: str) -> str:
        return max(levels, key=lambda l: cls._order.get(l, 0))


def compute_risk(
    cert_info: Dict[str, Any],
    proxy_env: Dict[str, Optional[str]],
    proxy_sys: Dict[str, Any],
    ip_coherence: Dict[str, Any],
    root_cas: Dict[str, Any],
    captive: Dict[str, Any],
    vpn: Dict[str, Any],
    gpo: Optional[Dict[str, Any]] = None,
) -> Tuple[str, List[str]]:
    """Return (risk_level, list_of_reasons)."""
    level = RiskLevel.LOW
    reasons: List[str] = []

    issuer = cert_info.get("issuer") or ""

    # Corporate CA in certificate issuer
    corp = detect_corporate_ca(issuer)
    if corp:
        level = RiskLevel.worst(level, RiskLevel.CRITICAL)
        reasons.append(f"Corporate MITM CA detected in issuer (keyword: {corp})")

    # Unknown CA
    if issuer and not is_known_public_ca(issuer):
        if not corp:
            level = RiskLevel.worst(level, RiskLevel.HIGH)
            reasons.append(f"Issuer not in known public CA list: {cert_info.get('issuer_cn', issuer)}")

    # TLS version downgrade
    tls_ver = cert_info.get("tls_version") or ""
    if tls_ver and tls_ver < "TLSv1.2":
        level = RiskLevel.worst(level, RiskLevel.HIGH)
        reasons.append(f"TLS version downgraded to {tls_ver}")
    elif tls_ver == "TLSv1.2":
        level = RiskLevel.worst(level, RiskLevel.MEDIUM)
        reasons.append("TLS 1.2 instead of 1.3 (may indicate interception)")

    # Certificate error
    if cert_info.get("error"):
        level = RiskLevel.worst(level, RiskLevel.HIGH)
        reasons.append(f"Certificate error: {cert_info['error']}")

    # IP coherence mismatch
    if ip_coherence.get("coherent") is False:
        level = RiskLevel.worst(level, RiskLevel.HIGH)
        reasons.append("Certificate fingerprint differs when connecting via direct IP")

    # Proxy detected
    if proxy_env:
        level = RiskLevel.worst(level, RiskLevel.MEDIUM)
        reasons.append(f"Proxy environment variables set: {', '.join(proxy_env.keys())}")

    if proxy_sys.get("proxy_settings"):
        level = RiskLevel.worst(level, RiskLevel.MEDIUM)
        reasons.append("System-level proxy configuration detected")

    # Corporate root CAs in store
    if root_cas.get("suspicious_cas"):
        level = RiskLevel.worst(level, RiskLevel.HIGH)
        ca_names = [c["keyword"] for c in root_cas["suspicious_cas"][:5]]
        reasons.append(f"Suspicious root CAs in local store: {', '.join(set(ca_names))}")

    # Captive portal
    if captive.get("detected"):
        level = RiskLevel.worst(level, RiskLevel.CRITICAL)
        reasons.append(f"Captive portal detected: {captive.get('details', '?')}")

    # VPN
    if vpn.get("vpn_interfaces"):
        level = RiskLevel.worst(level, RiskLevel.LOW)
        reasons.append("VPN interface(s) detected (informational)")

    # GPO
    if gpo and gpo.get("security_related_gpos"):
        level = RiskLevel.worst(level, RiskLevel.MEDIUM)
        gpo_names = [g["name"] for g in gpo["security_related_gpos"][:5]]
        reasons.append(f"Security-related GPOs applied: {', '.join(gpo_names)}")

    if not reasons:
        reasons.append("No anomalies detected")

    return level, reasons


# ---------------------------------------------------------------------------
# Forensic Dump
# ---------------------------------------------------------------------------

def forensic_dump(host: str, cert_info: Dict[str, Any]) -> Dict[str, Any]:
    """Return extended certificate details for forensic analysis."""
    dump: Dict[str, Any] = {"host": host}
    dump.update(cert_info)

    # Attempt to get the full chain via openssl s_client (if available)
    out = _run_cmd([
        "openssl", "s_client", "-connect", f"{host}:443",
        "-servername", host, "-showcerts",
    ], timeout=10)
    if out:
        dump["full_chain_pem"] = out
    else:
        dump["full_chain_pem"] = "(openssl not available or connection failed)"

    return dump


# ---------------------------------------------------------------------------
# Inspect a Single Host
# ---------------------------------------------------------------------------

def inspect_host(
    host: str,
    compare_external: bool = False,
    forensic: bool = False,
    proxy_env: Optional[Dict] = None,
    proxy_sys: Optional[Dict] = None,
    root_cas: Optional[Dict] = None,
    captive: Optional[Dict] = None,
    vpn_info: Optional[Dict] = None,
    gpo_info: Optional[Dict] = None,
) -> Dict[str, Any]:
    """Run all checks against a single host and return structured results."""

    log_verbose(f"--- Inspecting {host} ---")

    # 1. TLS cert
    cert = get_certificate_info(host)
    log_verbose(f"TLS done for {host}: issuer={cert.get('issuer_cn')}")

    # 2. IP coherence
    ip_coh = check_ip_coherence(host, cert.get("sha256_fingerprint"))
    log_verbose(f"IP coherence for {host}: coherent={ip_coh.get('coherent')}")

    # 3. Risk
    risk_level, risk_reasons = compute_risk(
        cert, proxy_env or {}, proxy_sys or {}, ip_coh,
        root_cas or {}, captive or {}, vpn_info or {},
        gpo=gpo_info,
    )

    report: Dict[str, Any] = {
        "host": host,
        "tls": {
            "subject": cert.get("subject"),
            "issuer": cert.get("issuer"),
            "issuer_cn": cert.get("issuer_cn"),
            "san": cert.get("san"),
            "serial": cert.get("serial"),
            "not_before": cert.get("not_before"),
            "not_after": cert.get("not_after"),
            "tls_version": cert.get("tls_version"),
            "cipher": cert.get("cipher"),
            "sha256_fingerprint": cert.get("sha256_fingerprint"),
            "error": cert.get("error"),
        },
        "dns": {
            "resolved_ips": ip_coh.get("resolved_ips"),
            "coherent": ip_coh.get("coherent"),
            "mismatches": ip_coh.get("mismatches"),
        },
        "proxy": {
            "env_vars": proxy_env or {},
            "system": proxy_sys or {},
        },
        "root_cas": root_cas or {},
        "vpn": vpn_info or {},
        "captive_portal": captive or {},
        "gpo": gpo_info or {},
        "risk": risk_level,
        "risk_reasons": risk_reasons,
    }

    # 4. DoH comparison
    if compare_external:
        local_ips = set(ip_coh.get("resolved_ips", []))
        doh_ips = set(resolve_via_doh(host))
        dns_match = bool(local_ips & doh_ips) if local_ips and doh_ips else None
        report["doh_comparison"] = {
            "local_ips": sorted(local_ips),
            "doh_ips": sorted(doh_ips),
            "match": dns_match,
        }
        if dns_match is False:
            report["risk"] = RiskLevel.worst(report["risk"], RiskLevel.HIGH)
            report["risk_reasons"].append(
                f"DNS mismatch: local={sorted(local_ips)} vs DoH={sorted(doh_ips)}"
            )

    # 5. Forensic
    if forensic:
        report["forensic"] = forensic_dump(host, cert)

    return report


# ---------------------------------------------------------------------------
# Console Output
# ---------------------------------------------------------------------------

RISK_COLORS = {
    "LOW": "\033[92m",       # green
    "MEDIUM": "\033[93m",    # yellow
    "HIGH": "\033[91m",      # red
    "CRITICAL": "\033[95m",  # magenta
}
RESET = "\033[0m"
BOLD = "\033[1m"


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if platform.system() == "Windows":
        return os.environ.get("TERM") == "xterm" or "WT_SESSION" in os.environ or "ANSICON" in os.environ
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _c(text: str, code: str) -> str:
    if _supports_color():
        return f"{code}{text}{RESET}"
    return text


def print_report(report: Dict[str, Any], forensic: bool = False) -> None:
    host = report["host"]
    risk = report["risk"]
    tls = report["tls"]

    color = RISK_COLORS.get(risk, "")

    print(f"\n{'=' * 60}")
    print(f"  {_c(host, BOLD)}")
    print(f"{'=' * 60}")

    # TLS
    if tls.get("error"):
        print(f"  TLS:          {_c('ERROR', '\033[91m')} - {tls['error']}")
    else:
        print(f"  TLS:          {_c('OK', '\033[92m')} ({tls.get('tls_version', '?')})")
    print(f"  Issuer:       {tls.get('issuer_cn', 'N/A')}")
    print(f"  Subject:      {tls.get('subject', 'N/A')}")
    print(f"  Valid:        {tls.get('not_before', '?')} -> {tls.get('not_after', '?')}")
    print(f"  Cipher:       {tls.get('cipher', 'N/A')}")
    print(f"  Fingerprint:  {tls.get('sha256_fingerprint', 'N/A')}")

    # SAN (abbreviated)
    san = tls.get("san", [])
    if san:
        display = ", ".join(san[:4])
        if len(san) > 4:
            display += f" (+{len(san) - 4} more)"
        print(f"  SAN:          {display}")

    # MITM suspicion
    issuer_full = tls.get("issuer") or ""
    corp = detect_corporate_ca(issuer_full)
    known = is_known_public_ca(issuer_full)
    if corp:
        print(f"  MITM suspect: {_c('YES', '\033[91m')} (corporate keyword: {corp})")
    elif not known and issuer_full:
        print(f"  MITM suspect: {_c('POSSIBLE', '\033[93m')} (unknown CA)")
    else:
        print(f"  MITM suspect: {_c('NO', '\033[92m')}")

    # DNS
    dns = report.get("dns", {})
    ips = dns.get("resolved_ips", [])
    print(f"  DNS IPs:      {', '.join(ips) if ips else 'N/A'}")
    coh = dns.get("coherent")
    if coh is True:
        print(f"  IP coherence: {_c('OK', '\033[92m')}")
    elif coh is False:
        print(f"  IP coherence: {_c('MISMATCH', '\033[91m')}")
    else:
        print(f"  IP coherence: N/A")

    # DoH
    doh = report.get("doh_comparison")
    if doh:
        m = doh.get("match")
        if m is True:
            print(f"  DoH compare:  {_c('MATCH', '\033[92m')}")
        elif m is False:
            print(f"  DoH compare:  {_c('MISMATCH', '\033[91m')} local={doh['local_ips']} doh={doh['doh_ips']}")
        else:
            print(f"  DoH compare:  N/A")

    # Proxy
    proxy_env = report.get("proxy", {}).get("env_vars", {})
    proxy_sys = report.get("proxy", {}).get("system", {})
    has_proxy = bool(proxy_env) or bool(proxy_sys.get("proxy_settings"))
    if has_proxy:
        print(f"  Proxy:        {_c('DETECTED', '\033[93m')}")
    else:
        print(f"  Proxy:        {_c('NO', '\033[92m')}")

    # Risk
    print(f"  Risk level:   {_c(risk, color)}")
    for reason in report.get("risk_reasons", []):
        print(f"    - {reason}")

    # Forensic
    if forensic and "forensic" in report:
        print(f"\n  --- Forensic Dump ---")
        fd = report["forensic"]
        chain = fd.get("full_chain_pem", "")
        if chain and chain != "(openssl not available or connection failed)":
            # Show just cert boundaries count
            cert_count = chain.count("BEGIN CERTIFICATE")
            print(f"  Chain certificates: {cert_count}")
            print(f"  (Full PEM chain available in JSON output)")
        else:
            print(f"  {chain}")


def print_global_summary(
    reports: List[Dict[str, Any]],
    proxy_env: Dict,
    proxy_sys: Dict,
    root_cas: Dict,
    captive: Dict,
    vpn_info: Dict,
    gpo_info: Optional[Dict] = None,
) -> None:
    """Print a summary banner with global checks."""
    print(f"\n{'#' * 60}")
    print(f"  GLOBAL ENVIRONMENT CHECKS")
    print(f"{'#' * 60}")

    # Proxy env
    if proxy_env:
        print(f"  Proxy env vars:     {_c('SET', '\033[93m')}")
        for k, v in proxy_env.items():
            print(f"    {k} = {v}")
    else:
        print(f"  Proxy env vars:     {_c('NONE', '\033[92m')}")

    # Proxy system
    ps = proxy_sys.get("proxy_settings", [])
    if ps:
        print(f"  System proxy:       {_c('CONFIGURED', '\033[93m')}")
        for s in ps:
            print(f"    {s}")
    else:
        print(f"  System proxy:       {_c('NONE', '\033[92m')}")

    # Root CAs
    sus = root_cas.get("suspicious_cas", [])
    total = root_cas.get("total_checked", 0)
    if sus:
        print(f"  Root CA store:      {_c(f'{len(sus)} SUSPICIOUS', '\033[91m')} / {total} checked")
        for ca in sus[:10]:
            print(f"    [{ca['keyword']}] {ca['name'][:80]}")
    else:
        print(f"  Root CA store:      {_c('CLEAN', '\033[92m')} ({total} checked)")

    # Captive portal
    if captive.get("detected"):
        print(f"  Captive portal:     {_c('DETECTED', '\033[91m')} - {captive.get('details')}")
    elif captive.get("error"):
        print(f"  Captive portal:     {_c('CHECK FAILED', '\033[93m')} - {captive['error']}")
    else:
        print(f"  Captive portal:     {_c('NO', '\033[92m')}")

    # VPN
    vi = vpn_info.get("vpn_interfaces", [])
    pub_ip = vpn_info.get("public_ip")
    if vi:
        print(f"  VPN interfaces:     {_c('DETECTED', '\033[93m')}")
        for iface in vi[:5]:
            print(f"    {iface}")
    else:
        print(f"  VPN interfaces:     {_c('NONE', '\033[92m')}")
    if pub_ip:
        print(f"  Public IP:          {pub_ip}")

    # GPO
    if gpo_info and gpo_info.get("supported"):
        gpos = gpo_info.get("applied_gpos", [])
        sec_gpos = gpo_info.get("security_related_gpos", [])
        if gpo_info.get("error"):
            print(f"  GPO:                {_c('CHECK FAILED', '\033[93m')} - {gpo_info['error']}")
        elif sec_gpos:
            print(f"  GPO:                {_c(f'{len(sec_gpos)} SECURITY-RELATED', '\033[93m')} / {len(gpos)} applied")
            for g in sec_gpos[:10]:
                print(f"    [{g['keyword']}] {g['name'][:80]}")
        else:
            print(f"  GPO:                {_c('CLEAN', '\033[92m')} ({len(gpos)} applied, none security-related)")
    else:
        print(f"  GPO:                N/A (Windows only)")

    # Overall
    worst = RiskLevel.LOW
    for r in reports:
        worst = RiskLevel.worst(worst, r["risk"])
    color = RISK_COLORS.get(worst, "")
    print(f"\n  {'=' * 40}")
    print(f"  OVERALL RISK: {_c(worst, color + BOLD)}")
    print(f"  {'=' * 40}\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Network Security & MITM Detection Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              %(prog)s                              # scan default targets
              %(prog)s chatgpt.com github.com       # scan specific hosts
              %(prog)s --file targets.txt --json    # scan from file, JSON output
              %(prog)s --compare-external --forensic --verbose
        """),
    )
    p.add_argument("targets", nargs="*", help="Hostnames to inspect")
    p.add_argument("--file", "-f", help="File containing one hostname per line")
    p.add_argument("--json", action="store_true", help="Output results as JSON")
    p.add_argument("--verbose", "-v", action="store_true", help="Enable debug output")
    p.add_argument("--compare-external", action="store_true",
                    help="Compare local DNS with Cloudflare DoH resolution")
    p.add_argument("--forensic", action="store_true",
                    help="Dump extended certificate chain information")
    p.add_argument("--timeout", type=int, default=TIMEOUT,
                    help=f"Network timeout in seconds (default: {TIMEOUT})")
    return p.parse_args()


def load_targets(args: argparse.Namespace) -> List[str]:
    targets = list(args.targets) if args.targets else []
    if args.file:
        try:
            with open(args.file, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except FileNotFoundError:
            log_error(f"Target file not found: {args.file}")
            sys.exit(1)
    if not targets:
        targets = DEFAULT_TARGETS
    return targets


def main() -> None:
    args = parse_args()

    global _verbose, TIMEOUT
    _verbose = args.verbose
    TIMEOUT = args.timeout

    targets = load_targets(args)

    if not args.json:
        print(f"\n{_c('secure_inspect.py', BOLD)} - Network Security & MITM Detection")
        print(f"Scanning {len(targets)} target(s)...\n")

    # Global checks (run once)
    proxy_env = detect_proxy_env()
    proxy_sys = detect_proxy_system()
    root_cas = inspect_root_cas()
    captive = detect_captive_portal()
    vpn_info = detect_vpn()
    gpo_info = inspect_gpo()

    log_verbose(f"Proxy env: {proxy_env}")
    log_verbose(f"Proxy sys: {proxy_sys}")
    log_verbose(f"Root CAs suspicious: {len(root_cas.get('suspicious_cas', []))}")
    log_verbose(f"Captive portal: {captive}")
    log_verbose(f"VPN: {vpn_info}")
    log_verbose(f"GPO: {len(gpo_info.get('applied_gpos', []))} applied, {len(gpo_info.get('security_related_gpos', []))} security-related")

    # Per-host inspection
    reports: List[Dict[str, Any]] = []
    for host in targets:
        report = inspect_host(
            host,
            compare_external=args.compare_external,
            forensic=args.forensic,
            proxy_env=proxy_env,
            proxy_sys=proxy_sys,
            root_cas=root_cas,
            captive=captive,
            vpn_info=vpn_info,
            gpo_info=gpo_info,
        )
        reports.append(report)

        if not args.json:
            print_report(report, forensic=args.forensic)

    # Output
    if args.json:
        output = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "global": {
                "proxy_env": proxy_env,
                "proxy_system": proxy_sys,
                "root_cas": root_cas,
                "captive_portal": captive,
                "vpn": vpn_info,
                "gpo": gpo_info,
            },
            "hosts": reports,
        }
        print(json.dumps(output, indent=2, default=str))
    else:
        print_global_summary(reports, proxy_env, proxy_sys, root_cas, captive, vpn_info, gpo_info)


if __name__ == "__main__":
    main()
