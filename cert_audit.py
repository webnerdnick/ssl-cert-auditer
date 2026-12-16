#!/usr/bin/env python3
"""
cert_audit.py - discover and audit SSL/TLS certificates on a Linux host.

Finds certificates, private keys, CSRs, CRLs, PKCS#12 / Java keystores on the
local filesystem, certificate paths referenced by service configs, and
certificates served by locally listening TLS ports. Results can be browsed in
an interactive terminal UI (curses) or printed as a text / JSON report.

Uses the `cryptography` package when available and falls back to the
`openssl` command-line tool otherwise. No other dependencies.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import datetime as dt
import fnmatch
import grp
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
    from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - depends on host
    HAVE_CRYPTO = False

OPENSSL = shutil.which("openssl")
UTC = dt.timezone.utc

SEV_OK, SEV_INFO, SEV_WARN, SEV_CRIT = 0, 1, 2, 3
SEV_NAMES = {SEV_OK: "OK", SEV_INFO: "INFO", SEV_WARN: "WARN", SEV_CRIT: "CRIT"}

DEFAULT_ROOTS = [
    "/etc", "/usr/local", "/usr/share/ca-certificates", "/opt", "/srv",
    "/var", "/home", "/root",
]
DEFAULT_EXCLUDES = [
    "/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/containerd",
    "/var/lib/snapd", "/var/lib/flatpak", "/var/cache", "/var/log", "/snap",
]
SKIP_DIR_NAMES = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".cache",
    "site-packages", "dist-packages", ".npm", ".cargo", ".rustup", ".vscode-server",
}
TEST_DIR_NAMES = {"test", "tests", "testdata", "test_data", "testing", "unittests",
                  "certdata", "fixtures", "data_files", "testcerts", "test-certs"}
BUNDLE_MIN_CERTS = 10
CERT_EXTS = {
    ".pem", ".crt", ".cer", ".cert", ".der", ".key", ".csr", ".req", ".crl",
    ".p7b", ".p7c", ".p12", ".pfx", ".jks", ".keystore", ".truststore",
    ".ca-bundle", ".chain", ".bundle",
}
CERT_NAMES = {"cacerts", "cert", "fullchain", "chain", "privkey", "server.key"}
CERTY_DIRS = {"ssl", "certs", "certificates", "pki", "tls", "letsencrypt",
              "ca-certificates", "live", "archive"}
HASH_LINK_RE = re.compile(r"^[0-9a-f]{8}\.r?\d+$")
TRUST_STORE_PREFIXES = (
    "/etc/ssl/certs/", "/usr/share/ca-certificates/", "/etc/pki/ca-trust/",
    "/etc/pki/tls/certs/ca-bundle", "/etc/pki/tls/cert.pem", "/etc/ca-certificates/",
    "/etc/ssl/cert.pem", "/usr/share/pki/", "/var/lib/ca-certificates/",
    "/etc/pki/java/cacerts", "/usr/lib/jvm/",
)
TRUST_STORE_GLOBS = ("*/certifi/cacert.pem", "*/openssl@*/cert.pem", "*/ca-certificates/*.crt")
CONFIG_DIRS = [
    "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/haproxy", "/etc/postfix",
    "/etc/dovecot", "/etc/letsencrypt/renewal", "/etc/mysql", "/etc/postgresql",
    "/etc/openvpn", "/etc/ipsec.d", "/etc/strongswan", "/etc/swanctl", "/etc/lighttpd",
    "/etc/caddy", "/etc/traefik", "/etc/docker", "/etc/kubernetes", "/etc/ldap",
    "/etc/openldap", "/etc/sssd", "/etc/cockpit", "/etc/grafana", "/etc/gitlab",
    "/etc/rabbitmq", "/etc/redis", "/etc/exim4", "/etc/squid", "/etc/elasticsearch",
    "/etc/kibana", "/etc/prometheus", "/etc/mosquitto", "/etc/vault", "/etc/consul.d",
    "/etc/systemd/system", "/etc/default", "/etc/environment.d", "/etc/xrdp",
    "/etc/stunnel", "/etc/pure-ftpd", "/etc/proftpd", "/etc/samba", "/etc/rsyslog.d",
]
REF_PATH_RE = re.compile(
    r"(?<![\w$.{}/])(/(?:[\w.@+-]+/)*[\w.@+-]+\."
    r"(?:pem|crt|cer|cert|key|der|p12|pfx|jks|keystore|truststore|csr|ca-bundle|chain))\b"
)
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class Finding:
    kind: str  # cert, key, csr, crl, keystore, missing, unreadable
    title: str
    info: dict = field(default_factory=dict)
    locations: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    der: bytes | None = None

    @property
    def severity(self) -> int:
        return max((s for s, _ in self.issues), default=SEV_OK)

    def add_issue(self, sev: int, msg: str) -> None:
        if (sev, msg) not in self.issues:
            self.issues.append((sev, msg))

    @property
    def expiry(self):
        if self.kind == "crl":
            return self.info.get("next_update")
        return self.info.get("not_after")

    def days_left(self, now) -> float | None:
        exp = self.expiry
        return None if exp is None else (exp - now).total_seconds() / 86400

    @property
    def trust_store(self) -> bool:
        if self.kind != "cert" or not self.locations:
            return False
        return all(loc["type"] == "file" and (loc.get("bundle") or is_trust_store_path(loc["path"]))
                   for loc in self.locations)

    @property
    def kind_label(self) -> str:
        if self.kind == "cert":
            return "CA" if self.info.get("is_ca") else "CERT"
        return {"key": "KEY", "csr": "CSR", "crl": "CRL", "keystore": "STORE", "bundle": "BUNDL",
                "missing": "MISS", "unreadable": "DENY"}.get(self.kind, self.kind.upper())


def is_trust_store_path(path: str) -> bool:
    return path.startswith(TRUST_STORE_PREFIXES) or any(
        fnmatch.fnmatch(path, g) for g in TRUST_STORE_GLOBS)


def loc_str(loc: dict) -> str:
    if loc["type"] == "tls":
        s = f"tls://{loc['host']}:{loc['port']}"
        if loc.get("process"):
            s += f" ({loc['process']})"
        return s
    s = loc["path"]
    if loc.get("alias"):
        s += f" [alias {loc['alias']}]"
    elif loc.get("count", 1) > 1:
        s += f" [#{loc['index'] + 1}/{loc['count']}]"
    return s


# --------------------------------------------------------------------------
# Parsing helpers
# --------------------------------------------------------------------------

def to_utc(d: dt.datetime) -> dt.datetime:
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)


def pem_blocks(data: bytes):
    """Yield (label, der_bytes, full_pem_bytes, headers_present) for each PEM block."""
    for m in PEM_RE.finditer(data):
        label = m.group(1).decode("ascii", "replace")
        lines = m.group(2).strip().splitlines()
        has_headers = any(b":" in ln for ln in lines)
        body = b"".join(ln.strip() for ln in lines if b":" not in ln)
        try:
            der = base64.b64decode(body)
        except (binascii.Error, ValueError):
            continue
        yield label, der, m.group(0), has_headers


def der_first_element(data: bytes) -> bytes:
    """Return the first DER TLV (used for OpenSSL 'TRUSTED CERTIFICATE' blobs)."""
    if len(data) < 2 or data[0] != 0x30:
        return data
    first = data[1]
    if first < 0x80:
        return data[: 2 + first]
    n = first & 0x7F
    length = int.from_bytes(data[2: 2 + n], "big")
    return data[: 2 + n + length]


def name_cn(name_str: str) -> str:
    m = re.search(r"(?:^|,)\s*CN\s*=\s*((?:[^,\\]|\\.)*)", name_str)
    if m:
        return m.group(1).strip()
    m = re.search(r"(?:^|,)\s*O\s*=\s*((?:[^,\\]|\\.)*)", name_str)
    return m.group(1).strip() if m else name_str


def describe_public_key(pk):
    if isinstance(pk, rsa.RSAPublicKey):
        ktype, bits = "RSA", pk.key_size
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        ktype, bits = f"EC ({pk.curve.name})", pk.key_size
    elif isinstance(pk, dsa.DSAPublicKey):
        ktype, bits = "DSA", pk.key_size
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        ktype, bits = "Ed25519", 256
    elif isinstance(pk, ed448.Ed448PublicKey):
        ktype, bits = "Ed448", 456
    else:
        ktype, bits = type(pk).__name__, None
    try:
        spki = pk.public_bytes(serialization.Encoding.DER,
                               serialization.PublicFormat.SubjectPublicKeyInfo)
        spki_hash = hashlib.sha256(spki).hexdigest()
    except Exception:
        spki_hash = None
    return ktype, bits, spki_hash


def _gn_str(gn) -> str:
    prefix = {
        "DNSName": "DNS", "IPAddress": "IP", "RFC822Name": "email",
        "UniformResourceIdentifier": "URI", "DirectoryName": "DirName",
        "RegisteredID": "RID", "OtherName": "otherName",
    }.get(type(gn).__name__, type(gn).__name__)
    val = gn.value
    if hasattr(val, "rfc4514_string"):
        val = val.rfc4514_string()
    elif hasattr(val, "dotted_string"):
        val = val.dotted_string
    elif isinstance(val, bytes):
        val = val.hex()
    return f"{prefix}:{val}"


def _cert_dates(cert):
    nb = getattr(cert, "not_valid_before_utc", None) or to_utc(cert.not_valid_before)
    na = getattr(cert, "not_valid_after_utc", None) or to_utc(cert.not_valid_after)
    return nb, na


def parse_cert_crypto(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    nb, na = _cert_dates(cert)
    info = {
        "subject": subject, "issuer": issuer,
        "subject_cn": name_cn(subject), "issuer_cn": name_cn(issuer),
        "serial": format(cert.serial_number, "x"),
        "version": cert.version.name,
        "not_before": nb, "not_after": na,
        "self_signed": cert.subject == cert.issuer,
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": hashlib.sha1(der).hexdigest(),
        "sans": [], "is_ca": False, "key_usage": [], "ext_key_usage": [],
        "ocsp": [], "ca_issuers": [], "crl_dp": [],
    }
    try:
        info["sig_alg"] = cert.signature_algorithm_oid._name
    except Exception:
        info["sig_alg"] = "unknown"
    try:
        h = cert.signature_hash_algorithm
        info["sig_hash"] = h.name if h else None
    except Exception:
        info["sig_hash"] = None
    try:
        info["key_type"], info["key_bits"], info["spki_sha256"] = describe_public_key(cert.public_key())
    except Exception as e:
        info["key_type"], info["key_bits"], info["spki_sha256"] = f"unparseable ({e})", None, None

    try:
        exts = list(cert.extensions)
    except Exception as e:
        info["ext_error"] = str(e)
        exts = []
    for ext in exts:
        v = ext.value
        try:
            if isinstance(v, x509.SubjectAlternativeName):
                info["sans"] = [_gn_str(g) for g in v]
            elif isinstance(v, x509.BasicConstraints):
                info["is_ca"] = v.ca
                info["path_len"] = v.path_length
            elif isinstance(v, x509.KeyUsage):
                ku = []
                for attr in ("digital_signature", "content_commitment", "key_encipherment",
                             "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign"):
                    if getattr(v, attr):
                        ku.append(attr)
                if v.key_agreement:
                    if v.encipher_only:
                        ku.append("encipher_only")
                    if v.decipher_only:
                        ku.append("decipher_only")
                info["key_usage"] = ku
            elif isinstance(v, x509.ExtendedKeyUsage):
                info["ext_key_usage"] = [getattr(o, "_name", o.dotted_string) for o in v]
            elif isinstance(v, x509.AuthorityInformationAccess):
                for d in v:
                    if d.access_method == AuthorityInformationAccessOID.OCSP:
                        info["ocsp"].append(d.access_location.value)
                    elif d.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                        info["ca_issuers"].append(d.access_location.value)
            elif isinstance(v, x509.CRLDistributionPoints):
                for dp in v:
                    for g in dp.full_name or []:
                        info["crl_dp"].append(g.value)
            elif isinstance(v, x509.SubjectKeyIdentifier):
                info["ski"] = v.digest.hex()
            elif isinstance(v, x509.AuthorityKeyIdentifier):
                if v.key_identifier:
                    info["aki"] = v.key_identifier.hex()
        except Exception:
            continue
    return info


def _openssl_date(s: str) -> dt.datetime:
    s = re.sub(r"\s+", " ", s.strip())
    return dt.datetime.strptime(s, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=UTC)


def _spki_hash_from_pem(pem: bytes):
    for label, der, _full, _h in pem_blocks(pem):
        if label == "PUBLIC KEY":
            return hashlib.sha256(der).hexdigest()
    return None


def parse_cert_openssl(der: bytes) -> dict:
    if not OPENSSL:
        raise RuntimeError("neither python 'cryptography' nor 'openssl' CLI is available")
    p = subprocess.run([OPENSSL, "x509", "-inform", "DER", "-noout", "-text", "-pubkey",
                        "-nameopt", "RFC2253"], input=der, capture_output=True, timeout=15)
    if p.returncode != 0:
        raise ValueError(p.stderr.decode(errors="replace").strip() or "openssl failed")
    t = p.stdout.decode(errors="replace")

    def grab(pattern, default=None, flags=0):
        m = re.search(pattern, t, flags)
        return m.group(1).strip() if m else default

    subject = grab(r"^\s*Subject:\s*(.*)$", "", re.M)
    issuer = grab(r"^\s*Issuer:\s*(.*)$", "", re.M)
    serial = grab(r"Serial Number:\s*\n\s*([0-9a-f:]+)") or grab(r"Serial Number:.*\(0x([0-9a-f]+)\)") or ""
    sans = grab(r"Subject Alternative Name:.*\n\s*(.*)")
    ku = grab(r"X509v3 Key Usage:.*\n\s*(.*)")
    eku = grab(r"X509v3 Extended Key Usage:.*\n\s*(.*)")
    sig = grab(r"Signature Algorithm:\s*(.*)", "unknown")
    sig_hash = None
    m = re.match(r"(md5|sha1|sha224|sha256|sha384|sha512)", sig.lower())
    if m:
        sig_hash = m.group(1)
    elif "ecdsa-with-" in sig.lower():
        sig_hash = sig.lower().split("ecdsa-with-")[1]
    bits = grab(r"Public-Key:\s*\((\d+) bit\)")
    return {
        "subject": subject, "issuer": issuer,
        "subject_cn": name_cn(subject), "issuer_cn": name_cn(issuer),
        "serial": serial.replace(":", ""),
        "version": grab(r"Version:\s*(\d+)", ""),
        "not_before": _openssl_date(grab(r"Not Before\s*:\s*(.*)")),
        "not_after": _openssl_date(grab(r"Not After\s*:\s*(.*)")),
        "self_signed": subject == issuer,
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": hashlib.sha1(der).hexdigest(),
        "sans": [s.strip().replace("IP Address:", "IP:") for s in sans.split(",")] if sans else [],
        "is_ca": "CA:TRUE" in t,
        "key_usage": [s.strip() for s in ku.split(",")] if ku else [],
        "ext_key_usage": [s.strip() for s in eku.split(",")] if eku else [],
        "ocsp": re.findall(r"OCSP - URI:(\S+)", t),
        "ca_issuers": re.findall(r"CA Issuers - URI:(\S+)", t),
        "crl_dp": re.findall(r"^\s*URI:(\S+)", t, re.M),
        "sig_alg": sig, "sig_hash": sig_hash,
        "key_type": grab(r"Public Key Algorithm:\s*(.*)", "unknown").replace("rsaEncryption", "RSA"),
        "key_bits": int(bits) if bits else None,
        "spki_sha256": _spki_hash_from_pem(p.stdout),
    }


def parse_cert(der: bytes) -> dict:
    if HAVE_CRYPTO:
        try:
            return parse_cert_crypto(der)
        except Exception:
            if not OPENSSL:
                raise
    return parse_cert_openssl(der)


def parse_private_key(data: bytes, label: str, is_pem: bool, has_headers: bool) -> dict:
    info = {"format": ("PEM " + label) if is_pem else "DER", "encrypted": False}
    if label == "ENCRYPTED PRIVATE KEY" or (has_headers and b"ENCRYPTED" in data):
        info["encrypted"] = True
        return info
    if not HAVE_CRYPTO:
        info["key_type"] = label.replace("PRIVATE KEY", "").strip() or "unknown"
        if OPENSSL:
            cmd = [OPENSSL, "pkey", "-pubout", "-passin", "pass:"] + ([] if is_pem else ["-inform", "DER"])
            p = subprocess.run(cmd, input=data, capture_output=True, timeout=15)
            if p.returncode == 0:
                info["spki_sha256"] = _spki_hash_from_pem(p.stdout)
            elif b"decrypt" in p.stderr.lower() or b"pass" in p.stderr.lower():
                info["encrypted"] = True
        return info
    try:
        if is_pem:
            key = serialization.load_pem_private_key(data, password=None)
        else:
            key = serialization.load_der_private_key(data, password=None)
    except TypeError:
        info["encrypted"] = True
        return info
    info["key_type"], info["key_bits"], info["spki_sha256"] = describe_public_key(key.public_key())
    return info


def parse_jks(data: bytes):
    """Extract certificates from a Java KeyStore (JKS). Certs are stored unencrypted."""
    entries = []
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise ValueError("truncated keystore")
        chunk = data[pos: pos + n]
        pos += n
        return chunk

    def u32():
        return struct.unpack(">I", take(4))[0]

    def utf():
        n = struct.unpack(">H", take(2))[0]
        return take(n).decode("utf-8", "replace")

    try:
        u32()
        version = u32()
        count = u32()
        for _ in range(count):
            tag = u32()
            alias = utf()
            take(8)
            if tag == 1:
                take(u32())
                certs = []
                for _ in range(u32()):
                    if version == 2:
                        utf()
                    certs.append(take(u32()))
                entries.append((alias, "private-key", certs))
            elif tag == 2:
                if version == 2:
                    utf()
                entries.append((alias, "trusted-cert", [take(u32())]))
            else:
                return entries, "contains secret-key entries (JCEKS); stopped parsing"
    except (ValueError, struct.error) as e:
        return entries, str(e)
    return entries, None


# --------------------------------------------------------------------------
# TLS probing of local listeners
# --------------------------------------------------------------------------

def listening_tcp_sockets():
    """Return list of (ip, port, inode) for listening TCP sockets from /proc/net."""
    out = []
    for fname, fam in (("/proc/net/tcp", socket.AF_INET), ("/proc/net/tcp6", socket.AF_INET6)):
        try:
            with open(fname) as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[3] != "0A":
                continue
            hexip, hexport = parts[1].split(":")
            raw = bytes.fromhex(hexip)
            if fam == socket.AF_INET:
                raw = raw[::-1]
            else:
                raw = b"".join(raw[i: i + 4][::-1] for i in range(0, 16, 4))
            out.append((socket.inet_ntop(fam, raw), int(hexport, 16), parts[9]))
    return out


def socket_owners() -> dict:
    owners = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        comm = None
        for fd in fds:
            try:
                link = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                if comm is None:
                    try:
                        with open(f"/proc/{pid}/comm") as fh:
                            comm = fh.read().strip()
                    except OSError:
                        comm = "?"
                owners.setdefault(link[8:-1], f"{comm} pid {pid}")
    return owners


def probe_tls(host: str, port: int, sni: str | None, timeout: float):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        with ctx.wrap_socket(s, server_hostname=sni) as ts:
            der = ts.getpeercert(binary_form=True)
            result = {"tls_version": ts.version(), "cipher": (ts.cipher() or ("?",))[0]}
    if not der:
        return None
    vctx = ssl.create_default_context()
    vctx.check_hostname = bool(sni)
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            with vctx.wrap_socket(s, server_hostname=sni):
                result["verified"] = True
    except ssl.SSLCertVerificationError as e:
        result["verified"] = False
        result["verify_error"] = e.verify_message or str(e)
    except (OSError, ssl.SSLError) as e:
        result["verified"] = False
        result["verify_error"] = str(e)
    return der, result


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

class Scanner:
    def __init__(self, opts, progress=None):
        self.opts = opts
        self.progress = progress
        self.findings: dict[str, Finding] = {}
        self.seen_files: set[str] = set()
        self.refs: dict[str, set] = {}
        self.stats = {"files_examined": 0, "files_parsed": 0, "unreadable_dirs": 0,
                      "parse_errors": 0, "tls_ports_probed": 0, "tls_endpoints": 0}
        self.errors: list[str] = []
        self.excludes = [os.path.normpath(e) for e in opts.exclude]
        self.skip_dirs = set() if opts.no_default_excludes else set(SKIP_DIR_NAMES)
        if not opts.include_tests:
            self.skip_dirs |= TEST_DIR_NAMES
        self._bad_certs: set[str] = set()
        self._key_cache: dict[str, dict] = {}

    # ---- registration -------------------------------------------------
    def _add(self, key, kind, title, info, loc, der=None) -> Finding:
        f = self.findings.get(key)
        if f is None:
            f = Finding(kind=kind, title=title, info=info, der=der)
            self.findings[key] = f
        if loc not in f.locations:
            f.locations.append(loc)
        return f

    def add_cert(self, der: bytes, loc: dict, quiet: bool = False):
        h = hashlib.sha256(der).hexdigest()
        existing = self.findings.get("cert:" + h)
        if existing is not None:
            if loc not in existing.locations:
                existing.locations.append(loc)
            return existing
        if h in self._bad_certs:
            return None
        try:
            info = parse_cert(der)
        except Exception as e:
            self._bad_certs.add(h)
            if quiet:
                return None
            self.stats["parse_errors"] += 1
            self.errors.append(f"{loc_str(loc)}: cannot parse certificate: {e}")
            return None
        title = info["subject_cn"] or info["subject"] or "(empty subject)"
        return self._add("cert:" + info["sha256"], "cert", title, info, loc, der)

    def add_key(self, data, label, is_pem, has_headers, loc):
        h = hashlib.sha256(data).hexdigest()
        if h not in self._key_cache:
            try:
                self._key_cache[h] = parse_private_key(data, label, is_pem, has_headers)
            except Exception as e:
                self._key_cache[h] = {"format": label, "error": str(e)}
        info = dict(self._key_cache[h])
        key = "key:" + (info.get("spki_sha256") or f"{loc_str(loc)}#{loc.get('index', 0)}")
        title = os.path.basename(loc["path"])
        return self._add(key, "key", title, info, loc)

    # ---- filesystem walk -------------------------------------------------
    def _excluded(self, path: str) -> bool:
        for e in self.excludes:
            if path == e or path.startswith(e.rstrip("/") + "/") or fnmatch.fnmatch(path, e):
                return True
        return False

    def _is_candidate(self, dirpath: str, fn: str) -> bool:
        lower = fn.lower()
        ext = os.path.splitext(lower)[1]
        if ext in CERT_EXTS or lower in CERT_NAMES or HASH_LINK_RE.match(fn):
            return True
        if self.opts.deep:
            return True
        return bool(set(dirpath.lower().split("/")) & CERTY_DIRS)

    def _tick(self):
        self.stats["files_examined"] += 1
        if self.progress:
            self.progress(self.stats)

    def walk(self):
        for root in self.opts.paths:
            root = os.path.abspath(root)
            if os.path.isfile(root):
                self.scan_file(root, forced=True)
                continue
            if not os.path.isdir(root) or self._excluded(root):
                continue

            def onerror(err):
                self.stats["unreadable_dirs"] += 1

            for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
                dirnames[:] = [d for d in dirnames
                               if d.lower() not in self.skip_dirs and not self._excluded(os.path.join(dirpath, d))]
                for fn in filenames:
                    if self._is_candidate(dirpath, fn):
                        path = os.path.join(dirpath, fn)
                        if not self._excluded(path):
                            self.scan_file(path)

    def scan_file(self, path: str, forced: bool = False):
        real = os.path.realpath(path)
        if real in self.seen_files:
            return
        self.seen_files.add(real)
        self._tick()
        try:
            st = os.stat(real)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
            return
        ext = os.path.splitext(real.lower())[1]
        strong = forced or ext in CERT_EXTS or os.path.basename(real).lower() in CERT_NAMES
        limit = self.opts.max_size if strong else min(self.opts.max_size, 1024 * 1024)
        if st.st_size > limit:
            return
        try:
            with open(real, "rb") as fh:
                data = fh.read()
        except PermissionError:
            if strong:
                self._add("deny:" + real, "unreadable", os.path.basename(real),
                          {"reason": "permission denied"}, self._file_loc(real, st))
            return
        except OSError:
            return
        base = self._file_loc(real, st)
        if real != os.path.abspath(path):
            base["found_as"] = path
        if self.parse_data(real, data, ext, base):
            self.stats["files_parsed"] += 1

    @staticmethod
    def _file_loc(path, st) -> dict:
        return {"type": "file", "path": path, "index": 0, "count": 1,
                "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}

    def parse_data(self, path: str, data: bytes, ext: str, base: dict) -> bool:
        if b"-----BEGIN " in data:
            blocks = list(pem_blocks(data))
            certish = [b for b in blocks if b[0] in (
                "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")]
            is_bundle = len(certish) >= BUNDLE_MIN_CERTS
            found = False
            members = []
            for i, (label, der, full, has_headers) in enumerate(blocks):
                loc = dict(base, index=i, count=len(blocks) if len(certish) > 1 else 1)
                if is_bundle:
                    loc["bundle"] = True
                found |= self.handle_pem(label, der, full, has_headers, loc)
                if is_bundle and label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                    members.append(hashlib.sha256(
                        der_first_element(der) if label == "TRUSTED CERTIFICATE" else der).hexdigest())
            if is_bundle:
                self.add_bundle(path, "PEM CA bundle", members, base)
            return found
        if data[:4] == b"\xfe\xed\xfe\xed":
            return self.handle_jks(data, base)
        if data[:4] == b"\xce\xce\xce\xce":
            self._add("ks:" + path, "keystore", os.path.basename(path),
                      {"format": "JCEKS", "note": "JCEKS keystore; inspect with keytool -list -v"}, base)
            return True
        if data[:1] != b"\x30":
            return False
        if ext in (".p12", ".pfx", ".jks", ".keystore", ".truststore") or \
                os.path.basename(path).lower() == "cacerts":
            return self.handle_pkcs12(data, base)
        if ext in (".p7b", ".p7c") and HAVE_CRYPTO:
            try:
                certs = pkcs7.load_der_pkcs7_certificates(data)
            except Exception:
                certs = []
            for i, c in enumerate(certs):
                self.add_cert(c.public_bytes(serialization.Encoding.DER),
                              dict(base, index=i, count=len(certs)))
            return bool(certs)
        if self.add_cert(data, base, quiet=True) is not None:
            return True
        if HAVE_CRYPTO:
            if ext == ".crl" and self.handle_crl(data, base, pem=False):
                return True
            if ext in (".csr", ".req") and self.handle_csr(data, base, pem=False):
                return True
            if ext in (".key", ".der", ".pk8"):
                try:
                    self.add_key(data, "PRIVATE KEY", False, False, base)
                    return True
                except Exception:
                    pass
            if ext not in (".crt", ".cer", ".der", ".key"):
                return self.handle_pkcs12(data, base, quiet=True)
        return False

    def handle_pem(self, label, der, full, has_headers, loc) -> bool:
        if label in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"):
            if label == "TRUSTED CERTIFICATE":
                der = der_first_element(der)
            return self.add_cert(der, loc) is not None
        if label.endswith("PRIVATE KEY") and "OPENSSH" not in label:
            self.add_key(full, label, True, has_headers, loc)
            return True
        if label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
            return self.handle_csr(der, loc, pem=False)
        if label == "X509 CRL":
            return self.handle_crl(der, loc, pem=False)
        if label == "PKCS7" and HAVE_CRYPTO:
            try:
                certs = pkcs7.load_der_pkcs7_certificates(der)
            except Exception:
                return False
            for i, c in enumerate(certs):
                self.add_cert(c.public_bytes(serialization.Encoding.DER),
                              dict(loc, index=i, count=len(certs)))
            return bool(certs)
        return False

    def add_bundle(self, path, fmt, members, base):
        self._add("bundle:" + path, "bundle", os.path.basename(path),
                  {"format": fmt, "members": members}, base)

    def handle_csr(self, der, loc, pem=False) -> bool:
        if not HAVE_CRYPTO:
            self._add("csr:" + hashlib.sha256(der).hexdigest(), "csr",
                      os.path.basename(loc["path"]), {}, loc)
            return True
        try:
            csr = x509.load_der_x509_csr(der)
        except Exception:
            return False
        subj = csr.subject.rfc4514_string()
        info = {"subject": subj, "subject_cn": name_cn(subj)}
        try:
            info["key_type"], info["key_bits"], info["spki_sha256"] = describe_public_key(csr.public_key())
        except Exception:
            pass
        try:
            san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            info["sans"] = [_gn_str(g) for g in san.value]
        except Exception:
            info["sans"] = []
        self._add("csr:" + hashlib.sha256(der).hexdigest(), "csr", info["subject_cn"] or subj, info, loc)
        return True

    def handle_crl(self, der, loc, pem=False) -> bool:
        if not HAVE_CRYPTO:
            return False
        try:
            crl = x509.load_der_x509_crl(der)
        except Exception:
            return False
        issuer = crl.issuer.rfc4514_string()
        lu = getattr(crl, "last_update_utc", None) or to_utc(crl.last_update)
        nu = getattr(crl, "next_update_utc", None) or (to_utc(crl.next_update) if crl.next_update else None)
        info = {"issuer": issuer, "issuer_cn": name_cn(issuer), "last_update": lu,
                "next_update": nu, "revoked_count": len(list(crl))}
        self._add("crl:" + hashlib.sha256(der).hexdigest(), "crl", name_cn(issuer), info, loc)
        return True

    def handle_jks(self, data, base) -> bool:
        entries, err = parse_jks(data)
        n_priv = sum(1 for e in entries if e[1] == "private-key")
        info = {"format": "JKS", "entries": len(entries), "private_key_entries": n_priv,
                "note": "Certificates extracted without password; private keys not inspected."}
        if err:
            info["parse_error"] = err
        self._add("ks:" + base["path"], "keystore", os.path.basename(base["path"]), info, base)
        is_bundle = n_priv == 0 and len(entries) >= BUNDLE_MIN_CERTS
        members = []
        for alias, _etype, certs in entries:
            for der in certs:
                self.add_cert(der, dict(base, alias=alias, bundle=is_bundle))
                members.append(hashlib.sha256(der).hexdigest())
        if is_bundle:
            ks = self.findings["ks:" + base["path"]]
            ks.kind, ks.info["members"] = "bundle", members
        return True

    def handle_pkcs12(self, data, base, quiet=False) -> bool:
        path = base["path"]
        if not HAVE_CRYPTO:
            if quiet:
                return False
            self._add("ks:" + path, "keystore", os.path.basename(path),
                      {"format": "PKCS#12", "note": "install python3-cryptography to inspect"}, base)
            return True
        for pw in (None, b"", b"changeit", b"changeme", b"password"):
            try:
                key, cert, extra = pkcs12.load_key_and_certificates(data, pw)
            except Exception:
                continue
            pw_desc = "no password" if not pw else f"default password '{pw.decode()}'"
            info = {"format": "PKCS#12", "password": pw_desc, "has_private_key": key is not None,
                    "cert_count": (1 if cert else 0) + len(extra or [])}
            ks = self._add("ks:" + path, "keystore", os.path.basename(path), info, base)
            if key is not None:
                ks.info["weak_password_with_key"] = True
                kt, kb, spki = describe_public_key(key.public_key())
                self._add("key:" + (spki or path), "key", os.path.basename(path),
                          {"format": "PKCS#12", "encrypted": False, "key_type": kt,
                           "key_bits": kb, "spki_sha256": spki}, base)
            all_certs = ([cert] if cert else []) + list(extra or [])
            for i, c in enumerate(all_certs):
                self.add_cert(c.public_bytes(serialization.Encoding.DER),
                              dict(base, index=i, count=len(all_certs)))
            return True
        if quiet:
            return False
        self._add("ks:" + path, "keystore", os.path.basename(path),
                  {"format": "PKCS#12 / keystore", "password": "unknown (locked)",
                   "note": "Password protected; contents not inspected."}, base)
        return True

    # ---- config references ---------------------------------------------
    def scan_configs(self):
        candidates = []
        for d in CONFIG_DIRS:
            if os.path.isdir(d):
                for dirpath, _dirs, files in os.walk(d, onerror=lambda e: None):
                    candidates.extend(os.path.join(dirpath, f) for f in files)
        try:
            candidates.extend(os.path.join("/etc", f) for f in os.listdir("/etc")
                              if f.endswith((".conf", ".cnf", ".cfg", ".ini")))
        except OSError:
            pass
        for cfg in candidates:
            try:
                if not os.path.isfile(cfg) or os.path.getsize(cfg) > 512 * 1024:
                    continue
                with open(cfg, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\0" in raw[:2048] or b"-----BEGIN " in raw:
                continue
            for lineno, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                s = line.strip()
                if not s or s.startswith(("#", ";", "//")):
                    continue
                for m in REF_PATH_RE.finditer(s):
                    self.refs.setdefault(m.group(1), set()).add(f"{cfg}:{lineno}")

    def resolve_refs(self):
        for path in sorted(self.refs):
            if self._excluded(path):
                continue
            try:
                exists = os.path.exists(path)
            except OSError:
                exists = False
            if not exists:
                parent_ok = os.access(os.path.dirname(path) or "/", os.X_OK)
                if parent_ok:
                    self._add("missing:" + path, "missing", os.path.basename(path),
                              {"referenced_by": sorted(self.refs[path])},
                              {"type": "file", "path": path, "index": 0, "count": 1})
                continue
            self.scan_file(path, forced=True)

    # ---- network ---------------------------------------------------------
    def probe_endpoints(self):
        targets = {}
        if not self.opts.no_probe:
            owners = socket_owners()
            for ip, port, inode in listening_tcp_sockets():
                if ip in ("0.0.0.0", "::"):
                    host = "127.0.0.1" if ip == "0.0.0.0" else "::1"
                else:
                    host = ip
                if ip == "::" and ("127.0.0.1", port) in targets:
                    continue
                targets.setdefault((host, port), (None, owners.get(inode)))
        for t in self.opts.target:
            host, _, port = t.rpartition(":")
            if not host or not port.isdigit():
                self.errors.append(f"bad --target {t!r}; expected host:port")
                continue
            host = host.strip("[]")
            targets[(host, int(port))] = (host, None)
        if not targets:
            return
        self.stats["tls_ports_probed"] = len(targets)

        def work(item):
            (host, port), (sni, proc) = item
            try:
                return item, probe_tls(host, port, sni, self.opts.timeout)
            except Exception:
                return item, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            for ((host, port), (sni, proc)), res in pool.map(work, targets.items()):
                if not res:
                    continue
                der, meta = res
                self.stats["tls_endpoints"] += 1
                loc = {"type": "tls", "host": host, "port": port, "process": proc, "sni": sni, **meta}
                if proc:
                    unit = systemd_unit(proc.rsplit(" ", 1)[-1])
                    if unit:
                        loc["unit"] = unit
                self.add_cert(der, loc)

    # ---- analysis ------------------------------------------------------
    def evaluate(self, now: dt.datetime):
        warn_days, crit_days = self.opts.warn_days, self.opts.crit_days
        certs = [f for f in self.findings.values() if f.kind == "cert"]
        keys = [f for f in self.findings.values() if f.kind == "key"]
        by_subject = {}
        for c in certs:
            by_subject.setdefault(c.info["subject"], []).append(c)
        by_spki = {}
        for c in certs:
            if c.info.get("spki_sha256"):
                by_spki.setdefault(c.info["spki_sha256"], []).append(c)

        for f in self.findings.values():
            refs = set(f.info.get("referenced_by", []))
            for loc in f.locations:
                if loc["type"] == "file":
                    refs |= self.refs.get(loc["path"], set())
                    refs |= self.refs.get(loc.get("found_as", ""), set())
            f.info["referenced_by"] = sorted(refs)

        for k in keys:
            matches = by_spki.get(k.info.get("spki_sha256"), []) if k.info.get("spki_sha256") else []
            k.info["matching_certs"] = [f"{c.title} (expires {fmt_date(c.info['not_after'])})"
                                        for c in matches]
            for c in matches:
                c.info.setdefault("private_keys", [])
                for loc in k.locations:
                    if loc_str(loc) not in c.info["private_keys"]:
                        c.info["private_keys"].append(loc_str(loc))
            for loc in k.locations:
                if loc["type"] != "file" or "mode" not in loc:
                    continue
                mode = loc["mode"]
                if mode & stat.S_IROTH:
                    k.add_issue(SEV_CRIT, f"Private key is world-readable ({mode:04o}): {loc['path']}")
                if mode & stat.S_IWOTH:
                    k.add_issue(SEV_CRIT, f"Private key is world-writable ({mode:04o}): {loc['path']}")
                if mode & stat.S_IWGRP:
                    k.add_issue(SEV_WARN, f"Private key is group-writable ({mode:04o}): {loc['path']}")
            if k.info.get("error"):
                k.add_issue(SEV_INFO, f"Could not parse key: {k.info['error']}")
            elif k.info.get("encrypted"):
                k.add_issue(SEV_INFO, "Key is encrypted; cannot match to a certificate")
            elif k.info.get("spki_sha256") and not matches:
                k.add_issue(SEV_INFO, "No matching certificate found on this system")
            kt, kb = k.info.get("key_type", ""), k.info.get("key_bits")
            if kb and ((kt == "RSA" and kb < 2048) or (kt == "DSA")):
                k.add_issue(SEV_WARN, f"Weak key: {kt} {kb} bits")

        for c in certs:
            i = c.info
            na, nb = i["not_after"], i["not_before"]
            days = (na - now).total_seconds() / 86400
            if na < now:
                c.add_issue(SEV_CRIT, f"Expired {fmt_days(-days)} ago ({fmt_date(na)})")
            elif days <= crit_days:
                c.add_issue(SEV_CRIT, f"Expires in {fmt_days(days)} ({fmt_date(na)})")
            elif days <= warn_days:
                c.add_issue(SEV_WARN, f"Expires in {fmt_days(days)} ({fmt_date(na)})")
            if nb > now:
                c.add_issue(SEV_WARN, f"Not yet valid (valid from {fmt_date(nb)})")
            kt, kb = i.get("key_type", ""), i.get("key_bits")
            if kb and ((kt.startswith("RSA") and kb < 2048) or kt.startswith("DSA")
                       or (kt.startswith("EC") and kb < 224)):
                c.add_issue(SEV_WARN, f"Weak public key: {kt} {kb} bits")
            if i.get("sig_hash") in ("md5", "sha1") and not i["self_signed"]:
                c.add_issue(SEV_WARN, f"Weak signature algorithm: {i['sig_alg']}")
            served = any(loc["type"] == "tls" for loc in c.locations)
            if i["self_signed"] and (not i["is_ca"] or i["sans"] or served):
                c.add_issue(SEV_WARN, "Self-signed certificate used as an end-entity/server certificate")
            if not i["is_ca"] and not i["sans"]:
                c.add_issue(SEV_INFO, "No Subject Alternative Name (hostname validation will fail in modern clients)")
            life = (na - nb).days
            i["lifetime_days"] = life
            if not i["is_ca"] and not i["self_signed"] and life > 398:
                c.add_issue(SEV_INFO, f"Validity period of {life} days exceeds the 398-day public CA limit")
            issuers = [x for x in by_subject.get(i["issuer"], []) if x is not c]
            i["issuer_found"] = [f"{x.title} (expires {fmt_date(x.info['not_after'])})" for x in issuers]
            for loc in c.locations:
                if loc["type"] == "file" and loc.get("mode", 0) & stat.S_IWOTH:
                    c.add_issue(SEV_WARN, f"Certificate file is world-writable: {loc['path']}")
                if loc["type"] == "tls":
                    ep = f"{loc['host']}:{loc['port']}"
                    if loc.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                        c.add_issue(SEV_WARN, f"{ep} negotiated obsolete protocol {loc['tls_version']}")
                    if loc.get("verified") is False:
                        c.add_issue(SEV_INFO, f"{ep} not trusted by system CA store: {loc.get('verify_error')}")

        for f in self.findings.values():
            if f.kind == "missing":
                f.add_issue(SEV_WARN, "Referenced in configuration but the file does not exist")
            elif f.kind == "unreadable":
                f.add_issue(SEV_INFO, "Permission denied (run as root for a complete audit)")
            elif f.kind == "crl":
                nu = f.info.get("next_update")
                if nu and nu < now:
                    f.add_issue(SEV_WARN, f"CRL is stale (nextUpdate {fmt_date(nu)})")
            elif f.kind == "keystore":
                if f.info.get("weak_password_with_key"):
                    f.add_issue(SEV_WARN, f"Keystore with private key opens with {f.info['password']}")
                if f.info.get("parse_error"):
                    f.add_issue(SEV_INFO, f"Partial parse: {f.info['parse_error']}")
            elif f.kind == "csr":
                f.add_issue(SEV_INFO, "Certificate signing request")
            elif f.kind == "bundle":
                mem = [self.findings.get("cert:" + h) for h in f.info.get("members", [])]
                mem = [m for m in mem if m is not None]
                expired = [m for m in mem if m.info["not_after"] < now]
                soon = [m for m in mem if now <= m.info["not_after"] <= now + dt.timedelta(days=warn_days)]
                f.info.update(cert_count=len(mem), expired_count=len(expired),
                              expiring_count=len(soon))
                if mem:
                    f.info["newest_issued"] = max(m.info["not_before"] for m in mem)
                system = all(is_trust_store_path(loc["path"]) for loc in f.locations)
                if expired:
                    f.add_issue(SEV_INFO if system else SEV_WARN,
                                f"{len(expired)} of {len(mem)} CA certificates are expired "
                                f"(bundle is likely outdated)")
                if soon:
                    f.add_issue(SEV_INFO, f"{len(soon)} certificates expire within {warn_days} days")

    def run(self) -> "Report":
        start = time.time()
        if not self.opts.no_configs:
            self.scan_configs()
        self.walk()
        if not self.opts.no_configs:
            self.resolve_refs()
        self.probe_endpoints()
        now = dt.datetime.now(UTC)
        self.evaluate(now)
        self.stats["duration_s"] = round(time.time() - start, 2)
        return Report(findings=list(self.findings.values()), stats=self.stats,
                      errors=self.errors, now=now, opts=self.opts)


@dataclass
class Report:
    findings: list
    stats: dict
    errors: list
    now: dt.datetime
    opts: argparse.Namespace

    @property
    def by_key(self) -> dict:
        if not hasattr(self, "_by_key"):
            self._by_key = {"cert:" + f.info["sha256"]: f for f in self.findings if f.kind == "cert"}
        return self._by_key

    @property
    def host(self) -> str:
        return socket.gethostname()

    def counts(self, findings=None) -> dict:
        c = {s: 0 for s in SEV_NAMES}
        for f in findings if findings is not None else self.findings:
            c[f.severity] += 1
        return c


# --------------------------------------------------------------------------
# Formatting
# --------------------------------------------------------------------------

def fmt_date(d) -> str:
    return d.strftime("%Y-%m-%d") if d else "-"


def fmt_dt(d) -> str:
    return d.strftime("%Y-%m-%d %H:%M:%S UTC") if d else "-"


def fmt_days(days: float) -> str:
    days = abs(days)
    if days < 1:
        return f"{days * 24:.0f} hours"
    if days < 90:
        return f"{int(days)} days"
    return f"{int(days)} days (~{days / 365.25:.1f} years)"


def fmt_fp(h: str) -> str:
    return ":".join(h[i: i + 2] for i in range(0, len(h), 2)).upper()


def owner_str(uid, gid) -> str:
    try:
        u = pwd.getpwuid(uid).pw_name
    except KeyError:
        u = str(uid)
    try:
        g = grp.getgrgid(gid).gr_name
    except KeyError:
        g = str(gid)
    return f"{u}:{g}"


def sort_key(name: str, now):
    def days(f):
        d = f.days_left(now)
        return d if d is not None else float("inf")

    return {
        "severity": lambda f: (-f.severity, days(f), f.title.lower()),
        "expiry": lambda f: (days(f), f.title.lower()),
        "name": lambda f: (f.title.lower(),),
        "location": lambda f: (loc_str(f.locations[0]) if f.locations else "",),
        "type": lambda f: (f.kind_label, -f.severity, days(f)),
    }[name]


FILTER_FIELDS = ("name", "subject", "issuer", "san", "path", "type", "sev")


def parse_filter(text: str) -> list:
    """Parse filter text into [(negate, field_or_None, value)].

    Terms are ANDed. '-term' or '!term' excludes, "quoted phrases" match literally,
    and field:value limits a term to one field (name, subject, issuer, san, path, type, sev).
    """
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    terms = []
    for tok in tokens:
        neg = tok[:1] in ("-", "!") and len(tok) > 1
        if neg:
            tok = tok[1:]
        field_name = None
        head, sep, rest = tok.partition(":")
        if sep and head.lower() in FILTER_FIELDS:
            field_name, tok = head.lower(), rest
        if tok:
            terms.append((neg, field_name, tok.lower()))
    return terms


def _filter_fields(f: Finding) -> dict:
    return {
        "name": f.title, "subject": f.info.get("subject", ""), "issuer": f.info.get("issuer", ""),
        "san": " ".join(f.info.get("sans") or []), "type": f.kind_label, "sev": SEV_NAMES[f.severity],
    }


def filter_match(f: Finding, terms: list) -> bool:
    """Negated path terms hide an item only if *every* location matches one of them."""
    if not terms:
        return True
    fields = _filter_fields(f)
    paths = [loc_str(x).lower() for x in f.locations]
    everything = " ".join(list(fields.values()) + [f.info.get("sha256", "")] + paths).lower()
    excluded_paths = [v for neg, name, v in terms if neg and name == "path"]
    if excluded_paths and paths and all(any(v in p for v in excluded_paths) for p in paths):
        return False
    for neg, name, val in terms:
        if name == "path":
            if not neg and not any(val in p for p in paths):
                return False
            continue
        if name in ("type", "sev"):
            found = fields[name].lower().startswith(val)
        else:
            found = val in (fields[name].lower() if name else everything)
        if found == neg:
            return False
    return True


def preferred_locations(f: Finding, terms) -> list:
    """Order locations so ones excluded by negated path terms come last."""
    excluded = [v for neg, name, v in terms or [] if neg and name in ("path", None)]
    if not excluded:
        return f.locations
    def hidden(loc):
        return any(v in loc_str(loc).lower() for v in excluded)
    return sorted(f.locations, key=hidden)


def row_fields(f: Finding, now, terms=None):
    d = f.days_left(now)
    days = "-" if d is None else str(int(d)) if d >= 0 else f"-{int(-d)}"
    locs = preferred_locations(f, terms)
    loc = loc_str(locs[0]) if locs else ""
    if len(f.locations) > 1:
        loc += f"  (+{len(f.locations) - 1} more)"
    return SEV_NAMES[f.severity], days, fmt_date(f.expiry), f.kind_label, f.title, loc


def detail_lines(f: Finding, report: Report):
    """Return list of (text, style) where style in {'h','k','crit','warn','info','ok',''}."""
    now = report.now
    i = f.info
    out = []

    def kv(k, v, style=""):
        if v is None or v == "" or v == []:
            return
        if isinstance(v, (list, tuple)):
            out.append((f"  {k + ':':<20}{v[0]}", style))
            for extra in v[1:]:
                out.append((f"  {'':<20}{extra}", style))
        else:
            out.append((f"  {k + ':':<20}{v}", style))

    kind_names = {"cert": "Certificate", "key": "Private key", "bundle": "CA bundle", "csr": "Certificate signing request",
                  "crl": "Certificate revocation list", "keystore": "Keystore",
                  "missing": "Missing file", "unreadable": "Unreadable file"}
    out.append((f"{kind_names.get(f.kind, f.kind)}: {f.title}", "h"))
    out.append(("", ""))
    sev_style = {SEV_CRIT: "crit", SEV_WARN: "warn", SEV_INFO: "info", SEV_OK: "ok"}
    out.append(("Status", "h"))
    if f.issues:
        for sev, msg in sorted(f.issues, key=lambda x: -x[0]):
            out.append((f"  [{SEV_NAMES[sev]}] {msg}", sev_style[sev]))
    else:
        out.append(("  [OK] No issues found", "ok"))
    out.append(("", ""))

    if f.kind == "cert":
        days = f.days_left(now)
        left = (f"expired {fmt_days(-days)} ago" if days < 0 else f"{fmt_days(days)} remaining")
        out.append(("Certificate", "h"))
        kv("Subject", i["subject"])
        kv("Issuer", i["issuer"])
        kv("Serial", i.get("serial"))
        kv("Valid from", fmt_dt(i["not_before"]))
        kv("Valid until", f"{fmt_dt(i['not_after'])}  ({left})",
           sev_style[SEV_CRIT if days < report.opts.crit_days else
                     SEV_WARN if days < report.opts.warn_days else SEV_OK])
        kv("Lifetime", f"{i.get('lifetime_days')} days")
        kv("Public key", f"{i.get('key_type')} {i.get('key_bits') or ''}".strip())
        kv("Signature", i.get("sig_alg"))
        kv("CA", ("yes" + (f" (pathlen {i['path_len']})" if i.get("path_len") is not None else ""))
           if i["is_ca"] else "no")
        kv("Self-signed", "yes" if i["self_signed"] else "no")
        kv("Trust store", "yes (system CA bundle)" if f.trust_store else None)
        kv("Key usage", ", ".join(i.get("key_usage") or []))
        kv("Extended usage", ", ".join(i.get("ext_key_usage") or []))
        out.append(("", ""))
        out.append(("Subject Alternative Names", "h"))
        if i["sans"]:
            out.extend((f"  {s}", "") for s in i["sans"])
        else:
            out.append(("  (none)", ""))
        out.append(("", ""))
        out.append(("Chain / related", "h"))
        kv("Issuer on system", i.get("issuer_found") or ("(self)" if i["self_signed"] else "not found"))
        kv("Private key", i.get("private_keys") or "not found")
        kv("OCSP", i.get("ocsp"))
        kv("CA issuers", i.get("ca_issuers"))
        kv("CRL", i.get("crl_dp"))
        kv("Subject key ID", fmt_fp(i["ski"]) if i.get("ski") else None)
        kv("Authority key ID", fmt_fp(i["aki"]) if i.get("aki") else None)
        out.append(("", ""))
        out.append(("Fingerprints", "h"))
        kv("SHA-256", fmt_fp(i["sha256"]))
        kv("SHA-1", fmt_fp(i["sha1"]))
    elif f.kind == "key":
        out.append(("Private key", "h"))
        kv("Format", i.get("format"))
        kv("Type", f"{i.get('key_type', 'unknown')} {i.get('key_bits') or ''}".strip())
        kv("Encrypted", "yes" if i.get("encrypted") else "no")
        kv("Matching certs", i.get("matching_certs") or "none found")
        kv("Public key hash", i.get("spki_sha256"))
    elif f.kind == "csr":
        out.append(("Signing request", "h"))
        kv("Subject", i.get("subject"))
        kv("Public key", f"{i.get('key_type', '')} {i.get('key_bits') or ''}".strip())
        kv("SANs", i.get("sans"))
    elif f.kind == "crl":
        out.append(("Revocation list", "h"))
        kv("Issuer", i.get("issuer"))
        kv("Last update", fmt_dt(i.get("last_update")))
        kv("Next update", fmt_dt(i.get("next_update")))
        kv("Revoked certs", i.get("revoked_count"))
    elif f.kind == "keystore":
        out.append(("Keystore", "h"))
        for k in ("format", "password", "entries", "private_key_entries", "cert_count",
                  "has_private_key", "note", "parse_error"):
            kv(k.replace("_", " ").capitalize(), i.get(k))
    elif f.kind == "bundle":
        out.append(("CA bundle", "h"))
        kv("Format", i.get("format"))
        kv("Certificates", i.get("cert_count"))
        kv("Expired", i.get("expired_count"), "warn" if i.get("expired_count") else "")
        kv("Expiring soon", i.get("expiring_count"))
        kv("Newest issued", fmt_date(i.get("newest_issued")))
        out.append(("", ""))
        out.append(("Members (soonest expiry first)", "h"))
        mem = [report.by_key.get("cert:" + h) for h in i.get("members", [])]
        mem = sorted((m for m in mem if m), key=lambda m: m.info["not_after"])
        for m in mem:
            d = m.days_left(now)
            out.append((f"  {fmt_date(m.info['not_after'])} {int(d):>7}d  {m.title}",
                        "crit" if d < 0 else "warn" if d < report.opts.warn_days else ""))
    elif f.kind == "unreadable":
        kv("Reason", i.get("reason"))

    if i.get("referenced_by"):
        out.append(("", ""))
        out.append(("Referenced by configuration", "h"))
        out.extend((f"  {r}", "") for r in i["referenced_by"])

    out.append(("", ""))
    out.append((f"Locations ({len(f.locations)})", "h"))
    for loc in f.locations:
        out.append((f"  {loc_str(loc)}", "k"))
        if loc["type"] == "file":
            if loc.get("found_as"):
                out.append((f"      found via symlink {loc['found_as']}", ""))
            if "mode" in loc:
                out.append((f"      mode {loc['mode']:04o}  owner {owner_str(loc['uid'], loc['gid'])}", ""))
        else:
            out.append((f"      {loc.get('tls_version')}  {loc.get('cipher')}", ""))
            v = loc.get("verified")
            out.append((f"      verified by system trust store: "
                        f"{'yes' if v else 'no - ' + str(loc.get('verify_error'))}",
                        "ok" if v else "warn"))
    return out


def openssl_text(f: Finding):
    if not OPENSSL:
        return ["openssl command not found"]
    if f.kind != "cert" or not f.der:
        return ["Raw view is only available for certificates"]
    p = subprocess.run([OPENSSL, "x509", "-inform", "DER", "-noout", "-text"],
                       input=f.der, capture_output=True, timeout=15)
    return (p.stdout or p.stderr).decode(errors="replace").splitlines()


def pem_text(f: Finding):
    if f.kind != "cert" or not f.der:
        return ["PEM view is only available for certificates"]
    b64 = base64.b64encode(f.der).decode()
    return ["-----BEGIN CERTIFICATE-----"] + textwrap.wrap(b64, 64) + ["-----END CERTIFICATE-----"]


def visible_findings(report: Report, show_trust: bool):
    terms = parse_filter(getattr(report.opts, "filter", None) or "")
    return [f for f in report.findings if (show_trust or not f.trust_store) and filter_match(f, terms)]


def text_report(report: Report, show_trust: bool, out=sys.stdout):
    items = sorted(visible_findings(report, show_trust), key=sort_key("severity", report.now))
    hidden = 0 if show_trust else sum(1 for f in report.findings if f.trust_store)
    filtered = len(report.findings) - hidden - len(items)
    c = report.counts(items)
    print(f"Certificate audit for {report.host} at {fmt_dt(report.now)}", file=out)
    notes = []
    if hidden:
        notes.append(f"{hidden} trust-store/bundle CA certs hidden; use --show-trust-store")
    if report.opts.filter:
        notes.append(f"{filtered} filtered out by {report.opts.filter!r}")
    print(f"Items: {len(items)}  CRIT {c[SEV_CRIT]}  WARN {c[SEV_WARN]}  INFO {c[SEV_INFO]}  "
          f"OK {c[SEV_OK]}" + (f"  ({'; '.join(notes)})" if notes else ""), file=out)
    print(f"Scanned {report.stats['files_examined']} files in {report.stats['duration_s']}s, "
          f"{report.stats['tls_endpoints']}/{report.stats['tls_ports_probed']} ports spoke TLS", file=out)
    if os.geteuid() != 0:
        print("Note: not running as root; some files and processes are not visible.", file=out)
    print(file=out)
    hdr = f"{'SEV':<5}{'DAYS':>7}  {'EXPIRES':<11}{'TYPE':<6}{'NAME':<40}  LOCATION"
    print(hdr, file=out)
    print("-" * len(hdr), file=out)
    for f in items:
        sev, days, exp, kind, name, loc = row_fields(f, report.now, parse_filter(report.opts.filter or ""))
        name = name if len(name) <= 40 else name[:37] + "..."
        print(f"{sev:<5}{days:>7}  {exp:<11}{kind:<6}{name:<40}  {loc}", file=out)
    flagged = [f for f in items if f.severity >= SEV_WARN]
    if flagged:
        print("\nIssues (WARN and above)", file=out)
        for f in flagged:
            print(f"\n  {f.kind_label} {f.title}", file=out)
            for loc in f.locations[:5]:
                print(f"    at {loc_str(loc)}", file=out)
            for sev, msg in sorted(f.issues, key=lambda x: -x[0]):
                if sev >= SEV_WARN:
                    print(f"    [{SEV_NAMES[sev]}] {msg}", file=out)
    if report.errors:
        print(f"\n{len(report.errors)} parse errors (use --verbose to list)", file=out)
        if report.opts.verbose:
            for e in report.errors:
                print(f"  {e}", file=out)


def json_default(o):
    if isinstance(o, dt.datetime):
        return o.isoformat()
    if isinstance(o, (set, tuple)):
        return list(o)
    if isinstance(o, bytes):
        return o.hex()
    return str(o)


def json_report(report: Report, show_trust: bool, out=sys.stdout):
    items = sorted(visible_findings(report, show_trust), key=sort_key("severity", report.now))
    data = {
        "host": report.host, "generated": report.now.isoformat(), "stats": report.stats,
        "findings": [{
            "kind": f.kind, "title": f.title, "severity": SEV_NAMES[f.severity],
            "trust_store": f.trust_store,
            "days_left": None if f.days_left(report.now) is None else round(f.days_left(report.now), 1),
            "issues": [{"severity": SEV_NAMES[s], "message": m} for s, m in f.issues],
            "info": f.info, "locations": f.locations,
            "pem": "\n".join(pem_text(f)) if f.kind == "cert" and f.der else None,
        } for f in items],
        "errors": report.errors,
    }
    json.dump(data, out, indent=2, default=json_default)
    out.write("\n")


# --------------------------------------------------------------------------
# Certificate replacement
# --------------------------------------------------------------------------

CERT_LABELS = ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")
KEYSTORE_EXTS = (".p12", ".pfx", ".jks", ".keystore", ".truststore")
# (config path prefix, systemd unit, config-test command)
SERVICE_HINTS = [
    ("/etc/nginx", "nginx.service", ["nginx", "-t"]),
    ("/etc/apache2", "apache2.service", ["apache2ctl", "configtest"]),
    ("/etc/httpd", "httpd.service", ["apachectl", "configtest"]),
    ("/etc/haproxy", "haproxy.service", ["haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg"]),
    ("/etc/postfix", "postfix.service", ["postfix", "check"]),
    ("/etc/dovecot", "dovecot.service", ["doveconf", "-n"]),
    ("/etc/lighttpd", "lighttpd.service", ["lighttpd", "-tt", "-f", "/etc/lighttpd/lighttpd.conf"]),
    ("/etc/caddy", "caddy.service", ["caddy", "validate", "--config", "/etc/caddy/Caddyfile"]),
    ("/etc/squid", "squid.service", ["squid", "-k", "parse"]),
    ("/etc/mysql", "mysql.service", None),
    ("/etc/postgresql", "postgresql.service", None),
    ("/etc/openvpn", "openvpn.service", None),
    ("/etc/grafana", "grafana-server.service", None),
    ("/etc/cockpit", "cockpit.service", None),
    ("/etc/redis", "redis-server.service", None),
    ("/etc/rabbitmq", "rabbitmq-server.service", None),
    ("/etc/mosquitto", "mosquitto.service", None),
    ("/etc/exim4", "exim4.service", None),
    ("/etc/stunnel", "stunnel4.service", None),
    ("/etc/xrdp", "xrdp.service", None),
    ("/etc/vsftpd.conf", "vsftpd.service", None),
    ("/etc/traefik", "traefik.service", None),
]


class ReplaceError(Exception):
    pass


@dataclass
class Target:
    path: str
    kind: str  # "cert" or "key"
    action: str = ""
    new_data: bytes | None = None
    orig_sha: str | None = None
    st: os.stat_result | None = None
    enabled: bool = True
    selectable: bool = True
    reason: str = ""


@dataclass
class ReplacePlan:
    old: Finding
    new_cert_path: str
    new_ders: list
    new_infos: list
    new_key_path: str | None
    new_key_pem: bytes | None
    backup_root: str
    checks: list = field(default_factory=list)
    targets: list = field(default_factory=list)
    services: list = field(default_factory=list)  # (unit, test_cmd, reasons, state)
    endpoints: list = field(default_factory=list)  # (host, port, sni)

    @property
    def blocked(self) -> bool:
        return any(s == SEV_CRIT for s, _ in self.checks)

    @property
    def active(self) -> list:
        return [t for t in self.targets if t.enabled]


def der_to_pem(der: bytes) -> bytes:
    b64 = base64.b64encode(der).decode()
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(textwrap.wrap(b64, 64))
            + "\n-----END CERTIFICATE-----").encode()


def systemd_unit(pid: str):
    try:
        with open(f"/proc/{pid}/cgroup") as fh:
            data = fh.read()
    except OSError:
        return None
    m = re.search(r"/system\.slice/(?:[^/\s]+\.slice/)*([^/\s]+\.service)", data)
    return m.group(1) if m else None


def _read_file(path: str, what: str):
    path = os.path.realpath(os.path.expanduser(path))
    try:
        with open(path, "rb") as fh:
            return path, fh.read()
    except OSError as e:
        raise ReplaceError(f"cannot read {what} {path}: {e.strerror}")


def order_chain(infos: list) -> list:
    """Return indexes ordered leaf -> issuer -> ... (unrelated certs appended)."""
    n = len(infos)

    def signs_other(i):
        return any(j != i and infos[j]["issuer"] == infos[i]["subject"] for j in range(n))

    cands = [i for i in range(n) if not signs_other(i)] or [0]
    order = [next((i for i in cands if not infos[i]["is_ca"]), cands[0])]
    used = set(order)
    while not infos[order[-1]]["self_signed"]:
        nxt = next((j for j in range(n) if j not in used
                    and infos[j]["subject"] == infos[order[-1]]["issuer"]), None)
        if nxt is None:
            break
        order.append(nxt)
        used.add(nxt)
    return order + [i for i in range(n) if i not in used]


def load_new_cert_file(path: str):
    """Return (path, [der...], [info...], embedded_key) with the chain ordered leaf first."""
    path, data = _read_file(path, "certificate")
    ders, key = [], None
    if b"-----BEGIN " in data:
        for label, der, full, has_headers in pem_blocks(data):
            if label in CERT_LABELS:
                ders.append(der_first_element(der) if label == "TRUSTED CERTIFICATE" else der)
            elif label.endswith("PRIVATE KEY") and "OPENSSH" not in label and key is None:
                key = (full, label, has_headers)
    else:
        ders = [data]
    if not ders:
        raise ReplaceError(f"no certificates found in {path}")
    infos = []
    for d in ders:
        try:
            infos.append(parse_cert(d))
        except Exception as e:
            raise ReplaceError(f"cannot parse certificate in {path}: {e}")
    order = order_chain(infos)
    return path, [ders[i] for i in order], [infos[i] for i in order], key


def key_to_pem(data: bytes) -> bytes:
    if HAVE_CRYPTO:
        key = serialization.load_der_private_key(data, password=None)
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).strip()
    if OPENSSL:
        p = subprocess.run([OPENSSL, "pkey", "-inform", "DER", "-outform", "PEM", "-passin", "pass:"],
                           input=data, capture_output=True, timeout=15)
        if p.returncode == 0:
            return p.stdout.strip()
    raise ReplaceError("cannot convert DER private key to PEM")


def key_pem_to_der(pem: bytes) -> bytes:
    for _label, der, _full, has_headers in pem_blocks(pem):
        if not has_headers:
            return der
    raise ReplaceError("cannot write an encrypted legacy PEM key into a DER key file")


def load_new_key(path: str):
    path, data = _read_file(path, "private key")
    if b"-----BEGIN " in data:
        for label, _der, full, has_headers in pem_blocks(data):
            if label.endswith("PRIVATE KEY") and "OPENSSH" not in label:
                return path, full.strip(), parse_private_key(full, label, True, has_headers)
        raise ReplaceError(f"no PEM private key found in {path}")
    try:
        pem = key_to_pem(data)
    except Exception as e:
        raise ReplaceError(f"cannot read private key {path}: {e}")
    return path, pem, parse_private_key(pem, "PRIVATE KEY", True, False)


def cert_names(info: dict) -> set:
    names = set()
    for s in info.get("sans") or []:
        if s.startswith("DNS:"):
            names.add(s[4:].lower())
        elif s.startswith("IP:"):
            names.add(s[3:])
    if not names and info.get("subject_cn"):
        names.add(info["subject_cn"].lower())
    return names


def name_covered(name: str, names: set) -> bool:
    if name in names:
        return True
    parent = name.split(".", 1)[1] if "." in name else None
    return any(n.startswith("*.") and n[2:] == parent for n in names)


def openssl_verify(ders: list):
    """Verify leaf (+ supplied chain) against the system store. Returns (ok, message) or None."""
    if not OPENSSL:
        return None
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        leaf = os.path.join(tmp, "leaf.pem")
        with open(leaf, "wb") as fh:
            fh.write(der_to_pem(ders[0]))
        cmd = [OPENSSL, "verify"]
        if len(ders) > 1:
            chain = os.path.join(tmp, "chain.pem")
            with open(chain, "wb") as fh:
                fh.write(b"\n".join(der_to_pem(d) for d in ders[1:]))
            cmd += ["-untrusted", chain]
        p = subprocess.run(cmd + [leaf], capture_output=True, timeout=30)
    out = (p.stdout + p.stderr).decode(errors="replace").strip()
    if p.returncode == 0:
        return True, "OK"
    errs = re.findall(r"error \d+ at \d+ depth lookup: (.*)", out)
    return False, errs[-1] if errs else out.splitlines()[-1] if out else "verification failed"


def _block_der(m) -> bytes | None:
    lines = m.group(2).strip().splitlines()
    try:
        der = base64.b64decode(b"".join(ln.strip() for ln in lines if b":" not in ln))
    except (binascii.Error, ValueError):
        return None
    return der_first_element(der) if m.group(1) == b"TRUSTED CERTIFICATE" else der


def _splice(data: bytes, matches: list, repl: dict) -> bytes:
    """Replace PEM matches by index; a value of None removes the block and its newline."""
    out, pos = bytearray(), 0
    for i, m in enumerate(matches):
        if i not in repl:
            continue
        start, end = m.span()
        out += data[pos:start]
        if repl[i] is None:
            end += 2 if data[end:end + 2] == b"\r\n" else 1 if data[end:end + 1] == b"\n" else 0
        else:
            out += repl[i]
        pos = end
    return bytes(out + data[pos:])


def _key_block_matches(m, spki: str) -> bool:
    label = m.group(1).decode("ascii", "replace")
    if not label.endswith("PRIVATE KEY") or "OPENSSH" in label:
        return False
    try:
        info = parse_private_key(m.group(0), label, True, b":" in m.group(2))
    except Exception:
        return False
    return info.get("spki_sha256") == spki


def rewrite_pem(data: bytes, old_der: bytes, new_ders: list, old_spki=None, new_key_pem=None):
    """Swap old_der for the new certificate(s) inside PEM data, preserving everything else."""
    matches = list(PEM_RE.finditer(data))
    cert_idx = [i for i, m in enumerate(matches) if m.group(1).decode() in CERT_LABELS]
    hits = [i for i in cert_idx if _block_der(matches[i]) == old_der]
    if not hits:
        raise ReplaceError("current certificate is no longer in this file")
    repl, notes = {}, []
    if len(cert_idx) > 1 and hits[0] == cert_idx[0] and len(new_ders) > 1:
        repl[cert_idx[0]] = b"\n".join(der_to_pem(d) for d in new_ders)
        for i in cert_idx[1:]:
            repl[i] = None
        notes.append(f"replace certificate chain ({len(cert_idx)} -> {len(new_ders)} certs)")
    else:
        for i in hits:
            repl[i] = der_to_pem(new_ders[0])
        where = f" (block {hits[0] + 1} of {len(matches)})" if len(matches) > 1 else ""
        notes.append("replace certificate" + where)
        if len(cert_idx) > 1 and hits[0] == cert_idx[0]:
            notes.append("existing chain certificates kept")
    if new_key_pem and old_spki:
        for i, m in enumerate(matches):
            if _key_block_matches(m, old_spki):
                repl[i] = new_key_pem
                notes.append("replace embedded private key")
    return _splice(data, matches, repl), "; ".join(notes)


def rewrite_key(data: bytes, old_spki: str, new_key_pem: bytes):
    if b"-----BEGIN " not in data:
        return key_pem_to_der(new_key_pem), "replace DER private key"
    matches = list(PEM_RE.finditer(data))
    repl = {i: new_key_pem for i, m in enumerate(matches) if _key_block_matches(m, old_spki)}
    if not repl:
        raise ReplaceError("current private key is no longer in this file")
    return _splice(data, matches, repl), "replace private key"


def _writable(path: str) -> bool:
    d = os.path.dirname(path) or "."
    return os.access(path, os.W_OK) and os.access(d, os.W_OK | os.X_OK)


def default_backup_root(override=None) -> str:
    if override:
        return os.path.abspath(os.path.expanduser(override))
    if os.access("/var/backups", os.W_OK):
        return "/var/backups/cert_audit"
    return os.path.expanduser("~/.local/share/cert_audit/backups")


def _prepare_target(t: Target, loc: dict, builder):
    """Read the target and compute new contents with builder(data); disable on problems."""
    try:
        t.st = os.stat(t.path)
        with open(t.path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        t.enabled = t.selectable = False
        t.reason = e.strerror or str(e)
        return
    t.orig_sha = hashlib.sha256(data).hexdigest()
    try:
        t.new_data, t.action = builder(data)
    except ReplaceError as e:
        t.enabled = t.selectable = False
        t.reason = str(e)
        return
    if not _writable(t.path):
        t.enabled = t.selectable = False
        t.reason = "no write permission (run as root)"


def find_cert(report: "Report", selector: str) -> Finding:
    certs = [f for f in report.findings if f.kind == "cert"]
    hexsel = selector.lower().replace(":", "")
    if re.fullmatch(r"[0-9a-f]{8,64}", hexsel) and not os.path.exists(selector):
        found = [f for f in certs if f.info["sha256"].startswith(hexsel) or f.info["sha1"].startswith(hexsel)]
    else:
        real = os.path.realpath(os.path.expanduser(selector))
        hits = [(f, loc) for f in certs for loc in f.locations
                if loc["type"] == "file" and loc["path"] == real]
        found = list({id(f): f for f, _ in hits}.values())
        if len(found) > 1:
            first = list({id(f): f for f, loc in hits if loc.get("index", 0) == 0}.values())
            found = first if len(first) == 1 else found
    if not found:
        raise ReplaceError(f"no scanned certificate matches {selector!r}")
    if len(found) > 1:
        lines = "\n".join(f"  {f.info['sha256'][:16]}  {f.title}" for f in found)
        raise ReplaceError(f"{selector!r} matches {len(found)} certificates; use a fingerprint:\n{lines}")
    return found[0]


def affected_services(old: Finding, key_findings: list) -> list:
    units = {}

    def add(unit, test, reason):
        u = units.setdefault(unit, [test, set()])
        u[0] = u[0] or test
        u[1].add(reason)

    test_for_unit = {u: t for _p, u, t in SERVICE_HINTS}
    for loc in old.locations:
        if loc["type"] == "tls" and loc.get("unit"):
            add(loc["unit"], test_for_unit.get(loc["unit"]), f"serves {loc['host']}:{loc['port']}")
    refs = set(old.info.get("referenced_by") or [])
    for k in key_findings:
        refs |= set(k.info.get("referenced_by") or [])
    for r in refs:
        cfg = r.rsplit(":", 1)[0]
        for prefix, unit, test in SERVICE_HINTS:
            if cfg == prefix or cfg.startswith(prefix.rstrip("/") + "/"):
                add(unit, test, f"referenced in {r}")
        m = re.match(r"/etc/systemd/system/([^/]+\.service)", cfg)
        if m:
            add(m.group(1), None, f"referenced in {r}")
    out = []
    for unit, (test, reasons) in sorted(units.items()):
        state = "unknown"
        if shutil.which("systemctl"):
            p = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=10)
            state = p.stdout.strip() or "unknown"
        out.append((unit, test, sorted(reasons), state))
    return out


def build_plan(report: "Report", old: Finding, new_cert_path: str, new_key_path=None,
               include_bundles=False, only=None, backup_dir=None) -> ReplacePlan:
    if old.kind != "cert":
        raise ReplaceError("only certificates can be replaced")
    cert_path, new_ders, new_infos, embedded_key = load_new_cert_file(new_cert_path)
    new_key_pem = key_info = None
    if new_key_path:
        new_key_path, new_key_pem, key_info = load_new_key(new_key_path)
    elif embedded_key:
        full, label, has_headers = embedded_key
        new_key_pem, key_info = full.strip(), parse_private_key(full, label, True, has_headers)
        new_key_path = f"{cert_path} (embedded)"
    plan = ReplacePlan(old=old, new_cert_path=cert_path, new_ders=new_ders, new_infos=new_infos,
                       new_key_path=new_key_path, new_key_pem=new_key_pem,
                       backup_root=default_backup_root(backup_dir))
    chk = plan.checks.append
    oi, li, now, opts = old.info, new_infos[0], report.now, report.opts

    if li["sha256"] == oi["sha256"]:
        chk((SEV_CRIT, "The new certificate is identical to the current one"))
    days = (li["not_after"] - now).total_seconds() / 86400
    if days < 0:
        chk((SEV_CRIT, f"New certificate is already expired ({fmt_date(li['not_after'])})"))
    elif days <= opts.warn_days:
        chk((SEV_WARN, f"New certificate expires soon: {fmt_date(li['not_after'])} ({fmt_days(days)})"))
    else:
        chk((SEV_OK, f"New certificate valid until {fmt_date(li['not_after'])} ({fmt_days(days)})"))
    if li["not_before"] > now:
        chk((SEV_WARN, f"New certificate is not valid until {fmt_dt(li['not_before'])}"))
    if li["not_after"] < oi["not_after"]:
        chk((SEV_WARN, "New certificate expires before the current one"))
    old_names, new_names = cert_names(oi), cert_names(li)
    missing = sorted(n for n in old_names if not name_covered(n, new_names))
    if missing:
        chk((SEV_WARN, "New certificate does not cover: " + ", ".join(missing)))
    elif old_names:
        chk((SEV_OK, "Covers every name on the current certificate"))
    added = sorted(new_names - old_names)
    if added:
        chk((SEV_INFO, "Adds names: " + ", ".join(added)))
    if bool(oi["is_ca"]) != bool(li["is_ca"]):
        chk((SEV_WARN, f"CA flag differs (current {'CA' if oi['is_ca'] else 'leaf'}, "
                       f"new {'CA' if li['is_ca'] else 'leaf'})"))
    if li["self_signed"] and not oi["self_signed"]:
        chk((SEV_WARN, "New certificate is self-signed; the current one is not"))
    if li["issuer"] != oi["issuer"]:
        chk((SEV_INFO, f"Issuer changes: {oi['issuer_cn']} -> {li['issuer_cn']}"))
    kt, kb = li.get("key_type") or "", li.get("key_bits")
    if kb and ((kt.startswith("RSA") and kb < 2048) or kt.startswith("DSA")):
        chk((SEV_WARN, f"New certificate has a weak key: {kt} {kb}"))
    for a, b in zip(new_infos, new_infos[1:]):
        if a["issuer"] != b["subject"]:
            chk((SEV_WARN, "Certificates in the new file do not form a single chain"))
            break
    v = openssl_verify(new_ders)
    if v:
        chk((SEV_OK, "Chain verifies against the system trust store") if v[0] else
            (SEV_INFO, f"Does not verify against the system trust store: {v[1]} "
                       "(expected for private CAs or a missing intermediate)"))

    old_spki, new_spki = oi.get("spki_sha256"), li.get("spki_sha256")
    old_keys = [f for f in report.findings
                if f.kind == "key" and old_spki and f.info.get("spki_sha256") == old_spki]
    if new_key_pem:
        if key_info.get("encrypted"):
            chk((SEV_WARN, "New private key is encrypted; cannot verify it matches the certificate"))
        elif not key_info.get("spki_sha256") or not new_spki:
            chk((SEV_WARN, "Could not verify that the new private key matches the certificate"))
        elif key_info["spki_sha256"] != new_spki:
            chk((SEV_CRIT, "New private key does not match the new certificate"))
        else:
            chk((SEV_OK, "New private key matches the new certificate"))
        if not old_keys:
            chk((SEV_INFO, "Current private key not found on this system; only embedded keys will change"))
    elif old_spki and new_spki and old_spki == new_spki:
        chk((SEV_OK, "New certificate uses the same key pair; key files stay unchanged"))
    elif old_keys:
        paths = ", ".join(loc_str(loc) for k in old_keys for loc in k.locations)
        chk((SEV_CRIT, f"New certificate does not match the current private key ({paths}); "
                       "supply the new private key"))
    else:
        chk((SEV_INFO, "No private key for the current certificate was found; make sure the "
                       "service uses the key that matches the new certificate"))
    if any(loc["type"] == "file" and loc["path"].startswith("/etc/letsencrypt/") for loc in old.locations):
        chk((SEV_WARN, "Managed by certbot; manual changes are overwritten on renewal (prefer certbot)"))

    only = {os.path.realpath(os.path.expanduser(p)) for p in only or []}
    seen = set()
    for loc in old.locations:
        if loc["type"] == "tls":
            plan.endpoints.append((loc["host"], loc["port"], loc.get("sni")))
            continue
        path = loc["path"]
        if path in seen:
            continue
        seen.add(path)
        t = Target(path=path, kind="cert")
        plan.targets.append(t)
        if loc.get("alias") or path.lower().endswith(KEYSTORE_EXTS) or os.path.basename(path) == "cacerts":
            t.enabled = t.selectable = False
            t.reason = "inside a keystore; rebuild it with keytool / openssl pkcs12"
            continue

        def build_cert(data):
            if b"-----BEGIN " in data:
                return rewrite_pem(data, old.der, new_ders, old_spki, new_key_pem)
            if data == old.der:
                return new_ders[0], "replace DER certificate"
            raise ReplaceError("unrecognised file layout")

        _prepare_target(t, loc, build_cert)
        if t.enabled and (loc.get("bundle") or is_trust_store_path(path)) and not include_bundles:
            t.enabled = False
            t.reason = "CA bundle / trust store (not selected by default)"
        if t.enabled and only and path not in only:
            t.enabled = False
            t.reason = "not selected (--only)"
    if new_key_pem:
        for k in old_keys:
            for loc in k.locations:
                path = loc.get("path")
                if loc["type"] != "file" or path in seen:
                    continue
                seen.add(path)
                t = Target(path=path, kind="key")
                plan.targets.append(t)
                if path.lower().endswith(KEYSTORE_EXTS):
                    t.enabled = t.selectable = False
                    t.reason = "inside a keystore; rebuild it with keytool / openssl pkcs12"
                    continue
                _prepare_target(t, loc, lambda data: rewrite_key(data, old_spki, new_key_pem))
                if t.enabled and only and path not in only:
                    t.enabled = False
                    t.reason = "not selected (--only)"
    plan.services = affected_services(old, old_keys)
    return plan


def plan_lines(plan: ReplacePlan) -> list:
    o, n = plan.old.info, plan.new_infos[0]
    sev_style = {SEV_CRIT: "crit", SEV_WARN: "warn", SEV_INFO: "info", SEV_OK: "ok"}
    out = [(f"Replace certificate: {plan.old.title}", "h"), ("", "")]

    def kv(k, v, style=""):
        out.append((f"  {k + ':':<20}{v}", style))

    out.append(("Current", "h"))
    kv("Subject", o["subject"])
    kv("Issuer", o["issuer"])
    kv("Expires", fmt_dt(o["not_after"]))
    kv("SHA-256", fmt_fp(o["sha256"]))
    out.append(("", ""))
    out.append(("New", "h"))
    kv("File", plan.new_cert_path)
    kv("Subject", n["subject"])
    kv("Issuer", n["issuer"])
    kv("Expires", fmt_dt(n["not_after"]))
    kv("SANs", ", ".join(n.get("sans") or []) or "(none)")
    kv("Chain", " -> ".join(i["subject_cn"] for i in plan.new_infos))
    kv("SHA-256", fmt_fp(n["sha256"]))
    kv("Private key", plan.new_key_path or "(keep current key)")
    out.append(("", ""))
    out.append(("Checks", "h"))
    for sev, msg in sorted(plan.checks, key=lambda x: -x[0]):
        out.append((f"  [{SEV_NAMES[sev]}] {msg}", sev_style[sev]))
    out.append(("", ""))
    out.append((f"Files ({len(plan.active)} of {len(plan.targets)} selected)", "h"))
    for t in plan.targets:
        mark = "[x]" if t.enabled else "[ ]"
        out.append((f"  {mark} {t.path}", "k" if t.enabled else ""))
        out.append((f"        {t.action if t.enabled else t.reason}", "" if t.enabled else "info"))
    if not plan.targets:
        out.append(("  (no files - certificate was only seen on network endpoints)", "warn"))
    out.append(("", ""))
    out.append(("Services to reload afterwards", "h"))
    for unit, test, reasons, state in plan.services:
        out.append((f"  {unit} ({state})" + (f"  test: {' '.join(test)}" if test else ""), ""))
        out.extend((f"      {r}", "") for r in reasons)
    if not plan.services:
        out.append(("  none detected - reload whatever uses these files manually", ""))
    if plan.endpoints:
        out.append(("", ""))
        out.append(("Endpoints to re-check", "h"))
        out.extend((f"  {h}:{p}", "") for h, p, _s in plan.endpoints)
    out.append(("", ""))
    out.append((f"Originals are backed up under {plan.backup_root}/<timestamp>/", ""))
    if plan.blocked:
        out.append(("Cannot apply: resolve the CRIT checks above.", "crit"))
    elif not plan.active:
        out.append(("Nothing selected to change.", "warn"))
    return out


def _atomic_write(path: str, data: bytes, st: os.stat_result):
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".cert_audit-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
        try:
            os.setxattr(tmp, "security.selinux", os.getxattr(path, "security.selinux"))
        except (OSError, AttributeError):
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def apply_plan(plan: ReplacePlan):
    """Write all selected targets; roll everything back if any step fails."""
    if plan.blocked:
        return [(SEV_CRIT, "Plan has blocking problems; nothing changed")], False
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    root = os.path.join(plan.backup_root, stamp)
    done, results = [], []
    try:
        os.makedirs(root, mode=0o700, exist_ok=True)
        for t in plan.active:
            with open(t.path, "rb") as fh:
                original = fh.read()
            if hashlib.sha256(original).hexdigest() != t.orig_sha:
                raise ReplaceError(f"{t.path} changed since the plan was made")
            backup = os.path.join(root, t.path.lstrip("/"))
            os.makedirs(os.path.dirname(backup), mode=0o700, exist_ok=True)
            shutil.copy2(t.path, backup)
            try:
                os.chown(backup, t.st.st_uid, t.st.st_gid)
            except PermissionError:
                pass
            _atomic_write(t.path, t.new_data, t.st)
            done.append((t, original, backup))
            with open(t.path, "rb") as fh:
                if fh.read() != t.new_data:
                    raise ReplaceError(f"read-back verification failed for {t.path}")
            results.append((SEV_OK, f"{t.path}: {t.action}"))
    except (OSError, ReplaceError) as e:
        results.append((SEV_CRIT, f"Failed: {e}"))
        for t, original, backup in reversed(done):
            try:
                _atomic_write(t.path, original, t.st)
                results.append((SEV_WARN, f"Rolled back {t.path}"))
            except OSError as e2:
                results.append((SEV_CRIT, f"ROLLBACK FAILED for {t.path}: {e2}; original at {backup}"))
        return results, False
    results.append((SEV_INFO, f"Backups written to {root}"))
    return results, True


def reload_service(unit: str, test_cmd) -> list:
    out = []
    if test_cmd and shutil.which(test_cmd[0]):
        p = subprocess.run(test_cmd, capture_output=True, text=True, timeout=120)
        if p.returncode != 0:
            msg = (p.stderr or p.stdout).strip().splitlines()[-3:]
            out.append((SEV_CRIT, f"'{' '.join(test_cmd)}' failed; {unit} NOT reloaded: " + " | ".join(msg)))
            return out
        out.append((SEV_OK, f"'{' '.join(test_cmd)}' passed"))
    if not shutil.which("systemctl"):
        out.append((SEV_WARN, f"systemctl not found; reload {unit} manually"))
        return out
    p = subprocess.run(["systemctl", "reload-or-restart", unit], capture_output=True, text=True, timeout=120)
    if p.returncode == 0:
        out.append((SEV_OK, f"Reloaded {unit}"))
    else:
        out.append((SEV_CRIT, f"Reloading {unit} failed: {(p.stderr or p.stdout).strip()}"))
    return out


def verify_endpoints(plan: ReplacePlan, timeout: float) -> list:
    want = plan.new_infos[0]["sha256"]
    out = []
    for host, port, sni in plan.endpoints:
        try:
            res = probe_tls(host, port, sni, timeout)
        except Exception as e:
            res = None
            err = str(e)
        else:
            err = "no certificate returned"
        if not res:
            out.append((SEV_WARN, f"{host}:{port}: could not re-check ({err})"))
        elif hashlib.sha256(res[0]).hexdigest() == want:
            out.append((SEV_OK, f"{host}:{port} now serves the new certificate"))
        else:
            out.append((SEV_WARN, f"{host}:{port} still serves a different certificate "
                                  "(service may need a restart)"))
    return out


def run_replace_cli(report: "Report", opts) -> int:
    try:
        old = find_cert(report, opts.replace)
        plan = build_plan(report, old, opts.new_cert, opts.new_key, include_bundles=opts.include_bundles,
                          only=opts.only, backup_dir=opts.backup_dir)
    except ReplaceError as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    for text, _style in plan_lines(plan):
        print(text)
    if plan.blocked or not plan.active:
        return 2 if plan.blocked else 1
    if opts.dry_run:
        print("\nDry run: no changes made.")
        return 0
    if not opts.yes:
        if not sys.stdin.isatty():
            print("\nRefusing to change files without --yes when stdin is not a terminal.", file=sys.stderr)
            return 1
        if input("\nApply these changes? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Aborted; no changes made.")
            return 1
    results, ok = apply_plan(plan)
    print()
    for sev, msg in results:
        print(f"[{SEV_NAMES[sev]}] {msg}")
    if not ok:
        return 2
    if opts.reload:
        for unit, test, _reasons, _state in plan.services:
            for sev, msg in reload_service(unit, test):
                print(f"[{SEV_NAMES[sev]}] {msg}")
        if plan.endpoints:
            time.sleep(1)
            for sev, msg in verify_endpoints(plan, opts.timeout):
                print(f"[{SEV_NAMES[sev]}] {msg}")
    elif plan.services:
        print("\nReload affected services to pick up the change, e.g.:")
        for unit, *_ in plan.services:
            print(f"  systemctl reload-or-restart {unit}")
    return 0


# --------------------------------------------------------------------------
# Curses TUI
# --------------------------------------------------------------------------

class TUI:
    SORTS = ["severity", "expiry", "name", "location", "type"]
    HELP = [
        ("Main list", "h"),
        ("  Up/Down, j/k      move selection", ""),
        ("  PgUp/PgDn, Home/End  page / jump", ""),
        ("  Enter, Right, l   show details of selected item", ""),
        ("  /                 filter; terms are ANDed, matched case-insensitively:", ""),
        ("                      word            must contain word (name, subject, issuer, SAN, path, fp)", ""),
        ("                      -word  !word    exclude items containing word", ""),
        ("                      \"two words\"     exact phrase;  -\"two words\" excludes the phrase", ""),
        ("                      path:/etc       some location contains /etc", ""),
        ("                      -path:esp-idf   hide items whose EVERY location is excluded", ""),
        ("                      name: subject: issuer: san:   limit a term to one field", ""),
        ("                      type:key  sev:crit            type/severity prefix (e.g. -type:ca)", ""),
        ("                    Enter on an empty prompt keeps the filter; '-' clears it", ""),
        ("  s                 cycle sort: severity, expiry, name, location, type", ""),
        ("  t                 show/hide CA certs that only live in trust stores / CA bundles", ""),
        ("  i                 show only items with WARN/CRIT issues", ""),
        ("  1-5               filter type: 1 all, 2 certs, 3 keys, 4 keystores/bundles, 5 other", ""),
        ("  q                 quit", ""),
        ("", ""),
        ("Detail view", "h"),
        ("  Up/Down, PgUp/PgDn  scroll", ""),
        ("  n / p             next / previous item", ""),
        ("  o                 full 'openssl x509 -text' output", ""),
        ("  e                 PEM-encoded certificate", ""),
        ("  r                 replace this certificate everywhere it was found (validates,", ""),
        ("                    backs up, writes atomically, offers service reload + re-check)", ""),
        ("  Left, q, Esc      back", ""),
    ]

    def __init__(self, stdscr, report: Report, show_trust: bool):
        import curses
        self.c = curses
        self.scr = stdscr
        self.report = report
        self.show_trust = show_trust
        self.issues_only = False
        self.type_filter = 1
        self.filter = getattr(report.opts, "filter", None) or ""
        self.terms = parse_filter(self.filter)
        self.sort = 0
        self.sel = 0
        self.top = 0
        self.view = []
        self.message = ""
        curses.curs_set(0)
        stdscr.keypad(True)
        self.colors = {}
        if curses.has_colors():
            curses.start_color()
            try:
                curses.use_default_colors()
                bg = -1
            except curses.error:
                bg = curses.COLOR_BLACK
            pairs = {"crit": curses.COLOR_RED, "warn": curses.COLOR_YELLOW,
                     "info": curses.COLOR_CYAN, "ok": curses.COLOR_GREEN, "h": curses.COLOR_BLUE,
                     "k": curses.COLOR_MAGENTA}
            for n, (name, fg) in enumerate(pairs.items(), 1):
                curses.init_pair(n, fg, bg)
                self.colors[name] = curses.color_pair(n)
            self.colors["crit"] |= curses.A_BOLD
            self.colors["h"] |= curses.A_BOLD
        self.rebuild()

    def attr(self, style):
        return self.colors.get(style, self.c.A_BOLD if style == "h" else 0)

    def put(self, y, x, text, attr=0):
        h, w = self.scr.getmaxyx()
        if y >= h or x >= w:
            return
        try:
            self.scr.addnstr(y, x, text, max(0, w - x - (1 if y == h - 1 else 0)), attr)
        except self.c.error:
            pass

    def matches(self, f: Finding) -> bool:
        if not self.show_trust and f.trust_store:
            return False
        if self.issues_only and f.severity < SEV_WARN:
            return False
        if self.type_filter == 2 and f.kind != "cert":
            return False
        if self.type_filter == 3 and f.kind != "key":
            return False
        if self.type_filter == 4 and f.kind not in ("keystore", "bundle"):
            return False
        if self.type_filter == 5 and f.kind in ("cert", "key", "keystore", "bundle"):
            return False
        return filter_match(f, self.terms)

    def rebuild(self):
        cur = self.view[self.sel] if self.view and self.sel < len(self.view) else None
        self.view = sorted((f for f in self.report.findings if self.matches(f)),
                           key=sort_key(self.SORTS[self.sort], self.report.now))
        self.sel = self.view.index(cur) if cur in self.view else 0
        self.top = min(self.top, self.sel)

    def draw_list(self):
        scr = self.scr
        scr.erase()
        h, w = scr.getmaxyx()
        c = self.report.counts(self.view)
        hidden_trust = sum(1 for f in self.report.findings if f.trust_store)
        title = f" Certificate audit - {self.report.host} - {fmt_dt(self.report.now)} "
        self.put(0, 0, title.ljust(w), self.c.A_REVERSE | self.c.A_BOLD)
        x = 1
        for sev, style in ((SEV_CRIT, "crit"), (SEV_WARN, "warn"), (SEV_INFO, "info"), (SEV_OK, "ok")):
            s = f"{SEV_NAMES[sev]} {c[sev]}"
            self.put(1, x, s, self.attr(style))
            x += len(s) + 3
        flags = [f"sort:{self.SORTS[self.sort]}",
                 f"type:{['all', 'certs', 'keys', 'stores', 'other'][self.type_filter - 1]}"]
        flags.append(f"trust-store:{'shown' if self.show_trust else f'hidden ({hidden_trust})'}")
        if self.issues_only:
            flags.append("issues-only")
        if self.filter:
            flags.append(f"filter:'{self.filter}'")
        self.put(1, x, "  ".join(flags))
        if os.geteuid() != 0:
            self.put(2, 1, "not root: some files/sockets may be invisible", self.attr("warn"))

        name_w = max(16, int((w - 36) * 0.42))
        hdr = f" {'SEV':<5}{'DAYS':>6}  {'EXPIRES':<11}{'TYPE':<6}{'NAME':<{name_w}} LOCATION"
        self.put(3, 0, hdr.ljust(w), self.c.A_UNDERLINE | self.c.A_BOLD)
        rows = h - 6
        if self.sel < self.top:
            self.top = self.sel
        elif self.sel >= self.top + rows:
            self.top = self.sel - rows + 1
        style_for = {SEV_CRIT: "crit", SEV_WARN: "warn", SEV_INFO: "info", SEV_OK: "ok"}
        for r, f in enumerate(self.view[self.top: self.top + rows]):
            idx = self.top + r
            sev, days, exp, kind, name, loc = row_fields(f, self.report.now, self.terms)
            if len(name) > name_w - 1:
                name = name[: name_w - 2] + "~"
            line = f" {sev:<5}{days:>6}  {exp:<11}{kind:<6}{name:<{name_w}} "
            room = w - len(line) - 1
            if 4 < room < len(loc):
                loc = "~" + loc[-(room - 1):]
            line += loc
            a = self.attr(style_for[f.severity])
            if idx == self.sel:
                a = self.c.A_REVERSE | (a & ~self.c.A_BOLD if a else 0)
                line = line.ljust(w)
            self.put(4 + r, 0, line, a)
        if not self.view:
            self.put(5, 2, "No items match the current filters.  "
                           "(press t to show trust-store certs, / to change filter)")
        pos = f" {self.sel + 1 if self.view else 0}/{len(self.view)} "
        self.put(h - 2, 0, self.message[: w - 1])
        footer = " Enter details  / filter  s sort  t trust  i issues  1-5 type  ? help  q quit"
        self.put(h - 1, 0, (footer + pos.rjust(max(0, w - len(footer) - 1))).ljust(w)[: w - 1],
                 self.c.A_REVERSE)
        scr.refresh()

    def prompt(self, label: str) -> str:
        h, w = self.scr.getmaxyx()
        self.put(h - 1, 0, " " * (w - 1))
        self.put(h - 1, 0, label, self.c.A_BOLD)
        self.c.echo()
        self.c.curs_set(1)
        try:
            s = self.scr.getstr(h - 1, len(label), max(1, w - len(label) - 1))
        except self.c.error:
            s = b""
        finally:
            self.c.noecho()
            self.c.curs_set(0)
        return s.decode(errors="replace").strip()

    def pager(self, title, lines, nav=False, actions=None, footer=None):
        """Scrollable viewer. Returns an action name for nav/action keys, else None."""
        top = 0
        cache_w = None
        wrapped = []
        while True:
            h, w = self.scr.getmaxyx()
            if cache_w != w:
                cache_w = w
                wrapped = []
                for text, style in lines:
                    if len(text) < w - 1:
                        wrapped.append((text, style))
                        continue
                    m = re.match(r"^(\s*\S[^:]{0,18}:\s+)", text)
                    indent = len(m.group(1)) if m and len(m.group(1)) <= 24 else \
                        len(text) - len(text.lstrip()) + 2
                    for j, part in enumerate(textwrap.wrap(text, w - 2, subsequent_indent=" " * indent,
                                                           break_on_hyphens=False,
                                                           drop_whitespace=False) or [""]):
                        wrapped.append((part, style))
            body = h - 2
            top = max(0, min(top, len(wrapped) - body))
            self.scr.erase()
            self.put(0, 0, f" {title} ".ljust(w)[: w], self.c.A_REVERSE | self.c.A_BOLD)
            for r, (text, style) in enumerate(wrapped[top: top + body]):
                self.put(1 + r, 0, text, self.attr(style))
            pct = 100 if len(wrapped) <= body else int(100 * (top + body) / len(wrapped))
            keys = footer or (" Up/Down scroll  " + ("n/p next/prev  o openssl  e PEM  r replace  "
                                                      if nav else "") + "q back")
            self.put(h - 1, 0, (keys + f" {pct}% ".rjust(max(0, w - len(keys) - 1))).ljust(w)[: w - 1],
                     self.c.A_REVERSE)
            self.scr.refresh()
            k = self.scr.getch()
            if actions and k in actions:
                return actions[k]
            if k in (ord("q"), 27, self.c.KEY_LEFT, ord("h"), self.c.KEY_BACKSPACE):
                return None
            if k in (self.c.KEY_DOWN, ord("j")):
                top += 1
            elif k in (self.c.KEY_UP, ord("k")):
                top -= 1
            elif k in (self.c.KEY_NPAGE, ord(" ")):
                top += body
            elif k == self.c.KEY_PPAGE:
                top -= body
            elif k in (self.c.KEY_HOME, ord("g")):
                top = 0
            elif k in (self.c.KEY_END, ord("G")):
                top = len(wrapped)
            elif nav and k == ord("n"):
                return "next"
            elif nav and k == ord("p"):
                return "prev"
            elif nav and k == ord("o"):
                return "openssl"
            elif nav and k == ord("e"):
                return "pem"
            elif nav and k == ord("r"):
                return "replace"

    def show_detail(self):
        while self.view:
            f = self.view[self.sel]
            res = self.pager(f"{f.kind_label}: {f.title}  ({self.sel + 1}/{len(self.view)})",
                             detail_lines(f, self.report), nav=True)
            if res == "next":
                self.sel = min(len(self.view) - 1, self.sel + 1)
            elif res == "prev":
                self.sel = max(0, self.sel - 1)
            elif res == "openssl":
                self.pager(f"openssl x509 -text: {f.title}", [(ln, "") for ln in openssl_text(f)])
            elif res == "pem":
                self.pager(f"PEM: {f.title}", [(ln, "") for ln in pem_text(f)])
            elif res == "replace":
                if f.kind != "cert":
                    self.pager("Replace", [("Only certificates can be replaced. Open a CERT/CA item.", "warn")])
                elif self.replace_flow(f):
                    return
            else:
                return

    def checklist(self, title, targets) -> bool:
        """Let the user toggle which files are changed. Returns False if cancelled."""
        sel = 0
        while True:
            h, w = self.scr.getmaxyx()
            self.scr.erase()
            self.put(0, 0, f" {title} ".ljust(w), self.c.A_REVERSE | self.c.A_BOLD)
            self.put(1, 1, "Choose which copies to change:")
            top = max(0, sel - (h - 6))
            for r, t in enumerate(targets[top: top + h - 5]):
                idx = top + r
                mark = "[x]" if t.enabled else ("[ ]" if t.selectable else "[-]")
                line = f" {mark} {t.kind.upper():<4} {t.path}"
                if not t.selectable or not t.enabled:
                    line += f"   ({t.reason})" if t.reason else ""
                a = self.c.A_REVERSE if idx == sel else (0 if t.selectable else self.attr("info"))
                self.put(3 + r, 0, line.ljust(w) if idx == sel else line, a)
            self.put(h - 1, 0, " Space toggle  a all  Enter continue  q cancel".ljust(w)[: w - 1],
                     self.c.A_REVERSE)
            self.scr.refresh()
            k = self.scr.getch()
            if k in (ord("q"), 27):
                return False
            if k in (10, 13, self.c.KEY_ENTER):
                return True
            if k in (self.c.KEY_DOWN, ord("j")):
                sel = min(len(targets) - 1, sel + 1)
            elif k in (self.c.KEY_UP, ord("k")):
                sel = max(0, sel - 1)
            elif k == ord(" ") and targets and targets[sel].selectable:
                targets[sel].enabled = not targets[sel].enabled
                targets[sel].reason = "" if targets[sel].enabled else "deselected"
            elif k == ord("a"):
                for t in targets:
                    if t.selectable:
                        t.enabled = True
                        t.reason = ""

    def confirm(self, question: str) -> bool:
        h, w = self.scr.getmaxyx()
        self.put(h - 1, 0, f" {question} [y/N] ".ljust(w)[: w - 1], self.c.A_REVERSE | self.c.A_BOLD)
        self.scr.refresh()
        return self.scr.getch() in (ord("y"), ord("Y"))

    def replace_flow(self, f: Finding) -> bool:
        """Interactive replacement. Returns True if files changed (report was refreshed)."""
        cert_path = self.prompt("New certificate file (PEM/DER, may include chain/key; blank cancels): ")
        if not cert_path:
            return False
        key_path = self.prompt("New private key file (blank = keep current key / use embedded): ")
        try:
            plan = build_plan(self.report, f, cert_path, key_path or None,
                              backup_dir=getattr(self.report.opts, "backup_dir", None))
        except ReplaceError as e:
            self.pager("Replace certificate", [(f"Cannot build replacement plan: {e}", "crit")])
            return False
        if any(t.selectable for t in plan.targets) and not plan.blocked:
            if not self.checklist(f"Replace {f.title}: select files", plan.targets):
                return False
        footer = " Up/Down scroll  y APPLY  q cancel" if not plan.blocked and plan.active \
            else " Up/Down scroll  q back"
        actions = {ord("y"): "apply"} if not plan.blocked and plan.active else None
        if self.pager(f"Replace {f.title}: review", plan_lines(plan), actions=actions,
                      footer=footer) != "apply":
            return False
        results, ok = apply_plan(plan)
        if ok:
            for unit, test, _reasons, state in plan.services:
                if self.confirm(f"Reload {unit} ({state}) now?"):
                    results += reload_service(unit, test)
                else:
                    results.append((SEV_INFO, f"Skipped reload of {unit}"))
            if plan.endpoints:
                time.sleep(1)
                results += verify_endpoints(plan, self.report.opts.timeout)
        style = {SEV_CRIT: "crit", SEV_WARN: "warn", SEV_INFO: "info", SEV_OK: "ok"}
        lines = [("Replacement " + ("completed" if ok else "FAILED - originals restored"),
                  "ok" if ok else "crit"), ("", "")]
        lines += [(f"  [{SEV_NAMES[s]}] {m}", style[s]) for s, m in results]
        if ok:
            lines += [("", ""), ("Press q to rescan and return to the list.", "")]
        self.pager("Replace certificate: result", lines)
        if not ok:
            return False
        self.rescan()
        return True

    def rescan(self):
        h, w = self.scr.getmaxyx()
        self.put(h - 1, 0, " Rescanning... ".ljust(w)[: w - 1], self.c.A_REVERSE | self.c.A_BOLD)
        self.scr.refresh()
        self.report = Scanner(self.report.opts).run()
        self.rebuild()

    def run(self):
        while True:
            self.draw_list()
            k = self.scr.getch()
            self.message = ""
            h, _ = self.scr.getmaxyx()
            page = max(1, h - 6)
            n = len(self.view)
            if k in (ord("q"), 27):
                return
            elif k in (self.c.KEY_DOWN, ord("j")):
                self.sel = min(n - 1, self.sel + 1) if n else 0
            elif k in (self.c.KEY_UP, ord("k")):
                self.sel = max(0, self.sel - 1)
            elif k == self.c.KEY_NPAGE:
                self.sel = min(n - 1, self.sel + page) if n else 0
            elif k == self.c.KEY_PPAGE:
                self.sel = max(0, self.sel - page)
            elif k in (self.c.KEY_HOME, ord("g")):
                self.sel = 0
            elif k in (self.c.KEY_END, ord("G")):
                self.sel = max(0, n - 1)
            elif k in (10, 13, self.c.KEY_ENTER, self.c.KEY_RIGHT, ord("l")):
                self.show_detail()
            elif k == ord("/"):
                label = f"Filter [{self.filter}] (Enter keeps, '-' clears): " if self.filter else "Filter: "
                text = self.prompt(label)
                if text == "-":
                    self.filter = ""
                elif text:
                    self.filter = text
                self.terms = parse_filter(self.filter)
                self.rebuild()
            elif k == ord("s"):
                self.sort = (self.sort + 1) % len(self.SORTS)
                self.rebuild()
            elif k == ord("t"):
                self.show_trust = not self.show_trust
                self.rebuild()
            elif k == ord("i"):
                self.issues_only = not self.issues_only
                self.rebuild()
            elif k in (ord("1"), ord("2"), ord("3"), ord("4"), ord("5")):
                self.type_filter = k - ord("0")
                self.rebuild()
            elif k == ord("?"):
                self.pager("Help", self.HELP)
            elif k == self.c.KEY_RESIZE:
                pass


def run_tui(report: Report, show_trust: bool):
    import curses
    os.environ.setdefault("ESCDELAY", "25")
    curses.wrapper(lambda scr: TUI(scr, report, show_trust).run())


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        description="Discover and audit SSL/TLS certificates, keys and keystores on this host.",
        epilog="Without --report/--json and on a terminal, an interactive browser is started. "
               "Exit status with --report/--json: 0 ok, 1 warnings, 2 critical issues.")
    p.add_argument("paths", nargs="*", default=None,
                   help=f"directories/files to scan (default: {' '.join(DEFAULT_ROOTS)})")
    p.add_argument("--report", action="store_true", help="print a text report instead of the TUI")
    p.add_argument("--json", action="store_true", help="print a JSON report")
    p.add_argument("--filter", metavar="EXPR",
                   help="filter results like the TUI '/' filter, e.g. "
                        "'-path:esp-idf -type:ca \"example.com\"' (see README)")
    p.add_argument("--warn-days", type=int, default=30, help="warn when expiring within N days (30)")
    p.add_argument("--crit-days", type=int, default=7, help="critical when expiring within N days (7)")
    p.add_argument("--show-trust-store", action="store_true",
                   help="include system trust-store CA certs in reports/initial TUI view")
    p.add_argument("--exclude", action="append", default=[], metavar="PATH",
                   help="exclude a path prefix or glob (repeatable)")
    p.add_argument("--no-default-excludes", action="store_true",
                   help=f"also scan {', '.join(DEFAULT_EXCLUDES[:4])}..., site-packages, node_modules, etc.")
    p.add_argument("--include-tests", action="store_true",
                   help="also scan test/fixture directories (tests, testdata, fixtures, ...)")
    p.add_argument("--deep", action="store_true",
                   help="sniff every file (<1MB) for certificate content, not just likely names")
    p.add_argument("--max-size", type=int, default=10, metavar="MB",
                   help="skip files larger than this (10)")
    p.add_argument("--no-probe", action="store_true", help="do not probe local listening ports for TLS")
    p.add_argument("--target", action="append", default=[], metavar="HOST:PORT",
                   help="additionally fetch the certificate from HOST:PORT (repeatable)")
    p.add_argument("--timeout", type=float, default=2.0, help="TLS probe timeout in seconds (2)")
    p.add_argument("--no-configs", action="store_true",
                   help="do not scan service configs for referenced certificate paths")
    p.add_argument("-v", "--verbose", action="store_true", help="list parse errors in the report")
    r = p.add_argument_group("replacing a certificate")
    r.add_argument("--replace", metavar="SELECTOR",
                   help="certificate to replace: SHA-256/SHA-1 fingerprint (prefix ok) or file path")
    r.add_argument("--new-cert", metavar="FILE", help="replacement certificate (PEM/DER; may include chain/key)")
    r.add_argument("--new-key", metavar="FILE", help="replacement private key (if the key pair changes)")
    r.add_argument("--only", action="append", default=[], metavar="PATH",
                   help="only change these files (repeatable; default: every copy found)")
    r.add_argument("--include-bundles", action="store_true",
                   help="also replace copies inside CA bundles / trust stores")
    r.add_argument("--backup-dir", metavar="DIR",
                   help="where to back up originals (default /var/backups/cert_audit or "
                        "~/.local/share/cert_audit/backups)")
    r.add_argument("--dry-run", action="store_true", help="show the plan without changing anything")
    r.add_argument("--yes", action="store_true", help="apply without asking for confirmation")
    r.add_argument("--reload", action="store_true",
                   help="reload affected services afterwards and re-check their TLS endpoints")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    # Filter expressions often start with '-', which argparse would treat as an option.
    for i, a in enumerate(argv[:-1]):
        if a == "--filter":
            argv[i: i + 2] = [f"--filter={argv[i + 1]}"]
            break
    opts = parser.parse_args(argv)
    if bool(opts.replace) != bool(opts.new_cert):
        parser.error("--replace and --new-cert must be used together")
    opts.paths = opts.paths or [p for p in DEFAULT_ROOTS if os.path.exists(p)]
    if opts.replace and os.path.exists(os.path.expanduser(opts.replace)):
        opts.paths.append(os.path.expanduser(opts.replace))
    opts.max_size *= 1024 * 1024
    if not opts.no_default_excludes:
        opts.exclude = DEFAULT_EXCLUDES + opts.exclude
    if not HAVE_CRYPTO and not OPENSSL:
        print("error: need either the python 'cryptography' package or the 'openssl' command",
              file=sys.stderr)
        return 3

    interactive = not (opts.report or opts.json or opts.replace) and sys.stdout.isatty() and sys.stdin.isatty()
    show_progress = sys.stderr.isatty()
    last = [0.0]

    def progress(stats):
        now = time.time()
        if now - last[0] > 0.15:
            last[0] = now
            sys.stderr.write(f"\rScanning... {stats['files_examined']} candidate files examined")
            sys.stderr.flush()

    if not HAVE_CRYPTO and show_progress:
        sys.stderr.write("python 'cryptography' not found; using openssl CLI (slower, "
                         "no key matching / PKCS#12)\n")
    scanner = Scanner(opts, progress if show_progress else None)
    try:
        report = scanner.run()
    except KeyboardInterrupt:
        sys.stderr.write("\ninterrupted\n")
        return 130
    if show_progress:
        sys.stderr.write("\r" + " " * 60 + "\r")

    if opts.replace:
        return run_replace_cli(report, opts)
    if interactive:
        try:
            run_tui(report, opts.show_trust_store)
        except KeyboardInterrupt:
            pass
        return 0
    if opts.json:
        json_report(report, opts.show_trust_store)
    else:
        text_report(report, opts.show_trust_store)
    worst = max((f.severity for f in visible_findings(report, opts.show_trust_store)), default=0)
    return 2 if worst == SEV_CRIT else 1 if worst == SEV_WARN else 0


if __name__ == "__main__":
    sys.exit(main())
