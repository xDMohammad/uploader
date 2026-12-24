"""
Standalone Native Python ACME v2 Client (RFC 8555 + RFC 8738 IP Identifiers).

Issues free trusted Let's Encrypt SSL certificates directly for a Public IP
(using Let's Encrypt `profile: "shortlived"` 6-day EC-256 certs) or a Domain
(90-day EC-256 certs), with:
  - 6-provider IPv4 public IP auto-detection
  - Automatic Windows Firewall TCP port opening (netsh)
  - Built-in temporary HTTP-01 challenge server (zero acme.sh / certbot / OpenSSL needed)
  - Pure-Python EC-256 self-signed X.509 v3 fallback if port 80 is blocked
  - Background auto-renewal loop with hot-reload callback
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import http.server
import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BASE_DIR = Path(__file__).resolve().parent
CERTS_DIR = BASE_DIR / "certs"
ACCOUNT_KEY_FILE = CERTS_DIR / "acme-account.pem"
CERT_FILE = CERTS_DIR / "fullchain.pem"
KEY_FILE = CERTS_DIR / "privkey.pem"
META_FILE = CERTS_DIR / "ssl-meta.json"

LETSENCRYPT_PROD = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"

IPV4_PROVIDERS = (
    "https://api4.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://v4.api.ipinfo.io/ip",
    "https://ipv4.myexternalip.com/raw",
    "https://4.ident.me",
    "https://check-host.net/ip",
)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def detect_public_ip() -> str:
    env_ip = os.environ.get("PUBLIC_IP", "").strip()
    if env_ip and is_ip_address(env_ip):
        return env_ip

    for url in IPV4_PROVIDERS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                ip = resp.read().decode("utf-8", errors="ignore").strip().strip('"')
                parsed = ipaddress.ip_address(ip)
                if isinstance(parsed, ipaddress.IPv4Address):
                    return str(parsed)
        except Exception:
            continue
    return ""


def ensure_firewall_port_open(port: int, prefix: str = "CinemaUploader") -> bool:
    """Open TCP inbound port on Windows Firewall cleanly (idempotent)."""
    if sys.platform != "win32":
        return False
    rule_name = f"{prefix}-TCP-{port}"
    try:
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        res = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                f"localport={port}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def check_port_free(port: int) -> tuple[bool, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        return True, ""
    except OSError as exc:
        return False, str(exc)
    finally:
        sock.close()


def _cert_not_after_utc(cert: x509.Certificate) -> datetime.datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)


def read_cert_info(cert_path: Path = CERT_FILE) -> dict | None:
    if not cert_path.is_file():
        return None
    try:
        pem = cert_path.read_bytes()
        cert = x509.load_pem_x509_certificate(pem)
        expires = _cert_not_after_utc(cert)
        now = datetime.datetime.now(datetime.timezone.utc)
        days_left = max(0.0, (expires - now).total_seconds() / 86400.0)
        sans = []
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            for item in san_ext:
                sans.append(str(item.value))
        except Exception:
            pass
        issuer = cert.issuer.rfc4514_string()
        is_self_signed = cert.issuer == cert.subject
        return {
            "issuer": issuer,
            "sans": sans,
            "expires_at": expires.isoformat(),
            "days_left": round(days_left, 2),
            "expired": expires <= now,
            "self_signed": is_self_signed,
        }
    except Exception:
        return None


def load_ssl_meta() -> dict:
    if not META_FILE.is_file():
        return {}
    try:
        return json.loads(META_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_ssl_meta(meta: dict) -> None:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    META_FILE.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")


def save_cert_pair(cert_pem: str, key_pem: str) -> tuple[Path, Path]:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    CERT_FILE.write_text(cert_pem, encoding="utf-8")
    KEY_FILE.write_text(key_pem, encoding="utf-8")
    try:
        os.chmod(KEY_FILE, 0o600)
    except Exception:
        pass
    return CERT_FILE, KEY_FILE


def generate_self_signed_cert(identifier: str, days: int = 365) -> dict:
    """Pure-Python ECDSA P-256 self-signed X.509 v3 cert (no OpenSSL binary needed)."""
    clean = (identifier or "127.0.0.1").strip()
    is_ip = is_ip_address(clean)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Cinema Watch Party"),
            x509.NameAttribute(NameOID.COMMON_NAME, clean),
        ]
    )
    san_item = (
        x509.IPAddress(ipaddress.ip_address(clean))
        if is_ip
        else x509.DNSName(clean.lower())
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName([san_item]), critical=False)
        .sign(key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")

    save_cert_pair(cert_pem, key_pem)
    meta = {
        "mode": "self-signed",
        "host": clean,
        "updated_at": now.isoformat(),
    }
    save_ssl_meta(meta)
    return {"cert_path": str(CERT_FILE), "key_path": str(KEY_FILE), "mode": "self-signed", "host": clean}


def _get_or_create_account_key() -> ec.EllipticCurvePrivateKey:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    if ACCOUNT_KEY_FILE.is_file():
        try:
            key = serialization.load_pem_private_key(ACCOUNT_KEY_FILE.read_bytes(), password=None)
            if isinstance(key, ec.EllipticCurvePrivateKey):
                return key
        except Exception:
            pass
    key = ec.generate_private_key(ec.SECP256R1())
    ACCOUNT_KEY_FILE.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    try:
        os.chmod(ACCOUNT_KEY_FILE, 0o600)
    except Exception:
        pass
    return key


def _public_jwk(key: ec.EllipticCurvePrivateKey) -> dict:
    nums = key.public_key().public_numbers()
    return {
        "crv": "P-256",
        "kty": "EC",
        "x": b64u(nums.x.to_bytes(32, "big")),
        "y": b64u(nums.y.to_bytes(32, "big")),
    }


def _jwk_thumbprint(jwk: dict) -> str:
    canonical = json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode("ascii")
    return b64u(hashlib.sha256(canonical).digest())


def _build_csr_der(leaf_key: ec.EllipticCurvePrivateKey, identifier: str, is_ip: bool) -> bytes:
    builder = x509.CertificateSigningRequestBuilder()
    if is_ip:
        # Subject MUST be empty for IP certs under Let's Encrypt shortlived / RFC 8738
        builder = builder.subject_name(x509.Name([]))
        san = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(identifier))])
    else:
        builder = builder.subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identifier.lower())])
        )
        san = x509.SubjectAlternativeName([x509.DNSName(identifier.lower())])
    csr = builder.add_extension(san, critical=False).sign(leaf_key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.DER)


def _start_http01_server(port: int, token: str, key_auth: str, on_log) -> tuple[http.server.ThreadingHTTPServer, threading.Thread]:
    expected_path = f"/.well-known/acme-challenge/{token}"

    class ChallengeHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            req_path = self.path.split("?", 1)[0]
            if req_path == expected_path:
                on_log(f"HTTP-01 challenge verified by Let's Encrypt ({self.client_address[0]}).")
                body = key_auth.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"not found")

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), ChallengeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class AcmeClient:
    def __init__(self, directory_url: str = LETSENCRYPT_PROD, on_log=print):
        self.directory_url = directory_url
        self.on_log = on_log
        self.directory: dict = {}
        self.nonce: str | None = None
        self.account_url: str | None = None
        self.account_key = _get_or_create_account_key()
        self.jwk = _public_jwk(self.account_key)
        self.thumbprint = _jwk_thumbprint(self.jwk)

    def _http(self, url: str, method: str = "GET", data: bytes | None = None, headers: dict | None = None, timeout: int = 25):
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read().decode("utf-8", errors="replace")

    @staticmethod
    def _get_header(headers: dict, name: str) -> str | None:
        target = name.lower()
        for k, v in headers.items():
            if k.lower() == target:
                return v
        return None

    def init(self) -> None:
        self.on_log("Fetching ACME directory from Let's Encrypt...")
        status, _, text = self._http(self.directory_url)
        if status != 200:
            raise RuntimeError(f"Cannot reach Let's Encrypt directory (HTTP {status})")
        self.directory = json.loads(text)
        self.refresh_nonce()

    def refresh_nonce(self) -> None:
        _, headers, _ = self._http(self.directory["newNonce"], method="HEAD")
        nonce = self._get_header(headers, "replay-nonce")
        if not nonce:
            raise RuntimeError("Failed to get replay-nonce from Let's Encrypt.")
        self.nonce = nonce

    def signed_request(self, url: str, payload, use_jwk: bool = False, retries: int = 3) -> tuple[int, dict, dict | None, str]:
        if not self.nonce:
            self.refresh_nonce()

        protected = {"alg": "ES256", "nonce": self.nonce, "url": url}
        if use_jwk:
            protected["jwk"] = self.jwk
        else:
            protected["kid"] = self.account_url

        protected_b64 = b64u(json.dumps(protected, separators=(",", ":")).encode("utf-8"))
        payload_b64 = "" if payload is None else b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

        der_sig = self.account_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")

        body = json.dumps(
            {
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": b64u(raw_sig),
            }
        ).encode("utf-8")

        status, headers, text = self._http(
            url,
            method="POST",
            data=body,
            headers={"Content-Type": "application/jose+json"},
        )

        next_nonce = self._get_header(headers, "replay-nonce")
        if next_nonce:
            self.nonce = next_nonce

        parsed_json = None
        try:
            parsed_json = json.loads(text)
        except Exception:
            pass

        if status == 400 and parsed_json and "badNonce" in str(parsed_json.get("type", "")) and retries > 0:
            self.refresh_nonce()
            return self.signed_request(url, payload, use_jwk=use_jwk, retries=retries - 1)

        return status, headers, parsed_json, text

    def register_account(self) -> None:
        self.on_log("Registering/loading Let's Encrypt ACME account...")
        status, headers, data, text = self.signed_request(
            self.directory["newAccount"],
            {"termsOfServiceAgreed": True},
            use_jwk=True,
        )
        if status not in (200, 201):
            detail = (data or {}).get("detail", text)
            raise RuntimeError(f"ACME account registration failed ({status}): {detail}")
        self.account_url = self._get_header(headers, "location")
        if not self.account_url:
            raise RuntimeError("ACME account URL was not returned.")

    def issue(self, identifier: str, is_ip: bool, http_port: int = 80) -> tuple[str, str]:
        if sys.platform == "win32":
            fw_ok = ensure_firewall_port_open(http_port)
            self.on_log(
                f"Windows Firewall opened for TCP port {http_port}."
                if fw_ok
                else f"Could not auto-open Firewall port {http_port} (run as Administrator if validation times out)."
            )

        free, err_msg = check_port_free(http_port)
        if not free:
            raise RuntimeError(
                f"Port {http_port} is busy or blocked ({err_msg}). Close any app using port {http_port} and run as Administrator."
            )

        self.init()
        self.register_account()

        order_payload: dict = {
            "identifiers": [
                {
                    "type": "ip" if is_ip else "dns",
                    "value": identifier if is_ip else identifier.lower(),
                }
            ]
        }
        if is_ip:
            # Let's Encrypt official IP certificate profile (6-day trusted EC-256 cert)
            order_payload["profile"] = "shortlived"

        self.on_log(
            f"Creating Let's Encrypt order for {identifier} ({'IP · shortlived 6-day' if is_ip else 'Domain · 90-day'})..."
        )
        status, headers, order, text = self.signed_request(self.directory["newOrder"], order_payload)
        if status != 201 or not order:
            detail = (order or {}).get("detail", text)
            raise RuntimeError(f"Order rejected ({status}): {detail}")

        order_url = self._get_header(headers, "location")
        authz_url = order["authorizations"][0]
        _, _, authz, _ = self.signed_request(authz_url, None)
        if not authz:
            raise RuntimeError("Failed to fetch ACME authorization.")

        if authz.get("status") != "valid":
            challenges = authz.get("challenges") or []
            challenge = next((c for c in challenges if c.get("type") == "http-01"), None)
            if not challenge:
                raise RuntimeError("No HTTP-01 challenge offered by Let's Encrypt.")

            token = challenge["token"]
            key_auth = f"{token}.{self.thumbprint}"
            srv, _ = _start_http01_server(http_port, token, key_auth, self.on_log)

            try:
                self.on_log(f"Listening on 0.0.0.0:{http_port} — verifying {identifier} with Let's Encrypt...")
                trig_status, _, trig_json, trig_text = self.signed_request(challenge["url"], {})
                if trig_status >= 400:
                    raise RuntimeError(f"Challenge trigger failed: {(trig_json or {}).get('detail', trig_text)}")

                auth_status = "pending"
                last_err = ""
                for _ in range(30):
                    time.sleep(2)
                    _, _, poll, _ = self.signed_request(authz_url, None)
                    auth_status = (poll or {}).get("status", "pending")
                    if auth_status == "valid":
                        break
                    if auth_status == "invalid":
                        c = next((x for x in ((poll or {}).get("challenges") or []) if x.get("type") == "http-01"), None)
                        last_err = ((c or {}).get("error") or {}).get("detail") or json.dumps(poll)
                        break

                if auth_status != "valid":
                    raise RuntimeError(f"HTTP-01 validation failed for {identifier}: {last_err or auth_status}")
                self.on_log("Ownership verified by Let's Encrypt!")
            finally:
                srv.shutdown()
                srv.server_close()

        self.on_log("Generating EC-256 key + CSR and downloading trusted certificate...")
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        csr_der = _build_csr_der(leaf_key, identifier, is_ip)
        fin_status, _, fin_json, fin_text = self.signed_request(
            order["finalize"],
            {"csr": b64u(csr_der)},
        )
        if fin_status >= 400:
            raise RuntimeError(f"Order finalize failed ({fin_status}): {(fin_json or {}).get('detail', fin_text)}")

        cert_url = (fin_json or {}).get("certificate")
        for _ in range(20):
            if cert_url:
                break
            time.sleep(1.5)
            _, _, check, _ = self.signed_request(order_url, None)
            if (check or {}).get("status") == "invalid":
                raise RuntimeError(f"Order became invalid: {json.dumps(check)}")
            cert_url = (check or {}).get("certificate")

        if not cert_url:
            raise RuntimeError("Certificate download URL never became ready.")

        dl_status, _, _, cert_pem = self.signed_request(cert_url, None)
        if dl_status != 200 or "BEGIN CERTIFICATE" not in cert_pem:
            raise RuntimeError(f"Certificate download failed (HTTP {dl_status}).")

        key_pem = leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")

        return cert_pem, key_pem


def issue_lets_encrypt(identifier: str, http_port: int = 80, staging: bool = False, on_log=print) -> dict:
    clean = (identifier or "").strip()
    if not clean:
        raise ValueError("IP address or domain is required.")
    is_ip = is_ip_address(clean)
    client = AcmeClient(
        directory_url=LETSENCRYPT_STAGING if staging else LETSENCRYPT_PROD,
        on_log=on_log,
    )
    cert_pem, key_pem = client.issue(clean, is_ip=is_ip, http_port=http_port)
    save_cert_pair(cert_pem, key_pem)
    mode = "acme-ip" if is_ip else "acme-domain"
    info = read_cert_info(CERT_FILE) or {}
    meta = {
        "mode": mode,
        "host": clean,
        "expires_at": info.get("expires_at", ""),
        "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    save_ssl_meta(meta)
    return {
        "cert_path": str(CERT_FILE),
        "key_path": str(KEY_FILE),
        "mode": mode,
        "host": clean,
        "days_left": info.get("days_left", 0),
    }


def ip_to_sslip_domain(ip: str) -> str:
    return f"{ip.strip().replace('.', '-')}.sslip.io"


def ensure_ssl_ready(host: str | None = None, http_port: int = 80, force: bool = False, on_log=print) -> dict:
    """
    Ensure a valid SSL cert exists for the server IP/domain.
    1. Reuses existing valid trusted Let's Encrypt cert (for IP or its sslip.io domain).
    2. Tries FREE trusted Let's Encrypt Direct IP cert (`profile: "shortlived"`, 6-day).
    3. If IP hits Let's Encrypt 429 rate-limit, automatically issues a FREE 90-day
       trusted Let's Encrypt cert for `<ip-with-dashes>.sslip.io` (instant, zero warnings!).
    4. Falls back to pure-Python EC-256 self-signed cert only if port 80 is blocked.
    """
    target = (host or "").strip() or detect_public_ip() or "127.0.0.1"
    is_ip = is_ip_address(target)
    sslip_host = ip_to_sslip_domain(target) if is_ip and "." in target else ""
    meta = load_ssl_meta()
    info = read_cert_info(CERT_FILE)

    if not force and info and not info["expired"] and KEY_FILE.is_file():
        sans_lower = [s.lower() for s in info.get("sans", [])]
        matched_host = ""
        if target.lower() in sans_lower:
            matched_host = target
        elif sslip_host and sslip_host.lower() in sans_lower:
            matched_host = sslip_host

        if not info["self_signed"] and matched_host:
            mode = "acme-ip" if is_ip_address(matched_host) else "acme-domain"
            threshold = 2.5 if mode == "acme-ip" else 30.0
            if info["days_left"] > threshold:
                on_log(f"[SSL] Existing trusted Let's Encrypt cert for {matched_host} is valid ({info['days_left']} days left).")
                return {
                    "cert_path": str(CERT_FILE),
                    "key_path": str(KEY_FILE),
                    "mode": mode,
                    "host": matched_host,
                    "days_left": info["days_left"],
                }

    # Skip Let's Encrypt if target is localhost/private IP
    is_private = False
    if is_ip:
        try:
            ip_obj = ipaddress.ip_address(target)
            is_private = ip_obj.is_private or ip_obj.is_loopback
        except ValueError:
            is_private = True

    if not is_private:
        try:
            res = issue_lets_encrypt(target, http_port=http_port, on_log=on_log)
            on_log(f"[SSL] SUCCESS! Trusted Let's Encrypt certificate issued for {target} ({res['days_left']} days left).")
            return res
        except Exception as exc:
            err_str = str(exc)
            on_log(f"[SSL] Direct IP/Host Let's Encrypt failed: {err_str}")

            # Automatic fallback to free sslip.io 90-day Let's Encrypt cert when raw IP is rate-limited (429)
            if is_ip and sslip_host and ("429" in err_str or "rate" in err_str.lower() or "too many" in err_str.lower() or "profile" in err_str.lower()):
                on_log(f"[SSL] IP rate-limited — auto-switching to free trusted domain: {sslip_host} (90-day cert)...")
                try:
                    res = issue_lets_encrypt(sslip_host, http_port=http_port, on_log=on_log)
                    on_log(f"[SSL] SUCCESS! Trusted 90-day Let's Encrypt cert issued for {sslip_host}!")
                    return res
                except Exception as exc2:
                    on_log(f"[SSL] {sslip_host} Let's Encrypt also failed: {exc2}")

            on_log("[SSL] Falling back to pure-Python EC-256 self-signed certificate...")
    else:
        on_log(f"[SSL] Local/private IP ({target}) detected — generating self-signed certificate...")

    return generate_self_signed_cert(target)


def start_auto_renew_thread(on_renewed=None, on_log=print) -> threading.Thread:
    """Background daemon that renews Let's Encrypt IP/Domain certs automatically."""

    def loop():
        while True:
            time.sleep(6 * 3600)
            try:
                meta = load_ssl_meta()
                mode = meta.get("mode", "")
                host = meta.get("host", "")
                if mode not in ("acme-ip", "acme-domain") or not host:
                    continue
                info = read_cert_info(CERT_FILE)
                threshold = 2.5 if mode == "acme-ip" else 30.0
                if info and not info["expired"] and info["days_left"] > threshold:
                    continue
                on_log(f"[SSL] Auto-renewing Let's Encrypt certificate for {host} ({mode})...")
                res = issue_lets_encrypt(host, http_port=80, on_log=on_log)
                on_log(f"[SSL] Certificate renewed successfully ({res['days_left']} days left)!")
                if on_renewed:
                    on_renewed(res)
            except Exception as exc:
                on_log(f"[SSL] Auto-renew failed: {exc}")

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


if __name__ == "__main__":
    force_flag = "--force" in sys.argv
    custom_host = os.environ.get("SSL_HOST", "").strip() or os.environ.get("PUBLIC_IP", "").strip()
    for arg in sys.argv[1:]:
        if not arg.startswith("--"):
            custom_host = arg
            break
    result = ensure_ssl_ready(host=custom_host or None, http_port=80, force=force_flag, on_log=print)
    print(f"[SSL] Ready: mode={result['mode']} host={result['host']} cert={result['cert_path']}")
