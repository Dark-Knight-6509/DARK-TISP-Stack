"""Local PKI (CA + gateway certificate) and the MariaDB AES-256 key file.

Implemented with the ``cryptography`` library so no OpenSSL binary is required.
The CA private key is stored outside the directory mounted into nginx.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import secrets
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from darktisp import paths

CA_CERT = paths.CERTS / "tisp-ca.crt"
CA_KEY = paths.CA_DIR / "tisp-ca.key"
SERVER_CERT = paths.CERTS / "tisp.crt"
SERVER_KEY = paths.CERTS / "tisp.key"
MARIADB_KEYFILE = paths.MARIADB_KEYS / "keyfile.enc"

KEY_BITS = 4096
SERVER_DAYS = 825
CA_DAYS = 3650
RENEW_BEFORE_DAYS = 30


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _write_public(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    if os.name != "nt":
        os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _pem_key(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _load_cert(path: Path) -> x509.Certificate | None:
    try:
        return x509.load_pem_x509_certificate(path.read_bytes())
    except (OSError, ValueError):
        return None


def ensure_ca() -> tuple[x509.Certificate, rsa.RSAPrivateKey, bool]:
    cert = _load_cert(CA_CERT)
    if cert is not None and CA_KEY.exists():
        expires = cert.not_valid_after_utc
        if expires - _now() > dt.timedelta(days=RENEW_BEFORE_DAYS):
            key = serialization.load_pem_private_key(CA_KEY.read_bytes(), password=None)
            return cert, key, False

    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "GB"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TISP Lab"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Security Operations"),
        x509.NameAttribute(NameOID.COMMON_NAME, "TISP Local Root CA"),
    ])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_private(CA_KEY, _pem_key(key))
    _write_public(CA_CERT, cert.public_bytes(serialization.Encoding.PEM))
    return cert, key, True


def _sans(domain: str) -> list[x509.GeneralName]:
    names: list[x509.GeneralName] = [x509.DNSName(domain), x509.DNSName("localhost")]
    for ip in ("127.0.0.1", "::1"):
        names.append(x509.IPAddress(ipaddress.ip_address(ip)))
    return names


def _server_cert_valid(domain: str, ca_cert: x509.Certificate) -> bool:
    cert = _load_cert(SERVER_CERT)
    if cert is None or not SERVER_KEY.exists():
        return False
    if cert.issuer != ca_cert.subject:
        return False
    if cert.not_valid_after_utc - _now() < dt.timedelta(days=RENEW_BEFORE_DAYS):
        return False
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    return domain in san.get_values_for_type(x509.DNSName)


def ensure_server_cert(domain: str) -> bool:
    """Create or renew the gateway certificate. Returns True when (re)issued."""
    ca_cert, ca_key, ca_new = ensure_ca()
    if not ca_new and _server_cert_valid(domain, ca_cert):
        return False

    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TISP Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, domain),
        ]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=SERVER_DAYS))
        .add_extension(x509.SubjectAlternativeName(_sans(domain)), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=True, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    chain = cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    _write_private(SERVER_KEY, _pem_key(key))
    _write_public(SERVER_CERT, chain)
    return True


def ensure_mariadb_keyfile() -> bool:
    """file_key_management key file: '<id>;<64 hex chars>' = two 256-bit AES keys."""
    if MARIADB_KEYFILE.exists():
        return False
    content = f"1;{secrets.token_hex(32)}\n2;{secrets.token_hex(32)}\n".encode()
    _write_private(MARIADB_KEYFILE, content)
    if os.name != "nt":
        os.chmod(MARIADB_KEYFILE, 0o644)
    return True


def validate_keyfile(path: Path = MARIADB_KEYFILE) -> list[str]:
    problems: list[str] = []
    try:
        lines = [l for l in path.read_text(encoding="ascii").splitlines() if l.strip()]
    except OSError as exc:
        return [f"cannot read key file: {exc}"]
    if len(lines) < 1:
        problems.append("key file is empty")
    for line in lines:
        key_id, _, hexkey = line.partition(";")
        if not key_id.isdigit():
            problems.append(f"invalid key id {key_id!r}")
        if len(hexkey) != 64 or any(c not in "0123456789abcdefABCDEF" for c in hexkey):
            problems.append(f"key {key_id} is not 256-bit hex")
    return problems


def cert_summary(domain: str) -> dict[str, object]:
    cert = _load_cert(SERVER_CERT)
    ca = _load_cert(CA_CERT)
    if cert is None or ca is None:
        return {"present": False}
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    try:
        ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                               padding.PKCS1v15(), cert.signature_hash_algorithm)
        chain_ok = True
    except Exception:
        chain_ok = False
    return {
        "present": True,
        "subject": cert.subject.rfc4514_string(),
        "dns_names": san.get_values_for_type(x509.DNSName),
        "ip_addresses": [str(i) for i in san.get_values_for_type(x509.IPAddress)],
        "key_bits": cert.public_key().key_size,
        "not_after": cert.not_valid_after_utc.isoformat(),
        "signed_by_ca": chain_ok,
        "domain_covered": domain in san.get_values_for_type(x509.DNSName),
    }
