"""Descreve um certificado X.509 (PEM) como dict JSON. Nenhuma decisao: certificado vencido, chave pequena
ou algoritmo fraco sao so valores aqui; quem julga e o gate.

Datas em UTC no formato ISO (2026-03-11T19:57:39Z). Fingerprints em hexadecimal minusculo sem ':',
o mesmo formato do apksigner."""
import cryptography
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

VERSION = f"cryptography {cryptography.__version__}"


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def split_dn(name):
    """x509.Name -> {"CN": [...], "O": [...], ...} (lista: um DN pode repetir o mesmo campo)."""
    out = {}
    for attr in name:
        key = attr.rfc4514_attribute_name
        out.setdefault(key, []).append(attr.value if isinstance(attr.value, str) else attr.value.hex())
    return out


def _first(fields, key):
    return fields.get(key, [None])[0]


def _oid_name(oid):
    """Nome conhecido do OID (ex.: sha256WithRSAEncryption), ou o proprio OID em texto."""
    name = getattr(oid, "_name", None)
    return name if name and name != "Unknown OID" else oid.dotted_string


def _public_key(cert):
    try:
        key = cert.public_key()
    except UnsupportedAlgorithm:  # ex.: GOST, SM2: so o OID do algoritmo
        oid = cert.public_key_algorithm_oid
        return {"algorithm": _oid_name(oid), "size": None,
                "oid": oid.dotted_string}
    if isinstance(key, rsa.RSAPublicKey):
        return {"algorithm": "RSA", "size": key.key_size}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"algorithm": "EC", "size": key.key_size, "curve": key.curve.name}
    if isinstance(key, dsa.DSAPublicKey):
        return {"algorithm": "DSA", "size": key.key_size}
    if isinstance(key, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519", "size": 256}
    if isinstance(key, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448", "size": 456}
    return {"algorithm": type(key).__name__, "size": None}


def _self_signed(cert):
    """Emissor == titular E a assinatura confere com a propria chave publica."""
    if cert.issuer != cert.subject:
        return False
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except Exception:  # assinatura nao confere ou algoritmo que a lib nao verifica
        return False


def describe(pem):
    cert = x509.load_pem_x509_certificate(pem.encode("ascii") if isinstance(pem, str) else pem)
    subject, issuer = split_dn(cert.subject), split_dn(cert.issuer)
    sig_oid = cert.signature_algorithm_oid
    return {
        "subject": cert.subject.rfc4514_string(),
        "subject_fields": subject,
        "common_name": _first(subject, "CN"),
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_fields": issuer,
        "issuer_common_name": _first(issuer, "CN"),
        "self_signed": _self_signed(cert),
        "serial_number": format(cert.serial_number, "x"),
        "version": cert.version.value + 1,  # v1 = 0 no ASN.1
        "not_before": _iso(cert.not_valid_before_utc),
        "not_after": _iso(cert.not_valid_after_utc),
        "signature_algorithm": _oid_name(sig_oid),
        "signature_algorithm_oid": sig_oid.dotted_string,
        "public_key": _public_key(cert),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        # SHA-1 so como impressao digital (identificacao, como o apksigner mostra), nao como protecao (CWE-327)
        "sha1": cert.fingerprint(hashes.SHA1()).hex(),  # noqa: S303  # nosec B303
    }
