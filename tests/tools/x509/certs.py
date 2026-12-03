"""Certificados gerados na hora para os testes (nada de arquivo fixo)."""
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def name(cn, org="Org, Ltda"):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


SHA256 = hashes.SHA256()  # padrao de make(); hash_alg=None e para chaves Ed25519/Ed448


def make(cn="App", issuer_cn=None, key=None, signer=None, serial=0x201886B1, hash_alg=SHA256,
         start=dt.datetime(2026, 3, 11, 19, 57, 39), days=365):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(issuer_cn or cn))
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(start.replace(tzinfo=dt.timezone.utc))
            .not_valid_after((start + dt.timedelta(days=days)).replace(tzinfo=dt.timezone.utc))
            .sign(signer or key, hash_alg))
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii"), cert


def ec_key():
    return ec.generate_private_key(ec.SECP256R1())
