"""Certificados X.509 lidos com a lib `cryptography` (sem decisao: so descreve o certificado).

  certificate.py   describe(pem) -> dict: titular, emissor, serie, validade, algoritmos, fingerprints
"""
from .certificate import VERSION, describe, split_dn

__all__ = ["VERSION", "describe", "split_dn"]
