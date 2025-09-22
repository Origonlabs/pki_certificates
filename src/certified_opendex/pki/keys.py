from __future__ import annotations

from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def generate_rsa_private_key(key_size: int = 3072) -> rsa.RSAPrivateKey:
	return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def generate_ecdsa_private_key(curve: ec.EllipticCurve = ec.SECP256R1()) -> ec.EllipticCurvePrivateKey:
	return ec.generate_private_key(curve)


def serialize_private_key_pem(private_key, password: Optional[bytes] = None) -> bytes:
	encryption = (
		serialization.BestAvailableEncryption(password)
		if password
		else serialization.NoEncryption()
	)
	return private_key.private_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PrivateFormat.PKCS8,
		encryption_algorithm=encryption,
	)


def serialize_public_key_pem(public_key) -> bytes:
	return public_key.public_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PublicFormat.SubjectPublicKeyInfo,
	)
