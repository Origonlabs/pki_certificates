from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.primitives.serialization import load_pem_private_key


def save_pem(path: Path, data: bytes, mode: int = 0o600) -> None:
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_bytes(data)
	path.chmod(mode)


def load_pem(path: Path) -> bytes:
	return Path(path).read_bytes()


def save_private_key_pem(path: Path, private_key, password: Optional[bytes] = None) -> None:
	encryption = (
		serialization.BestAvailableEncryption(password)
		if password
		else serialization.NoEncryption()
	)
	pem = private_key.private_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PrivateFormat.PKCS8,
		encryption_algorithm=encryption,
	)
	save_pem(path, pem)


def save_certificate_pem(path: Path, certificate) -> None:
	pem = certificate.public_bytes(serialization.Encoding.PEM)
	save_pem(path, pem)


def load_certificate_pem(path: Path) -> x509.Certificate:
	data = load_pem(path)
	return x509.load_pem_x509_certificate(data)


def load_private_key_pem(path: Path, password: Optional[bytes] = None):
	data = load_pem(path)
	return load_pem_private_key(data, password=password)


def create_pkcs12(
	certificate,
	private_key,
	friendly_name: Optional[bytes] = None,
	cas: Optional[list] = None,
	password: Optional[bytes] = None,
) -> bytes:
	return pkcs12.serialize_key_and_certificates(
		name=friendly_name,
		key=private_key,
		cert=certificate,
		cas=cas,
		encryption_algorithm=serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption(),
	)


def save_pkcs12(path: Path, pfx: bytes, mode: int = 0o600) -> None:
	save_pem(path, pfx, mode)


def load_pkcs12(path: Path, password: Optional[bytes] = None) -> Tuple[object, Optional[object], Optional[list]]:
	data = Path(path).read_bytes()
	return pkcs12.load_key_and_certificates(data, password)
