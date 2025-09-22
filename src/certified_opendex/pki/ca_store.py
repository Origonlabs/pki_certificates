from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from .storage import (
	load_certificate_pem,
	load_private_key_pem,
	save_certificate_pem,
	save_private_key_pem,
)
from .ca import sign_csr_with_ca
from .keys import generate_rsa_private_key


class CAStore:
	"""Almacena artefactos de CA en disco y gestiona emisión y CRL."""

	def __init__(self, root: Path) -> None:
		self.root = Path(root)
		self.root.mkdir(parents=True, exist_ok=True)
		self.key_path = self.root / "ca_key.pem"
		self.cert_path = self.root / "ca_cert.pem"
		self.serial_path = self.root / "serial.txt"
		self.issued_dir = self.root / "issued"
		self.revoked_dir = self.root / "revoked"
		self.crl_path = self.root / "crl.pem"
		self.issued_dir.mkdir(exist_ok=True)
		self.revoked_dir.mkdir(exist_ok=True)

	def is_initialized(self) -> bool:
		return self.key_path.exists() and self.cert_path.exists()

	def initialize(self, common_name: str, organization: Optional[str] = None) -> None:
		from .ca import create_root_ca_certificate

		if self.is_initialized():
			raise RuntimeError("La CA ya está inicializada")
		key = generate_rsa_private_key(4096)
		cert = create_root_ca_certificate(key, common_name=common_name, organization=organization)
		save_private_key_pem(self.key_path, key)
		save_certificate_pem(self.cert_path, cert)
		self.serial_path.write_text("1\n")

	def _next_serial(self) -> int:
		cur = int(self.serial_path.read_text().strip()) if self.serial_path.exists() else 1
		self.serial_path.write_text(f"{cur + 1}\n")
		return cur

	def issue_from_csr(
		self,
		csr: x509.CertificateSigningRequest,
		days_valid: int = 825,
		is_ca: bool = False,
	) -> x509.Certificate:
		if not self.is_initialized():
			raise RuntimeError("CA no inicializada")
		issuer_key = load_private_key_pem(self.key_path)
		issuer_cert = load_certificate_pem(self.cert_path)
		cert = sign_csr_with_ca(csr, issuer_key, issuer_cert, days_valid=days_valid, is_ca=is_ca)
		serial = cert.serial_number
		out_path = self.issued_dir / f"{serial:x}.pem"
		save_certificate_pem(out_path, cert)
		return cert

	def revoke_cert(self, cert: x509.Certificate, reason: x509.ReasonFlags = x509.ReasonFlags.key_compromise) -> None:
		serial_hex = f"{cert.serial_number:x}"
		rev_path = self.revoked_dir / f"{serial_hex}.pem"
		save_certificate_pem(rev_path, cert)

	def build_crl(self, days_valid: int = 30) -> x509.CertificateRevocationList:
		if not self.is_initialized():
			raise RuntimeError("CA no inicializada")
		issuer_key = load_private_key_pem(self.key_path)
		issuer_cert = load_certificate_pem(self.cert_path)
		now = datetime.now(timezone.utc)
		builder = (
			x509.CertificateRevocationListBuilder()
			.issuer_name(issuer_cert.subject)
			.last_update(now)
			.next_update(now + timedelta(days=days_valid))
		)
		# Agregar revocados registrados
		for pem_file in sorted(self.revoked_dir.glob("*.pem")):
			try:
				cert = load_certificate_pem(pem_file)
			except Exception:
				continue
			revoked = (
				x509.RevokedCertificateBuilder()
				.serial_number(cert.serial_number)
				.revocation_date(now)
				.add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
				.build()
			)
			builder = builder.add_revoked_certificate(revoked)
		crl = builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())
		self.crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
		return crl
