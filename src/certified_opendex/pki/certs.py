from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID


def create_self_signed_certificate(
	private_key,
	common_name: str,
	days_valid: int = 365,
	is_ca: bool = False,
	san_dns: Optional[Iterable[str]] = None,
) -> x509.Certificate:
	subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
	now = datetime.now(timezone.utc)
	builder = (
		x509.CertificateBuilder()
		.subject_name(subject)
		.issuer_name(issuer)
		.public_key(private_key.public_key())
		.serial_number(x509.random_serial_number())
		.not_valid_before(now - timedelta(minutes=1))
		.not_valid_after(now + timedelta(days=days_valid))
	)

	builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), False)
	builder = builder.add_extension(
		x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()), False
	)
	builder = builder.add_extension(
		x509.BasicConstraints(ca=is_ca, path_length=None), True
	)
	builder = builder.add_extension(
		x509.KeyUsage(
			key_cert_sign=is_ca,
			crl_sign=is_ca,
			digital_signature=True,
			key_encipherment=True,
			content_commitment=False,
			data_encipherment=False,
			key_agreement=False,
			encipher_only=False,
			decipher_only=False,
		),
		True,
	)
	if san_dns:
		builder = builder.add_extension(
			x509.SubjectAlternativeName([x509.DNSName(d) for d in san_dns]), False
		)
	return builder.sign(private_key, hashes.SHA256())
