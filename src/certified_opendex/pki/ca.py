from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def _build_name(common_name: str, organization: Optional[str] = None) -> x509.Name:
	attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
	if organization:
		attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
	return x509.Name(attrs)


def create_root_ca_certificate(
	private_key,
	common_name: str,
	organization: Optional[str] = None,
	days_valid: int = 3650,
	path_length: Optional[int] = None,
) -> x509.Certificate:
	"""Crea un certificado de CA raíz autofirmado."""
	name = _build_name(common_name, organization)
	now = datetime.now(timezone.utc)
	builder = (
		x509.CertificateBuilder()
		.subject_name(name)
		.issuer_name(name)
		.public_key(private_key.public_key())
		.serial_number(x509.random_serial_number())
		.not_valid_before(now - timedelta(minutes=1))
		.not_valid_after(now + timedelta(days=days_valid))
	)
	builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=path_length), True)
	builder = builder.add_extension(
		x509.KeyUsage(
			key_cert_sign=True,
			crl_sign=True,
			digital_signature=False,
			key_encipherment=False,
			content_commitment=False,
			data_encipherment=False,
			key_agreement=False,
			encipher_only=False,
			decipher_only=False,
		),
		True,
	)
	builder = builder.add_extension(
		x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), False
	)
	builder = builder.add_extension(
		x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()), False
	)
	return builder.sign(private_key, hashes.SHA256())


def sign_csr_with_ca(
	csr: x509.CertificateSigningRequest,
	issuer_private_key,
	issuer_certificate: x509.Certificate,
	days_valid: int = 825,
	is_ca: bool = False,
	extended_key_usages: Optional[Iterable[x509.ObjectIdentifier]] = None,
) -> x509.Certificate:
	"""Firma un CSR con una CA dada, propagando SAN si existe."""
	now = datetime.now(timezone.utc)
	builder = (
		x509.CertificateBuilder()
		.subject_name(csr.subject)
		.issuer_name(issuer_certificate.subject)
		.public_key(csr.public_key())
		.serial_number(x509.random_serial_number())
		.not_valid_before(now - timedelta(minutes=1))
		.not_valid_after(now + timedelta(days=days_valid))
	)
	# Copiar SAN si el CSR lo tiene
	try:
		san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
		builder = builder.add_extension(san, critical=False)
	except x509.ExtensionNotFound:
		pass
	# Extensiones fundamentales
	builder = builder.add_extension(
		x509.BasicConstraints(ca=is_ca, path_length=None if not is_ca else None), True
	)
	builder = builder.add_extension(
		x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), False
	)
	builder = builder.add_extension(
		x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_private_key.public_key()), False
	)
	# KeyUsage apropiado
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
	# EKU por defecto para TLS Server/Auth si no se pasa uno
	if extended_key_usages is None and not is_ca:
		extended_key_usages = [
			x509.ObjectIdentifier(ExtendedKeyUsageOID.SERVER_AUTH.dotted_string),
			x509.ObjectIdentifier(ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string),
		]
	if extended_key_usages:
		builder = builder.add_extension(x509.ExtendedKeyUsage(list(extended_key_usages)), False)
	return builder.sign(issuer_private_key, hashes.SHA256())
