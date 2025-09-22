from __future__ import annotations

from typing import Iterable, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID


def build_csr(
	private_key,
	common_name: str,
	country: Optional[str] = None,
	organization: Optional[str] = None,
	organizational_unit: Optional[str] = None,
	state: Optional[str] = None,
	locality: Optional[str] = None,
	email: Optional[str] = None,
	san_dns: Optional[Iterable[str]] = None,
) -> x509.CertificateSigningRequest:
	name_attributes: List[x509.NameAttribute] = []
	if country:
		name_attributes.append(x509.NameAttribute(NameOID.COUNTRY_NAME, country))
	if state:
		name_attributes.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state))
	if locality:
		name_attributes.append(x509.NameAttribute(NameOID.LOCALITY_NAME, locality))
	if organization:
		name_attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
	if organizational_unit:
		name_attributes.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit))
	name_attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
	if email:
		name_attributes.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))

	builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(name_attributes))
	if san_dns:
		builder = builder.add_extension(
			x509.SubjectAlternativeName([x509.DNSName(d) for d in san_dns]), critical=False
		)
	return builder.sign(private_key, hashes.SHA256())
