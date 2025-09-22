from __future__ import annotations

from typing import List, Optional

from cryptography.hazmat.primitives import serialization

from ..pki.certs import create_self_signed_certificate
from ..pki.csr import build_csr
from ..pki.keys import (
	generate_ecdsa_private_key,
	generate_rsa_private_key,
	serialize_private_key_pem,
)
from .base import GenerationInput, GenerationResult, Plugin, PluginManager


def _is_valid_wildcard(host: str) -> bool:
	# Reglas comunes: solo un '*', debe ser al inicio de la etiqueta, '*.example.com'
	if host.count("*") != 1:
		return False
	if not host.startswith("*."):
		return False
	labels = host.split('.')
	# Debe haber al menos 3 labels: *, example, com
	return len(labels) >= 3 and labels[0] == "*" and all(labels[i] for i in range(1, len(labels)))


class DVWildcardSANPlugin(Plugin):
	id = "dv_wildcard_san"
	name = "DV Wildcard/SAN"

	def load(self, manager: PluginManager) -> None:
		manager.register_generator("dv.wildcard", self.generate)

	def generate(self, params: GenerationInput) -> GenerationResult:
		cn = params.common_name
		if not _is_valid_wildcard(cn):
			raise ValueError("CN wildcard inválido. Formato esperado: *.example.com")
		# SAN: el CN wildcard cubre subdominios; opcionalmente incluir SAN adicionales
		san_list: Optional[List[str]] = params.san_dns or None

		if params.key_type.upper() == "RSA":
			key = generate_rsa_private_key(key_size=params.key_size)
		else:
			key = generate_ecdsa_private_key()

		csr = build_csr(
			key,
			common_name=cn,
			san_dns=san_list,
		)
		cert_pem: Optional[bytes] = None
		if params.self_signed:
			cert = create_self_signed_certificate(
				key, common_name=cn, san_dns=san_list
			)
			cert_pem = cert.public_bytes(serialization.Encoding.PEM)

		return GenerationResult(
			private_key_pem=serialize_private_key_pem(key),
			csr_pem=csr.public_bytes(serialization.Encoding.PEM),
			certificate_pem=cert_pem,
			notes=None,
		)
