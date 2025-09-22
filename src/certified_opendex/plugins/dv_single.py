from __future__ import annotations

from typing import Optional

from cryptography.hazmat.primitives import serialization

from ..pki.certs import create_self_signed_certificate
from ..pki.csr import build_csr
from ..pki.keys import (
	generate_ecdsa_private_key,
	generate_rsa_private_key,
	serialize_private_key_pem,
)
from .base import GenerationInput, GenerationResult, Plugin, PluginManager


class DVSinglePlugin(Plugin):
	id = "dv_single"
	name = "DV Single Domain"

	def load(self, manager: PluginManager) -> None:
		manager.register_generator("dv.single", self.generate)

	def generate(self, params: GenerationInput) -> GenerationResult:
		if params.key_type.upper() == "RSA":
			key = generate_rsa_private_key(key_size=params.key_size)
		else:
			# ECDSA por defecto secp256r1
			key = generate_ecdsa_private_key()

		csr = build_csr(
			key,
			common_name=params.common_name,
			san_dns=params.san_dns,
		)
		cert_pem: Optional[bytes] = None
		if params.self_signed:
			cert = create_self_signed_certificate(
				key, common_name=params.common_name, san_dns=params.san_dns
			)
			cert_pem = cert.public_bytes(serialization.Encoding.PEM)

		return GenerationResult(
			private_key_pem=serialize_private_key_pem(key),
			csr_pem=csr.public_bytes(serialization.Encoding.PEM),
			certificate_pem=cert_pem,
			notes=None,
		)
