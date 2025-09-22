from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Type


@dataclass
class GenerationInput:
	common_name: str
	san_dns: Optional[List[str]] = None
	key_type: str = "RSA"  # "RSA" | "ECDSA"
	key_size: int = 3072
	curve: str = "secp256r1"  # si ECDSA
	self_signed: bool = True


@dataclass
class GenerationResult:
	private_key_pem: bytes
	csr_pem: Optional[bytes]
	certificate_pem: Optional[bytes]
	notes: Optional[str] = None


GeneratorFunc = Callable[[GenerationInput], GenerationResult]


class Plugin(ABC):
	"""Interfaz base para plugins de certificados."""

	id: str
	name: str

	@abstractmethod
	def load(self, manager: "PluginManager") -> None:
		"""Inicializa el plugin (registrar acciones, vistas, etc.)."""
		raise NotImplementedError


class PluginManager:
	def __init__(self) -> None:
		self._registry: Dict[str, Type[Plugin]] = {}
		self._instances: List[Plugin] = []
		self._generators: Dict[str, GeneratorFunc] = {}

	def register(self, plugin_cls: Type[Plugin]) -> None:
		if not getattr(plugin_cls, "id", None):
			raise ValueError("El plugin debe definir 'id'.")
		self._registry[plugin_cls.id] = plugin_cls

	def register_generator(self, generator_id: str, func: GeneratorFunc) -> None:
		if generator_id in self._generators:
			raise ValueError(f"Generator duplicado: {generator_id}")
		self._generators[generator_id] = func

	def get_generator(self, generator_id: str) -> GeneratorFunc:
		return self._generators[generator_id]

	def list_generators(self) -> List[str]:
		return sorted(self._generators.keys())

	def load_builtin_plugins(self) -> None:
		# Importar plugins y registrarlos
		from .dv_single import DVSinglePlugin
		from .wildcard_san import DVWildcardSANPlugin

		self.register(DVSinglePlugin)
		self.register(DVWildcardSANPlugin)
		self._instantiate_all()

	def _instantiate_all(self) -> None:
		self._instances = []
		for plugin_cls in self._registry.values():
			instance = plugin_cls()  # type: ignore[call-arg]
			instance.load(self)
			self._instances.append(instance)
