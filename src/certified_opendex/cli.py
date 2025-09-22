from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import typer

from .plugins.base import GenerationInput
from .plugins.base import PluginManager
from .pki.storage import (
	save_pem,
	save_certificate_pem,
	save_private_key_pem,
	create_pkcs12,
	load_certificate_pem,
	load_private_key_pem,
)
from .pki.keys import generate_rsa_private_key
from .pki.ca import create_root_ca_certificate, sign_csr_with_ca
from .pki.csr import build_csr
from .pki.ca_store import CAStore

app = typer.Typer(help="CLI de Certified Opendex")


@app.command()
def dv_single(
	common_name: str = typer.Option(..., "--cn", help="Common Name (FQDN)", show_default=False),
	san: List[str] = typer.Option([], "--san", help="Subject Alternative Names (DNS)"),
	key_type: str = typer.Option("RSA", help="Tipo de clave: RSA o ECDSA"),
	key_size: int = typer.Option(3072, help="Tamaño de clave RSA"),
	out_dir: Path = typer.Option(Path("out"), help="Directorio de salida"),
	self_signed: bool = typer.Option(True, help="Emitir certificado autofirmado"),
) -> None:
	pm = PluginManager()
	pm.load_builtin_plugins()
	gen = pm.get_generator("dv.single")
	res = gen(
		GenerationInput(
			common_name=common_name,
			san_dns=san or None,
			key_type=key_type,
			key_size=key_size,
			self_signed=self_signed,
		)
	)
	out_dir.mkdir(parents=True, exist_ok=True)
	save_pem(out_dir / "key.pem", res.private_key_pem)
	if res.csr_pem:
		save_pem(out_dir / "csr.pem", res.csr_pem)
	if res.certificate_pem:
		save_pem(out_dir / "cert.pem", res.certificate_pem)
	print(f"Generado en {out_dir.resolve()}")


@app.command()
def dv_wildcard(
	common_name: str = typer.Option(..., "--cn", help="Wildcard CN (*.example.com)"),
	san: List[str] = typer.Option([], "--san", help="SAN adicionales (DNS)"),
	key_type: str = typer.Option("RSA", help="Tipo de clave: RSA o ECDSA"),
	key_size: int = typer.Option(3072, help="Tamaño de clave RSA"),
	out_dir: Path = typer.Option(Path("out_wildcard"), help="Directorio de salida"),
	self_signed: bool = typer.Option(True, help="Emitir certificado autofirmado"),
) -> None:
	pm = PluginManager()
	pm.load_builtin_plugins()
	gen = pm.get_generator("dv.wildcard")
	res = gen(
		GenerationInput(
			common_name=common_name,
			san_dns=san or None,
			key_type=key_type,
			key_size=key_size,
			self_signed=self_signed,
		)
	)
	out_dir.mkdir(parents=True, exist_ok=True)
	save_pem(out_dir / "key.pem", res.private_key_pem)
	if res.csr_pem:
		save_pem(out_dir / "csr.pem", res.csr_pem)
	if res.certificate_pem:
		save_pem(out_dir / "cert.pem", res.certificate_pem)
	print(f"Generado en {out_dir.resolve()}")


@app.command()
def create_root_ca(
	common_name: str = typer.Option(..., "--cn", help="CN de la CA"),
	organization: Optional[str] = typer.Option(None, "--org", help="Organización"),
	out_dir: Path = typer.Option(Path("ca_root"), help="Salida"),
	key_size: int = typer.Option(4096, help="Tamaño RSA"),
	days: int = typer.Option(3650, help="Validez en días"),
) -> None:
	key = generate_rsa_private_key(key_size=key_size)
	cert = create_root_ca_certificate(key, common_name=common_name, organization=organization, days_valid=days)
	out_dir.mkdir(parents=True, exist_ok=True)
	save_private_key_pem(out_dir / "ca_key.pem", key)
	save_certificate_pem(out_dir / "ca_cert.pem", cert)
	print(f"CA raíz creada en {out_dir.resolve()}")


@app.command()
def sign_csr(
	csr_path: Path = typer.Option(..., "--csr", help="Ruta al CSR"),
	ca_key_path: Path = typer.Option(..., "--ca-key", help="Clave privada de la CA"),
	ca_cert_path: Path = typer.Option(..., "--ca-cert", help="Certificado de la CA"),
	out_cert_path: Path = typer.Option(Path("signed_cert.pem"), "--out", help="Salida cert"),
	days: int = typer.Option(825, help="Validez en días"),
	is_ca: bool = typer.Option(False, help="Emitir como CA intermedia"),
) -> None:
	from cryptography import x509

	csr = x509.load_pem_x509_csr(csr_path.read_bytes())
	ca_key = load_private_key_pem(ca_key_path)
	ca_cert = load_certificate_pem(ca_cert_path)
	cert = sign_csr_with_ca(csr, ca_key, ca_cert, days_valid=days, is_ca=is_ca)
	save_certificate_pem(out_cert_path, cert)
	print(f"Certificado firmado en {out_cert_path.resolve()}")


@app.command()
def export_pkcs12(
	key_path: Path = typer.Option(..., "--key", help="Clave privada PEM"),
	cert_path: Path = typer.Option(..., "--cert", help="Certificado PEM"),
	out_path: Path = typer.Option(Path("bundle.p12"), "--out", help="Salida PKCS#12"),
	name: Optional[str] = typer.Option(None, "--name", help="Alias"),
	password: Optional[str] = typer.Option(None, "--password", help="Contraseña"),
) -> None:
	key = load_private_key_pem(key_path)
	cert = load_certificate_pem(cert_path)
	pfx = create_pkcs12(cert, key, friendly_name=(name.encode() if name else None), password=(password.encode() if password else None))
	out_path.parent.mkdir(parents=True, exist_ok=True)
	out_path.write_bytes(pfx)
	print(f"Exportado PKCS#12 en {out_path.resolve()}")


# CA Store commands
ca_app = typer.Typer(help="Gestor de CA local")
app.add_typer(ca_app, name="ca")


@ca_app.command("init")
def ca_init(path: Path = typer.Option(Path("ca_store"), "--path"), cn: str = typer.Option(..., "--cn"), org: Optional[str] = typer.Option(None, "--org")) -> None:
	store = CAStore(path)
	store.initialize(cn, org)
	print(f"CA inicializada en {path.resolve()}")


@ca_app.command("issue")
def ca_issue(path: Path = typer.Option(Path("ca_store"), "--path"), cn: str = typer.Option(..., "--cn"), san: List[str] = typer.Option([], "--san"), days: int = typer.Option(825, "--days")) -> None:
	store = CAStore(path)
	key = generate_rsa_private_key()
	csr = build_csr(key, common_name=cn, san_dns=san or None)
	cert = store.issue_from_csr(csr, days_valid=days)
	out = Path("issued")
	out.mkdir(exist_ok=True)
	save_private_key_pem(out / "key.pem", key)
	save_certificate_pem(out / "cert.pem", cert)
	print(f"Emitido en {out.resolve()}")


@ca_app.command("revoke")
def ca_revoke(path: Path = typer.Option(Path("ca_store"), "--path"), cert_path: Path = typer.Option(..., "--cert")) -> None:
	store = CAStore(path)
	cert = load_certificate_pem(cert_path)
	store.revoke_cert(cert)
	print("Certificado revocado")


@ca_app.command("crl")
def ca_crl(path: Path = typer.Option(Path("ca_store"), "--path")) -> None:
	store = CAStore(path)
	crl = store.build_crl()
	print(f"CRL generada: {store.crl_path.resolve()}")


if __name__ == "__main__":
	app()
