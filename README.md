# Certified Opendex

[![Estado](https://img.shields.io/badge/estado-ALPHA-orange)](./)

Aplicación de escritorio (Qt) para generación y gestión de certificados: SSL/TLS, S/MIME, PGP/GPG, CA raíz/intermedias, y más.

> Aviso: Este proyecto está en fase ALPHA (pre-release). La API y funcionalidades pueden cambiar.

## Requisitos

- Python 3.10+
- Linux (Fedora/Debian/Ubuntu)

## Instalación (desarrollo)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -e .[dev]
```

## Ejecución

```bash
certified-opendex
```

## Empaquetado futuro

- Generación de .deb y .rpm (pendiente)
