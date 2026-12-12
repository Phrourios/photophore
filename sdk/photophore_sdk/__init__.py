"""Photophore integration SDK: build external connectors that report findings.

Standard library only. See sdk/README.md for the contract and the manifest.
"""
from . import contract, manifest
from .client import Client, now_iso

__all__ = ["Client", "now_iso", "contract", "manifest"]
__version__ = "0.2.0"
