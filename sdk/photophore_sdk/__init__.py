"""Photophore integration SDK: build external plugins that report findings.

Standard library only. See sdk/README.md for the contract.
"""
from .client import Client, now_iso

__all__ = ["Client", "now_iso"]
__version__ = "0.1.0"
