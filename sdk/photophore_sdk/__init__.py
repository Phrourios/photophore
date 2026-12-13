"""Photophore integration SDK: build external connectors that report findings.

Standard library only. See sdk/README.md for the contract and the manifest.
"""
from . import contract, manifest, secretfile, tlsclient
from .client import Client, now_iso
from .secretfile import SecretFileError, read_secret_file

__all__ = ["Client", "now_iso", "contract", "manifest", "secretfile",
           "tlsclient", "SecretFileError", "read_secret_file"]
__version__ = "0.2.0"
