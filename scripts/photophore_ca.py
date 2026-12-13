#!/usr/bin/env python3
"""Create a local Photophore CA and issue server certificates.

  python3 scripts/photophore_ca.py init
  python3 scripts/photophore_ca.py issue --name hub --dns photophore.local --ip 192.168.1.10

The default folder is $PHOTOPHORE_DATA/tls (data/tls in a checkout). Keys are
written mode 0600 and never printed. Point the server at a certificate with
PHOTOPHORE_TLS_CERT and PHOTOPHORE_TLS_KEY, then give sensors the CA file as
sensor.ca_file.
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import config, tls  # noqa: E402


def default_dir() -> Path:
    return config.DATA_DIR / "tls"


def _print_paths(key_path: Path, cert_path: Path, ca_cert: Path) -> None:
    print(f"key:  {key_path}  (mode 600, never share)")
    print(f"cert: {cert_path}")
    print(f"CA:   {ca_cert}  (give this file to every sensor as sensor.ca_file)")
    if cert_path.name != "ca.crt.pem":
        print()
        print("Enable native TLS on the server:")
        print(f"  export PHOTOPHORE_TLS_CERT={cert_path}")
        print(f"  export PHOTOPHORE_TLS_KEY={key_path}")
        print("The hub also needs PHOTOPHORE_HTTPS=1 so cookies are Secure.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Photophore local CA tool")
    parser.add_argument("--dir", default=str(default_dir()),
                        help="certificate folder (default: $PHOTOPHORE_DATA/tls)")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create the CA key and certificate")
    init.add_argument("--days", type=int, default=tls.CA_DAYS,
                      help=f"CA lifetime in days (max {tls.CA_DAYS})")

    issue = sub.add_parser("issue", help="issue a server certificate")
    issue.add_argument("--name", required=True, help="file name and certificate CN, for example hub")
    issue.add_argument("--dns", action="append", default=[], help="DNS name for the SAN list (repeatable)")
    issue.add_argument("--ip", action="append", default=[], help="IP address for the SAN list (repeatable)")
    issue.add_argument("--days", type=int, default=90,
                       help=f"certificate lifetime in days (max {tls.SERVER_MAX_DAYS})")
    issue.add_argument("--force", action="store_true",
                       help="replace an existing certificate of the same name")
    args = parser.parse_args(argv)

    directory = Path(args.dir)
    try:
        if args.command == "init":
            key_path, cert_path = tls.init_ca(directory, days=args.days)
        else:
            key_path, cert_path = tls.issue_server(
                directory, args.name, dns_names=args.dns, ip_addresses=args.ip,
                days=args.days, force=args.force,
            )
    except (tls.TlsConfigError, OSError) as exc:
        print(f"photophore_ca: refused: {exc}", file=sys.stderr)
        return 2
    _print_paths(key_path, cert_path, directory / tls.CA_CERT_NAME)
    return 0


if __name__ == "__main__":
    sys.exit(main())
