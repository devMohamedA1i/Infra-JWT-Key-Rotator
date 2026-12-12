"""CLI for infra-jwt-key-rotator."""

from __future__ import annotations

import argparse
import json

import uvicorn

from . import __version__
from .app import create_app
from .core import KeyRing, generate_key


def build_parser():
    p = argparse.ArgumentParser(
        prog="infra-jwt-key-rotator",
        description="Issue EdDSA/RS256 JWTs and publish JWKS.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the JWKS demo API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--algorithm", choices=["EdDSA", "RS256"], default="EdDSA")
    jwks = sub.add_parser("jwks", help="print a generated JWKS document")
    jwks.add_argument("--algorithm", choices=["EdDSA", "RS256"], default="EdDSA")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "jwks":
        ring = KeyRing([generate_key(args.algorithm)])
        print(json.dumps(ring.jwks(), indent=2))
        return 0
    ring = KeyRing([generate_key(args.algorithm)])
    uvicorn.run(create_app(ring), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
