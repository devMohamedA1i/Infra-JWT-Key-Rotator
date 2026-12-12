# infra-jwt-key-rotator

Asymmetric EdDSA/RS256 JWT issuer exposing `/.well-known/jwks.json` with zero-downtime key rotation.

Built in Python for DevOps, application security, and backend infrastructure—container-ready, auditable, and tested offline.

## Problem

Shared-secret JWTs spread signing power to every verifier. Asymmetric keys let services verify with public keys only, and rotation must keep in-flight tokens valid during the transition.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Run the issuer:

```bash
infra-jwt-key-rotator serve --algorithm EdDSA --port 8080
```

3. Fetch JWKS and a demo token:

```bash
curl -s localhost:8080/.well-known/jwks.json
curl -s localhost:8080/token -H 'Content-Type: application/json' -d '{"sub":"ada"}'
```

## Architecture

`KeyRing` holds signing keys with kids and retirement times. `sign` emits header(payload with iat/exp; `verify` selects by kid, checks retirement, signature, expiry, issuer, and audience. `jwks()` publishes active and grace-period public keys only.

## Usage

```python
from infra_jwt_key_rotator import KeyRing, generate_key

ring = KeyRing([generate_key("EdDSA")])
token = ring.sign({"sub": "ada"}, expires_in=3600)
print(ring.verify(token))
ring.rotate(grace_seconds=300)
```

CLI commands: `serve [--host HOST] [--port PORT] [--algorithm EdDSA|RS256]` and `jwks [--algorithm EdDSA|RS256]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
