import pytest
from fastapi.testclient import TestClient

from infra_jwt_key_rotator import KeyRing, create_app, generate_key
from infra_jwt_key_rotator.cli import build_parser
from infra_jwt_key_rotator.core import JwtError


@pytest.mark.parametrize("alg", ["EdDSA", "RS256"])
def test_sign_verify_and_jwks(alg):
    ring = KeyRing([generate_key(alg)])
    token = ring.sign({"sub": "ada", "iss": "issuer", "aud": "api"}, expires_in=60, now=1000)
    payload = ring.verify(token, issuer="issuer", audience="api", now=1001)
    assert payload["sub"] == "ada"
    jwks = ring.jwks(now=1001)
    assert jwks["keys"][0]["kid"] == ring.active.kid
    assert "kty" in jwks["keys"][0]


def test_tamper_expiry_and_audience():
    ring = KeyRing([generate_key("EdDSA")])
    token = ring.sign({"sub": "a", "aud": "api"}, expires_in=10, now=1000)
    with pytest.raises(JwtError):
        ring.verify(token + "x", now=1001)
    with pytest.raises(JwtError):
        ring.verify(token, now=2000)
    with pytest.raises(JwtError):
        ring.verify(token, audience="other", now=1001)


def test_rotation_grace():
    ring = KeyRing([generate_key("EdDSA")])
    old_token = ring.sign({"sub": "a"}, expires_in=3600, now=1000)
    new_key = ring.rotate(grace_seconds=100, now=1000)
    assert ring.active.kid == new_key.kid
    assert ring.verify(old_token, now=1050)["sub"] == "a"
    with pytest.raises(JwtError):
        ring.verify(old_token, now=1200)


def test_api_endpoints():
    ring = KeyRing([generate_key("EdDSA")])
    app = create_app(ring)
    with TestClient(app) as client:
        assert client.get("/.well-known/jwks.json").status_code == 200
        token_response = client.post("/token", json={"sub": "ada"})
        token = token_response.json()["access_token"]
        protected = client.get("/protected", headers={"Authorization": f"Bearer {token}"})
        assert protected.status_code == 200
        assert protected.json()["subject"] == "ada"
        assert client.get("/protected").status_code == 401


def test_cli_parser():
    args = build_parser().parse_args(["serve", "--algorithm", "RS256"])
    assert args.algorithm == "RS256"
