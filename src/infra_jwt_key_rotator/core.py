"""Asymmetric JWT signing with JWKS publication and key rotation."""

from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _uint_b64(value):
    byte_len = (value.bit_length() + 7) // 8
    return b64url_encode(value.to_bytes(byte_len, "big"))


@dataclass(slots=True)
class SigningKey:
    kid: str
    algorithm: str
    private_key: object
    public_key: object
    created_at: float = field(default_factory=time.time)
    retired_at: float | None = None

    def jwk(self):
        if self.algorithm == "EdDSA":
            raw = self.public_key.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            return {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": self.kid,
                "use": "sig",
                "alg": self.algorithm,
                "x": b64url_encode(raw),
            }
        numbers = self.public_key.public_numbers()
        return {
            "kty": "RSA",
            "kid": self.kid,
            "use": "sig",
            "alg": self.algorithm,
            "n": _uint_b64(numbers.n),
            "e": _uint_b64(numbers.e),
        }


class JwtError(ValueError):
    pass


def generate_key(algorithm="EdDSA", kid=None):
    kid = kid or uuid.uuid4().hex[:16]
    if algorithm == "EdDSA":
        private = ed25519.Ed25519PrivateKey.generate()
    elif algorithm == "RS256":
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        raise ValueError("algorithm must be EdDSA or RS256")
    return SigningKey(kid, algorithm, private, private.public_key())


class KeyRing:
    def __init__(self, keys=None):
        self.keys = list(keys or [generate_key()])

    @property
    def active(self):
        for key in reversed(self.keys):
            if key.retired_at is None:
                return key
        raise JwtError("no active signing key")

    def rotate(self, algorithm=None, grace_seconds=3600, now=None):
        now = time.time() if now is None else float(now)
        current = self.active
        current.retired_at = now + float(grace_seconds)
        new_key = generate_key(algorithm or current.algorithm)
        self.keys.append(new_key)
        return new_key

    def get(self, kid):
        for key in self.keys:
            if key.kid == kid:
                return key
        return None

    def jwks(self, now=None):
        now = time.time() if now is None else float(now)
        return {"keys": [k.jwk() for k in self.keys if k.retired_at is None or k.retired_at > now]}

    def sign(self, claims, key=None, expires_in=3600, now=None):
        now = int(time.time() if now is None else now)
        signing_key = key or self.active
        header = {"alg": signing_key.algorithm, "typ": "JWT", "kid": signing_key.kid}
        payload = dict(claims)
        payload.setdefault("iat", now)
        payload.setdefault("exp", now + int(expires_in))
        signing_input = (
            b64url_encode(json.dumps(header, separators=(",", ":")).encode())
            + "."
            + b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
        ).encode()
        if signing_key.algorithm == "EdDSA":
            signature = signing_key.private_key.sign(signing_input)
        else:
            signature = signing_key.private_key.sign(
                signing_input, padding.PKCS1v15(), hashes.SHA256()
            )
        return signing_input.decode() + "." + b64url_encode(signature)

    def verify(self, token, issuer=None, audience=None, now=None):
        now = time.time() if now is None else float(now)
        parts = str(token).split(".")
        if len(parts) != 3:
            raise JwtError("malformed JWT")
        try:
            header = json.loads(b64url_decode(parts[0]))
            payload = json.loads(b64url_decode(parts[1]))
            signature = b64url_decode(parts[2])
        except Exception as exc:
            raise JwtError("malformed JWT encoding") from exc
        kid = header.get("kid")
        key = self.get(kid) if kid else self.active
        if key is None:
            raise JwtError("unknown signing key")
        if key.retired_at is not None and key.retired_at <= now:
            raise JwtError("signing key retired")
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        try:
            if key.algorithm == "EdDSA":
                key.public_key.verify(signature, signing_input)
            else:
                key.public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:
            raise JwtError("invalid signature") from exc
        if payload.get("exp", now + 1) <= now:
            raise JwtError("token expired")
        if issuer is not None and payload.get("iss") != issuer:
            raise JwtError("invalid issuer")
        if audience is not None and payload.get("aud") != audience:
            raise JwtError("invalid audience")
        return payload
