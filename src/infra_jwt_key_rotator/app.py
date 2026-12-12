"""FastAPI JWKS endpoint and protected demo route."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request

from .core import JwtError, KeyRing


def create_app(keyring=None, issuer="infra-jwt-key-rotator", audience="api"):
    keyring = keyring or KeyRing()
    app = FastAPI(title="infra-jwt-key-rotator", version="0.1.0")
    app.state.keyring = keyring
    app.state.issuer = issuer
    app.state.audience = audience

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/.well-known/jwks.json")
    async def jwks():
        return keyring.jwks()

    @app.post("/token")
    async def token(payload: dict):
        subject = str(payload.get("sub", "demo-user"))
        claims = {"sub": subject, "iss": issuer, "aud": audience}
        return {"access_token": keyring.sign(claims), "token_type": "Bearer"}

    @app.get("/protected")
    async def protected(request: Request):
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="bearer token required")
        try:
            claims = keyring.verify(header[7:].strip(), issuer=issuer, audience=audience)
        except JwtError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return {"subject": claims.get("sub"), "claims": claims}

    return app
