### auth/auth.py

import os
import jwt
import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
from dotenv import load_dotenv

if os.path.exists(".env"):
    load_dotenv()

INTROSPECT_PATH = "/auth/realms/{realm}/protocol/openid-connect/token/introspect"

KEYCLOAK_BASE_URL = os.getenv("KEYCLOAK_BASE_URL")
REALM = os.getenv("KEYCLOAK_REALM")
CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID")
CLIENT_SECRET = os.getenv("KEYCLOAK_CLIENT_SECRET")

INTROSPECT_URL = (
    f"{KEYCLOAK_BASE_URL}"
    + INTROSPECT_PATH.format(realm=REALM)
)

# Public discovery endpoints (path-agnostic)
PUBLIC_PATH_MARKERS = (
    ".well-known/agent.json",
    ".well-known/agent-card.json",
)

async def jwt_introspection_middleware(request: Request, call_next):

    path = request.url.path

    # -------------------------------------------------
    # Allow unauthenticated agent discovery
    # Works with /secagent/.well-known/* and rewritten paths
    # -------------------------------------------------
    if any(marker in path for marker in PUBLIC_PATH_MARKERS):
        return await call_next(request)

    # -------------------------------------------------
    # Authorization header check
    # -------------------------------------------------
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.lower().startswith("bearer "):
        return JSONResponse(
            status_code=401,
            content={"detail": "Missing Authorization Bearer token"},
        )

    token = auth_header.split(" ", 1)[1]

    try:
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.post(
                INTROSPECT_URL,
                data={
                    "token": token,
                    "client_id": CLIENT_ID,
                    "client_secret": CLIENT_SECRET,
                },
            )

        if response.status_code != 200:
            return JSONResponse(
                status_code=401,
                content={"detail": "Token introspection failed"},
            )

        data = response.json()

        if not data.get("active"):
            return JSONResponse(
                status_code=401,
                content={"detail": "Token is inactive"},
            )

        # Optional safety: ensure token is meant for THIS client
        if data.get("client_id") and data["client_id"] != CLIENT_ID:
            return JSONResponse(
                status_code=403,
                content={"detail": "Token not issued for this client"},
            )

        # Signature verification disabled because Keycloak introspection already validated the token
        decoded = jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_aud": False,
            },
            algorithms=["RS256", "HS256"],
        )

        request.state.identity = {
            "sub": decoded.get("sub"),
            "username": decoded.get("preferred_username"),
            "email": decoded.get("email"),
            "scope": data.get("scope"),
            "expires_at": data.get("exp"),
            "raw": decoded,
        }

    except httpx.TimeoutException:
        return JSONResponse(
            status_code=503,
            content={"detail": "Authentication service timeout"},
        )
    except Exception:
        return JSONResponse(
            status_code=401,
            content={"detail": "Authentication failed"},
        )

    return await call_next(request)