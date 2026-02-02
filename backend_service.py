"""
FastAPI Backend Service — Resource Server

This service acts as the middleman between the Streamlit frontend and the
Mock PingFederate OIDC Provider.  It:

1. Receives username/password from Streamlit.
2. Exchanges them for tokens via PingFederate's token endpoint (ROPC grant).
3. Validates the access token.
4. Exposes protected endpoints that require a valid Bearer token.

Runs on port 8000.
"""

import os

import httpx
import jwt
from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel

app = FastAPI(title="Backend Service (Resource Server)", version="1.0.0")

# --- Configuration ---
PING_FEDERATE_URL = os.getenv("PING_FEDERATE_URL", "http://localhost:9000")
TOKEN_ENDPOINT = f"{PING_FEDERATE_URL}/as/token.oauth2"
USERINFO_ENDPOINT = f"{PING_FEDERATE_URL}/idp/userinfo.openid"

CLIENT_ID = os.getenv("OIDC_CLIENT_ID", "streamlit-app-client")
CLIENT_SECRET = os.getenv("OIDC_CLIENT_SECRET", "s3cr3t-cl13nt-k3y")

JWT_SECRET = "mock-ping-federate-secret-key-for-demo-only"  # must match mock provider
JWT_ALGORITHM = "HS256"


# --- Request / Response Models ---
class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    id_token: str
    token_type: str
    expires_in: int
    user_info: dict


# --- Helper: verify access token locally ---
def verify_token(authorization: str = Header(...)) -> dict:
    """Dependency that extracts and validates the Bearer token."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")

    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={"verify_aud": False},
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")


# --- Auth Endpoints ---
@app.post("/auth/token", response_model=TokenResponse)
async def login(request: LoginRequest):
    """
    Step 1 of the OIDC flow (ROPC grant):
    Accept username + password, forward to PingFederate token endpoint,
    return tokens + user info to the caller.
    """
    # Exchange credentials for tokens with PingFederate
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(
            TOKEN_ENDPOINT,
            data={
                "grant_type": "password",
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "username": request.username,
                "password": request.password,
                "scope": "openid profile email",
            },
        )

    if token_resp.status_code != 200:
        detail = token_resp.json().get("detail", "Authentication failed")
        raise HTTPException(status_code=token_resp.status_code, detail=detail)

    tokens = token_resp.json()

    # Fetch user info from PingFederate using the access token
    async with httpx.AsyncClient() as client:
        userinfo_resp = await client.get(
            USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )

    user_info = userinfo_resp.json() if userinfo_resp.status_code == 200 else {}

    return TokenResponse(
        access_token=tokens["access_token"],
        id_token=tokens["id_token"],
        token_type=tokens["token_type"],
        expires_in=tokens["expires_in"],
        user_info=user_info,
    )


@app.get("/auth/verify")
def verify(token_payload: dict = Depends(verify_token)):
    """Verify that the caller's access token is still valid."""
    return {
        "valid": True,
        "sub": token_payload.get("sub"),
        "username": token_payload.get("username"),
        "groups": token_payload.get("groups", []),
    }


# --- Protected Resource Endpoints ---
@app.get("/protected/dashboard")
def protected_dashboard(token_payload: dict = Depends(verify_token)):
    """Example protected endpoint — only accessible with a valid token."""
    username = token_payload.get("username", "unknown")
    groups = token_payload.get("groups", [])
    return {
        "message": f"Welcome to the dashboard, {username}!",
        "your_groups": groups,
        "data": {
            "total_users": 142,
            "active_sessions": 37,
            "reports_generated": 89,
        },
    }


@app.get("/protected/admin")
def protected_admin(token_payload: dict = Depends(verify_token)):
    """Admin-only endpoint — checks for 'admin' group membership."""
    groups = token_payload.get("groups", [])
    if "admin" not in groups:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: admin group membership required",
        )
    return {
        "message": "Admin panel access granted",
        "admin_actions": ["manage_users", "view_logs", "system_config"],
    }


# --- Health Check ---
@app.get("/health")
def health():
    return {"status": "ok", "service": "backend-service"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
