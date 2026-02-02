"""
Mock PingFederate OIDC Provider

Simulates PingFederate's OAuth2/OIDC endpoints:
- Discovery endpoint (/.well-known/openid-configuration)
- Token endpoint (/as/token.oauth2)
- UserInfo endpoint (/idp/userinfo.openid)

Runs on port 9000.
"""

import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import FastAPI, HTTPException, Header, Form
from fastapi.responses import JSONResponse

app = FastAPI(title="Mock PingFederate OIDC Provider", version="1.0.0")

# --- Configuration ---
ISSUER = "http://localhost:9000"
JWT_SECRET = "mock-ping-federate-secret-key-for-demo-only"
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRY_MINUTES = 30

# Mock registered clients (client_id -> client_secret)
REGISTERED_CLIENTS = {
    "streamlit-app-client": "s3cr3t-cl13nt-k3y",
}

# Mock user store (username -> {password, profile})
MOCK_USERS = {
    "alice": {
        "password": "alice123",
        "sub": "user-001",
        "email": "alice@example.com",
        "name": "Alice Johnson",
        "groups": ["admin", "developers"],
    },
    "bob": {
        "password": "bob123",
        "sub": "user-002",
        "email": "bob@example.com",
        "name": "Bob Smith",
        "groups": ["developers"],
    },
    "charlie": {
        "password": "charlie123",
        "sub": "user-003",
        "email": "charlie@example.com",
        "name": "Charlie Brown",
        "groups": ["viewers"],
    },
}


# --- OIDC Discovery Endpoint ---
@app.get("/.well-known/openid-configuration")
def openid_configuration():
    """Standard OIDC discovery document — mimics PingFederate's layout."""
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/as/authorization.oauth2",
        "token_endpoint": f"{ISSUER}/as/token.oauth2",
        "userinfo_endpoint": f"{ISSUER}/idp/userinfo.openid",
        "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        "response_types_supported": ["code", "token", "id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [JWT_ALGORITHM],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "grant_types_supported": ["authorization_code", "password", "client_credentials"],
    }


# --- Token Endpoint ---
@app.post("/as/token.oauth2")
def token_endpoint(
    grant_type: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
    username: str = Form(None),
    password: str = Form(None),
    scope: str = Form("openid"),
):
    """
    Token endpoint — supports the Resource Owner Password Credentials (ROPC) grant.
    In a real PingFederate setup this would also support authorization_code, etc.
    """
    # 1. Validate client credentials
    if client_id not in REGISTERED_CLIENTS:
        raise HTTPException(status_code=401, detail="Invalid client_id")
    if REGISTERED_CLIENTS[client_id] != client_secret:
        raise HTTPException(status_code=401, detail="Invalid client_secret")

    # 2. Validate grant type
    if grant_type != "password":
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported grant_type: {grant_type}. Use 'password' for this mock.",
        )

    # 3. Validate user credentials
    if username not in MOCK_USERS:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    user = MOCK_USERS[username]
    if user["password"] != password:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    # 4. Build tokens
    now = datetime.now(timezone.utc)
    access_token_payload = {
        "iss": ISSUER,
        "sub": user["sub"],
        "aud": client_id,
        "exp": now + timedelta(minutes=TOKEN_EXPIRY_MINUTES),
        "iat": now,
        "jti": str(uuid.uuid4()),
        "scope": scope,
        "username": username,
        "groups": user["groups"],
    }
    access_token = jwt.encode(access_token_payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

    id_token_payload = {
        "iss": ISSUER,
        "sub": user["sub"],
        "aud": client_id,
        "exp": now + timedelta(minutes=TOKEN_EXPIRY_MINUTES),
        "iat": now,
        "nonce": str(uuid.uuid4()),
        "name": user["name"],
        "email": user["email"],
    }
    id_token = jwt.encode(id_token_payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": TOKEN_EXPIRY_MINUTES * 60,
        "id_token": id_token,
        "scope": scope,
    }


# --- UserInfo Endpoint ---
@app.get("/idp/userinfo.openid")
def userinfo_endpoint(authorization: str = Header(...)):
    """Returns user claims from the access token — mimics PingFederate userinfo."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")

    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM], audience=None, options={"verify_aud": False})
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")

    username = payload.get("username")
    if username not in MOCK_USERS:
        raise HTTPException(status_code=404, detail="User not found")

    user = MOCK_USERS[username]
    return {
        "sub": user["sub"],
        "name": user["name"],
        "email": user["email"],
        "groups": user["groups"],
        "username": username,
    }


# --- Health Check ---
@app.get("/health")
def health():
    return {"status": "ok", "service": "mock-ping-federate"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=9000)
