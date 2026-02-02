"""
Streamlit Frontend — OIDC Login with PingFederate

Simple login page with username/password that authenticates via the
FastAPI backend service, which in turn talks to Mock PingFederate.

Run:  streamlit run streamlit_app.py
"""

import streamlit as st
import requests

BACKEND_URL = "http://localhost:8000"

st.set_page_config(page_title="PingFederate OIDC Login", page_icon="🔐", layout="centered")

# ── Session state defaults ──────────────────────────────────────────────
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
    st.session_state.access_token = None
    st.session_state.user_info = None


# ── Helper functions ────────────────────────────────────────────────────
def do_login(username: str, password: str):
    """Send credentials to the backend, which exchanges them with PingFederate."""
    try:
        resp = requests.post(
            f"{BACKEND_URL}/auth/token",
            json={"username": username, "password": password},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            st.session_state.authenticated = True
            st.session_state.access_token = data["access_token"]
            st.session_state.user_info = data["user_info"]
            return True, "Login successful!"
        else:
            detail = resp.json().get("detail", "Authentication failed")
            return False, detail
    except requests.ConnectionError:
        return False, "Cannot reach the backend service. Is it running on port 8000?"


def do_logout():
    st.session_state.authenticated = False
    st.session_state.access_token = None
    st.session_state.user_info = None


def call_protected_endpoint(endpoint: str) -> dict | None:
    """Call a protected backend endpoint using the stored access token."""
    try:
        resp = requests.get(
            f"{BACKEND_URL}{endpoint}",
            headers={"Authorization": f"Bearer {st.session_state.access_token}"},
            timeout=10,
        )
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


# ── UI ──────────────────────────────────────────────────────────────────
st.title("PingFederate OIDC Login")

if not st.session_state.authenticated:
    # ── Login form ──────────────────────────────────────────────────────
    st.markdown("Sign in with your PingFederate credentials.")
    st.markdown(
        "_Test users: **alice** / alice123, **bob** / bob123, **charlie** / charlie123_"
    )

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign In")

    if submitted:
        if not username or not password:
            st.error("Please enter both username and password.")
        else:
            with st.spinner("Authenticating with PingFederate..."):
                success, message = do_login(username, password)
            if success:
                st.success(message)
                st.rerun()
            else:
                st.error(message)

else:
    # ── Authenticated view ──────────────────────────────────────────────
    user = st.session_state.user_info
    st.success(f"Authenticated as **{user.get('name', 'Unknown')}**")

    col1, col2 = st.columns(2)
    with col1:
        st.markdown(f"**Email:** {user.get('email', 'N/A')}")
        st.markdown(f"**Username:** {user.get('username', 'N/A')}")
    with col2:
        st.markdown(f"**User ID:** {user.get('sub', 'N/A')}")
        st.markdown(f"**Groups:** {', '.join(user.get('groups', []))}")

    st.divider()

    # ── Token verification ──────────────────────────────────────────────
    st.subheader("Token Verification")
    if st.button("Verify My Token"):
        result = call_protected_endpoint("/auth/verify")
        if result and result.get("valid"):
            st.success("Token is valid!")
            st.json(result)
        else:
            st.error("Token verification failed.")
            st.json(result)

    # ── Protected endpoints ─────────────────────────────────────────────
    st.subheader("Protected Resources")

    tab1, tab2 = st.tabs(["Dashboard", "Admin Panel"])

    with tab1:
        if st.button("Load Dashboard Data"):
            result = call_protected_endpoint("/protected/dashboard")
            if "error" not in result and "detail" not in result:
                st.json(result)
            else:
                st.error(result.get("detail", result.get("error")))

    with tab2:
        if st.button("Access Admin Panel"):
            result = call_protected_endpoint("/protected/admin")
            if "detail" in result:
                st.error(result["detail"])
            else:
                st.json(result)

    st.divider()
    if st.button("Logout"):
        do_logout()
        st.rerun()
