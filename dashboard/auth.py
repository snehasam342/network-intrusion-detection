import hmac
import os
import streamlit as st

from landing import render_landing_page
from theme import apply_cyberpunk_theme


def _verify_credentials(username: str, password: str) -> bool:
    expected_user = os.getenv("SOC_USERNAME", "admin")
    expected_pass = os.getenv("SOC_PASSWORD", "admin123")
    user_ok = hmac.compare_digest(username.strip(), expected_user)
    pass_ok = hmac.compare_digest(password, expected_pass)
    return user_ok and pass_ok


def _go_to_landing(from_subpage: bool) -> None:
    """Return to the Landing Page from any page."""
    st.session_state["authenticated"] = False
    st.session_state["show_login"] = False
    st.session_state.pop("username", None)
    if from_subpage:
        st.switch_page("app.py")
    else:
        st.rerun()


def require_login(show_home_button: bool = True) -> None:
    """Apply cyberpunk UI theme, show Landing Page first, then Secure Login, then SOC."""
    apply_cyberpunk_theme()

    if "authenticated" not in st.session_state:
        st.session_state["authenticated"] = False
    if "show_login" not in st.session_state:
        st.session_state["show_login"] = False

    if st.session_state["authenticated"]:
        # Hide Streamlit's default upper-left page navigation list
        st.markdown(
            """
<style>
[data-testid="stSidebarNav"] {display: none;}
</style>
            """,
            unsafe_allow_html=True,
        )
        with st.sidebar:
            if show_home_button:
                if st.button("🏠 Main Menu", use_container_width=True):
                    st.switch_page("app.py")
            st.divider()
            st.caption(f"Operator: **{st.session_state.get('username', 'admin')}**")
            if st.button("Logout", use_container_width=True):
                _go_to_landing(from_subpage=show_home_button)

        # Top-left Back to Landing button on every authenticated page
        top_left, _ = st.columns([1.4, 5.6])
        with top_left:
            if st.button("← Back to Landing", key="top_back_to_landing", type="secondary", use_container_width=True):
                _go_to_landing(from_subpage=show_home_button)

        return

    # 1. Landing Page comes FIRST
    if not st.session_state["show_login"]:
        render_landing_page()
        return

    # 2. Sign-In Page comes SECOND
    st.markdown(
        """
<style>
[data-testid="stSidebar"] {display: none !important;}
[data-testid="collapsedControl"] {display: none !important;}

.cyber-login-topbar {
    background: rgba(8, 13, 32, 0.88);
    border: 1px solid rgba(0, 243, 255, 0.32);
    padding: 14px 24px;
    border-radius: 12px;
    color: #ffffff;
    font-family: 'Orbitron', sans-serif;
    font-size: 1.05rem;
    font-weight: 700;
    letter-spacing: 0.06em;
    display: flex;
    justify-content: space-between;
    align-items: center;
    box-shadow: 0 0 24px rgba(0, 243, 255, 0.12);
    margin-bottom: 2rem;
}

.cyber-login-topbar .lock-tag {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    color: #00f3ff;
    padding: 0.25rem 0.75rem;
    border-radius: 999px;
    border: 1px solid rgba(0, 243, 255, 0.4);
    background: rgba(0, 243, 255, 0.08);
}

.login-banner {
    background: linear-gradient(135deg, rgba(0, 243, 255, 0.16) 0%, rgba(255, 0, 127, 0.16) 100%);
    border: 1px solid rgba(0, 243, 255, 0.32);
    padding: 22px 20px;
    border-radius: 12px;
    text-align: center;
    color: #ffffff;
    margin-bottom: 1.15rem;
    box-shadow: inset 0 0 22px rgba(0, 243, 255, 0.08);
}

.login-banner h2 {
    margin: 0;
    font-family: 'Orbitron', sans-serif !important;
    font-size: 1.45rem;
    color: #ffffff !important;
    letter-spacing: 0.06em;
}

.login-banner p {
    margin: 6px 0 0 0;
    font-family: 'Rajdhani', sans-serif;
    font-size: 0.98rem;
    color: #b8d0ee;
}
</style>
        """,
        unsafe_allow_html=True,
    )

    top_left, top_right = st.columns([1.25, 4.15])
    with top_left:
        st.write("")
        if st.button("← Back to Landing", key="login_back_landing", type="secondary", use_container_width=True):
            st.session_state["show_login"] = False
            st.rerun()
    with top_right:
        st.markdown(
            """
<div class="cyber-login-topbar">
    <span>🛡️ CYBERSHIELD // NIDS AUTHENTICATION</span>
    <span class="lock-tag">🔒 ENCRYPTED GATE</span>
</div>
            """,
            unsafe_allow_html=True,
        )

    _, center_col, _ = st.columns([1, 1.35, 1])
    with center_col:
        with st.container(border=True):
            st.markdown(
                """
<div class="login-banner">
    <h2>🔐 OPERATOR SIGN IN</h2>
    <p>Authenticate to access the AI Network Intrusion Detection Command Hub</p>
</div>
                """,
                unsafe_allow_html=True,
            )

            with st.form("soc_login_form", clear_on_submit=False):
                username = st.text_input("Username", placeholder="Enter Operator Username")
                password = st.text_input("Password", type="password", placeholder="Enter Access Key")
                submitted = st.form_submit_button("⚡ Initialize Session", type="primary", use_container_width=True)

                if submitted:
                    if _verify_credentials(username, password):
                        st.session_state["authenticated"] = True
                        st.session_state["username"] = username.strip()
                        st.rerun()
                    else:
                        st.error("Access Denied: Invalid username or password.")

            st.caption("Default analyst credentials: `admin` / `admin123`")

    st.stop()
