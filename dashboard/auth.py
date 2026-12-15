import hmac
import os
import streamlit as st


def _verify_credentials(username: str, password: str) -> bool:
    expected_user = os.getenv("SOC_USERNAME", "admin")
    expected_pass = os.getenv("SOC_PASSWORD", "admin123")
    user_ok = hmac.compare_digest(username.strip(), expected_user)
    pass_ok = hmac.compare_digest(password, expected_pass)
    return user_ok and pass_ok


def require_login() -> None:
    """Render a Secure Login gate before loading the SOC dashboard."""
    if "authenticated" not in st.session_state:
        st.session_state["authenticated"] = False

    if st.session_state["authenticated"]:
        with st.sidebar:
            st.divider()
            st.caption(f"Signed in as **{st.session_state.get('username', 'admin')}**")
            if st.button("Logout", use_container_width=True):
                st.session_state["authenticated"] = False
                st.session_state.pop("username", None)
                st.rerun()
        return

    st.markdown(
        """
        <style>
            [data-testid="stSidebar"] {display: none;}
            .ids-topbar {
                background: linear-gradient(90deg, #e67e22, #f39c12);
                padding: 14px 28px;
                border-radius: 10px;
                color: white;
                font-size: 1.25rem;
                font-weight: 700;
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 2.5rem;
            }
            .login-banner {
                background: linear-gradient(135deg, #e67e22 0%, #d35400 100%);
                padding: 22px 20px;
                border-radius: 12px 12px 0 0;
                text-align: center;
                color: white;
                margin-bottom: 1rem;
            }
            .login-banner h2 {
                margin: 0;
                font-size: 1.6rem;
                color: white;
            }
            .login-banner p {
                margin: 6px 0 0 0;
                font-size: 0.9rem;
                opacity: 0.92;
            }
            div.stButton > button[kind="primaryFormSubmit"] {
                background: linear-gradient(90deg, #e67e22 0%, #3b5998 100%);
                border: none;
                color: white;
                font-weight: 600;
                padding: 0.6rem 1rem;
                border-radius: 8px;
            }
        </style>
        <div class="ids-topbar">
            <span>🛡️ IDS with Machine Learning</span>
            <span style="font-size: 0.95rem; font-weight: 500;">🔒 Secure Login</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    _, center_col, _ = st.columns([1, 1.3, 1])
    with center_col:
        with st.container(border=True):
            st.markdown(
                """
                <div class="login-banner">
                    <h2>🛡️ Secure Login</h2>
                    <p>Access your network IDS panel</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

            with st.form("soc_login_form", clear_on_submit=False):
                username = st.text_input("Username", placeholder="Enter Username")
                password = st.text_input("Password", type="password", placeholder="Enter Password")
                submitted = st.form_submit_button("Login", type="primary", use_container_width=True)

                if submitted:
                    if _verify_credentials(username, password):
                        st.session_state["authenticated"] = True
                        st.session_state["username"] = username.strip()
                        st.rerun()
                    else:
                        st.error("Invalid username or password. Please try again.")

            st.caption("Default analyst credentials: `admin` / `admin123`")

    st.stop()