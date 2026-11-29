import json
import os
import pandas as pd
import streamlit as st
import requests

DEFAULT_URL = os.environ.get("OPA_URL", "http://localhost:8181")
DEFAULT_TOKEN = "dev-token-change-me"
DEFAULT_PAYLOAD = {
    "input": {
        "user": {
            "email": "alice@example.org",
            "school_role": "Principal",
            "school": "school-a",
            "gradespan": "K-5",
            "region": "west",
            "team": "curriculum",
        },
        "action": "read",
        "resource": {"system": "example_system", "id": "reports"},
    }
}

DEFAULT_PERMISSIONS_PAYLOAD = {
    "input": {
        "user": {
            "email": "alice@example.org",
            "school_role": "Principal",
            "school": "school-a",
            "gradespan": "K-5",
            "region": "west",
            "team": "curriculum",
        },
        "resource": {"system": "example_system"},
    }
}


st.set_page_config(page_title="OPA Playground", layout="wide")
st.title("OPA Playground")

with st.sidebar:
    st.header("Connection")
    base_url = st.text_input("OPA base URL", value=DEFAULT_URL)
    token = st.text_input("Bearer token", value=DEFAULT_TOKEN)


def opa_get(path: str) -> tuple[int, object]:
    try:
        r = requests.get(
            f"{base_url}{path}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=5,
        )
        return r.status_code, r.json()
    except requests.exceptions.ConnectionError:
        return 0, {"error": "Connection refused — is docker-compose up?"}
    except requests.exceptions.Timeout:
        return 0, {"error": "Timeout"}


def opa_post(path: str, body: dict) -> tuple[int, object]:
    try:
        r = requests.post(
            f"{base_url}{path}",
            json=body,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            timeout=5,
        )
        return r.status_code, r.json()
    except requests.exceptions.ConnectionError:
        return 0, {"error": "Connection refused — is docker-compose up?"}
    except requests.exceptions.Timeout:
        return 0, {"error": "Timeout"}


tab_check, tab_permissions, tab_browse = st.tabs(["Check", "Permissions", "Browse systems"])

# ─────────────────────────────────────────────────────────────────────────────
# Tab 1 — Authorization check
# ─────────────────────────────────────────────────────────────────────────────
with tab_check:
    col_left, col_right = st.columns(2)

    with col_left:
        st.subheader("Request")
        prefill = st.session_state.pop("prefill_payload", None)
        default_body = json.dumps(prefill or DEFAULT_PAYLOAD, indent=2)
        body_str = st.text_area("JSON body", value=default_body, height=420)
        send = st.button("Send", type="primary", use_container_width=True)

    with col_right:
        st.subheader("Response")
        if send:
            try:
                parsed = json.loads(body_str)
            except json.JSONDecodeError as e:
                st.error(f"Invalid JSON: {e}")
                st.stop()

            status, result = opa_post("/v1/data/authz/allow", parsed)

            if status == 0:
                st.error(result.get("error", "Unknown error"))
                st.stop()

            if status != 200:
                st.warning(f"HTTP {status}")

            st.markdown(f"**Status:** `{status}`")
            st.json(result)

            if isinstance(result, dict) and result.get("reasons"):
                st.markdown("**Reasons:**")
                for r in result["reasons"]:
                    st.markdown(f"- {r}")
        else:
            st.info("Fill in the request and click **Send**.")

# ─────────────────────────────────────────────────────────────────────────────
# Tab 2 — Permissions
# ─────────────────────────────────────────────────────────────────────────────
with tab_permissions:
    col_left, col_right = st.columns(2)

    with col_left:
        st.subheader("Request")
        perm_body_str = st.text_area(
            "JSON body",
            value=json.dumps(DEFAULT_PERMISSIONS_PAYLOAD, indent=2),
            height=380,
            key="perm_body",
        )
        perm_send = st.button("Send", type="primary", use_container_width=True, key="perm_send")

    with col_right:
        st.subheader("Response")
        st.caption(
            "Returns whatever the per-system `permissions` rule defines. "
            "Systems that don't implement it return `{}`."
        )
        if perm_send:
            try:
                perm_parsed = json.loads(perm_body_str)
            except json.JSONDecodeError as e:
                st.error(f"Invalid JSON: {e}")
                st.stop()

            status, result = opa_post("/v1/data/authz/permissions", perm_parsed)

            if status == 0:
                st.error(result.get("error", "Unknown error"))
                st.stop()

            if status != 200:
                st.warning(f"HTTP {status}")

            st.markdown(f"**Status:** `{status}`")
            st.json(result)
        else:
            st.info("Fill in the request and click **Send**.")

# ─────────────────────────────────────────────────────────────────────────────
# Tab 3 — Browse systems
# ─────────────────────────────────────────────────────────────────────────────
with tab_browse:
    col_hd, col_btn = st.columns([6, 1])
    with col_hd:
        st.subheader("Registered systems")
    with col_btn:
        if st.button("Refresh", use_container_width=True):
            st.cache_data.clear()

    status_sys, sys_resp = opa_get("/v1/data/authz/registered_systems")
    status_info, info_resp = opa_get("/v1/data/authz/system_info")

    if status_sys == 0:
        st.error(sys_resp.get("error", "Cannot reach OPA"))
        st.stop()

    systems: list = sys_resp.get("result") or []
    system_info: dict = info_resp.get("result") or {}

    if not systems:
        st.info("No systems found in OPA data yet.")
        st.stop()

    for i, sys_name in enumerate(sorted(systems)):
        if i > 0:
            st.divider()

        info = system_info.get(sys_name, {})
        role_map: dict = info.get("role_map", {})

        # ── System header ─────────────────────────────────────────────────
        st.markdown(f"### `{sys_name}`")

        # ── Role mapping table ────────────────────────────────────────────
        st.markdown("**Role mapping** — how identity-provider school roles translate to system roles")

        role_rows = [
            {"School role": school_role, "System roles": ", ".join(sorted(sys_roles))}
            for school_role, sys_roles in sorted(role_map.items())
        ]
        if role_rows:
            st.dataframe(
                pd.DataFrame(role_rows),
                hide_index=True,
                use_container_width=True,
            )
        else:
            st.caption("No role mappings defined.")
