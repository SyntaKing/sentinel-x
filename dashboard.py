import os
import streamlit as st
import sqlite3
import pandas as pd
import requests
import time

st.set_page_config(page_title="Sentinel-X SOC", layout="wide", page_icon="🛡️")

# --- Bulletproof Database Path ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "sentinel_telemetry.db")
API_URL = "http://127.0.0.1:8000"

def fetch_data(query):
    try:
        conn = sqlite3.connect(DB_FILE)
        df = pd.read_sql_query(query, conn)
        conn.close()
        return df
    except Exception as e:
        return pd.DataFrame()

st.title("🛡️ Sentinel-X: Security Operations Center")

# Fetch Data
df_telemetry = fetch_data("SELECT * FROM telemetry ORDER BY id DESC LIMIT 50")
df_alerts = fetch_data("SELECT * FROM alerts WHERE status = 'UNRESOLVED' ORDER BY id DESC")

# Metrics
col1, col2, col3 = st.columns(3)
col1.metric("Total Events Ingested", len(fetch_data("SELECT * FROM telemetry")))
col2.metric("Active High-Priority Alerts", len(df_alerts), delta_color="inverse")
col3.metric("System Status", "ONLINE", "Secure")

st.divider()

# Active Alerts Section
st.subheader("🚨 Active Alerts (Requires Triage)")
if not df_alerts.empty:
    st.dataframe(df_alerts, use_container_width=True, hide_index=True)
    
    st.markdown("### ⚡ Threat Neutralization Override")
    k_col1, k_col2 = st.columns([1, 3])
    with k_col1:
        target_pid = st.number_input("Target Process ID (PID):", min_value=0, step=1)
    with k_col2:
        st.write("")
        st.write("")
        if st.button("🔴 ISSUE KILL COMMAND", type="primary"):
            if target_pid > 0:
                requests.post(f"{API_URL}/api/dashboard/kill", json={"pid": target_pid, "action": "KILL_PROCESS"})
                st.success(f"Command queued! Agent will neutralize PID {target_pid}.")
else:
    st.success("No active threats detected.")

st.divider()

# Live Telemetry Section
st.subheader("📊 Live Endpoint Telemetry Feed")
st.dataframe(df_telemetry, use_container_width=True, hide_index=True)

time.sleep(3)
st.rerun()