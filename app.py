import streamlit as st
import plotly.graph_objects as go
import email
from email.header import decode_header

# Ab import ka tareeka badal gaya hai
from analysis import (
    get_domain_from_email,
    get_whois_info,
    check_mx_record,
    get_hosting_info,
    get_ssl_info,
    calculate_risk_score
)

st.set_page_config(page_title="CyberShield Dashboard", layout="wide")

# --- SIDEBAR ---
st.sidebar.title("CyberShield Tools 🛡️")
tool_choice = st.sidebar.radio(
    "Select a tool:",
    ("Email Domain Analyzer", "Email Header Analyzer")
)

# --- TOOL 1: EMAIL DOMAIN ANALYZER ---
if tool_choice == "Email Domain Analyzer":
    st.title("🕵️‍♂️ Email Domain Analyzer")
    st.markdown("Enter an email address to generate a detailed threat intelligence report on its domain.")

    email_input = st.text_input("Enter Email Address", placeholder="e.g., support@example.com")

    if st.button("Generate Report"):
        if email_input:
            domain = get_domain_from_email(email_input)
            if domain:
                with st.spinner(f"Performing deep analysis on {domain}..."):
                    domain_info = get_whois_info(domain)
                    mx_exists = check_mx_record(domain)
                    hosting_info = get_hosting_info(domain)
                    ssl_info = get_ssl_info(domain)
                    score, reasons = calculate_risk_score(domain, domain_info, mx_exists, ssl_info)
                
                st.header(f"Threat Report for: `{domain}`")
                col1, col2 = st.columns([1, 1])
                with col1:
                    # Gauge Chart
                    fig = go.Figure(go.Indicator(
                        mode="gauge+number", value=score,
                        title={'text': "Risk Score"},
                        gauge={'axis': {'range': [None, 100]},
                               'steps': [
                                   {'range': [0, 40], 'color': "green"},
                                   {'range': [40, 70], 'color': "orange"},
                                   {'range': [70, 100], 'color': "red"}],
                               }))
                    st.plotly_chart(fig, use_container_width=True)
                with col2:
                    st.subheader("Key Risk Factors")
                    if reasons:
                        for reason in reasons:
                            st.markdown(f"- {reason}")
                    else:
                        st.success("✅ No significant risk factors identified.")
            else:
                st.error("Invalid Email Address.")
        else:
            st.warning("Please enter an email address.")

# --- TOOL 2: EMAIL HEADER ANALYZER ---
elif tool_choice == "Email Header Analyzer":
    st.title("✉️ Email Header Analyzer")
    st.markdown("Paste the full email header below to trace its path and check for security protocols.")

    header_input = st.text_area("Paste Email Header Here", height=300)

    if st.button("Analyze Header"):
        if header_input:
            msg = email.message_from_string(header_input)
            st.subheader("Header Summary")
            st.text_input("Subject", msg.get('Subject', 'N/A'), disabled=True)
            st.text_input("From", msg.get('From', 'N/A'), disabled=True)
            st.subheader("Trace Route")
            received_headers = msg.get_all('Received', [])
            for i, header in enumerate(received_headers):
                st.text(f"Hop {len(received_headers) - i}: {header.strip()}")
        else:
            st.warning("Please paste a header to analyze.")
