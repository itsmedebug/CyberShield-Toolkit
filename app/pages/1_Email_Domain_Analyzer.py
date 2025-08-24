import streamlit as st
import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
import plotly.graph_objects as go

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from analysis import get_domain_from_email, get_whois_info, check_mx_record, get_hosting_info, get_ssl_info, calculate_risk_score

st.title("🕵️‍♂️ Email Domain Analyzer")
st.markdown("### Generate a detailed threat intelligence report on an email's domain.")

email_input = st.text_input("Enter Email Address", placeholder="e.g., support@example.com")

if st.button("Generate Report"):
    if email_input:
        domain = get_domain_from_email(email_input)
        if domain:
            with st.spinner(f"Executing deep scan on {domain}..."):
                domain_info = get_whois_info(domain)
                mx_exists = check_mx_record(domain)
                hosting_info = get_hosting_info(domain)
                ssl_info = get_ssl_info(domain)
                score, reasons, score_breakdown = calculate_risk_score(domain, domain_info, mx_exists, ssl_info)

            st.header(f"Threat Report for: `{domain}`")
            col1, col2 = st.columns([1, 1])
            with col1:
                st.subheader("Risk Score")
                fig = go.Figure(go.Indicator(
                    mode="gauge+number", value=score, title={'text': "Risk Level"},
                    gauge={'axis': {'range': [None, 100]}, 'bar': {'color': "#00FF41"},
                           'steps': [{'range': [0, 40], 'color': 'gray'}, {'range': [40, 70], 'color': 'darkgray'}]}))
                fig.update_layout(height=250, paper_bgcolor="rgba(0,0,0,0)", font={'color': "#00FF41"})
                st.plotly_chart(fig, use_container_width=True)
            with col2:
                st.subheader("Risk Breakdown")
                fig_bar = go.Figure([go.Bar(x=list(score_breakdown.keys()), y=list(score_breakdown.values()), marker_color='#00FF41')])
                fig_bar.update_layout(height=250, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font={'color': "#00FF41"})
                st.plotly_chart(fig_bar, use_container_width=True)

            st.subheader("Detected Risk Factors")
            for reason in reasons: st.warning(reason)
            if not reasons: st.success("No significant risk factors identified.")
