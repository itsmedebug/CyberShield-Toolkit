import streamlit as st
import sys
import os
import plotly.graph_objects as go

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from analysis import check_virustotal
from config import VIRUSTOTAL_API_KEY

st.title("🌐 URL & IP Reputation Scanner")
st.markdown("### Check a URL or IP address against 70+ security vendors via VirusTotal.")

resource_input = st.text_input("Enter URL or IP Address", placeholder="http://suspicious-link.xyz")

if st.button("Scan Resource"):
    if resource_input:
        if not VIRUSTOTAL_API_KEY or VIRUSTOTAL_API_KEY == "YAHAN_APNI_API_KEY_PASTE_KARO":
            st.error("VirusTotal API key is not configured in config.py")
        else:
            with st.spinner(f"Scanning {resource_input}..."):
                results = check_virustotal(resource_input, VIRUSTOTAL_API_KEY)
            
            st.subheader("VirusTotal Scan Results")
            if results.get("error"):
                st.error(f"An error occurred: {results['error']}")
            else:
                labels = ['Malicious', 'Suspicious', 'Harmless']
                values = [results.get("malicious", 0), results.get("suspicious", 0), results.get("harmless", 0)]
                
                fig = go.Figure(data=[go.Pie(labels=labels, values=values, hole=.4, marker_colors=['red', 'orange', 'green'])])
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", font={'color': "#00FF41"}, legend_title_text='Vendor Verdicts')
                st.plotly_chart(fig, use_container_width=True)
