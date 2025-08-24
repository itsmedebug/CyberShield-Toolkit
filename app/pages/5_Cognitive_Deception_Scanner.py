import streamlit as st
import sys
import os
import plotly.graph_objects as go

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from analysis import analyze_email_with_ai

st.set_page_config(page_title="AI Phishing Detector", layout="wide")

st.title("🤖 AI-Powered Phishing Email Analyzer")
st.markdown("Paste the full body of a suspicious email below and our AI will analyze it for phishing signs.")

email_text = st.text_area("Paste Email Text Here", height=300)

if st.button("Analyze with AI"):
    if email_text:
        score, reasons = analyze_email_with_ai(email_text)
        
        st.subheader("AI Analysis Report")
        
        fig = go.Figure(go.Indicator(
            mode="gauge+number", value=score,
            title={'text': "Phishing Confidence Score"},
            gauge={'axis': {'range': [None, 100]},
                   'steps': [
                       {'range': [0, 40], 'color': "green"},
                       {'range': [40, 70], 'color': "orange"},
                       {'range': [70, 100], 'color': "red"}],
                   }))
        st.plotly_chart(fig, use_container_width=True)
        
        st.subheader("Detected Phishing Indicators")
        if reasons:
            for reason in reasons:
                st.warning(reason)
        else:
            st.success("No obvious phishing indicators were detected by the AI.")
    else:
        st.warning("Please paste some email text to analyze.")
