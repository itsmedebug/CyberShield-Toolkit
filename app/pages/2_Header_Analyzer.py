import streamlit as st
import email
from email.header import decode_header

st.set_page_config(page_title="Email Header Analyzer", layout="wide")

st.title("✉️ Email Header Analyzer")
st.markdown("Paste the full email header below to trace its path and check for security protocols like SPF and DMARC.")

header_input = st.text_area("Paste Email Header Here", height=300, placeholder="Received: from ...")

if st.button("Analyze Header"):
    if header_input:
        try:
            msg = email.message_from_string(header_input)
            
            st.subheader("Header Summary")
            col1, col2 = st.columns(2)
            
            # Subject ko decode karna
            subject, encoding = decode_header(msg.get('Subject', 'N/A'))[0]
            if isinstance(subject, bytes):
                subject = subject.decode(encoding or 'utf-8')
            
            col1.text_input("Subject", subject, disabled=True)
            col2.text_input("From", msg.get('From', 'N/A'), disabled=True)
            
            st.subheader("Authentication Results (SPF/DKIM/DMARC)")
            auth_results = msg.get('Authentication-Results', 'Not Found')
            if "pass" in auth_results.lower():
                st.success(f"**Results:** {auth_results}")
            else:
                st.error(f"**Results:** {auth_results}")
                
            st.subheader("Trace Route (Servers Path)")
            received_headers = msg.get_all('Received', [])
            
            # Route ko seedha karke dikhana (neeche se upar)
            for i, header in enumerate(reversed(received_headers)):
                st.text(f"Hop {i+1}: {header.strip()}")
        
        except Exception as e:
            st.error(f"Could not parse the header. Please ensure you have pasted the full, raw header. Error: {e}")
            
    else:
        st.warning("Please paste a header to analyze.")
