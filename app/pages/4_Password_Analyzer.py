import streamlit as st
import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from analysis import check_password_strength, check_password_leak

st.title("🔑 Password Strength & Leak Analyzer")
st.markdown("### Check your password's strength and if it has been exposed in a data breach.")

password_input = st.text_input("Enter a password to analyze", type="password")

if password_input:
    strength, criteria = check_password_strength(password_input)
    
    st.subheader("Strength Analysis")
    col1, col2 = st.columns(2)
    col1.metric("Strength Level", strength)
    
    with col2:
        for criterion, passed in criteria.items():
            st.markdown(f"{'✅' if passed else '❌'} {criterion}")

    st.subheader("Data Breach Analysis")
    with st.spinner("Checking against data breaches..."):
        leak_count = check_password_leak(password_input)
    
    if leak_count > 0:
        st.error(f"**Warning!** This password has appeared in data breaches **{leak_count:,}** times. **DO NOT USE IT.**")
    else:
        st.success("Good news! This password was not found in any known data breaches.")