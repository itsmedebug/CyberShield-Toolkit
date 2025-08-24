import streamlit as st
import sys
import os
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from analysis import train_phishing_model, predict_url, extract_url_features

st.set_page_config(page_title="ML Phishing Detector", layout="wide")

st.title("🧠 ML-Powered Phishing URL Detector")
st.markdown("### Enter a URL and our Machine Learning model will predict if it's a phishing link.")

# --- Model Training ---
# st.cache_resource ka use karke model ko sirf ek baar train karna
@st.cache_resource
def load_model():
    with st.spinner("Training Machine Learning model on dataset... Please wait."):
        model, vectorizer = train_phishing_model()
    return model, vectorizer

model, vectorizer = load_model()

# --- UI ---
url_input = st.text_input("Enter URL to Analyze", placeholder="http://suspicious-link.xyz/login")

if st.button("Analyze with ML"):
    if url_input:
        with st.spinner("Analyzing URL with trained model..."):
            prediction, probability = predict_url(model, vectorizer, url_input)
        
        st.subheader("Analysis Complete")
        
        if prediction == 1:
            st.error(f"**Prediction: PHISHING** (Confidence: {probability[1]:.2%})")
            st.warning("This URL shows characteristics of a phishing link. Avoid clicking or entering any information.")
        else:
            st.success(f"**Prediction: LEGITIMATE** (Confidence: {probability[0]:.2%})")
            st.info("This URL appears to be safe based on our model's analysis.")
            
        # Explainable AI: Dikhayein ki model ne kya features dekhe
        with st.expander("Show Extracted Features (What the model sees)"):
            features = extract_url_features(url_input)
            # 'text' feature ko hatakar display karein
            features.pop('text', None)
            st.json(features)
    else:
        st.warning("Please enter a URL to analyze.")
