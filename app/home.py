import streamlit as st
from streamlit_lottie import st_lottie
import requests
import base64
import os

st.set_page_config(
    page_title="CyberShield Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- FUNCTION: LOCAL IMAGE KO LOAD KARNE KE LIYE ---
def get_img_as_base64(file):
    if not os.path.exists(file):
        return None
    with open(file, "rb") as f:
        data = f.read()
    return base64.b64encode(data).decode()

# --- THEME INJECTION ---
def set_custom_theme():
    font_url = "https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;700&display=swap"
    
    img_path = os.path.join(os.getcwd(), "assets", "background.gif")
    img = get_img_as_base64(img_path)

    if img is None:
        page_bg_css = """
        <style>
        .stApp { background-color: #0c0c0c; }
        </style>
        """
    else:
        page_bg_css = f'''
        <style>
        .stApp {{
            background-image: url("data:image/gif;base64,{img}");
            background-size: cover;
            background-repeat: no-repeat;
            background-attachment: fixed;
        }}
        </style>
        '''

    common_css = """
    <style>
    /* Saare text ka color white karna */
    h1, h2, h3, h4, h5, h6, .stMarkdown, .stButton > button, .st-emotion-cache-10trblm, .st-emotion-cache-1outpf7 {
        font-family: 'Fira Code', monospace !important;
        color: white !important;
    }
    
    /* Input box ka style */
    .stTextInput > div > div > input, .stTextArea > div > textarea {
        background-color: rgba(0, 0, 0, 0.5) !important;
        color: white !important;
        border: 1px solid white;
        font-family: 'Fira Code', monospace !important;
    }
    
    /* Neeche waale info box ka style */
    .stAlert {
        background-color: white !important; /* Solid white background */
        border: 1px solid white !important;
        border-radius: 10px; /* Thode rounded corners */
    }
    .stAlert p, .stAlert li { /* Box ke andar ka text */
        color: black !important; /* Black text for readability on white background */
        font-family: 'Fira Code', monospace !important;
    }

    /* --- SIDEBAR KA NAYA STYLE --- */
    [data-testid="stSidebar"] {
        background-color: rgba(255, 255, 255, 0.8) !important; /* Halka safed transparent background */
    }

    /* Sidebar ka title aur normal text */
    [data-testid="stSidebar"] .stMarkdown, 
    [data-testid="stSidebar"] h1 {
        color: black !important;
        font-family: 'Fira Code', monospace !important;
    }

    /* --- YAHAN CHANGE KIYA GAYA HAI --- */
    /* Sidebar ke page links ka style */
    [data-testid="stSidebar"] a {
        color: black !important;
        font-family: sans-serif !important; /* Normal font */
        font-weight: bold !important; /* Bold text */
    }
    </style>
    """
    st.markdown(f'<link href="{font_url}" rel="stylesheet">', unsafe_allow_html=True)
    st.markdown(page_bg_css, unsafe_allow_html=True)
    st.markdown(common_css, unsafe_allow_html=True)

set_custom_theme()

# Baaki ka code same rahega
# --- SIDEBAR ---
st.sidebar.title("CyberShield Tools 🛡️")
st.sidebar.markdown("Select a tool from the list above to begin your analysis.")

# --- MAIN PAGE CONTENT ---
def load_lottieurl(url: str):
    r = requests.get(url)
    if r.status_code != 200:
        return None
    return r.json()

st.title("CyberShield: Threat Intelligence Dashboard")
st.markdown("### Welcome, Operator. Your all-in-one platform for analyzing digital threats is online.")

lottie_url = "https://lottie.host/e7bb892c-8a88-4f3f-9b87-130026217937/i1aKFIgRDE.json"
lottie_json = load_lottieurl(lottie_url)

if lottie_json:
    st_lottie(lottie_json, height=300)

st.markdown("---")
st.header("Available Modules")
st.info("""
- **Email Domain Analyzer:** Analyze the risk associated with an email domain.
- **Email Header Analyzer:** Trace the path and check the authenticity of an email header.
- **URL & IP Reputation Scanner:** Check if a link or IP is marked as malicious.
- **Password Analyzer:** Check your password's strength and if it's been in a data breach.
- **AI Phishing Detector:** Use AI to find phishing signs in an email's text.
""")






