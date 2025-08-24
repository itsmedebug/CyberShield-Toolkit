import whois
import dns.resolver
import socket
import ssl
from datetime import datetime
import requests
import re
import pwnedpasswords
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
import tldextract
from config import RISKY_TLDS

# --- TOOL 1: EMAIL DOMAIN ANALYZER FUNCTIONS ---

def get_domain_from_email(email: str) -> str | None:
    try:
        return email.split('@')[1]
    except IndexError:
        return None

def get_whois_info(domain: str) -> dict:
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        domain_age_days = (datetime.now() - creation_date).days
        return {
            "domain_age": domain_age_days, "registrar": w.registrar,
            "creation_date": creation_date, "expiration_date": w.expiration_date,
            "error": None
        }
    except Exception as e:
        return {
            "domain_age": 0, "registrar": "Not Found",
            "creation_date": "Not Found", "expiration_date": "Not Found",
            "error": str(e)
        }

def check_mx_record(domain: str) -> bool:
    try:
        records = dns.resolver.resolve(domain, 'MX')
        return len(records) > 0
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return False

def get_hosting_info(domain: str) -> dict:
    try:
        ip_address = socket.gethostbyname(domain)
        return {"ip_address": ip_address}
    except socket.gaierror:
        return {"ip_address": "Not Found"}

def get_ssl_info(domain: str) -> dict:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert['issuer'])
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_to_expire = (expiry_date - datetime.now()).days
                return {
                    "issued_to": cert.get('subjectAltName', [['', 'N/A']])[0][1],
                    "issued_by": issuer.get('organizationName', 'N/A'),
                    "expires_in_days": days_to_expire,
                    "error": None
                }
    except Exception as e:
        return {"error": str(e)}

def calculate_risk_score(domain: str, domain_info: dict, mx_exists: bool, ssl_info: dict) -> tuple[int, list]:
    score = 0
    reasons = []
    if domain_info.get("domain_age", 0) < 180:
        score += 40
        reasons.append(f"⚠️ **Domain is very new** ({domain_info.get('domain_age', 0)} days old).")
    if "." + domain.split('.')[-1] in RISKY_TLDS:
        score += 30
        reasons.append(f"🚨 **Risky TLD** ('{'.' + domain.split('.')[-1]}') is frequently used for malicious activities.")
    if not mx_exists:
        score += 25
        reasons.append("🚨 **No MX Record found.**")
    if ssl_info.get("error") or ssl_info.get("expires_in_days", 100) < 15:
        score += 20
        reasons.append("🚨 **SSL Certificate Issue.**")
    final_score = min(score, 100)
    return final_score, reasons

# --- TOOL 3: URL/IP SCANNER FUNCTION ---

def check_virustotal(resource: str, api_key: str) -> dict:
    headers = {"x-apikey": api_key}
    scan_url = 'https://www.virustotal.com/api/v3/urls'
    try:
        if resource.startswith('http'):
            # Submit URL for analysis
            requests.post(scan_url, data={"url": resource}, headers=headers)
            # Get the report
            response = requests.get(f"https://www.virustotal.com/api/v3/urls/{requests.utils.quote(resource, safe='')}", headers=headers)
        else: # For IP addresses
            response = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{resource}", headers=headers)
        
        response.raise_for_status()
        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "total": sum(stats.values())
        }
    except requests.exceptions.RequestException as e:
        return {"error": str(e)}

# --- TOOL 4: PASSWORD ANALYZER FUNCTIONS ---

def check_password_strength(password: str) -> tuple[int, str]:
    score = 0
    if len(password) >= 8: score += 1
    if len(password) >= 12: score += 1
    if re.search(r"[a-z]", password) and re.search(r"[A-Z]", password): score += 1
    if re.search(r"\d", password): score += 1
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): score += 1
    strength_map = {0: "Very Weak", 1: "Weak", 2: "Moderate", 3: "Strong", 4: "Very Strong", 5: "Excellent"}
    return score, strength_map.get(score, "Unknown")

def check_password_leak(password: str) -> int:
    count = pwnedpasswords.check(password)
    return count

# --- TOOL 5: AI PHISHING DETECTOR FUNCTION ---

def analyze_email_with_ai(email_text: str) -> tuple[int, list]:
    score = 0
    reasons = []
    if re.search(r"act now|urgent|immediate|account suspended|verify your account", email_text, re.IGNORECASE):
        score += 30
        reasons.append("🚨 **Urgency Detected:** The email creates a sense of panic.")
    if re.search(r"dear customer|dear user|dear account holder", email_text, re.IGNORECASE):
        score += 20
        reasons.append("⚠️ **Generic Greeting:** Legitimate companies usually use your name.")
    if "http" in email_text:
        score += 25
        reasons.append("🔗 **Contains Links:** Be cautious before clicking.")
    if re.search(r"password|credit card|social security number|ssn", email_text, re.IGNORECASE):
        score += 40
        reasons.append("🚨 **Requests Sensitive Information:** A huge red flag.")
    return min(score, 100), reasons

# --- TOOL 6: ML PHISHING DETECTOR FUNCTIONS ---

def extract_url_features(url):
    features = {}
    features['url_length'] = len(url)
    features['hostname_length'] = len(tldextract.extract(url).domain)
    features['path_length'] = len(url.split('/', 3)[-1])
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_at'] = url.count('@')
    features['num_question'] = url.count('?')
    features['num_percent'] = url.count('%')
    features['num_equal'] = url.count('=')
    features['has_ip_address'] = 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url) else 0
    features['has_https'] = 1 if url.startswith('https') else 0
    features['text'] = url.lower()
    return features

def train_phishing_model():
    data = {
        'url': [
            'http://google.com', 'http://youtube.com', 'http://facebook.com', 'http://wikipedia.org',
            'http://paypal.com.security-update.xyz/login', 'http://amazon-support.co/verify-account',
            'http://your-bank.com-login.info/account', 'http://123.45.67.89/wp-admin/',
            'https://github.com/user/repo', 'https://www.linkedin.com/feed/',
            'http://bit.ly/suspicious-link', 'http://tinyurl.com/hacked-again'
        ],
        'label': [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1]
    }
    df = pd.DataFrame(data)
    features_df = df['url'].apply(extract_url_features).apply(pd.Series)
    vectorizer = TfidfVectorizer()
    text_features = vectorizer.fit_transform(features_df['text'])
    text_features_df = pd.DataFrame(text_features.toarray(), columns=vectorizer.get_feature_names_out())
    final_df = pd.concat([features_df.drop('text', axis=1), text_features_df], axis=1)
    X = final_df
    y = df['label']
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X, y)
    return model, vectorizer

def predict_url(model, vectorizer, url):
    features = extract_url_features(url)
    features_df = pd.Series(features).to_frame().T
    text_features = vectorizer.transform(features_df['text'])
    text_features_df = pd.DataFrame(text_features.toarray(), columns=vectorizer.get_feature_names_out())
    final_df = pd.concat([features_df.drop('text', axis=1).reset_index(drop=True), text_features_df], axis=1)
    prediction = model.predict(final_df)[0]
    probability = model.predict_proba(final_df)[0]
    return prediction, probability
