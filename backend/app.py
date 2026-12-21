# =========================================================
# THREATLENS
# Python Backend
# Flask API + Random Forest + AI Expert System
# =========================================================


# =========================================================
# 1. IMPORT REQUIRED LIBRARIES
# =========================================================

from flask import Flask, request, jsonify
from flask_cors import CORS

import joblib
import re
from pathlib import Path
from urllib.parse import urlparse


# =========================================================
# 2. CREATE FLASK APPLICATION
# =========================================================

app = Flask(__name__)

# Allow the frontend to communicate with this backend
CORS(app)


# =========================================================
# 3. FIND PROJECT DIRECTORIES
# =========================================================

# backend/app.py
#       ↓
# backend/
#       ↓
# ThreatLens/

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = BASE_DIR / "model" / "random_forest.pkl"


# =========================================================
# 4. LOAD EXISTING RANDOM FOREST MODEL
# =========================================================

print("Loading ThreatLens Random Forest model...")

model = joblib.load(MODEL_PATH)

print("Random Forest model loaded successfully.")


# =========================================================
# 5. SUSPICIOUS WORD LIST
# =========================================================

# These are the same suspicious words used
# in the ThreatLens feature engineering.

SUSPICIOUS_WORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "secure",
    "update",
    "password",
    "bank",
    "payment",
    "confirm",
    "authenticate",
    "wallet",
    "credential"
]


# =========================================================
# 6. COUNT SUBDOMAINS
# =========================================================

def count_subdomains(url):
    """
    Count the number of subdomains.

    This uses the same logic as the
    ThreatLens training notebook.

    Example:
        https://login.example.com

    login = subdomain
    example = main domain
    com = TLD

    Result = 1

    Note:
        www is not counted as a subdomain.
    """

    domain = re.sub(r"^https?://", "", url.lower())

    # Remove path
    domain = domain.split("/")[0]

    # Remove port
    domain = domain.split(":")[0]

    parts = domain.split(".")

    # Remove www because it is not counted
    # as a subdomain in the training notebook
    if parts and parts[0] == "www":
        parts = parts[1:]

    # Domain + TLD = 2 parts
    return max(len(parts) - 2, 0)


# =========================================================
# 7. CHECK FOR SUSPICIOUS WORD
# =========================================================

def has_suspicious_word(url):
    """
    Check whether the URL contains
    an exact suspicious word.

    This uses the same token-based logic
    used during model training.
    """

    # Convert URL to lowercase
    url_lower = url.lower()

    # Split URL into individual tokens
    tokens = re.split(r"[^a-z0-9]+", url_lower)

    # Check for exact suspicious-word matches
    return int(
        any(word in SUSPICIOUS_WORDS for word in tokens)
    )


# =========================================================
# 8. CHECK FOR IP ADDRESS
# =========================================================

def has_ip_address(url):
    """
    Check whether the hostname is an IPv4 address.
    """

    try:

        parsed_url = urlparse(url)

        hostname = parsed_url.hostname

        if not hostname:
            return 0

        # IPv4 address pattern
        ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

        if re.match(ip_pattern, hostname):
            return 1

        return 0

    except Exception:

        return 0


# =========================================================
# 9. EXTRACT THE 11 MODEL FEATURES
# =========================================================

def extract_url_features(url):
    """
    Extract the exact 11 features used
    by the ThreatLens Random Forest model.

    IMPORTANT:
    The feature order must remain exactly the
    same as the trained model.
    """

    parsed_url = urlparse(url)

    features = [

        # 1. URL length
        len(url),

        # 2. Number of dots
        url.count("."),

        # 3. Number of digits
        sum(char.isdigit() for char in url),

        # 4. Number of hyphens
        url.count("-"),

        # 5. Number of special characters
        len(re.findall(r"[^a-zA-Z0-9]", url)),

        # 6. HTTPS present
        1 if parsed_url.scheme.lower() == "https" else 0,

        # 7. @ symbol present
        1 if "@" in url else 0,

        # 8. Number of ?, = and & characters
        # Same logic used during model training
        len(re.findall(r"[?=&]", url)),

        # 9. IP address present
        has_ip_address(url),

        # 10. Number of subdomains
        count_subdomains(url),

        # 11. Suspicious word present
        has_suspicious_word(url)
    ]

    return features


# =========================================================
# 10. AI EXPERT SYSTEM
# =========================================================

def run_expert_system(features):
    """
    Rule-based AI expert system.

    The system uses IF-THEN rules to identify
    suspicious characteristics.
    """

    rules = []

    risk_score = 0


    # -----------------------------------------------------
    # Extract feature values
    # -----------------------------------------------------

    (
        url_length,
        num_dots,
        num_digits,
        num_hyphens,
        num_special_chars,
        has_https,
        has_at,
        num_query_chars,
        has_ip,
        num_subdomains,
        has_suspicious
    ) = features


    # -----------------------------------------------------
    # Rule 1: HTTPS
    # -----------------------------------------------------

    if has_https == 0:

        rules.append({
            "title": "HTTPS is not present",
            "explanation":
                "IF HTTPS is absent THEN increase phishing risk.",
            "points": 15
        })

        risk_score += 15


    # -----------------------------------------------------
    # Rule 2: Suspicious word
    # -----------------------------------------------------

    if has_suspicious == 1:

        rules.append({
            "title": "Suspicious security-related word detected",
            "explanation":
                "IF suspicious words are present THEN increase phishing risk.",
            "points": 20
        })

        risk_score += 20


    # -----------------------------------------------------
    # Rule 3: IP address
    # -----------------------------------------------------

    if has_ip == 1:

        rules.append({
            "title": "IP address used instead of a domain",
            "explanation":
                "IF the URL uses an IP address THEN increase phishing risk.",
            "points": 25
        })

        risk_score += 25


    # -----------------------------------------------------
    # Rule 4: Multiple subdomains
    # -----------------------------------------------------

    if num_subdomains >= 3:

        rules.append({
            "title": "Multiple subdomains detected",
            "explanation":
                "IF many subdomains are present THEN increase URL suspicion.",
            "points": 15
        })

        risk_score += 15


    # -----------------------------------------------------
    # Rule 5: Long URL
    # -----------------------------------------------------

    if url_length > 75:

        rules.append({
            "title": "Unusually long URL",
            "explanation":
                "IF the URL is very long THEN increase structural risk.",
            "points": 10
        })

        risk_score += 10


    # -----------------------------------------------------
    # Rule 6: Many digits
    # -----------------------------------------------------

    if num_digits >= 8:

        rules.append({
            "title": "High number of digits",
            "explanation":
                "IF many digits are present THEN increase URL suspicion.",
            "points": 5
        })

        risk_score += 5


    # -----------------------------------------------------
    # Rule 7: @ symbol
    # -----------------------------------------------------

    if has_at == 1:

        rules.append({
            "title": "@ symbol detected",
            "explanation":
                "IF an @ symbol is present THEN increase URL suspicion.",
            "points": 10
        })

        risk_score += 10


    # -----------------------------------------------------
    # Rule 8: Complex query
    # -----------------------------------------------------

    if num_query_chars >= 30:

        rules.append({
            "title": "Complex query parameters detected",
            "explanation":
                "IF the query section is unusually long THEN increase structural risk.",
            "points": 5
        })

        risk_score += 5


    # Keep score between 0 and 100
    risk_score = min(risk_score, 100)


    # -----------------------------------------------------
    # Determine risk level
    # -----------------------------------------------------

    if risk_score >= 60:

        risk_level = "HIGH"

    elif risk_score >= 30:

        risk_level = "MEDIUM"

    else:

        risk_level = "LOW"


    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "rules": rules
    }


# =========================================================
# 11. HOME / TEST ROUTE
# =========================================================

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "message": "ThreatLens backend is running.",
        "status": "success"
    })


# =========================================================
# 12. URL ANALYSIS API
# =========================================================

@app.route("/predict", methods=["POST"])
def predict():

    try:

        # Get JSON data sent by the frontend
        data = request.get_json()

        # Get URL from request
        url = data.get("url", "").strip()


        # -------------------------------------------------
        # Validate URL
        # -------------------------------------------------

        if not url:

            return jsonify({
                "error": "URL is required."
            }), 400


        parsed_url = urlparse(url)


        if parsed_url.scheme not in ["http", "https"]:

            return jsonify({
                "error": "Only HTTP and HTTPS URLs are supported."
            }), 400


        if not parsed_url.netloc:

            return jsonify({
                "error": "Invalid URL."
            }), 400


        # -------------------------------------------------
        # Extract the 11 model features
        # -------------------------------------------------

        features = extract_url_features(url)


        # -------------------------------------------------
        # Random Forest prediction
        # -------------------------------------------------

        prediction = model.predict([features])[0]


        # Get probability for each class
        probabilities = model.predict_proba([features])[0]


        # Probability of phishing class = label 1
        phishing_probability = float(probabilities[1])

        # Probability of safe class = label 0
        safe_probability = float(probabilities[0])


        # Convert prediction to readable label
        if prediction == 1:

            prediction_label = "PHISHING"

        else:

            prediction_label = "SAFE"


        # -------------------------------------------------
        # Run AI Expert System
        # -------------------------------------------------

        expert_result = run_expert_system(features)


        # -------------------------------------------------
        # Create final response
        # -------------------------------------------------

        response = {

            "url": url,

            "prediction": prediction_label,

            "prediction_value": int(prediction),

            "confidence": round(
                max(safe_probability, phishing_probability) * 100,
                2
            ),

            "safe_probability": round(
                safe_probability * 100,
                2
            ),

            "phishing_probability": round(
                phishing_probability * 100,
                2
            ),

            "features": {

                "url_length": features[0],
                "num_dots": features[1],
                "num_digits": features[2],
                "num_hyphens": features[3],
                "num_special_chars": features[4],
                "has_https": features[5],
                "has_at": features[6],
                "num_query_chars": features[7],
                "has_ip": features[8],
                "num_subdomains": features[9],
                "has_suspicious_word": features[10]

            },

            "ai_analysis": expert_result
        }


        return jsonify(response)


    except Exception as error:

        print("Prediction error:", error)

        return jsonify({
            "error": "An error occurred while analyzing the URL.",
            "details": str(error)
        }), 500


# =========================================================
# 13. START SERVER
# =========================================================

if __name__ == "__main__":

    print()
    print("==============================================")
    print("        THREATLENS BACKEND")
    print("==============================================")
    print("Server: http://127.0.0.1:5000")
    print("==============================================")
    print()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )