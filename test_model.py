import re
import joblib
import pandas as pd

# Load the saved Random Forest model
model = joblib.load("model/random_forest.pkl")

# Same suspicious words used during training
suspicious_words = {
    "login", "signin", "verify", "verification",
    "account", "secure", "update", "password",
    "bank", "payment", "confirm", "authenticate",
    "wallet", "credential"
}

# Same subdomain calculation used in the notebook
def count_subdomains(url):
    domain = re.sub(r"^https?://", "", url.lower())
    domain = domain.split("/")[0]
    domain = domain.split(":")[0]

    parts = domain.split(".")

    # Remove www because it is not counted as a subdomain
    if parts and parts[0] == "www":
        parts = parts[1:]

    return max(len(parts) - 2, 0)


# Create exactly the same 11 features used during training
def extract_features(url):

    url_lower = url.lower()

    url_length = len(url)
    num_dots = url.count(".")
    num_digits = sum(c.isdigit() for c in url)
    num_hyphens = url.count("-")
    num_special_chars = sum(
        not c.isalnum() for c in url
    )
    has_https = int(url_lower.startswith("https"))
    has_at = int("@" in url)
    num_query_chars = sum(c in "?=&" for c in url)

    # Check whether URL contains an IP address
    ip_pattern = r"(?:\d{1,3}\.){3}\d{1,3}"
    has_ip = int(bool(re.search(ip_pattern, url)))

    num_subdomains = count_subdomains(url)

    # Same token-based suspicious-word logic used during training
    tokens = re.split(r"[^a-z0-9]+", url_lower)
    has_suspicious_word = int(
        any(word in suspicious_words for word in tokens)
    )

    return [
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
        has_suspicious_word
    ]


# URLs for testing
test_urls = [
    "https://www.google.com",
    "https://www.wikipedia.org",
    "http://example.com",
    "http://192.168.1.1/login",
    "https://secure-login-verify-account.com"
]

# Feature names must remain in the exact training order
feature_columns = [
    "url_length",
    "num_dots",
    "num_digits",
    "num_hyphens",
    "num_special_chars",
    "has_https",
    "has_at",
    "num_query_chars",
    "has_ip",
    "num_subdomains",
    "has_suspicious_word"
]

# Convert URLs into the same feature format used during training
X_test = pd.DataFrame(
    [extract_features(url) for url in test_urls],
    columns=feature_columns
)

# Make predictions
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)

# Display results
print("\n===== EXACT RANDOM FOREST TEST =====\n")

for i, url in enumerate(test_urls):

    prediction = "PHISHING" if predictions[i] == 1 else "SAFE"

    safe_probability = probabilities[i][0] * 100
    phishing_probability = probabilities[i][1] * 100

    print("URL:", url)
    print("Features:", X_test.iloc[i].tolist())
    print("Prediction:", prediction)
    print(f"SAFE probability: {safe_probability:.2f}%")
    print(f"PHISHING probability: {phishing_probability:.2f}%")
    print("-" * 60)