from flask import Flask, render_template, request
import pickle
import pandas as pd
import tldextract
import re
import socket
from sklearn.ensemble import RandomForestClassifier

app = Flask(__name__)

# ----------------------------------
# LOAD DATA
# ----------------------------------
legit_df = pd.read_csv(r"model/legitimate_urls.csv")
phish_df = pd.read_csv(r"model/phishing_urls.csv")

legit_df["label"] = 0
phish_df["label"] = 1

data = pd.concat([legit_df, phish_df], ignore_index=True)

# ----------------------------------
# FEATURE EXTRACTION
# ----------------------------------
def extract_features(url):
    ext = tldextract.extract(url)
    f = {}

    f["url_length"] = len(url)
    f["num_dots"] = url.count(".")
    f["num_hyphens"] = url.count("-")
    f["num_digits"] = sum(c.isdigit() for c in url)
    f["has_https"] = 1 if url.startswith("https") else 0
    f["has_at"] = 1 if "@" in url else 0
    f["num_subdomains"] = len(ext.subdomain.split(".")) if ext.subdomain else 0
    f["is_ip"] = 1 if re.match(r"\d+\.\d+\.\d+\.\d+", url) else 0

    suspicious_tlds = ["xyz", "tk", "gq", "top", "ru", "ml", "ga", "cf", "io"]
    f["bad_tld"] = 1 if ext.suffix in suspicious_tlds else 0

    return f

# Train features
features = [extract_features(u) for u in data["url"]]
X = pd.DataFrame(features)
y = data["label"]

# TRAIN MODEL
model = RandomForestClassifier(n_estimators=200, random_state=42)
model.fit(X, y)


# ----------------------------------
# URL CHECKER FUNCTION
# ----------------------------------
def domain_exists(domain):
    try:
        socket.gethostbyname(domain)
        return True
    except:
        return False


def check_url(url):
    ext = tldextract.extract(url)
    domain = ext.domain + "." + ext.suffix

    if not domain_exists(domain):
        return "Suspicious / Unsafe ❌ (Domain not registered)"

    f = extract_features(url)
    df = pd.DataFrame([f])
    pred = model.predict(df)[0]

    return "Legitimate Website ✅" if pred == 0 else "Suspicious / Unsafe ❌"


# ----------------------------------
# FLASK ROUTES
# ----------------------------------
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form["url"]
        result = check_url(url)
        return render_template("result.html", url=url, result=result)
    return render_template("index.html")

if __name__ == "__main__":
    app.run(debug=True)
