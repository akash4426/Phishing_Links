# 🚨 Phishing URL Detector

A real-time phishing URL detection web application powered by Machine Learning. This tool analyzes URLs and classifies them as **Phishing**, **Suspicious**, or **Legitimate** with confidence scores.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-1.0%2B-red)
![ML](https://img.shields.io/badge/ML-scikit--learn-orange)
![License](https://img.shields.io/badge/License-MIT-green)

## 📋 Table of Contents

- [Features](#-features)
- [Demo](#-demo)
- [How It Works](#-how-it-works)
- [Installation](#-installation)
- [Usage](#-usage)
- [Project Structure](#-project-structure)
- [Dependencies](#-dependencies)
- [Contributing](#-contributing)
- [License](#-license)

## ✨ Features

- **Real-time URL Analysis**: Instantly check any URL for phishing indicators
- **Machine Learning Powered**: Uses a trained classification model for accurate predictions
- **Multi-factor Detection**: Combines ML predictions with rule-based checks for enhanced accuracy
- **Confidence Scoring**: Provides probability scores for each classification
- **User-friendly Interface**: Clean, intuitive Streamlit web interface
- **DNS Verification**: Validates domain DNS records (A and MX records)
- **WHOIS Lookup**: Checks domain age to identify newly registered suspicious domains
- **Suspicious TLD Detection**: Flags URLs with known malicious top-level domains

## 🎬 Demo

Enter a URL in the input field and click "Check URL" to analyze:

```
🔗 Enter URL: example-suspicious-site.tk
   ↓
🚨 Phishing Detected! (Confidence: 100.00%)
```

The application provides three classification outcomes:
- ✅ **Legitimate** - Safe to visit (Confidence > 60%)
- ⚠️ **Suspicious** - Exercise caution (Confidence 40-70%)
- 🚨 **Phishing** - Avoid this URL (Confidence > 70%)

## 🔬 How It Works

The detector uses a multi-layered approach to identify phishing URLs:

### Feature Extraction

The system extracts 13 features from each URL:

| Feature | Description |
|---------|-------------|
| `url_length` | Total length of the URL |
| `dot_count` | Number of dots in the URL |
| `hyphen_count` | Number of hyphens in the URL |
| `digit_count` | Count of numeric characters |
| `is_https` | Whether the URL uses HTTPS |
| `domain_length` | Length of the domain name |
| `path_length` | Length of the URL path |
| `domain_suffix` | Length of the domain suffix/TLD |
| `has_a_record` | DNS A record presence |
| `has_mx_record` | DNS MX record presence |
| `subdomain_depth` | Number of subdomain levels |
| `suspicious_tld` | Flag for known malicious TLDs |
| `has_trusted_keyword` | Contains trusted brand names |

### Post-Prediction Rules

After ML prediction, additional rules are applied:
- **Suspicious TLD**: Automatically flagged as phishing (100% confidence)
- **New Domain**: Domains < 30 days old get elevated risk scores (≥85%)

### Suspicious TLDs Monitored

The following TLDs are flagged as high-risk:
```
.zip, .review, .country, .kim, .cricket, .science, .work, .party,
.gq, .cf, .ml, .tk, .top, .fit, .men, .loan, .download, .racing,
.accountant, .stream, .mom, .bar, .faith, .date, .click, .host,
.link, .pw, .buzz, .surf, .cam, .uno, .bid, .trade, .webcam, .lt, .site
```

## 🛠️ Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/akash4426/Phishing_Links.git
   cd Phishing_Links
   ```

2. **Create a virtual environment** (recommended)
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

## 🚀 Usage

### Running the Application

Start the Streamlit web application:

```bash
streamlit run app.py
```

The application will open in your default web browser at `http://localhost:8501`

### Using the Detector

1. Enter a URL in the input field (with or without `http://` prefix)
2. Click the **"Check URL"** button
3. View the classification result and confidence score

### Example URLs to Test

```
# Legitimate URLs
https://www.google.com
https://www.github.com
https://www.microsoft.com

# Suspicious patterns (for testing)
http://login-secure-banking.suspicious-site.tk
http://paypal-verify.account.ml
```

## 📁 Project Structure

```
Phishing_Links/
├── app.py                      # Main Streamlit application
├── phishing_model_updated1.pkl # Trained ML model
├── scaler.pkl                  # Feature scaler for normalization
├── features1.pkl               # Expected feature columns
├── requirements.txt            # Python dependencies
└── README.md                   # This file
```

## 📦 Dependencies

| Package | Purpose |
|---------|---------|
| `streamlit` | Web application framework |
| `pandas` | Data manipulation |
| `joblib` | Model serialization/loading |
| `scikit-learn` | Machine learning model |
| `tldextract` | URL parsing and TLD extraction |
| `dnspython` | DNS record verification |
| `python-whois` | WHOIS domain lookups |

Install all dependencies:
```bash
pip install -r requirements.txt
```

## 🤝 Contributing

Contributions are welcome! Here's how you can help:

1. **Fork the repository**
2. **Create a feature branch**
   ```bash
   git checkout -b feature/your-feature-name
   ```
3. **Make your changes** and commit
   ```bash
   git commit -m "Add: your feature description"
   ```
4. **Push to your branch**
   ```bash
   git push origin feature/your-feature-name
   ```
5. **Open a Pull Request**

### Ideas for Contributions

- [ ] Add more phishing detection features
- [ ] Improve the ML model accuracy
- [ ] Add URL history/logging functionality
- [ ] Create a browser extension
- [ ] Add batch URL checking
- [ ] Implement API endpoint for programmatic access

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

This tool is provided for educational and research purposes. While it uses machine learning to detect phishing URLs, no detection system is 100% accurate. Always exercise caution when visiting unknown URLs and never enter sensitive information on suspicious websites.

---

<p align="center">
  Made with ❤️ for a safer internet
</p>
