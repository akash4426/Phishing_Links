import tldextract
import dns.resolver
import whois
from datetime import datetime
from urllib.parse import urlparse
import socket

# --- Configuration & Lists ---
suspicious_tlds = [
    ".zip", ".review", ".country", ".kim", ".cricket", ".science", ".work", ".party",
    ".gq", ".cf", ".ml", ".tk", ".top", ".fit", ".men", ".loan", ".download", ".racing",
    ".accountant", ".stream", ".mom", ".bar", ".faith", ".date", ".click", ".host", ".link",
    ".pw", ".buzz", ".surf", ".cam", ".uno", ".bid", ".trade", ".webcam", ".lt", ".site"
]

trusted_keywords = ["facebook", "paypal", "microsoft", "google", "apple", "amazon", "netflix", "adobe"]

# --- DNS Cache (In-memory) ---
dns_cache = {}

def check_dns(domain, rtype):
    key = (domain, rtype)
    if key in dns_cache:
        return dns_cache[key]
    try:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['1.1.1.1', '8.8.8.8']
        resolver.timeout = 3
        resolver.lifetime = 3
        resolver.resolve(domain, rtype)
        dns_cache[key] = 1
    except Exception:
        dns_cache[key] = 0
    return dns_cache[key]

def get_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            return (datetime.now() - creation_date).days
    except:
        pass
    return 0  # Default to newly registered

# --- Main Feature Extraction ---
def extract_model_features(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    
    parsed = urlparse(url)
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}"
    subdomain_parts = ext.subdomain.split('.') if ext.subdomain else []
    suffix = "." + ext.suffix.lower()

    # Note: check_dns arguments fixed to match your logic
    return {
        'url_length': len(url),
        'dot_count': url.count('.'),
        'hyphen_count': url.count('-'),
        'digit_count': sum(c.isdigit() for c in url),
        'is_https': int(url.startswith('https')),
        'domain_length': len(parsed.netloc),
        'path_length': len(parsed.path),
        'domain_suffix': len(ext.suffix),
        'has_a_record': check_dns(domain, 'A'),
        'has_mx_record': check_dns(domain, 'MX'),
        'subdomain_depth': len(subdomain_parts),
        'suspicious_tld': int(suffix in suspicious_tlds),
        'has_trusted_keyword': int(any(kw in ext.domain.lower() for kw in trusted_keywords)),
    }

def extract_extra_features(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}"
    suffix = "." + ext.suffix.lower()

    return {
        'suspicious_tld': int(suffix in suspicious_tlds),
        'whois_age_days': get_domain_age(domain)
    }