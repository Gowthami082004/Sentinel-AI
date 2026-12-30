import re
import math
import ipaddress

import numpy as np
import tldextract

from urllib.parse import urlsplit

from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin


# ==========================================================
# SENTINEL AI - ADVANCED URL FEATURE EXTRACTION
# ==========================================================

# Initialize domain extractor using the bundled suffix list.
extractor = tldextract.TLDExtract(
    suffix_list_urls=[],
    cache_dir=None
)


# Suspicious URL keywords.
SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "banking",
    "password",
    "signin",
    "confirm",
    "wallet",
    "credential",
    "authentication",
    "recovery",
    "suspended",
    "validation",
    "payment",
    "billing",
    "unlock",
    "authorize",
    "webscr"
]


# Fixed feature order.
FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "digit_count",
    "letter_count",
    "digit_ratio",
    "special_char_count",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "at_symbol",
    "https",
    "ip_address",
    "subdomain_count",
    "has_punycode",
    "has_port",
    "has_query",
    "entropy",
    "suspicious_word_count"
]


# ==========================================================
# 1. URL NORMALIZATION
# ==========================================================

def normalize_url(url):

    url = str(url).strip()

    if not url:
        return ""

    # Add a default scheme when missing.
    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):
        url = "https://" + url

    return url


# ==========================================================
# 2. URL FEATURE EXTRACTION
# ==========================================================

def extract_url_features(url):

    url = normalize_url(url)

    # Parse URL safely.
    try:

        parsed = urlsplit(url)

        hostname = (
            parsed.hostname or ""
        ).lower()

        path = parsed.path or ""

        query = parsed.query or ""

    except ValueError:

        parsed = urlsplit("")

        hostname = ""
        path = ""
        query = ""

    # Extract registered domain information.
    domain_info = extractor(hostname)

    # ------------------------------------------------------
    # Character statistics
    # ------------------------------------------------------

    url_length = len(url)

    digits = sum(
        char.isdigit()
        for char in url
    )

    letters = sum(
        char.isalpha()
        for char in url
    )

    digit_ratio = (
        digits / url_length
        if url_length else 0
    )

    special_char_count = sum(
        not char.isalnum()
        for char in url
    )

    # ------------------------------------------------------
    # Entropy calculation
    # ------------------------------------------------------

    if url:

        frequencies = [
            url.count(char) / len(url)
            for char in set(url)
        ]

        entropy = -sum(
            p * math.log2(p)
            for p in frequencies
            if p > 0
        )

    else:

        entropy = 0

    # ------------------------------------------------------
    # IP address detection
    # ------------------------------------------------------

    try:

        ipaddress.ip_address(hostname)

        is_ip = 1

    except ValueError:

        is_ip = 0

    # ------------------------------------------------------
    # Subdomain detection
    # ------------------------------------------------------

    subdomain_count = (
        len(domain_info.subdomain.split("."))
        if domain_info.subdomain
        else 0
    )

    # ------------------------------------------------------
    # Port detection
    # ------------------------------------------------------

    try:

        has_port = int(
            parsed.port is not None
        )

    except ValueError:

        has_port = 1

    # ------------------------------------------------------
    # Suspicious keyword detection
    # ------------------------------------------------------

    lower_url = url.lower()

    suspicious_word_count = sum(
        word in lower_url
        for word in SUSPICIOUS_WORDS
    )

    # ------------------------------------------------------
    # Feature dictionary
    # ------------------------------------------------------

    features = {

        "url_length": url_length,

        "hostname_length": len(hostname),

        "path_length": len(path),

        "query_length": len(query),

        "digit_count": digits,

        "letter_count": letters,

        "digit_ratio": digit_ratio,

        "special_char_count": special_char_count,

        "dot_count": url.count("."),

        "hyphen_count": url.count("-"),

        "underscore_count": url.count("_"),

        "slash_count": url.count("/"),

        "at_symbol": int("@" in url),

        "https": int(
            parsed.scheme.lower() == "https"
        ),

        "ip_address": is_ip,

        "subdomain_count": subdomain_count,

        "has_punycode": int(
            "xn--" in hostname
        ),

        "has_port": has_port,

        "has_query": int(bool(query)),

        "entropy": entropy,

        "suspicious_word_count": suspicious_word_count

    }

    return features


# ==========================================================
# 3. SCIKIT-LEARN COMPATIBLE TRANSFORMER
# ==========================================================

class URLNumericFeatures(
    BaseEstimator,
    TransformerMixin
):

    def fit(self, X, y=None):

        return self

    def transform(self, X):

        rows = []

        for url in X:

            features = extract_url_features(url)

            row = [
                features[name]
                for name in FEATURE_NAMES
            ]

            rows.append(row)

        return csr_matrix(
            np.asarray(
                rows,
                dtype=np.float32
            )
        )

    def get_feature_names_out(
        self,
        input_features=None
    ):

        return np.asarray(
            FEATURE_NAMES,
            dtype=object
        )


# ==========================================================
# 4. TEST FEATURE EXTRACTION
# ==========================================================

if __name__ == "__main__":

    test_urls = [

        "https://www.google.com",

        "https://accounts.google.com",

        "https://github.com",

        "https://example.com/login?user=test",

        "http://192.168.1.1/verify-account",

        "https://secure-account-verification.example.xyz"

    ]

    print(
        "\n========== SENTINEL AI URL FEATURES ==========\n"
    )

    for test_url in test_urls:

        print("\nURL:", test_url)

        result = extract_url_features(test_url)

        for feature, value in result.items():

            print(f"{feature}: {value}")

    # Test the sklearn transformer.
    transformer = URLNumericFeatures()

    matrix = transformer.fit_transform(
        test_urls
    )

    print("\nFeature matrix shape:", matrix.shape)

    print("\nFeature extraction completed successfully.")
