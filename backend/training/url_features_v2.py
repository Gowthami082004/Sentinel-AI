
"""
Sentinel AI - V2 URL feature extraction.

This module is deliberately separate from training.url_features
so existing V1 joblib pipelines and the production model remain unchanged.
"""

import ipaddress
import re
from collections import Counter
from urllib.parse import (
    parse_qsl,
    unquote,
    urlencode,
    urlsplit,
)

import numpy as np
import tldextract

from sklearn.base import BaseEstimator, TransformerMixin


# ============================================================
# CONSTANTS
# ============================================================

_SUSPICIOUS_WORDS = (
    "login", "signin", "verify", "verification", "account",
    "update", "secure", "security", "password", "bank",
    "wallet", "payment", "invoice", "confirm", "support",
    "webscr", "cmd", "token", "auth", "recover", "unlock",
    "suspend", "alert", "billing", "credential", "reset",
    "validate", "claim", "free", "bonus", "gift", "prize",
    "redirect"
)

_REDIRECT_KEYS = {
    "url", "uri", "redirect", "redirect_url", "redirect_uri",
    "return", "return_url", "returnto", "return_to",
    "continue", "next", "target", "dest", "destination",
    "callback", "goto", "out", "link", "to"
}

_FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "digit_count",
    "digit_ratio",
    "letter_ratio",
    "special_count",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "at_count",
    "is_https",
    "has_ip_hostname",
    "subdomain_count",
    "has_punycode",
    "has_non_default_port",
    "has_query",
    "url_entropy",
    "suspicious_word_count",
    "path_depth",
    "query_parameter_count",
    "has_fragment",
    "has_www",
    "hostname_digit_count",
    "hostname_entropy",
    "percent_encoding_count",
    "encoded_reserved_count",
    "embedded_destination_count",
    "redirect_parameter_count",
    "external_destination_count",
    "registered_domain_mismatch",
    "hostname_token_count",
    "query_suspicious_word_count"
]


# ============================================================
# URL PARSING
# ============================================================

def _parse_url(value):
    """
    Parse a URL safely.

    If no scheme is supplied, HTTPS is assumed for parsing.
    Returns the original input, parsed URL and normalized hostname.
    """

    raw = str(value).strip()
    candidate = raw

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        candidate
    ):
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)

        hostname = (
            parsed.hostname or ""
        ).lower().rstrip(".")

        try:
            hostname = hostname.encode(
                "idna"
            ).decode("ascii")
        except UnicodeError:
            pass

        return raw, parsed, hostname

    except (ValueError, TypeError):
        return raw, None, ""


# ============================================================
# IP ADDRESS CHECK
# ============================================================

def _is_ip(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True

    except (ValueError, TypeError):
        return False


# ============================================================
# REGISTERED DOMAIN EXTRACTION
# ============================================================

def _registered_domain(hostname, extractor):
    if not hostname:
        return ""

    if _is_ip(hostname):
        return hostname

    try:
        parts = extractor(hostname)

        if parts.domain and parts.suffix:
            return (
                parts.domain + "." + parts.suffix
            ).lower()

    except Exception:
        pass

    return hostname


# ============================================================
# SAFE QUERY PARSING
# ============================================================

def _parse_query(query):
    """
    Parse a query string with a limit on the number of fields.
    """

    try:
        return parse_qsl(
            query,
            keep_blank_values=True,
            max_num_fields=100
        )

    except (ValueError, TypeError):
        return []


# ============================================================
# EMBEDDED DESTINATION EXTRACTION
# ============================================================

def _extract_embedded_destinations(parsed):
    """
    Detect URL or hostname-like destinations inside query
    parameters, including percent-encoded destinations.

    Detection does not prove that a redirect will occur.
    """

    if parsed is None:
        return []

    found = []

    pairs = _parse_query(parsed.query)

    for key, value in pairs:
        decoded = value

        # Decode up to two times.
        for _ in range(2):
            newer = unquote(decoded)

            if newer == decoded:
                break

            decoded = newer

        candidate = decoded.strip()

        if not candidate:
            continue

        # Full HTTP or HTTPS URL.
        if re.match(
            r"(?i)^https?://",
            candidate
        ):
            _, destination_parsed, destination_host = (
                _parse_url(candidate)
            )

            if destination_parsed and destination_host:
                found.append(
                    (key.lower(), destination_host)
                )

        # Redirect parameter containing a hostname.
        elif key.lower() in _REDIRECT_KEYS:
            try:
                possible_host = candidate.split("/")[0]
                possible_host = possible_host.split("?")[0]

                if (
                    "." in possible_host
                    and " " not in possible_host
                    and len(possible_host) < 254
                ):
                    destination = urlsplit(
                        "//" + possible_host
                    )

                    host = (
                        destination.hostname or ""
                    ).lower().rstrip(".")

                    if host:
                        try:
                            host = host.encode(
                                "idna"
                            ).decode("ascii")
                        except UnicodeError:
                            pass

                        found.append(
                            (key.lower(), host)
                        )

            except ValueError:
                pass

    return found


# ============================================================
# URL NORMALIZER V2
# ============================================================

class URLNormalizerV2(
    BaseEstimator,
    TransformerMixin
):
    """
    Canonicalizes superficial URL differences for text hashing.

    Normalizes:
    - Scheme
    - www prefix
    - Root/trailing slash
    - Query parameter order
    - Default ports

    These differences are retained separately in numeric features.
    """

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.asarray(
            [
                self._normalize(value)
                for value in X
            ],
            dtype=object
        )

    @staticmethod
    def _normalize(value):
        raw, parsed, hostname = _parse_url(value)

        if parsed is None or not hostname:
            return raw.lower()

        # Remove www prefix for text normalization.
        host = hostname

        if host.startswith("www."):
            host = host[4:]

        # Read the port safely.
        try:
            port = parsed.port
        except ValueError:
            port = None

        # IPv6 addresses require square brackets in netloc.
        if ":" in host and not host.startswith("["):
            netloc = f"[{host}]"
        else:
            netloc = host

        # Remove default ports.
        if port is not None and not (
            (
                parsed.scheme.lower() == "https"
                and port == 443
            )
            or (
                parsed.scheme.lower() == "http"
                and port == 80
            )
        ):
            netloc = f"{netloc}:{port}"

        # Normalize path.
        path = parsed.path or ""

        if path == "/":
            path = ""

        elif path.endswith("/"):
            path = path.rstrip("/")

        # Sort query parameters.
        pairs = _parse_query(parsed.query)

        pairs = sorted(
            pairs,
            key=lambda pair: (
                pair[0].lower(),
                pair[1]
            )
        )

        query = urlencode(
            pairs,
            doseq=True
        )

        # Build normalized URL.
        # Do not use urlunsplit with an empty scheme,
        # because that can produce a leading //.
        normalized_url = netloc + path

        if query:
            normalized_url += "?" + query

        # Fragments are excluded from text features.
        return normalized_url


# ============================================================
# NUMERIC URL FEATURES V2
# ============================================================

class URLNumericFeaturesV2(
    BaseEstimator,
    TransformerMixin
):
    """
    Extracts 35 structural, encoding and redirect-aware
    numeric URL features.
    """

    def __init__(self):
        self.extractor = None
        self.feature_names_ = None

    # --------------------------------------------------------
    # FIT
    # --------------------------------------------------------

    def fit(self, X, y=None):
        self.extractor = tldextract.TLDExtract(
            suffix_list_urls=[],
            cache_dir=None
        )

        self.feature_names_ = list(
            _FEATURE_NAMES
        )

        return self

    # --------------------------------------------------------
    # ENTROPY
    # --------------------------------------------------------

    @staticmethod
    def _entropy(value):
        if not value:
            return 0.0

        counts = Counter(value)
        length = len(value)

        return float(
            -sum(
                (count / length)
                * np.log2(count / length)
                for count in counts.values()
            )
        )

    # --------------------------------------------------------
    # TRANSFORM
    # --------------------------------------------------------

    def transform(self, X):
        if self.extractor is None:
            self.fit(X)

        rows = []

        for value in X:
            raw, parsed, hostname = _parse_url(value)

            lower = raw.lower()

            path = (
                parsed.path
                if parsed else ""
            )

            query = (
                parsed.query
                if parsed else ""
            )

            fragment = (
                parsed.fragment
                if parsed else ""
            )

            # ------------------------------------------------
            # PORT CHECK
            # ------------------------------------------------

            try:
                port = (
                    parsed.port
                    if parsed else None
                )

                invalid_port = False

            except ValueError:
                port = None
                invalid_port = True

            # ------------------------------------------------
            # BASIC COUNTS
            # ------------------------------------------------

            letters = sum(
                ch.isalpha()
                for ch in raw
            )

            digits = sum(
                ch.isdigit()
                for ch in raw
            )

            specials = sum(
                not ch.isalnum()
                for ch in raw
            )

            # ------------------------------------------------
            # REGISTERED DOMAIN
            # ------------------------------------------------

            registered = _registered_domain(
                hostname,
                self.extractor
            )

            # ------------------------------------------------
            # SUBDOMAIN COUNT
            # ------------------------------------------------

            subdomain_count = 0

            if hostname and not _is_ip(hostname):
                try:
                    parts = self.extractor(hostname)

                    subdomain_count = len(
                        [
                            part
                            for part in parts.subdomain.split(".")
                            if part
                        ]
                    )

                except Exception:
                    subdomain_count = max(
                        0,
                        len(hostname.split(".")) - 2
                    )

            # ------------------------------------------------
            # EMBEDDED DESTINATIONS
            # ------------------------------------------------

            embedded = _extract_embedded_destinations(
                parsed
            )

            # ------------------------------------------------
            # QUERY FEATURES
            # ------------------------------------------------

            pairs = (
                _parse_query(query)
                if parsed else []
            )

            redirect_count = sum(
                1
                for key, _ in pairs
                if key.lower() in _REDIRECT_KEYS
            )

            query_suspicious = sum(
                1
                for word in _SUSPICIOUS_WORDS
                if word in query.lower()
            )

            # ------------------------------------------------
            # EXTERNAL DESTINATION FEATURES
            # ------------------------------------------------

            external_destinations = 0
            mismatch = 0

            for _, destination_host in embedded:
                destination_registered = (
                    _registered_domain(
                        destination_host,
                        self.extractor
                    )
                )

                if (
                    destination_registered
                    and destination_registered != registered
                ):
                    external_destinations += 1
                    mismatch = 1

            # ------------------------------------------------
            # PERCENT ENCODING FEATURES
            # ------------------------------------------------

            encoded_reserved = 0

            encoded_matches = re.findall(
                r"%([0-9a-fA-F]{2})",
                raw
            )

            for match in encoded_matches:
                try:
                    character = chr(
                        int(match, 16)
                    )

                    if character in "/?:@&=+$,#":
                        encoded_reserved += 1

                except ValueError:
                    continue

            # ------------------------------------------------
            # HOSTNAME FEATURES
            # ------------------------------------------------

            hostname_digits = sum(
                ch.isdigit()
                for ch in hostname
            )

            hostname_tokens = re.findall(
                r"[a-z0-9]+",
                hostname
            )

            # ------------------------------------------------
            # FEATURE ROW - EXACTLY 35 FEATURES
            # ------------------------------------------------

            row = [
                # 1. URL length
                len(raw),

                # 2. Hostname length
                len(hostname),

                # 3. Path length
                len(path),

                # 4. Query length
                len(query),

                # 5. Digit count
                digits,

                # 6. Digit ratio
                digits / max(1, len(raw)),

                # 7. Letter ratio
                letters / max(1, len(raw)),

                # 8. Special character count
                specials,

                # 9. Dot count
                raw.count("."),

                # 10. Hyphen count
                raw.count("-"),

                # 11. Underscore count
                raw.count("_"),

                # 12. Slash count
                raw.count("/"),

                # 13. At symbol count
                raw.count("@"),

                # 14. HTTPS indicator
                int(
                    bool(
                        parsed
                        and parsed.scheme.lower() == "https"
                    )
                ),

                # 15. IP hostname indicator
                int(_is_ip(hostname)),

                # 16. Subdomain count
                subdomain_count,

                # 17. Punycode indicator
                int("xn--" in hostname),

                # 18. Non-default port indicator
                int(
                    port not in (None, 80, 443)
                    and not invalid_port
                ),

                # 19. Query indicator
                int(bool(query)),

                # 20. URL entropy
                self._entropy(raw),

                # 21. Suspicious word count
                sum(
                    1
                    for word in _SUSPICIOUS_WORDS
                    if word in lower
                ),

                # 22. Path depth
                len(
                    [
                        part
                        for part in path.split("/")
                        if part
                    ]
                ),

                # 23. Query parameter count
                len(pairs),

                # 24. Fragment indicator
                int(bool(fragment)),

                # 25. WWW indicator
                int(hostname.startswith("www.")),

                # 26. Hostname digit count
                hostname_digits,

                # 27. Hostname entropy
                self._entropy(hostname),

                # 28. Percent encoding count
                raw.lower().count("%"),

                # 29. Encoded reserved character count
                encoded_reserved,

                # 30. Embedded destination count
                len(embedded),

                # 31. Redirect parameter count
                redirect_count,

                # 32. External destination count
                external_destinations,

                # 33. Registered domain mismatch
                mismatch,

                # 34. Hostname token count
                len(hostname_tokens),

                # 35. Query suspicious word count
                query_suspicious
            ]

            rows.append(row)

        return np.asarray(
            rows,
            dtype=np.float32
        )

    # --------------------------------------------------------
    # FEATURE NAMES
    # --------------------------------------------------------

    def get_feature_names_out(
        self,
        input_features=None
    ):
        return np.asarray(
            _FEATURE_NAMES,
            dtype=object
        )
