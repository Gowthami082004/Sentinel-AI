"""
========================================================
SENTINEL AI
AI-Powered Secure Browsing Assistant
Domain-Aware URL Detection Backend
========================================================
"""

import ipaddress
import joblib
import json
import math
import os
import re
import sqlite3
import tldextract
import uuid


from urllib.parse import urlparse
from difflib import SequenceMatcher
from contextlib import contextmanager
from pathlib import Path

from flask import (
    Flask,
    jsonify,
    request,
    render_template,
    redirect,
    url_for,
    flash,
    session
)

# Import custom transformer before loading the saved model.
from training.url_features import URLNumericFeatures

from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps


# ======================================================
# 1. APPLICATION CONFIGURATION
# ======================================================

ROOT = Path(__file__).resolve().parent

MODEL_PATH = (
    ROOT / "training" / "models" / "url_phishing_model.joblib"
)

MODEL_VERSION = (
    "URL-Character-Word-Hashing-Numeric-LogisticRegression-v3"
)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 128 * 1024

# Admin session configuration
app.config["SECRET_KEY"] = os.environ.get("SENTINEL_SECRET_KEY")

app.config["PERMANENT_SESSION_LIFETIME"] = 604800  # 7 days

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

PROFILE_DB_PATH = ROOT / "sentinel_profile.sqlite3"

MAX_STORED_PROFILE_EVENTS = 500


# ======================================================
# 2. DOMAIN EXTRACTION
# ======================================================

extractor = tldextract.TLDExtract(
    suffix_list_urls=[],
    cache_dir=None
)


def extract_domain_information(host):

    host = host.lower().strip(".")

    result = extractor(host)

    registered_domain = result.top_domain_under_public_suffix

    if not registered_domain:
        registered_domain = host

    return {
        "hostname": host,
        "registeredDomain": registered_domain,
        "subdomain": result.subdomain
    }


# ======================================================
# 3. RECOGNIZED HOSTNAME LIST
# ======================================================

# Exact hostnames only.
# Recognition does NOT guarantee that a website is safe.

KNOWN_HOSTNAMES = {

    "google.com",
    "www.google.com",
    "accounts.google.com",
    "mail.google.com",

    "microsoft.com",
    "www.microsoft.com",
    "accounts.microsoft.com",
    "login.microsoftonline.com",

    "github.com",
    "www.github.com",

    "amazon.in",
    "www.amazon.in",

    "flipkart.com",
    "www.flipkart.com",

    "meesho.com",
    "www.meesho.com"

}


# Used only to spot possible impersonation.
# A match is a warning signal, not proof of fraud.

BRAND_DOMAIN_ROOTS = {

    "google": {
        "google.com", "google.co.in", "google.co.uk",
        "google.ca", "google.com.au", "google.de",
        "google.fr", "google.co.jp", "google.co.nz",
        "google.es", "google.it", "google.nl",
        "google.com.br"
    },

    "microsoft": {
        "microsoft.com", "microsoftonline.com",
        "live.com", "office.com", "outlook.com"
    },

    "amazon": {
        "amazon.com", "amazon.in", "amazon.co.in",
        "amazon.co.uk", "amazon.ca", "amazon.com.au",
        "amazon.de", "amazon.fr", "amazon.co.jp"
    },

    "apple": {
        "apple.com", "icloud.com"
    },

    "facebook": {
        "facebook.com", "fb.com"
    },

    "instagram": {
        "instagram.com"
    },

    "paypal": {
        "paypal.com"
    },

    "github": {
        "github.com"
    },

    "flipkart": {
        "flipkart.com"
    },

    "meesho": {
        "meesho.com"
    }

}


def check_known_hostname(host):

    host = host.lower().strip(".")

    return host in KNOWN_HOSTNAMES


# ======================================================
# 4. LOAD MACHINE LEARNING MODEL
# ======================================================

model = None

try:

    if not MODEL_PATH.exists():

        raise FileNotFoundError(
            f"Model file not found: {MODEL_PATH}"
        )

    model = joblib.load(MODEL_PATH)

    print("\nSentinel AI: ML model loaded successfully!")

except Exception:

    app.logger.exception(
        "Failed to load phishing model"
    )


# ======================================================
# 5. CORS CONFIGURATION
# ======================================================

@app.after_request
def add_extension_cors_headers(response):

    origin = request.headers.get("Origin", "")

    if origin.startswith("chrome-extension://"):

        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"

    response.headers["Access-Control-Allow-Headers"] = (
        "Content-Type"
    )

    response.headers["Access-Control-Allow-Methods"] = (
        "GET, POST, DELETE, OPTIONS"
    )

    return response



# ======================================================
# 6. CYBER TWIN PROFILE DATABASE
# ======================================================

@contextmanager
def get_profile_db():

    connection = sqlite3.connect(PROFILE_DB_PATH)
    connection.row_factory = sqlite3.Row

    try:

        # 1. Create scan events table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_events (
                event_id TEXT PRIMARY KEY,
                install_id TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                hostname TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                content_score INTEGER,
                indicators_json TEXT NOT NULL DEFAULT '[]'
            )
        """)

        # 2. Check existing columns
        existing_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(scan_events)"
            ).fetchall()
        }

        # 3. Add URL indicators column if missing
        if "url_indicators_json" not in existing_columns:
            connection.execute("""
                ALTER TABLE scan_events
                ADD COLUMN url_indicators_json
                TEXT NOT NULL DEFAULT '[]'
            """)

        # 4. Create scan history index
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_events_install_time
            ON scan_events(install_id, created_at DESC)
        """)

        # 5. Create admin users table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS admin_users (
                admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # IMPORTANT: Exactly ONE yield in this function
        yield connection

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# ======================================================
# 6.1 VALIDATE INSTALLATION ID
# ======================================================

def valid_install_id(value):

    if not isinstance(value, str):
        return None

    try:
        return str(uuid.UUID(value))

    except (ValueError, AttributeError, TypeError):
        return None


# ======================================================
# 6.2 SAFELY PARSE PROFILE JSON
# ======================================================

def _profile_json(value, fallback):

    try:
        parsed = json.loads(value or "")

        return (
            parsed
            if isinstance(parsed, type(fallback))
            else fallback
        )

    except (TypeError, ValueError):
        return fallback


# ======================================================
# 6.3 BUILD CYBER TWIN PROFILE
# ======================================================

def build_profile(install_id):

    # --------------------------------------------------
    # FETCH RECENT SCAN HISTORY
    # --------------------------------------------------

    with get_profile_db() as connection:

        events = connection.execute(
            """
            SELECT *
            FROM scan_events
            WHERE install_id = ?
            ORDER BY created_at DESC
            LIMIT 30
            """,
            (install_id,)
        ).fetchall()

    # --------------------------------------------------
    # HANDLE EMPTY SCAN HISTORY
    # --------------------------------------------------

    if not events:

        return {
            "success": True,
            "scanCount": 0,
            "safeScans": 0,
            "suspiciousScans": 0,
            "dangerousScans": 0,
            "uniqueHostnames": 0,
            "latestHostStatuses": [],
            "uniqueSuspiciousHostnames": 0,
            "repeatedSuspiciousEncounters": 0,
            "cyberRiskScore": 0,
            "personalSecurityScore": None,
            "riskLevel": "No history",
            "profile": "No scans have been recorded on this installation yet.",
            "dimensions": {},
            "trend": {
                "status": "Insufficient Data",
                "description": "Record at least four scans to compare earlier and more recent exposure."
            },
            "history": [],
            "threatMemory": [],
            "behaviorInsights": [
                "Record scans to identify repeated security exposure patterns."
            ],
            "recommendations": [
                "Scan websites to build a profile from explicit security checks."
            ],
            "method": "Only explicitly scanned hostnames and returned risk indicators are included."
        }

    # --------------------------------------------------
    # PROCESS SCAN EVENTS
    # --------------------------------------------------

    rows = []

    for row in events:

        url_indicators = _profile_json(
            row["url_indicators_json"],
            []
        )

        content_indicators = _profile_json(
            row["indicators_json"],
            {}
        )

        # Ensure expected data types
        if not isinstance(url_indicators, list):
            url_indicators = []

        if not isinstance(content_indicators, dict):
            content_indicators = {}

        # Extract URL indicator statuses
        url_status = {
            item.get("key"): item.get("status")
            for item in url_indicators
            if isinstance(item, dict) and item.get("key")
        }

        # Calculate combined risk score
        url_score = int(row["risk_score"] or 0)
        content_score = int(row["content_score"] or 0)

        score = max(url_score, content_score)

        # Classify scan
        category = (
            "Dangerous" if score >= 70
            else "Suspicious" if score >= 35
            else "Safe"
        )

        # Identify suspicious URL indicators
        suspicious_keys = [
            key
            for key, status in url_status.items()
            if status == "review"
            and key in {
                "impersonation",
                "ip",
                "subdomains",
                "domain",
                "domain_structure",
                "punycode",
                "keywords",
                "structure",
                "characters"
            }
        ]

        categories = content_indicators.get(
            "categories", []
        )

        if not isinstance(categories, list):
            categories = []

        phrases = content_indicators.get(
            "phrases", []
        )

        if not isinstance(phrases, list):
            phrases = []

        signals = content_indicators.get(
            "signals", []
        )

        if not isinstance(signals, list):
            signals = []

        rows.append({

            "eventId": row["event_id"],

            "date": row["created_at"],

            "hostname": row["hostname"],

            "riskScore": url_score,

            "contentScore": row["content_score"],

            "classification": category,

            "urlIndicators": url_indicators,

            "urlStatus": url_status,

            "contentCategories": categories,

            "contentIndicators": phrases,

            "contentSignals": signals,

            "combinedScore": score,

            "suspiciousKeys": suspicious_keys,

            "isElevated": (
                score >= 35 or bool(suspicious_keys)
            )
        })

    # --------------------------------------------------
    # CYBER RISK SCORE
    # --------------------------------------------------

    scores = [
        row["combinedScore"]
        for row in rows
    ]

    weights = [
        1 / (index + 1)
        for index in range(len(scores))
    ]

    cyber_risk_score = round(
        sum(
            value * weight
            for value, weight in zip(scores, weights)
        ) / sum(weights)
    )

    personal_score = 100 - cyber_risk_score

    risk_level = (
        "High" if cyber_risk_score >= 60
        else "Moderate" if cyber_risk_score >= 30
        else "Low"
    )

    profile_level = (
        "Strong Security Profile" if personal_score >= 90
        else "Good Security Profile" if personal_score >= 75
        else "Moderate Exposure" if personal_score >= 50
        else "High Exposure" if personal_score >= 25
        else "Critical Exposure"
    )

    # --------------------------------------------------
    # SCAN STATISTICS
    # --------------------------------------------------

    counts_by_host = {}
    latest_by_host = {}

    for row in rows:

        hostname = row["hostname"]

        counts_by_host[hostname] = (
            counts_by_host.get(hostname, 0) + 1
        )

        latest_by_host.setdefault(hostname, row)

    unique_hosts = len(counts_by_host)

    safe_count = sum(
        row["classification"] == "Safe"
        for row in rows
    )

    suspicious_count = sum(
        row["classification"] == "Suspicious"
        for row in rows
    )

    dangerous_count = sum(
        row["classification"] == "Dangerous"
        for row in rows
    )

    # --------------------------------------------------
    # SUSPICIOUS HOSTNAME HISTORY
    # --------------------------------------------------

    suspicious_host_counts = {}

    for row in rows:

        if row["isElevated"]:

            hostname = row["hostname"]

            suspicious_host_counts[hostname] = (
                suspicious_host_counts.get(hostname, 0) + 1
            )

    repeated_encounters = sum(
        max(0, count - 1)
        for count in suspicious_host_counts.values()
    )

    # --------------------------------------------------
    # EXPOSURE DIMENSION CALCULATION
    # --------------------------------------------------

    def exposure_dimension(name, relevant, flagged):

        measured = [
            row for row in rows
            if relevant(row)
        ]

        if not measured:

            return {
                "status": "Insufficient Data",
                "score": None,
                "exposed": 0,
                "measured": 0
            }

        exposed = sum(
            bool(flagged(row))
            for row in measured
        )

        return {
            "status": (
                "Exposure Recorded"
                if exposed
                else "No Recorded Exposure"
            ),
            "score": round(
                100 * exposed / len(measured)
            ),
            "exposed": exposed,
            "measured": len(measured)
        }

    domain_keys = {
        "ip",
        "subdomains",
        "domain",
        "domain_structure",
        "punycode"
    }

    dimensions = {

        "phishing": exposure_dimension(
            "phishing",
            lambda row: True,
            lambda row: (
                row["combinedScore"] >= 35
                or row["urlStatus"].get("model") == "review"
            )
        ),

        "suspiciousDomain": exposure_dimension(
            "suspiciousDomain",
            lambda row: bool(row["urlStatus"]),
            lambda row: any(
                row["urlStatus"].get(key) == "review"
                for key in domain_keys | {"domain_structure"}
            )
        ),

        "unsafeConnection": exposure_dimension(
            "unsafeConnection",
            lambda row: "transport" in row["urlStatus"],
            lambda row: (
                row["urlStatus"].get("transport") == "review"
            )
        ),

        "brandImpersonation": exposure_dimension(
            "brandImpersonation",
            lambda row: "impersonation" in row["urlStatus"],
            lambda row: (
                row["urlStatus"].get("impersonation") == "review"
            )
        ),

        "suspiciousContent": exposure_dimension(
            "suspiciousContent",
            lambda row: row["contentScore"] is not None,
            lambda row: int(row["contentScore"] or 0) > 0
        ),

        "downloadRisk": exposure_dimension(
            "downloadRisk",
            lambda row: row["contentScore"] is not None,
            lambda row: any(
                "download" in str(value).lower()
                or "suspicious link" in str(value).lower()
                for value in (
                    row["contentSignals"]
                    + row["contentCategories"]
                )
            )
        )
    }

    # --------------------------------------------------
    # SECURITY TREND ANALYSIS
    # --------------------------------------------------

    chronological = list(reversed(rows))

    trend = {
        "status": "Insufficient Data",
        "description": (
            "Record at least four scans to compare earlier and more recent exposure."
        )
    }

    if len(chronological) >= 4:

        midpoint = len(chronological) // 2

        earlier = chronological[:midpoint]
        recent = chronological[midpoint:]

        earlier_avg = (
            sum(row["combinedScore"] for row in earlier)
            / len(earlier)
        )

        recent_avg = (
            sum(row["combinedScore"] for row in recent)
            / len(recent)
        )

        delta = round(
            recent_avg - earlier_avg,
            1
        )

        status = (
            "Increasing" if delta >= 5
            else "Improving" if delta <= -5
            else "Stable"
        )

        description = {
            "Increasing": (
                "Recent recorded scans have higher average risk indicators than earlier scans."
            ),
            "Improving": (
                "Recent recorded scans have lower average risk indicators than earlier scans."
            ),
            "Stable": (
                "Recent and earlier recorded scans have similar average risk indicators."
            )
        }[status]

        trend = {
            "status": status,
            "description": description,
            "earlierAverage": round(earlier_avg, 1),
            "recentAverage": round(recent_avg, 1),
            "change": delta
        }

    # --------------------------------------------------
    # REPEATED HOSTNAME DETECTION
    # --------------------------------------------------

    remaining_host_events = dict(counts_by_host)

    for row in rows:

        hostname = row["hostname"]

        remaining_host_events[hostname] -= 1

        row["seenBefore"] = (
            remaining_host_events[hostname] > 0
        )

        row["threatCategories"] = (
            row["suspiciousKeys"]
            + row["contentCategories"]
        )

    previously_elevated_hosts = set()

    for row in reversed(rows):

        hostname = row["hostname"]

        row["seenBeforeElevated"] = (
            hostname in previously_elevated_hosts
        )

        if row["isElevated"]:
            previously_elevated_hosts.add(hostname)

    # --------------------------------------------------
    # THREAT MEMORY
    # --------------------------------------------------

    threat_memory = []

    for hostname, count in suspicious_host_counts.items():

        matching = [
            row for row in rows
            if row["hostname"] == hostname
            and row["isElevated"]
        ]

        all_host_events = [
            row for row in rows
            if row["hostname"] == hostname
        ]

        latest = all_host_events[0]
        oldest_elevated = matching[-1]

        categories = list(dict.fromkeys(
            [
                key
                for item in matching
                for key in item["suspiciousKeys"]
            ]
            +
            [
                str(category)
                for item in matching
                for category in item["contentCategories"]
            ]
        ))

        threat_memory.append({

            "hostname": hostname,

            "firstDetected": oldest_elevated["date"],

            "lastSeen": latest["date"],

            "lastElevated": matching[0]["date"],

            "encounters": count,

            "lastClassification": latest["classification"],

            "riskScore": latest["combinedScore"],

            "latestStatus": latest["classification"],

            "latestRiskScore": latest["combinedScore"],

            "categories": categories
        })

    threat_memory.sort(
        key=lambda item: (
            item["encounters"],
            item["riskScore"]
        ),
        reverse=True
    )

    # --------------------------------------------------
    # SECURITY RECOMMENDATIONS
    # --------------------------------------------------

    recommendations = []

    if repeated_encounters:

        recommendations.append(
            "You have re-scanned hostnames that previously showed elevated indicators. Re-check the current evidence before interacting."
        )

    if any(
        row["urlStatus"].get("impersonation") == "review"
        for row in rows
    ):

        recommendations.append(
            "Some scans detected possible brand lookalikes. Verify the registered domain independently before signing in."
        )

    if dimensions["unsafeConnection"]["exposed"] >= 2:

        recommendations.append(
            "Several scanned websites used HTTP. Avoid sending passwords or payment details over unencrypted connections."
        )

    if dimensions["suspiciousContent"]["exposed"]:

        recommendations.append(
            "Some analysed pages returned content indicators. Review the surrounding page context; phrases alone do not prove a scam."
        )

    if trend["status"] == "Increasing":

        recommendations.append(
            "Recent recorded scan risk is increasing. Review recent alerts and verify unfamiliar domains carefully."
        )

    if not recommendations:

        recommendations.append(
            "Continue verifying domains and page requests before sharing sensitive information."
        )

    recommendations.append(
        "This profile describes explicit scans only; it does not infer intent or predict future attacks."
    )

    # --------------------------------------------------
    # BEHAVIOUR INSIGHTS
    # --------------------------------------------------

    behavior_insights = []

    if repeated_encounters:

        behavior_insights.append(
            f"The history contains {repeated_encounters} repeat encounter(s) with hostnames that had elevated indicators."
        )

    if dimensions["brandImpersonation"]["exposed"]:

        behavior_insights.append(
            f"Possible brand lookalikes appeared in {dimensions['brandImpersonation']['exposed']} recorded scan(s)."
        )

    if dimensions["unsafeConnection"]["exposed"]:

        behavior_insights.append(
            f"HTTP connections appeared in {dimensions['unsafeConnection']['exposed']} recorded scan(s)."
        )

    if dimensions["suspiciousContent"]["exposed"]:

        behavior_insights.append(
            f"Page content indicators were recorded for {dimensions['suspiciousContent']['exposed']} analysed page(s)."
        )

    if trend["status"] in {"Increasing", "Improving"}:

        behavior_insights.append(
            trend["description"]
        )

    if not behavior_insights:

        behavior_insights.append(
            "No repeated elevated exposure pattern was identified in the available scan history."
        )

    # --------------------------------------------------
    # AI CYBER COACHING PLAN
    # --------------------------------------------------

    coaching_plan = []

    if repeated_encounters:

        repeat_host = (
            threat_memory[0]["hostname"]
            if threat_memory
            else "a previously flagged hostname"
        )

        coaching_plan.append({

            "priority": "High",

            "title": "Pause before returning to a flagged hostname",

            "observation": (
                f"Your scan history includes {repeated_encounters} repeat elevated encounter(s), including {repeat_host}."
            ),

            "action": (
                "Before signing in or paying, open the brand's address from a trusted bookmark or type its official address yourself. Re-scan because an earlier warning is historical evidence, not its current verdict."
            ),

            "evidence": (
                f"{repeated_encounters} repeated elevated encounter(s)"
            )
        })

    if dimensions["brandImpersonation"]["exposed"]:

        count = dimensions["brandImpersonation"]["exposed"]

        coaching_plan.append({

            "priority": "High",

            "title": "Check the registered domain before signing in",

            "observation": (
                f"Possible brand lookalikes appeared in {count} of your recorded scan(s)."
            ),

            "action": (
                "Read the hostname from right to left and confirm the registered domain belongs to the real service. A familiar brand word in a subdomain or page title is not proof of ownership."
            ),

            "evidence": (
                f"{count} possible brand indicator(s)"
            )
        })

    if dimensions["unsafeConnection"]["exposed"]:

        count = dimensions["unsafeConnection"]["exposed"]

        coaching_plan.append({

            "priority": "High",

            "title": "Keep sensitive details off HTTP pages",

            "observation": (
                f"{count} scanned page(s) used an unencrypted HTTP connection."
            ),

            "action": (
                "Do not enter passwords, payment details, or one-time codes on an HTTP page. HTTPS encrypts a connection but does not establish that a site is legitimate."
            ),

            "evidence": (
                f"{count} HTTP finding(s)"
            )
        })

    if dimensions["suspiciousContent"]["exposed"]:

        count = dimensions["suspiciousContent"]["exposed"]

        coaching_plan.append({

            "priority": "Review",

            "title": "Slow down on urgent requests",

            "observation": (
                f"Content indicators were recorded on {count} analysed page(s)."
            ),

            "action": (
                "Treat urgent payment, account recovery, or verification language as a reason to verify through the service's official app or contact channel. Page phrases alone do not prove a scam."
            ),

            "evidence": (
                f"{count} content indicator result(s)"
            )
        })

    if trend["status"] == "Increasing":

        coaching_plan.append({

            "priority": "Review",

            "title": "Add a verification pause to your next scans",

            "observation": (
                "Recent recorded scans have higher average risk indicators than earlier scans."
            ),

            "action": (
                "Before continuing on an unfamiliar site, check its registered domain and navigate to the service independently instead of following an urgent link."
            ),

            "evidence": "Increasing historical scan trend"
        })

    if not coaching_plan and len(rows) >= 3:

        coaching_plan.append({

            "priority": "Keep going",

            "title": "Keep the verification habit",

            "observation": (
                "Recent scans show few strong indicators in the checks that were available."
            ),

            "action": (
                "Continue checking the registered domain and page context before trusting a site. Treat model scores as screening signals, not guarantees."
            ),

            "evidence": (
                f"{len(rows)} recent scan(s); no repeated elevated pattern identified"
            )
        })

    if not coaching_plan:

        coaching_plan.append({

            "priority": "Start here",

            "title": "Build a useful security profile",

            "observation": (
                "There is not enough recorded scan history to identify a personal pattern yet."
            ),

            "action": (
                "Scan a few websites you want to check. When page analysis is available, include it so the coach can use both URL and page indicators."
            ),

            "evidence": (
                f"{len(rows)} recent scan(s) recorded"
            )
        })

    coaching_plan = coaching_plan[:4]

    # --------------------------------------------------
    # RETURN CYBER TWIN PROFILE
    # --------------------------------------------------

    return {

        "success": True,

        "scanCount": len(rows),

        "safeScans": safe_count,

        "suspiciousScans": suspicious_count,

        "dangerousScans": dangerous_count,

        "uniqueHostnames": unique_hosts,

        "latestHostStatuses": [

            {
                "hostname": row["hostname"],
                "date": row["date"],
                "classification": row["classification"],
                "riskScore": row["combinedScore"],
                "isElevated": row["isElevated"]
            }

            for row in latest_by_host.values()
        ],

        "uniqueSuspiciousHostnames": len(suspicious_host_counts),

        "repeatedSuspiciousEncounters": repeated_encounters,

        "cyberRiskScore": cyber_risk_score,

        "personalSecurityScore": personal_score,

        "profileLevel": profile_level,

        "riskLevel": risk_level,

        "profile": (
            f"{len(rows)} recent explicit scan(s): "
            f"{safe_count} safe, "
            f"{suspicious_count} suspicious, "
            f"{dangerous_count} dangerous "
            f"across {unique_hosts} unique hostname(s)."
        ),

        "dimensions": dimensions,

        "trend": trend,

        "threatMemory": threat_memory[:10],

        "behaviorInsights": behavior_insights,

        "coachingPlan": coaching_plan,

        "coachingSummary": (
            f"Coaching is based on {len(rows)} explicit recent scan(s) "
            "and the indicators available in those records. "
            "It does not infer intent or guarantee a website's safety."
        ),

        "history": rows,

        "recommendations": recommendations,

        "method": (
            "Cyber Risk Score is a recency-weighted average of the highest "
            "URL and available page indicator scores from the latest 30 "
            "explicit scans. Personal Security Score is 100 minus Cyber "
            "Risk Score. These describe recorded exposure, not the user's "
            "intent or future attack likelihood."
        )
    }

# ======================================================
# 7. URL VALIDATION
# ======================================================

def validate_url(url):

    if not isinstance(url, str):

        raise ValueError("URL must be a string.")

    url = url.strip()

    if not url:

        raise ValueError("Please provide a URL.")

    if len(url) > 2048:

        raise ValueError("URL is too long.")

    if "://" not in url:

        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme.lower() not in ("http", "https"):

        raise ValueError(
            "Only HTTP and HTTPS URLs are supported."
        )

    if not parsed.hostname:

        raise ValueError("Invalid website address.")

    if any(
        character.isspace() or ord(character) < 32
        for character in parsed.netloc
    ):

        raise ValueError(
            "The website address contains spaces or control characters. "
            "Paste the complete URL exactly as shown in the address bar."
        )

    host = parsed.hostname.rstrip(".")

    try:

        ipaddress.ip_address(host)

        is_ip_address = True

    except ValueError:

        is_ip_address = False

    if (
        not is_ip_address
        and host.lower() != "localhost"
        and "." not in host
    ):

        raise ValueError(
            "Enter the complete website domain, such as example.com. "
            "A single word is not a complete public website address."
        )

    try:

        _ = parsed.port

    except ValueError:

        raise ValueError("Invalid port number.")

    return url, parsed


# ======================================================
# 8. URL SECURITY SIGNAL ANALYSIS
# ======================================================

def explain_url(url):

    flagged = [

        check["detail"]

        for check in analyze_url_checks(url)

        if check["status"] == "review"

    ]

    return flagged or [
        "No configured URL structure or domain warning patterns were detected."
    ]


def possible_impersonated_brand(host):

    """Return a brand whose domain may be imitated by this hostname."""

    extracted = extractor(host)

    registered_domain = (
        extracted.top_domain_under_public_suffix or host
    )

    domain_label = (extracted.domain or "").lower()

    normalize = lambda value: re.sub(
        r"[^a-z0-9]",
        "",
        value.lower()
    ).translate(
        str.maketrans({
            "0": "o",
            "1": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "8": "b"
        })
    )

    host_labels = [
        normalize(label)
        for label in host.split(".")
        if label
    ]

    normalized_domain = normalize(domain_label)
    normalized_domain_tokens = [
        normalize(token)
        for token in re.split(r"[^a-z0-9]+", domain_label)
        if token
    ]

    for brand, official_roots in BRAND_DOMAIN_ROOTS.items():

        if registered_domain in official_roots:
            continue

        if any(
            brand in label
            for label in host_labels
        ):

            return brand

        if (
            len(brand) >= 5
            and any(
                SequenceMatcher(None, candidate, brand).ratio() >= 0.82
                for candidate in [normalized_domain, *normalized_domain_tokens]
            )
        ):

            return brand

    return None


def shannon_entropy(value):

    """Return Shannon entropy in bits per character for a short URL part."""

    if not value:
        return 0.0

    length = len(value)
    frequencies = {}

    for character in value.lower():
        frequencies[character] = frequencies.get(character, 0) + 1

    return -sum(
        (count / length) * math.log2(count / length)
        for count in frequencies.values()
    )


def domain_structure_assessment(host, extracted_host=None):

    """Summarize structural URL characteristics as explainable signals."""

    extracted_host = extracted_host or extractor(host)
    labels = [label for label in host.split(".") if label]
    subdomains = [
        label for label in extracted_host.subdomain.split(".") if label
    ]
    registered_domain = (
        extracted_host.top_domain_under_public_suffix or host
    )
    brand = possible_impersonated_brand(host)
    reasons = []

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if len(subdomains) > 2:
        reasons.append(f"{len(subdomains)} subdomain levels")

    if brand and any(brand in label for label in subdomains):
        reasons.append(f"trusted brand name appears in a subdomain ({brand})")

    if is_ip:
        reasons.append("literal IP address instead of a registered hostname")

    if any(label.startswith("xn--") for label in labels):
        reasons.append("punycode label may conceal a lookalike spelling")

    has_unicode_host = any(ord(character) > 127 for character in host)
    if has_unicode_host:
        reasons.append("Unicode hostname may contain visually confusable characters")

    domain_label = (extracted_host.domain or "").lower()
    composition = []
    if domain_label.count("-") >= 3:
        composition.append("many hyphens")
    if len(domain_label) > 30:
        composition.append("long registered-name label")
    if len(domain_label) >= 10 and sum(c.isdigit() for c in domain_label) >= len(domain_label) * 0.4:
        composition.append("high digit proportion")
    if composition:
        reasons.append("unusual composition: " + ", ".join(composition))

    level = "High" if len(reasons) >= 3 else "Moderate" if reasons else "Low"
    return {
        "assessment": level,
        "registeredDomain": registered_domain,
        "subdomainCount": len(subdomains),
        "isIpAddress": is_ip,
        "punycodeDetected": any(label.startswith("xn--") for label in labels),
        "unicodeHostnameDetected": has_unicode_host,
        "homographIndicator": (
            "Punycode or Unicode hostname requires visual review"
            if has_unicode_host or any(label.startswith("xn--") for label in labels)
            else None
        ),
        "brandInSubdomain": brand if brand and any(brand in label for label in subdomains) else None,
        "reasons": reasons,
    }


def analyze_url_checks(
    url,
    phishing_probability=None,
    scoring_method="ML model estimate",
    recognized_hostname=False
):

    """Evaluate URL structure, domain patterns, and optional model evidence."""

    parsed = urlparse(url)

    host = (
        parsed.hostname or ""
    ).lower().rstrip(".")

    checks = []

    def add(
        key,
        label,
        flagged,
        detail,
        clear_detail,
        risk_points=0,
        metadata=None
    ):

        check = {

            "key": key,

            "label": label,

            "status": "review" if flagged else "clear",

            "detail": detail if flagged else clear_detail,

            "riskPoints": risk_points if flagged else 0

        }

        if metadata:
            check.update(metadata)

        checks.append(check)

    # --------------------------------------------------
    # IP ADDRESS
    # --------------------------------------------------

    try:

        ipaddress.ip_address(host)

        is_ip = True

    except ValueError:

        is_ip = False

    add(
        "ip",
        "IP address",
        is_ip,
        f"The destination is the literal IP address {host}, which hides the owning domain.",
        "The destination uses a hostname rather than a literal IP address.",
        30
    )

    # --------------------------------------------------
    # SENSITIVE KEYWORDS
    # --------------------------------------------------

    suspicious_words = (

        "login", "log-in", "signin", "sign-in",
        "verify", "verification", "account",
        "password", "secure", "banking",
        "payment", "reward", "wallet",
        "claim", "gift", "update-payment"

    )

    keyword_text = " ".join(
        (host, parsed.path, parsed.query)
    ).lower()

    found_words = [

        word

        for word in suspicious_words

        if re.search(
            rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])",
            keyword_text
        )

    ]

    add(
        "keywords",
        "Sensitive URL terms",
        bool(found_words),
        "Sensitive or urgency-related terms appear in the URL: "
        + ", ".join(found_words)
        + ". A term alone is not proof of fraud.",
        "No configured sensitive or urgency-related terms were found.",
        min(15, 5 * len(found_words))
    )

    # --------------------------------------------------
    # SUBDOMAIN STRUCTURE
    # --------------------------------------------------

    extracted_host = extractor(host)

    subdomain_labels = [
        part
        for part in extracted_host.subdomain.split(".")
        if part
    ]

    subdomain_count = len(subdomain_labels)

    add(
        "subdomains",
        "Subdomain structure",
        subdomain_count > 2,
        f"This hostname has {subdomain_count} subdomain labels before "
        f"{extracted_host.top_domain_under_public_suffix or host}; "
        "check which domain actually owns the site.",
        f"This hostname has {subdomain_count} subdomain label(s), "
        "within the review threshold of two.",
        15
    )

    # --------------------------------------------------
    # DOMAIN CHARACTERISTICS
    # --------------------------------------------------

    domain_label = (
        extracted_host.domain or ""
    ).lower()

    domain_reasons = []

    if len(domain_label) > 30:

        domain_reasons.append(
            "the registered-name label is unusually long"
        )

    if domain_label.count("-") >= 3:

        domain_reasons.append(
            "the registered-name label contains many hyphens"
        )

    if (
        len(domain_label) >= 10
        and sum(
            character.isdigit()
            for character in domain_label
        ) >= len(domain_label) * 0.4
    ):

        domain_reasons.append(
            "the registered-name label contains an unusually high number of digits"
        )

    add(
        "domain",
        "Suspicious domain characteristics",
        bool(domain_reasons),
        "Found " + "; ".join(domain_reasons) + ".",
        "No configured unusual length, hyphen, or digit pattern was found in the registered-name label.",
        20
    )

    # --------------------------------------------------
    # SUSPICIOUS CHARACTERS
    # --------------------------------------------------

    character_reasons = []

    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in url
    ):

        character_reasons.append(
            "userinfo or an @ symbol can obscure the actual destination"
        )

    if "\\" in url:

        character_reasons.append(
            "a backslash can make URL parsing and display ambiguous"
        )

    if "%" in host:

        character_reasons.append(
            "percent-encoding appears in the hostname"
        )

    if "_" in host:

        character_reasons.append(
            "an underscore appears in the hostname"
        )

    if any(
        ord(character) < 32 or ord(character) == 127
        for character in url
    ):

        character_reasons.append(
            "control characters appear in the URL"
        )

    host_labels = host.split(".")

    if any(
        label.startswith("-")
        or label.endswith("-")
        or (
            "--" in label
            and not label.startswith("xn--")
        )
        for label in host_labels
    ):

        character_reasons.append(
            "a hostname label has unusual hyphen placement"
        )

    if any(
        not label
        for label in host_labels
    ):

        character_reasons.append(
            "the hostname contains repeated dots"
        )

    add(
        "characters",
        "Suspicious characters",
        bool(character_reasons),
        "Found " + "; ".join(character_reasons) + ".",
        "No @/userinfo, backslash, encoded-host, underscore, control-character, or malformed-hyphen patterns were found.",
        20
    )

    # --------------------------------------------------
    # PUNYCODE / UNICODE
    # --------------------------------------------------

    has_punycode = any(
        label.startswith("xn--")
        for label in host_labels
    )

    has_unicode_host = any(
        ord(character) > 127
        for character in host
    )

    encoded_or_unicode_host = (
        has_punycode or has_unicode_host
    )

    add(
        "punycode",
        "Punycode / Unicode domain",
        encoded_or_unicode_host,
        "The hostname uses an xn-- encoded or non-ASCII label. "
        "Check its displayed spelling for lookalike characters.",
        "No xn-- encoded or non-ASCII hostname labels were detected.",
        25
    )

    # --------------------------------------------------
    # HTTP / HTTPS
    # --------------------------------------------------

    is_https = parsed.scheme.lower() == "https"

    add(
        "transport",
        "HTTP / HTTPS",
        not is_https,
        "This URL uses HTTP, so the connection is not encrypted in transit.",
        "This URL uses HTTPS, which encrypts the connection but does not certify the site as trustworthy.",
        12
    )

    # --------------------------------------------------
    # UNUSUAL URL STRUCTURE
    # --------------------------------------------------

    port = parsed.port

    structure_reasons = []

    if (
        parsed.username is not None
        or parsed.password is not None
    ):

        structure_reasons.append(
            "credentials are embedded before the hostname"
        )

    unusual_port = (
        port is not None
        and port not in (80, 443)
    )

    if unusual_port:

        structure_reasons.append(
            f"the URL uses nonstandard port {port}"
        )

    add(
        "structure",
        "Unusual URL structure",
        bool(structure_reasons),
        "Found " + "; ".join(structure_reasons) + "; confirm the destination is expected.",
        "No embedded credentials or nonstandard port were detected.",
        20
    )

    # --------------------------------------------------
    # URL LENGTH
    # --------------------------------------------------

    length_reasons = []

    if len(url) > 200:

        length_reasons.append(
            f"the full URL is unusually long ({len(url)} characters; review threshold is 200)"
        )

    if len(host) > 80:

        length_reasons.append(
            f"the hostname is unusually long ({len(host)} characters)"
        )

    if any(
        len(label) > 40
        for label in host_labels
    ):

        length_reasons.append(
            "a hostname label is unusually long"
        )

    add(
        "length",
        "URL length",
        bool(length_reasons),
        "; ".join(length_reasons) + ".",
        "The URL and hostname are within the configured length thresholds.",
        12
    )

    # --------------------------------------------------
    # BRAND IMPERSONATION
    # --------------------------------------------------

    brand = possible_impersonated_brand(host)

    brand_indicator = None
    if brand:
        brand_indicator = (
            "brand name appears in hostname"
            if any(brand in label for label in host_labels)
            else "possible character substitution or lookalike spelling"
        )

    add(
        "impersonation",
        "Potential brand impersonation",
        bool(brand),
        f"The hostname resembles or uses the {brand} brand outside its configured official domains. Verify the registered domain independently.",
        "No configured brand lookalike pattern was detected. This check covers a limited list of brands and cannot establish ownership.",
        45,
        {
            "brandDetected": brand,
            "impersonationIndicator": brand_indicator,
            "riskLevel": "Moderate" if brand else "Low",
        }
    )

    # --------------------------------------------------
    # CONSOLIDATED DOMAIN STRUCTURE ASSESSMENT
    # --------------------------------------------------

    structure_assessment = domain_structure_assessment(
        host,
        extracted_host
    )
    structure_summary = (
        "; ".join(structure_assessment["reasons"])
        if structure_assessment["reasons"]
        else "No configured structural anomalies were identified"
    )

    add(
        "domain_structure",
        "Domain structure assessment",
        bool(structure_assessment["reasons"]),
        f"{structure_assessment['assessment']} structural concern: {structure_summary}.",
        "Low structural concern: no configured subdomain, IP, punycode, or composition anomaly was identified.",
        0,
        {"assessment": structure_assessment}
    )

    # --------------------------------------------------
    # URL ENTROPY (CONTEXTUAL SIGNAL, NEVER A VERDICT)
    # --------------------------------------------------

    entropy_input = host + (parsed.path or "")
    entropy_score = round(shannon_entropy(entropy_input), 2)
    entropy_classification = (
        "high" if entropy_score >= 3.8
        else "moderate" if entropy_score >= 3.2
        else "low"
    )
    entropy_flagged = entropy_classification == "high"

    add(
        "url_entropy",
        "URL entropy",
        entropy_flagged,
        f"Hostname and path entropy is {entropy_score} bits per character ({entropy_classification} anomaly). High entropy can occur on legitimate URLs and is not proof of phishing.",
        f"Hostname and path entropy is {entropy_score} bits per character ({entropy_classification} anomaly). Entropy alone does not determine whether a URL is malicious.",
        8,
        {
            "entropyScore": entropy_score,
            "classification": entropy_classification,
            "riskLevel": "Moderate" if entropy_flagged else "Low",
        }
    )

    # --------------------------------------------------
    # ML MODEL RISK
    # --------------------------------------------------

    if phishing_probability is not None:

        probability_percent = round(
            float(phishing_probability) * 100,
            2
        )

        model_flagged = probability_percent >= 35

        if recognized_hostname and probability_percent < 50:

            model_flagged = False

        method_label = (
            "ML model estimate"
            if scoring_method == "ML model estimate"
            else "URL heuristic estimate"
        )

        add(
            "model",
            "AI URL risk",
            model_flagged,
            f"{method_label}: {probability_percent:.2f}% phishing risk estimate. This is a screening signal, not a verified probability.",
            (
                f"{method_label}: {probability_percent:.2f}% estimate is below the 50% classification threshold for this recognized hostname. This does not guarantee safety."
                if recognized_hostname and probability_percent < 50
                else f"{method_label}: {probability_percent:.2f}% phishing risk estimate, below the 35% review threshold. This does not guarantee safety."
            )
        )

    return checks


# ======================================================
# 9. STRUCTURAL URL RISK
# ======================================================

def structural_url_risk(url):

    """Aggregate rule signals into a bounded risk indicator, not a probability."""

    checks = analyze_url_checks(url)

    return min(
        95,
        sum(
            check["riskPoints"]
            for check in checks
            if check["status"] == "review"
        )
    )


# ======================================================
# 10. AI/ML DETECTION - URL FEATURE BREAKDOWN
# ======================================================

def analyze_url_feature_analysis(url):

    """
    Calculate five explainable URL characteristic groups.

    These are URL measurements and heuristic indicators,
    not independent ML predictions or probabilities.
    """

    parsed = urlparse(url)

    host = (
        parsed.hostname or ""
    ).lower().rstrip(".")

    full_url = url

    extracted = extractor(host)

    domain_name = extracted.domain or host

    subdomains = [
        part
        for part in extracted.subdomain.split(".")
        if part
    ]

    findings = {}

    # --------------------------------------------------
    # 1. URL STRUCTURE
    # --------------------------------------------------

    structure_metrics = {

        "urlLength": len(full_url),

        "hostnameLength": len(host),

        "pathDepth": len([
            part
            for part in parsed.path.split("/")
            if part
        ]),

        "queryParameterCount": (
            len(parsed.query.split("&"))
            if parsed.query else 0
        ),

        "subdomainCount": len(subdomains),

        "usesHTTPS": parsed.scheme.lower() == "https"

    }

    structure_findings = []

    if len(full_url) > 200:

        structure_findings.append(
            "Unusually long URL."
        )

    if len(subdomains) > 2:

        structure_findings.append(
            "Multiple subdomain levels detected."
        )

    if parsed.username or parsed.password:

        structure_findings.append(
            "Embedded credentials detected."
        )

    findings["urlStructure"] = {

        "title": "URL Structure",

        "status": (
            "Review" if structure_findings else "Clear"
        ),

        "metrics": structure_metrics,

        "findings": structure_findings,

        "description": (
            "Examines URL length, hostname, path depth, "
            "query parameters and URL structure."
        )

    }

    # --------------------------------------------------
    # 2. DOMAIN CHARACTERISTICS
    # --------------------------------------------------

    domain_metrics = {

        "hostname": host,

        "registeredDomain": (
            extracted.top_domain_under_public_suffix or host
        ),

        "domainName": domain_name,

        "domainNameLength": len(domain_name),

        "subdomainCount": len(subdomains),

        "hyphenCount": domain_name.count("-"),

        "digitCount": sum(
            character.isdigit()
            for character in domain_name
        )

    }

    domain_findings = []

    if len(domain_name) > 30:

        domain_findings.append(
            "Unusually long registered domain label."
        )

    if domain_name.count("-") >= 3:

        domain_findings.append(
            "Multiple hyphens in domain name."
        )

    if (
        len(domain_name) >= 10
        and sum(
            character.isdigit()
            for character in domain_name
        ) / len(domain_name) >= 0.4
    ):

        domain_findings.append(
            "High proportion of digits in domain name."
        )

    if len(subdomains) > 2:

        domain_findings.append(
            "More than two subdomain labels."
        )

    try:

        ipaddress.ip_address(host)

        domain_metrics["usesIPAddress"] = True

        domain_findings.append(
            "Destination uses a literal IP address."
        )

    except ValueError:

        domain_metrics["usesIPAddress"] = False

    findings["domainCharacteristics"] = {

        "title": "Domain Characteristics",

        "status": (
            "Review" if domain_findings else "Clear"
        ),

        "metrics": domain_metrics,

        "findings": domain_findings,

        "description": (
            "Examines registered-domain characteristics, "
            "subdomains, digits, hyphens and IP-address usage."
        )

    }

    # --------------------------------------------------
    # 3. CHARACTER PATTERNS
    # --------------------------------------------------

    letters = sum(
        character.isalpha()
        for character in full_url
    )

    digits = sum(
        character.isdigit()
        for character in full_url
    )

    special_characters = sum(
        not character.isalnum()
        for character in full_url
    )

    character_metrics = {

        "totalCharacters": len(full_url),

        "letterCount": letters,

        "digitCount": digits,

        "specialCharacterCount": special_characters,

        "atSymbolCount": full_url.count("@"),

        "hyphenCount": full_url.count("-"),

        "underscoreCount": full_url.count("_"),

        "percentEncodingCount": full_url.count("%"),

        "punycodeDetected": any(
            label.startswith("xn--")
            for label in host.split(".")
        ),

        "unicodeHostnameDetected": any(
            ord(character) > 127
            for character in host
        )

    }

    character_findings = []

    if "@" in full_url:

        character_findings.append(
            "URL contains an @ symbol."
        )

    if "\\" in full_url:

        character_findings.append(
            "URL contains a backslash."
        )

    if "_" in host:

        character_findings.append(
            "Hostname contains an underscore."
        )

    if character_metrics["punycodeDetected"]:

        character_findings.append(
            "Punycode hostname detected."
        )

    if character_metrics["unicodeHostnameDetected"]:

        character_findings.append(
            "Non-ASCII hostname characters detected."
        )

    if "%" in host:

        character_findings.append(
            "Percent encoding appears in hostname."
        )

    findings["characterPatterns"] = {

        "title": "Character Patterns",

        "status": (
            "Review" if character_findings else "Clear"
        ),

        "metrics": character_metrics,

        "findings": character_findings,

        "description": (
            "Counts letters, digits and special characters "
            "and checks for unusual character combinations."
        )

    }

    # --------------------------------------------------
    # 4. KEYWORD PATTERNS
    # --------------------------------------------------

    suspicious_keywords = [

        "login",
        "log-in",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "account",
        "password",
        "secure",
        "banking",
        "payment",
        "reward",
        "wallet",
        "claim",
        "gift",
        "update-payment"

    ]

    keyword_text = (
        host + " " + parsed.path + " " + parsed.query
    ).lower()

    detected_keywords = [

        keyword

        for keyword in suspicious_keywords

        if re.search(
            rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])",
            keyword_text
        )

    ]

    findings["keywordPatterns"] = {

        "title": "Keyword Patterns",

        "status": (
            "Review" if detected_keywords else "Clear"
        ),

        "metrics": {

            "keywordsChecked": len(suspicious_keywords),

            "detectedKeywordCount": len(detected_keywords),

            "detectedKeywords": detected_keywords

        },

        "findings": (

            [
                "Potentially sensitive URL keywords detected: "
                + ", ".join(detected_keywords)
            ]

            if detected_keywords else []

        ),

        "description": (
            "Checks URL components for configured sensitive "
            "and potentially deceptive keywords."
        )

    }

    # --------------------------------------------------
    # 5. URL COMPLEXITY
    # --------------------------------------------------

    complexity_metrics = {

        "urlLength": len(full_url),

        "hostnameLength": len(host),

        "pathDepth": len([
            part
            for part in parsed.path.split("/")
            if part
        ]),

        "queryParameterCount": (
            len(parsed.query.split("&"))
            if parsed.query else 0
        ),

        "subdomainCount": len(subdomains),

        "specialCharacterCount": special_characters

    }

    complexity_findings = []

    if len(full_url) > 200:

        complexity_findings.append(
            "Long URL structure."
        )

    if len(host) > 80:

        complexity_findings.append(
            "Long hostname."
        )

    if complexity_metrics["pathDepth"] > 5:

        complexity_findings.append(
            "Deep URL path."
        )

    if complexity_metrics["queryParameterCount"] > 5:

        complexity_findings.append(
            "Numerous query parameters."
        )

    if len(subdomains) > 2:

        complexity_findings.append(
            "Complex subdomain structure."
        )

    findings["urlComplexity"] = {

        "title": "URL Complexity",

        "status": (
            "Review" if complexity_findings else "Clear"
        ),

        "metrics": complexity_metrics,

        "findings": complexity_findings,

        "description": (
            "Evaluates URL length, path depth, query parameters "
            "and structural complexity."
        )

    }

    return findings


# ======================================================
# 11. COMBINED URL RISK
# ======================================================

def combined_url_risk(
    model_score,
    structural_score,
    recognized_hostname=False
):

    """Keep weak model-only signals from overruling a recognized host or structure."""

    if recognized_hostname:

        if model_score < 50:

            return structural_score

        return max(
            structural_score,
            min(model_score, 69)
        )

    return max(
        model_score,
        structural_score
    )


def heuristic_url_risk(url):

    """Conservative fallback used when the trained model cannot score a URL."""

    checks = [

        check

        for check in analyze_url_checks(url)

        if check["status"] == "review"

    ]

    score = min(
        95,
        max(
            8,
            sum(
                check["riskPoints"]
                for check in checks
            )
        )
    )

    reasons = [
        check["detail"]
        for check in checks
    ]

    return (
        score,
        reasons or [
            "No configured high-risk URL patterns were detected."
        ]
    )


# ======================================================
# 12. EXPLAINABLE AI (XAI)
# ======================================================

def explain_ml_prediction(url):

    phishing_signals = []

    legitimate_signals = []

    uses_hashed_features = False

    try:

        # Access the FeatureUnion.

        feature_union = model.named_steps["features"]

        # Access Logistic Regression classifier.

        classifier = model.named_steps["classifier"]

        coefficients = classifier.coef_[0]

        uses_hashed_features = any(
            type(transformer).__name__ == "HashingVectorizer"
            for _name, transformer in feature_union.transformer_list
        )

        offset = 0

        contributions = []

        # Process each feature group.

        for branch_name, transformer in feature_union.transformer_list:

            transformed_features = transformer.transform([url])

            if type(transformer).__name__ == "HashingVectorizer":

                feature_names = range(
                    transformer.n_features
                )

            else:

                feature_names = (
                    transformer.get_feature_names_out()
                )

            feature_count = len(feature_names)

            branch_coefficients = coefficients[
                offset:offset + feature_count
            ]

            branch_contributions = (
                transformed_features.multiply(
                    branch_coefficients
                )
            ).tocoo()

            for index, value in zip(
                branch_contributions.col,
                branch_contributions.data
            ):

                contribution = float(value)

                if contribution == 0:
                    continue

                contributions.append({

                    "feature": (

                        f"hashed URL feature bucket {index}"

                        if type(transformer).__name__ == "HashingVectorizer"

                        else str(feature_names[index])

                    ),

                    "featureGroup": branch_name,

                    "contribution": contribution

                })

            offset += feature_count

        # Positive contributions support phishing (class 1).

        phishing_contributions = sorted(

            [

                item

                for item in contributions

                if item["contribution"] > 0

            ],

            key=lambda item: item["contribution"],

            reverse=True

        )

        # Negative contributions support legitimate (class 0).

        legitimate_contributions = sorted(

            [

                item

                for item in contributions

                if item["contribution"] < 0

            ],

            key=lambda item: item["contribution"]

        )

        phishing_signals = phishing_contributions[:5]

        legitimate_signals = legitimate_contributions[:5]

    except Exception:

        app.logger.exception(
            "Could not generate ML explanation"
        )

    return {

        "phishing_signals": phishing_signals,

        "legitimate_signals": legitimate_signals,

        "explanationType": (

            "Hashed model feature contributions"

            if uses_hashed_features

            else "Model feature contributions"

        ),

        "note": (
            "These features show how the model's inputs "
            "contributed to its prediction. Hashed URL buckets summarize learned "
            "patterns and are not individual words. They do not establish the "
            "actual cause of malicious activity."
        )

    }


# ======================================================
# 13. HEALTH CHECK API
# ======================================================

@app.get("/health")
def health():

    return jsonify({

        "success": True,

        "status": "ok",

        "message": "Sentinel AI backend is running",

        "model_loaded": model is not None,

        "model_version": MODEL_VERSION

    })


# ======================================================
# 14. LIVE URL CHECKS API
# ======================================================

@app.route("/url-checks", methods=["POST", "OPTIONS"])
def live_url_checks():

    """Evaluate URL structure and model risk without recording a scan event."""

    if request.method == "OPTIONS":

        return ("", 204)

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):

        return jsonify({

            "success": False,

            "error": "A valid JSON request is required."

        }), 400

    try:

        url, parsed = validate_url(
            payload.get("url", "")
        )

    except ValueError as error:

        return jsonify({

            "success": False,

            "error": str(error)

        }), 400

    host = (
        parsed.hostname or ""
    ).lower().rstrip(".")

    scoring_method = "ML model estimate"

    try:

        if model is None:

            raise RuntimeError(
                "Phishing model is not loaded"
            )

        probabilities = model.predict_proba([url])[0]

        classes = list(
            model.named_steps["classifier"].classes_
        )

        phishing_probability = float(
            probabilities[classes.index(1)]
        )

    except Exception:

        app.logger.exception(
            "ML URL check unavailable; using URL heuristics"
        )

        heuristic_risk, _ = heuristic_url_risk(url)

        phishing_probability = heuristic_risk / 100

        scoring_method = (
            "URL heuristic estimate (ML model unavailable)"
        )

    recognized = check_known_hostname(host)

    checks = analyze_url_checks(
        url,
        phishing_probability,
        scoring_method,
        recognized
    )

    structural_risk_score = structural_url_risk(url)

    model_risk_score = round(
        phishing_probability * 100
    )

    combined_risk_score = combined_url_risk(
        model_risk_score,
        structural_risk_score,
        recognized
    )

    domain_info = extract_domain_information(host)

    # NEW: Five-group URL feature analysis.

    url_feature_analysis = analyze_url_feature_analysis(url)

    return jsonify({

        "success": True,

        "url": url,

        "domain": host,

        "registeredDomain": domain_info["registeredDomain"],

        "domainStatus": (
            "Recognized hostname"
            if recognized
            else "Unrecognized hostname"
        ),

        "urlChecks": checks,

        "domainStructureAssessment": domain_structure_assessment(host),

        # NEW FEATURE ANALYSIS RESPONSE

        "urlFeatureAnalysis": url_feature_analysis,

        "signalsFound": sum(
            1
            for check in checks
            if check["status"] == "review"
        ),

        "phishingProbability": round(
            phishing_probability * 100,
            2
        ),

        "phishingProbabilityType": scoring_method,

        "modelRiskScore": model_risk_score,

        "structuralRiskScore": structural_risk_score,

        "riskScore": combined_risk_score,

        "riskLevel": (

            "Dangerous"
            if combined_risk_score >= 70

            else "Suspicious"
            if combined_risk_score >= 35

            else "Safe"

        )

    })


# ======================================================
# 15. CYBER TWIN PROFILE API
# ======================================================

@app.get("/profile")
def get_profile():

    install_id = valid_install_id(
        request.args.get("installId")
    )

    if not install_id:

        return jsonify({

            "success": False,

            "error": "A valid installation ID is required."

        }), 400

    return jsonify(
        build_profile(install_id)
    )


@app.post("/profile/reset")
def reset_profile():

    payload = request.get_json(silent=True)

    install_id = valid_install_id(
        payload.get("installId")
        if isinstance(payload, dict)
        else None
    )

    if not install_id:

        return jsonify({

            "success": False,

            "error": "A valid installation ID is required."

        }), 400

    with get_profile_db() as connection:

        connection.execute(
            "DELETE FROM scan_events WHERE install_id = ?",
            (install_id,)
        )

    return jsonify(
        build_profile(install_id)
    )


@app.delete("/profile/events/<event_id>")
def delete_profile_event(event_id):
    payload = request.get_json(silent=True)
    install_id = valid_install_id(
        payload.get("installId") if isinstance(payload, dict) else None
    )
    if not install_id:
        return jsonify({"success": False, "error": "A valid installation ID is required."}), 400
    with get_profile_db() as connection:
        connection.execute(
            "DELETE FROM scan_events WHERE event_id = ? AND install_id = ?",
            (event_id, install_id)
        )
    return jsonify(build_profile(install_id))


# ======================================================
# 16. URL ANALYSIS API
# ======================================================

@app.route("/scan", methods=["POST", "OPTIONS"])
def scan_url():

    if request.method == "OPTIONS":

        return ("", 204)

    # --------------------------------------------------
    # READ JSON REQUEST
    # --------------------------------------------------

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):

        return jsonify({

            "success": False,

            "error": "A valid JSON request is required."

        }), 400

    # --------------------------------------------------
    # VALIDATE URL
    # --------------------------------------------------

    try:

        url, parsed = validate_url(
            payload.get("url", "")
        )

    except ValueError as error:

        return jsonify({

            "success": False,

            "error": str(error)

        }), 400

    host = parsed.hostname.lower()

    install_id = valid_install_id(
        payload.get("installId")
    )

    # ==================================================
    # 17. DOMAIN ANALYSIS
    # ==================================================

    domain_info = extract_domain_information(host)

    is_known_hostname = check_known_hostname(host)

    if is_known_hostname:

        domain_status = "Recognized hostname"

        domain_assessment = (
            "This exact hostname is present in Sentinel AI's "
            "manually maintained recognition list."
        )

    else:

        domain_status = "Unrecognized hostname"

        domain_assessment = (
            "This hostname is not present in Sentinel AI's "
            "recognition list. This does not mean it is malicious."
        )

    # ==================================================
    # 18. MACHINE LEARNING PREDICTION
    # ==================================================

    scoring_method = "ML model estimate"

    fallback_reasons = []

    try:

        if model is None:

            raise RuntimeError(
                "Phishing model is not loaded"
            )

        probabilities = model.predict_proba([url])[0]

        classifier = model.named_steps["classifier"]

        classes = list(classifier.classes_)

        phishing_probability = float(
            probabilities[classes.index(1)]
        )

        legitimate_probability = float(
            probabilities[classes.index(0)]
        )

        ml_risk_score = round(
            phishing_probability * 100
        )

        ml_prediction = (
            "Phishing"
            if phishing_probability >= 0.5
            else "Legitimate"
        )

    except Exception:

        app.logger.exception(
            "ML URL prediction unavailable; using URL heuristics"
        )

        ml_risk_score, fallback_reasons = heuristic_url_risk(url)

        phishing_probability = ml_risk_score / 100

        legitimate_probability = 1 - phishing_probability

        ml_prediction = (
            "Needs Review"
            if ml_risk_score >= 35
            else "No strong URL warning"
        )

        scoring_method = (
            "URL heuristic estimate (ML model unavailable)"
        )

    # ==================================================
    # 19. DOMAIN-AWARE CLASSIFICATION
    # ==================================================

    model_risk_score = ml_risk_score

    structural_risk_score = structural_url_risk(url)

    risk_score = combined_url_risk(
        model_risk_score,
        structural_risk_score,
        is_known_hostname
    )

    prediction = ml_prediction

    risk_level = (

        "Dangerous"
        if risk_score >= 70

        else "Suspicious"
        if risk_score >= 35

        else "Safe"

    )

    classification_source = scoring_method

    if structural_risk_score > model_risk_score:

        prediction = "Needs Review"

        classification_source = (
            "URL structure and domain checks"
        )

    # Recognized hostname + ML disagreement.

    if (
        is_known_hostname
        and ml_prediction == "Phishing"
    ):

        prediction = "Needs Review"

        risk_level = (
            "Dangerous"
            if structural_risk_score >= 70
            else "Suspicious"
        )

        classification_source = (
            "Domain and ML disagreement"
        )

    # ==================================================
    # 20. AI/ML URL FEATURE ANALYSIS
    # ==================================================

    url_feature_analysis = analyze_url_feature_analysis(url)

    # ==================================================
    # 21. EXPLAINABLE AI
    # ==================================================

    ml_explanation = explain_ml_prediction(url)

    url_reasons = explain_url(url)

    if fallback_reasons:

        url_reasons = list(
            dict.fromkeys(
                url_reasons + fallback_reasons
            )
        )

    # ==================================================
    # 22. TRUST SCORE
    # ==================================================

    # Provisional URL-model-derived trust score.
    # This is NOT a complete website trust assessment.

    trust_score = 100 - risk_score

    # ==================================================
    # 23. SECURITY ALERT
    # ==================================================

    if classification_source == "Domain and ML disagreement":

        security_alert = (
            "The hostname is recognized by Sentinel AI, "
            "but the ML model detected suspicious URL patterns. "
            "Manual review and webpage analysis are recommended."
        )

    elif risk_level == "Dangerous":

        security_alert = (
            "High risk detected! Avoid entering personal "
            "or financial information on this website."
        )

    elif risk_level == "Suspicious":

        security_alert = (
            "Suspicious URL patterns detected. Verify the "
            "website before sharing sensitive information."
        )

    else:

        security_alert = (
            "No high URL risk was detected by the available screening method. "
            "This does not guarantee safety."
        )


    # ==================================================
    # 24. SAVE SCAN EVENT AND TRACK INSTALLATION
    # ==================================================

    event_id = None

    if install_id and payload.get("recordHistory", True) is not False:

        event_id = str(uuid.uuid4())

        with get_profile_db() as connection:

            # 1. Register installation or update last activity
            connection.execute(
                """
                INSERT INTO installations (
                    install_id,
                    registered_at,
                    last_active_at,
                    status
                )
                VALUES (
                    ?,
                    CURRENT_TIMESTAMP,
                    CURRENT_TIMESTAMP,
                    'Active'
                )
                ON CONFLICT(install_id)
                DO UPDATE SET
                    last_active_at = CURRENT_TIMESTAMP,
                    status = 'Active'
                """,
                (install_id,)
            )

            # 2. Store website scan information
            connection.execute(
                """
                INSERT INTO scan_events (
                    event_id,
                    install_id,
                    hostname,
                    risk_score,
                    classification,
                    url_indicators_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    install_id,
                    host,
                    risk_score,
                    risk_level,
                    json.dumps([
                        {
                            "key": check.get("key"),
                            "status": check.get("status")
                        }
                        for check in analyze_url_checks(
                            url,
                            phishing_probability,
                            scoring_method,
                            is_known_hostname
                        )
                    ])
                )
            )

            # 3. Maintain existing scan history limit
            connection.execute(
                """
                DELETE FROM scan_events
                WHERE install_id = ?
                AND rowid NOT IN (
                    SELECT rowid
                    FROM scan_events
                    WHERE install_id = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                )
                """,
                (
                    install_id,
                    install_id,
                    MAX_STORED_PROFILE_EVENTS
                )
            )


    # ==================================================
    # 25. API RESPONSE
    # ==================================================

    return jsonify({

        "success": True,

        "url": url,

        "domain": host,

        "registeredDomain": domain_info["registeredDomain"],

        "subdomain": domain_info["subdomain"],

        "domainStatus": domain_status,

        "domainAssessment": domain_assessment,

        "isKnownHostname": is_known_hostname,

        "classificationSource": classification_source,

        "prediction": prediction,

        "mlPrediction": (
            ml_prediction
            if scoring_method == "ML model estimate"
            else "Unavailable"
        ),

        "scoringMethod": scoring_method,

        "phishingProbability": round(
            phishing_probability * 100,
            2
        ),

        "phishingProbabilityType": scoring_method,

        "legitimateProbability": round(
            legitimate_probability * 100,
            2
        ),

        "mlPhishingProbability": round(
            phishing_probability * 100,
            2
        ),

        "riskScore": risk_score,

        "modelRiskScore": model_risk_score,

        "structuralRiskScore": structural_risk_score,

        "trustScore": trust_score,

        "safeScore": trust_score,

        "safeScoreMeaning": (
            "URL-only screening score; page content may change the combined score."
        ),

        "riskLevel": risk_level,

        "reasons": url_reasons,

        "urlChecks": analyze_url_checks(
            url,
            phishing_probability,
            scoring_method,
            is_known_hostname
        ),

        "domainStructureAssessment": domain_structure_assessment(host),

        # NEW: FIVE-GROUP URL FEATURE ANALYSIS

        "urlFeatureAnalysis": url_feature_analysis,

        "explanation": ml_explanation,

        "securityAlert": security_alert,

        "modelVersion": MODEL_VERSION,

        "eventId": event_id,

        "analysisType": "URL and domain awareness",

        "disclaimer": (
            "The phishing value is a model estimate or, when the model is unavailable, a URL heuristic score; neither is a verified probability. "
            "Recognized hostnames are not guaranteed safe. "
            "Page content is analyzed separately when the browser permits access."
        )

    })


# ======================================================
# 26. WEBPAGE CONTENT ANALYSIS
# ======================================================

SCAM_CONTENT_PATTERNS = {

    "Account verification request": [

        "verify your account",
        "confirm your account",
        "account verification required",
        "verify your identity",
        "verify your details to continue",
        "confirm your identity to avoid suspension",
        "verify your account immediately",
        "verify your account now",
        "confirm your account details",
        "account verification needed"

    ],

    "Urgent account warning": [

        "account suspended",
        "account will be suspended",
        "account has been locked",
        "unusual activity detected",
        "urgent action required",
        "your device is at risk",
        "your account is compromised",
        "your account will be permanently deleted",
        "security breach detected",
        "your device will be locked",
        "your account will be deactivated",
        "failure to verify will result in suspension",
        "unauthorized login attempt detected",
        "your account has been suspended",
        "your account will be blocked",
        "avoid permanent account closure",
        "permanent account closure",
        "restore access to your account",
        "account access has been restricted"

    ],

    "Credential theft indicators": [

        "enter your password",
        "confirm your password",
        "share your otp",
        "enter your otp",
        "verify your password",
        "provide your banking details",
        "enter your one-time code",
        "share your verification code",
        "provide your social security number",
        "enter your credit card number",
        "enter your bank account number",
        "provide your credit card details",
        "submit your card details to verify",
        "enter your banking information",
        "provide your one-time password",
        "enter your banking details",
        "enter your login credentials",
        "enter your password to continue",
        "confirm your login credentials",
        "confirm your banking details",
        "confirm your banking details and password"

    ],

    "Fake reward indicators": [

        "claim your free reward",
        "you have won",
        "claim your free gift",
        "congratulations you won",
        "free gift waiting"

    ],

    "Suspicious payment requests": [

        "update your payment",
        "payment failed",
        "confirm your bank details",
        "send money immediately",
        "verify your bank account",
        "update your payment information",
        "update payment information immediately",
        "confirm your payment details",
        "verify your payment method"

    ],

    "Manipulative urgency": [

        "act immediately",
        "limited time offer",
        "immediate action required",
        "your account expires today",
        "click here immediately",
        "call support immediately",
        "do not close this page",
        "act now to prevent account closure",
        "you must act within 24 hours"

    ],

    "Fake security warning": [

        "virus detected on your device",
        "your computer is infected",
        "your device is infected",
        "antivirus protection has expired",
        "threats detected on your system",
        "call this number to remove the virus",
        "contact support to unlock your computer",
        "security scan required immediately",
        "your system has been blocked",
        "your files are at risk call support",
        "call microsoft support now",
        "call apple support now"

    ]

}


def analyze_webpage_text(
    content,
    title="",
    page_signals=None
):

    combined_text = (
        title + " " + content
    ).lower()

    indicators = []

    matched_categories = []

    # --------------------------------------------------
    # EXAMINE SUSPICIOUS PHRASES
    # --------------------------------------------------

    for category, phrases in SCAM_CONTENT_PATTERNS.items():

        category_matches = [

            phrase

            for phrase in phrases

            if phrase in combined_text

        ]

        if category_matches:

            matched_categories.append(category)

            indicators.extend(category_matches)

    # Score each matching category once.

    category_weights = {

        "Account verification request": 12,

        "Urgent account warning": 18,

        "Credential theft indicators": 25,

        "Fake reward indicators": 20,

        "Suspicious payment requests": 22,

        "Manipulative urgency": 14,

        "Fake security warning": 22

    }

    score = sum(
        category_weights.get(category, 0)
        for category in matched_categories
    )

    structural_signals = []

    # --------------------------------------------------
    # PAGE STRUCTURE SIGNALS
    # --------------------------------------------------

    if isinstance(page_signals, dict):

        def bounded_count(name):

            try:

                return max(
                    0,
                    min(
                        int(page_signals.get(name, 0)),
                        500
                    )
                )

            except (TypeError, ValueError):

                return 0

        password_inputs = bounded_count(
            "passwordInputCount"
        )

        external_forms = bounded_count(
            "externalFormCount"
        )

        external_password_forms = bounded_count(
            "externalPasswordFormCount"
        )

        external_sensitive_forms = bounded_count(
            "externalSensitiveFormCount"
        )

        login_forms = bounded_count(
            "loginFormCount"
        )

        sensitive_inputs = bounded_count(
            "sensitiveInputCount"
        )

        suspicious_links = bounded_count(
            "suspiciousLinkCount"
        )

        is_https = (
            page_signals.get("isHttps") is True
        )

        if password_inputs and not is_https:

            score += 25

            structural_signals.append(
                "Password entry field is present on an HTTP page."
            )

        if external_forms:

            score += min(
                12,
                external_forms * 6
            )

            structural_signals.append(
                f"{external_forms} form(s) submit to a different origin."
            )

        if external_password_forms:

            score += min(
                32,
                external_password_forms * 32
            )

            matched_categories.append(
                "Suspicious credential form"
            )

            indicators.append(
                "A password form submits credentials to a different website origin."
            )

            structural_signals.append(
                f"{external_password_forms} password form(s) submit credentials to another website origin."
            )

        elif external_sensitive_forms:

            score += min(
                22,
                external_sensitive_forms * 22
            )

            matched_categories.append(
                "Sensitive-data form destination"
            )

            indicators.append(
                "A form containing sensitive information submits to a different website origin."
            )

            structural_signals.append(
                f"{external_sensitive_forms} form(s) containing sensitive fields submit to another website origin."
            )

        if (
            sensitive_inputs
            and not password_inputs
            and not external_sensitive_forms
            and not is_https
        ):

            score += 15

            structural_signals.append(
                f"{sensitive_inputs} sensitive-information field(s) are present on an HTTP page."
            )

        # --------------------------------------------------
        # SUSPICIOUS LINKS
        # --------------------------------------------------

        if suspicious_links:

            link_types = page_signals.get(
                "suspiciousLinkTypes",
                {}
            )

            link_types = (
                link_types
                if isinstance(link_types, dict)
                else {}
            )

            def link_count(name):

                try:

                    return max(
                        0,
                        min(
                            int(link_types.get(name, 0)),
                            500
                        )
                    )

                except (TypeError, ValueError):

                    return 0

            link_weights = {

                "credentialUrl": 22,

                "rawIp": 18,

                "punycode": 18,

                "shortener": 7,

                "httpDowngrade": 8

            }

            risky_link_score = sum(

                weight

                for key, weight in link_weights.items()

                if link_count(key) > 0

            )

            score += min(
                32,
                risky_link_score
            )

            link_reasons = [

                label

                for key, label in (

                    (
                        "credentialUrl",
                        "credentials embedded in a link"
                    ),

                    (
                        "rawIp",
                        "a raw IP address"
                    ),

                    (
                        "punycode",
                        "an encoded internationalized hostname"
                    ),

                    (
                        "shortener",
                        "a URL-shortening service"
                    ),

                    (
                        "httpDowngrade",
                        "an insecure HTTP destination"
                    )

                )

                if link_count(key) > 0

            ]

            reason_text = (
                ", ".join(link_reasons)
                if link_reasons
                else "an unusual destination"
            )

            matched_categories.append(
                "Suspicious link destinations"
            )

            indicators.append(
                f"Page links include {reason_text}."
            )

            structural_signals.append(
                f"{suspicious_links} link(s) use risky destination patterns: {reason_text}."
            )

        # --------------------------------------------------
        # BRAND IMPERSONATION IN PAGE CONTENT
        # --------------------------------------------------

        signals_url = page_signals.get(
            "url",
            ""
        )

        parsed_url = urlparse(
            signals_url
            if isinstance(signals_url, str)
            else ""
        )

        host = (
            parsed_url.hostname or ""
        ).lower().rstrip(".")

        registered_domain = (
            extractor(host).top_domain_under_public_suffix
            if host
            else ""
        )

        brand_mentions = [

            brand

            for brand in BRAND_DOMAIN_ROOTS

            if re.search(
                rf"\b{re.escape(brand)}\b",
                combined_text
            )

        ]

        credential_context = bool(

            login_forms
            or password_inputs
            or sensitive_inputs
            or (
                "Credential theft indicators"
                in matched_categories
            )

        )

        mismatched_brands = [

            brand

            for brand in brand_mentions

            if registered_domain
            not in BRAND_DOMAIN_ROOTS.get(brand, set())

        ]

        lookalike_brand = (
            possible_impersonated_brand(host)
            if host
            else None
        )

        if (
            credential_context
            and (
                mismatched_brands
                or lookalike_brand
            )
        ):

            brand = (
                mismatched_brands[0]
                if mismatched_brands
                else lookalike_brand
            )

            matched_categories.append(
                "Possible brand impersonation"
            )

            indicators.append(
                f"{brand} branding or a lookalike domain appears with a credential form on an unrelated domain."
            )

            score += 28

            structural_signals.append(
                f"The page appears to use {brand} branding with a credential form on a different registered domain."
            )

    # --------------------------------------------------
    # FINAL CONTENT SCORE
    # --------------------------------------------------

    score = min(
        score,
        95
    )

    if score >= 70:

        classification = "High Scam Indicators"

    elif score >= 35:

        classification = "Suspicious Content"

    elif score > 0:

        classification = "Low Scam Indicators"

    else:

        classification = (
            "No Configured Scam Indicators Detected"
        )

    return {

        "scamProbability": score,

        "classification": classification,

        "indicators": indicators,

        "categories": matched_categories,

        "signals": structural_signals,

        "analysisType": (
            "Rule-based page text and structure analysis"
        ),

        "disclaimer": (
            "The score is a rule-based indicator from visible text, form and link patterns. "
            "It is not a verified probability or a complete site reputation check."
        )

    }


# ======================================================
# 27. WEBPAGE CONTENT ANALYSIS API
# ======================================================

@app.route("/analyze-content", methods=["POST", "OPTIONS"])
def analyze_content():

    if request.method == "OPTIONS":

        return ("", 204)

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):

        return jsonify({

            "success": False,

            "error": "A valid JSON request is required."

        }), 400

    url = payload.get("url", "")

    title = payload.get("title", "")

    content = payload.get("content", "")

    page_signals = payload.get(
        "pageSignals",
        {}
    )

    if (
        not isinstance(url, str)
        or not isinstance(content, str)
    ):

        return jsonify({

            "success": False,

            "error": "URL and webpage content must be strings."

        }), 400

    if not isinstance(title, str):

        title = ""

    if not content.strip():

        return jsonify({

            "success": False,

            "error": "No webpage content was provided."

        }), 400

    if len(content) > 15000:

        content = content[:15000]

    # --------------------------------------------------
    # PERFORM CONTENT ANALYSIS
    # --------------------------------------------------

    result = analyze_webpage_text(
        content,
        title,
        page_signals
    )

    # --------------------------------------------------
    # UPDATE CYBER TWIN SCAN HISTORY
    # --------------------------------------------------

    install_id = valid_install_id(
        payload.get("installId")
    )

    event_id = payload.get("eventId")

    if (
        install_id
        and isinstance(event_id, str)
    ):

        with get_profile_db() as connection:

            connection.execute(

                "UPDATE scan_events SET content_score = ?, indicators_json = ? "
                "WHERE event_id = ? AND install_id = ?",

                (

                    result["scamProbability"],

                    json.dumps({

                        "phrases": result["indicators"],

                        "signals": result["signals"],
                        "categories": result["categories"]

                    }),

                    event_id,

                    install_id

                )

            )

    # --------------------------------------------------
    # CONTENT ANALYSIS RESPONSE
    # --------------------------------------------------

    return jsonify({

        "success": True,

        "eventId": (
            event_id
            if install_id
            else None
        ),

        "url": url,

        "result": {

            "classification": result["classification"]

        },

        "scamProbability": result["scamProbability"],

        "indicators": result["indicators"],

        "categories": result["categories"],

        "signals": result["signals"],

        "analysisType": result["analysisType"],

        "disclaimer": result["disclaimer"]

    })



from functools import wraps


def admin_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if "admin_id" not in session:
            flash("Please log in to access the admin panel.", "warning")
            return redirect(url_for("admin_login"))

        return function(*args, **kwargs)

    return decorated_function

# ==========================================================
# ADMIN LOGIN
# ==========================================================

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if "admin_id" in session:
        return redirect(url_for("admin_dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter both username and password.", "danger")
            return render_template("admin_login.html")

        with get_profile_db() as connection:

            admin = connection.execute(
                """
                SELECT admin_id, username, password_hash
                FROM admin_users
                WHERE username = ?
                """,
                (username,)
            ).fetchone()

        # Verify admin credentials
        if admin and check_password_hash(
            admin["password_hash"], password
        ):

            session.clear()

            session["admin_id"] = admin["admin_id"]
            session["admin_username"] = admin["username"]

            session.permanent = (
                request.form.get("remember") == "on"
            )

            # Record successful login
            with get_profile_db() as connection:

                connection.execute(
                    """
                    INSERT INTO admin_audit_log (
                        admin_id,
                        action
                    )
                    VALUES (?, ?)
                    """,
                    (
                        admin["admin_id"],
                        "Admin Login"
                    )
                )

            flash("Login successful!", "success")

            return redirect(url_for("admin_dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("admin_login.html")

# ==========================================================
# ADMIN DASHBOARD
# ==========================================================

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():

    admin_id = session.get("admin_id")

    with get_profile_db() as connection:

        # 1. Record dashboard access
        connection.execute(
            """
            INSERT INTO admin_audit_log (
                admin_id,
                action
            )
            VALUES (?, ?)
            """,
            (admin_id, "Viewed Admin Dashboard")
        )

        # 2. Total installations
        total_installations = connection.execute(
            "SELECT COUNT(*) FROM installations"
        ).fetchone()[0]

        # 3. Active installations
        active_installations = connection.execute(
            """
            SELECT COUNT(*)
            FROM installations
            WHERE status = 'Active'
            """
        ).fetchone()[0]

        # 4. Total website scans
        total_scans = connection.execute(
            "SELECT COUNT(*) FROM scan_events"
        ).fetchone()[0]

        # 5. Security classification statistics
        classification_data = connection.execute(
            """
            SELECT
                LOWER(TRIM(classification)) AS classification,
                COUNT(*) AS total
            FROM scan_events
            GROUP BY LOWER(TRIM(classification))
            """
        ).fetchall()

        classification_counts = {
            "safe": 0,
            "suspicious": 0,
            "dangerous": 0
        }

        for row in classification_data:
            if row["classification"] in classification_counts:
                classification_counts[row["classification"]] = row["total"]

        # 6. Installation management
        installations = connection.execute(
            """
            SELECT
                install_id,
                registered_at,
                last_active_at,
                status
            FROM installations
            ORDER BY last_active_at DESC
            """
        ).fetchall()

        installations = [dict(row) for row in installations]

        # 7. Recent website scans
        recent_scans = connection.execute(
            """
            SELECT
                event_id,
                install_id,
                hostname,
                risk_score,
                classification,
                created_at,
                content_score
            FROM scan_events
            ORDER BY created_at DESC, rowid DESC
            LIMIT 10
            """
        ).fetchall()

        recent_scans = [dict(row) for row in recent_scans]

        # 8. Complete scan history
        scan_history = connection.execute(
            """
            SELECT
                event_id,
                install_id,
                hostname,
                risk_score,
                classification,
                content_score,
                created_at,
                url_indicators_json,
                indicators_json
            FROM scan_events
            ORDER BY created_at DESC, rowid DESC
            LIMIT 200
            """
        ).fetchall()

        scan_history = [dict(row) for row in scan_history]

        # 9. Admin activity logs
        activity_logs = connection.execute(
            """
            SELECT
                l.log_id,
                u.username,
                l.action,
                l.event_id,
                l.created_at
            FROM admin_audit_log AS l
            LEFT JOIN admin_users AS u
                ON l.admin_id = u.admin_id
            ORDER BY l.log_id DESC
            LIMIT 100
            """
        ).fetchall()

        activity_logs = [dict(row) for row in activity_logs]

    # 10. Render dashboard
    return render_template(
        "admin_dashboard.html",

        admin_username=session.get("admin_username"),

        # Statistics
        total_installations=total_installations,
        active_installations=active_installations,
        total_scans=total_scans,

        safe_count=classification_counts["safe"],
        suspicious_count=classification_counts["suspicious"],
        dangerous_count=classification_counts["dangerous"],

        # Dashboard data
        installations=installations,
        recent_scans=recent_scans,
        scan_history=scan_history,
        activity_logs=activity_logs
    )


# ==========================================================
# ADMIN LOGOUT
# ==========================================================

@app.route("/admin/logout")
@admin_required
def admin_logout():

    admin_id = session.get("admin_id")

    # 1. Record logout activity
    with get_profile_db() as connection:

        connection.execute(
            """
            INSERT INTO admin_audit_log (
                admin_id,
                action
            )
            VALUES (?, ?)
            """,
            (admin_id, "Admin Logout")
        )

    # 2. Clear admin session
    session.clear()

    # 3. Display logout confirmation
    flash("You have been logged out successfully.", "success")

    return redirect(url_for("admin_login"))

# ======================================================
# 28. START SENTINEL AI SERVER
# ======================================================

if __name__ == "__main__":

    

    print("\n============================================")

    print("              SENTINEL AI")

    print("     AI-POWERED SECURE BROWSING ASSISTANT")

    print("============================================")

    print(f"Model: {MODEL_PATH}")

    print(f"Model Version: {MODEL_VERSION}")

    if model is None:

        print(
            "Warning: the ML model is unavailable; "
            "URL heuristic fallback is enabled."
        )

    port = int(
        os.environ.get(
            "SENTINEL_PORT",
            "5004"
        )
    )

    print(
        f"Health API: http://127.0.0.1:{port}/health"
    )

    print(
        f"URL Scan API: http://127.0.0.1:{port}/scan"
    )

    print("Domain Awareness: Enabled")

    print("XAI: Enabled")

    print("URL Feature Analysis: Enabled")

    print("Webpage Content Analysis: Enabled")

    print("Cyber Twin Profile: Enabled")

    print("============================================\n")

    app.run(

        host="127.0.0.1",

        port=port,

        debug=False

    )


