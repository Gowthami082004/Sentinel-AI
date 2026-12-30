# Sentinel AI

Sentinel AI is a Chrome Manifest V3 extension with a local Flask service. It screens URLs with the bundled phishing classifier, checks page text for known scam phrases, explains URL model signals, and keeps an anonymous local scan profile for the Cyber Risk, Cyber Twin, and Cyber Coach panels.

## Run locally on Windows

1. Install Python 3.10 or newer and Google Chrome.
2. Open PowerShell in `backend` and create/install a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   python app.py
   ```

   Keep this terminal running. The model artifact is already included at `backend/training/models/url_phishing_model.joblib`. The service listens on `http://127.0.0.1:5004` (override with `SENTINEL_PORT` if needed).

3. In Chrome, open `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**, and select the repository's `extension` folder.
4. Open a regular HTTP or HTTPS page, click the Sentinel AI extension, and choose **Scan Website**. The URL is analyzed first. Page text is analyzed only when the active tab is the same URL as the scan target; scans of a different manually entered URL still receive URL analysis.
5. Open **Cyber Risk Score**, **Cyber Twin**, and **AI Cyber Coach** to view the rolling profile. Reload the extension after changing its files.

## What each module does

- **URL analysis and phishing detection:** a trained scikit-learn model scores each URL alongside explicit checks for IP hosts, sensitive URL terms, subdomain depth, unusual domain labels, suspicious characters, IDN/punycode, transport, ports, URL length, and lookalikes for a limited set of known brands. Structural signals also contribute to the combined risk score. If the model is unavailable, the response identifies its heuristic fallback. These scores are screening signals, not verified probabilities or ownership checks.
- **Explainable AI:** shows the strongest URL feature contributions from the fitted model and human-readable URL signals.
- **Page content analysis:** applies transparent phrase-category rules to the page title and up to 15,000 characters of visible text, and inspects login/sensitive-input forms, cross-origin form targets, suspicious link destinations, fake security warnings, urgent threats, and possible brand mismatch in credential contexts. Repeating a phrase category does not inflate its score. Results are heuristic indicators, not an ML probability or complete site-reputation verdict.
- **Trust and risk classification:** the initial trust/safety score is `100 - URL risk score`. When the active page's content is available, the displayed combined score uses the higher of URL risk and page-content indicator scores. These are screening signals, not guarantees.
- **Cyber Risk, Cyber Twin, and Coach:** the service retains at most 500 local scan events and shows the 30 most recent scans in the profile. The displayed score is a recency-weighted heuristic over scan signals, not an assessment of all browsing behavior.
- **Privacy controls:** only explicit scans are recorded. The profile uses a random ID stored in Chrome extension storage; the local database records the hostname and scores, not full URL paths, page text, account identity, or unrelated browsing. Use **Clear local security profile** to delete its records.

## API and storage

- `GET /health` reports whether the service and model are available.
- `POST /scan` analyzes a URL and records an explicit scan when an extension installation ID is supplied.
- `POST /analyze-content` analyzes page text and attaches its score to the matching scan event. Page text itself is not persisted.
- `GET /profile?installId=...` returns the installation's profile.
- `POST /profile/reset` deletes that installation's scan records.

The profile database is created at `backend/sentinel_profile.sqlite3` on first profile request and is ignored by Git. It is local to this backend process and is not a multi-user hosted database.

## Limits

Sentinel AI is an on-demand screening assistant. It does not automatically monitor every tab, block navigation, or guarantee detection. Model estimates, recognized hostnames, phrase matches, trust scores, and risk labels can be wrong. Verify a site through its independently known official address before entering sensitive information. Page extraction is subject to Chrome's restrictions on internal pages and pages that disallow extension injection.
