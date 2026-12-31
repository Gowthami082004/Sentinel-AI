// ============================================================
// SENTINEL AI — AI-POWERED SECURE BROWSING ASSISTANT
// Upgraded Website Scanner
// ============================================================

"use strict";

// ============================================================
// 1. CONFIGURATION
// ============================================================

const API_URL = "http://127.0.0.1:5004/scan";
const URL_CHECKS_API_URL = "http://127.0.0.1:5004/url-checks";
const CONTENT_API_URL = "http://127.0.0.1:5004/analyze-content";
const PROFILE_API_URL = "http://127.0.0.1:5004/profile";

let latestScanRequest = 0;
let latestLiveUrlCheckRequest = 0;
let latestUrlRiskScore = 0;
let latestContentRiskScore = null;
let latestUrlRiskLevel = "Unknown";
let liveUrlCheckTimer = null;
let localInstallIdPromise = null;
let latestXaiNarration = "";
let selectedXaiComponent = null;
let latestUrlScanData = null;
let latestContentAlertData = null;


// ============================================================
// 2. GENERAL HELPERS
// ============================================================

function getElement(id) {
    return document.getElementById(id);
}

function updateText(id, text) {
    const element = getElement(id);

    if (element) {
        element.textContent = text ?? "--";
    }
}

function validateURL(url) {
    try {
        const parsed = new URL(url);

        return (
            parsed.protocol === "http:" ||
            parsed.protocol === "https:"
        );
    } catch {
        return false;
    }
}

// Validate complete public website domains
function isCompletePublicWebsiteURL(value) {
    try {
        const parsed = new URL(value);

        if (
            !["http:", "https:"].includes(parsed.protocol)
        ) {
            return false;
        }

        const hostname = parsed.hostname.toLowerCase();

        // Reject empty or single-word hostnames
        if (
            !hostname ||
            hostname === "localhost" ||
            !hostname.includes(".")
        ) {
            return false;
        }

        // Reject IP addresses
        if (
            /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)
        ) {
            return false;
        }

        const labels = hostname.split(".");

        // Validate hostname labels
        if (
            labels.some(label =>
                !label ||
                label.length > 63 ||
                !/^[a-z0-9-]+$/i.test(label) ||
                label.startsWith("-") ||
                label.endsWith("-")
            )
        ) {
            return false;
        }

        // Validate the final domain extension
        const tld = labels[labels.length - 1];

        if (
            tld.length < 2 ||
            !/^(?:[a-z]{2,}|xn--[a-z0-9-]+)$/i.test(tld)
        ) {
            return false;
        }

        return true;

    } catch (error) {
        return false;
    }
}

function getPercentage(value) {
    if (
        value === null ||
        value === undefined ||
        value === ""
    ) {
        return "Not available";
    }

    const number = Number(value);

    return Number.isFinite(number)
        ? number.toFixed(2) + "%"
        : "Not available";
}

function getScore(value) {
    if (
        value === null ||
        value === undefined ||
        value === ""
    ) {
        return "Not available";
    }

    const number = Number(value);

    return Number.isFinite(number)
        ? Math.round(number) + "/100"
        : "Not available";
}

function setMeter(id, value) {
    const bar = getElement(id);

    if (!bar) return;

    const score = Math.max(
        0,
        Math.min(100, Number(value) || 0)
    );

    bar.style.width = `${score}%`;

    const meter = bar.closest(".meter");

    if (meter) {
        meter.setAttribute(
            "aria-valuenow",
            String(Math.round(score))
        );
    }
}

function renderList(id, values, emptyMessage) {
    const list = getElement(id);

    if (!list) return;

    list.replaceChildren();

    const entries = Array.isArray(values) && values.length
        ? values
        : [emptyMessage];

    entries.forEach(value => {
        const item = document.createElement("li");
        item.textContent = String(value);
        list.appendChild(item);
    });
}

function renderSuggestions(id, suggestions) {
    const list = getElement(id);

    if (!list) return;

    list.replaceChildren();

    suggestions.forEach((suggestion, index) => {
        const item = document.createElement("li");

        item.className = "suggestion-item";
        item.textContent = `${index + 1}. ${suggestion}`;

        list.appendChild(item);
    });
}

// ============================================================
// 3. SOURCE TAB MANAGEMENT
// ============================================================

function getExpandedSourceTabId() {
    const value = Number(
        new URLSearchParams(location.search).get("sourceTabId")
    );

    return Number.isInteger(value) && value > 0
        ? value
        : null;
}



async function getSourceTab() {

    // First, try the original source tab.
    const sourceTabId = getExpandedSourceTabId();

    if (sourceTabId) {
        try {
            const originalTab = await chrome.tabs.get(sourceTabId);

            if (
                originalTab?.id &&
                originalTab.url &&
                !originalTab.url.startsWith(chrome.runtime.getURL(""))
            ) {
                return originalTab;
            }

        } catch (error) {
            console.warn("Stored source tab is unavailable:", error);
        }
    }

    // Fall back to the active tab in the last-focused window.
    try {
        const tabs = await chrome.tabs.query({
            active: true,
            lastFocusedWindow: true
        });

        const activeTab = tabs[0];

        if (
            activeTab?.id &&
            activeTab.url &&
            !activeTab.url.startsWith(chrome.runtime.getURL(""))
        ) {
            return activeTab;
        }

        console.warn("No accessible active browser tab found.");
        return null;

    } catch (error) {
        console.error("Active browser tab detection failed:", error);
        return null;
    }
}



async function openExpandedDashboard() {

    const sourceTab = await getSourceTab();

    const params = new URLSearchParams({
        view: "expanded"
    });

    if (sourceTab?.id) {
        params.set(
            "sourceTabId",
            String(sourceTab.id)
        );
    }

    const url =
        `${chrome.runtime.getURL("popup.html")}?${params.toString()}`;

    try {

        await chrome.windows.create({
            url,
            type: "popup",
            width: 900,
            height: 900,
            focused: true
        });

    } catch (error) {

        console.error(
            "Could not open expanded dashboard:",
            error
        );

        await chrome.tabs.create({ url });
    }
}

// ============================================================
// 4. INSTALLATION ID
// ============================================================

function getLocalInstallId() {
    if (!localInstallIdPromise) {
        localInstallIdPromise = Promise.resolve().then(async () => {
            const storage = globalThis.chrome?.storage?.local;

            let installId = null;

            try {
                if (storage) {
                    const result = await storage.get(
                        "sentinelInstallId"
                    );

                    installId = result?.sentinelInstallId;
                } else {
                    installId = localStorage.getItem(
                        "sentinelInstallId"
                    );
                }
            } catch (error) {
                console.warn(
                    "Chrome storage unavailable. Using fallback:",
                    error
                );

                try {
                    installId = localStorage.getItem(
                        "sentinelInstallId"
                    );
                } catch {
                    installId = null;
                }
            }

            if (installId) {
                return installId;
            }

            installId = globalThis.crypto?.randomUUID
                ? crypto.randomUUID()
                : `sentinel-${Date.now()}-${Math.random()
                    .toString(36)
                    .slice(2)}`;

            try {
                if (storage) {
                    await storage.set({
                        sentinelInstallId: installId
                    });
                } else {
                    localStorage.setItem(
                        "sentinelInstallId",
                        installId
                    );
                }
            } catch (error) {
                console.warn(
                    "Could not persist installation ID:",
                    error
                );
            }

            return installId;
        });
    }

    return localInstallIdPromise;
}


// ============================================================
// 5. FEATURE CARD INITIALIZATION
// ============================================================

function initializeFeatureCards() {
    const dialog = getElement("featureDialog");
    const dialogContent = getElement("featureDialogContent");
    const title = getElement("featureDialogTitle");
    const select = getElement("featureDialogSelect");
    const buttons = Array.from(document.querySelectorAll(".feature-btn"));
    const byTarget = new Map(buttons.map(button => [button.dataset.target, button]));
    let activePanel = null;
    let panelHome = null;

    if (!dialog || !dialogContent || !select) return;

    select.replaceChildren();
    buttons.forEach(button => {
        const panel = getElement(button.dataset.target);
        const label = button.querySelector(".feature-title")?.childNodes[0]?.textContent?.trim();
        const option = document.createElement("option");
        option.value = button.dataset.target;
        option.textContent = label || button.dataset.target;
        select.appendChild(option);
        panel?.classList.remove("active");
        button.setAttribute("aria-expanded", "false");
        const icon = button.querySelector(".expand-icon");
        if (icon) icon.textContent = "+";

        button.addEventListener("click", () => showFeature(button.dataset.target));
    });

    function restoreActivePanel() {
        if (activePanel && panelHome) {
            activePanel.classList.remove("active");
            panelHome.replaceWith(activePanel);
        }
        activePanel = null;
        panelHome = null;
        buttons.forEach(button => {
            button.setAttribute("aria-expanded", "false");
            const icon = button.querySelector(".expand-icon");
            if (icon) icon.textContent = "+";
        });
    }

    function showFeature(id) {
        const button = byTarget.get(id);
        const panel = getElement(id) || activePanel;
        if (!button || !panel) return;

        if (activePanel && activePanel !== panel) {
            restoreActivePanel();
        }

        if (!activePanel) {
            panelHome = document.createComment(`Home for ${id}`);
            panel.parentNode.insertBefore(panelHome, panel);
            activePanel = panel;
            dialogContent.appendChild(panel);
        }

        panel.classList.add("active");
        title.textContent = button.querySelector(".feature-title")?.childNodes[0]?.textContent?.trim() || "Feature details";
        select.value = id;
        buttons.forEach(item => {
            const selected = item === button;
            item.setAttribute("aria-expanded", String(selected));
            const icon = item.querySelector(".expand-icon");
            if (icon) icon.textContent = selected ? "−" : "+";
        });
        if (!dialog.open) dialog.showModal();
        dialogContent.scrollTop = 0;
    }

    select.addEventListener("change", () => showFeature(select.value));
    getElement("closeFeatureDialog")?.addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", restoreActivePanel);
}

function openFeature(id) {
    document.querySelector(`.feature-btn[data-target="${id}"]`)?.click();
}

function initializeDynamicFeatureGrid() {
    const grid = document.querySelector(".feature-grid");

    const cards = Array.from(
        grid?.querySelectorAll(".feature-card") || []
    );

    if (!grid || !cards.length) return;

    const measureCard = card => {
        if (window.innerWidth <= 700) {
            card.style.removeProperty("--grid-row-span");
            return;
        }

        const gridStyle = getComputedStyle(grid);

        const rowSize =
            parseFloat(
                gridStyle.getPropertyValue("--masonry-row-size")
            ) || 8;

        const rowGap =
            parseFloat(gridStyle.rowGap) || 0;

        const span = Math.max(
            1,
            Math.ceil(
                (card.offsetHeight + rowGap) /
                (rowSize + rowGap)
            )
        );

        card.style.setProperty(
            "--grid-row-span",
            String(span)
        );
    };

    if ("ResizeObserver" in window) {
        const observer = new ResizeObserver(entries => {
            entries.forEach(entry => {
                measureCard(entry.target);
            });
        });

        cards.forEach(card => observer.observe(card));
    } else {
        cards.forEach(measureCard);
    }

    window.addEventListener(
        "resize",
        () => cards.forEach(measureCard),
        { passive: true }
    );
}


// ============================================================
// 6. SECURITY ALERTS
// ============================================================

function showSecurityWarning(message, risk = "suspicious") {
    const banner = getElement("securityWarning");

    if (!banner) return;

    const level = String(risk).toLowerCase();

    // Do not display a warning for a Safe result.
    if (level.includes("safe") || level.includes("low")) {
        banner.hidden = true;
        return;
    }

    banner.hidden = false;
    banner.className = "security-warning";

    if (
        level.includes("danger") ||
        level.includes("high")
    ) {
        banner.classList.add("warning-high");
    } else {
        banner.classList.add("warning-low");
    }

    banner.textContent = message;
}

function renderUrlRiskAlert(risk, message = "") {

    const alert = getElement("urlRiskAlert");

    if (!alert) return;

    const level = String(risk || "").toLowerCase();

    // DANGEROUS
    if (
        level.includes("danger") ||
        level.includes("high")
    ) {

        alert.hidden = false;
        alert.className = "url-risk-alert dangerous";

        updateText(
            "urlRiskAlertTitle",
            "🚨 DANGEROUS URL — avoid this site"
        );

        updateText(
            "urlRiskAlertMessage",
            message ||
            "High risk indicators detected. Do not enter passwords, OTPs or payment information."
        );

    }

    // SUSPICIOUS
    else if (
        level.includes("suspicious") ||
        level.includes("review")
    ) {

        alert.hidden = false;
        alert.className = "url-risk-alert review";

        updateText(
            "urlRiskAlertTitle",
            "⚠️ SUSPICIOUS URL — review before continuing"
        );

        updateText(
            "urlRiskAlertMessage",
            message ||
            "Warning indicators detected. Verify the domain before interacting."
        );

    }

    // SAFE / UNKNOWN
    else {

        alert.hidden = true;

        alert.classList.remove(
            "dangerous",
            "review"
        );
    }
}

function updateUrlRiskMetric(risk, score) {
    const metric = getElement("urlRiskValue");

    if (!metric) return;

    const level = String(risk || "");
    const normalized = level.toLowerCase();

    const className = normalized.includes("danger")
        ? "dangerous"
        : normalized.includes("suspicious") ||
            normalized.includes("review")
            ? "suspicious"
            : normalized.includes("safe")
                ? "safe"
                : "unknown";

    const numericScore = Number(score);

    metric.className = `url-risk-value ${className}`;

    metric.textContent = Number.isFinite(numericScore)
        ? `${level} · ${Math.round(numericScore)}/100`
        : level || "Waiting";
}


// ============================================================
// 7. RISK CLASSIFICATION
// ============================================================

function setElementColor(id, color) {
    const element = getElement(id);

    if (element) {
        element.style.color = color;
    }
}

function setRiskColor(risk) {
    const level = String(risk || "").toLowerCase();

    let color = "#888888";

    if (
    level.includes("danger") ||
    level.includes("high")
) {
    color = "#b4233c";
} else if (
    level.includes("suspicious") ||
    level.includes("review")
) {
    color = "#946014";
} else if (level.includes("safe")) {
    color = "#17734d";
}

    setElementColor("riskLevel", color);

    const status = getElement("websiteStatus");

    if (status) {
        status.classList.remove(
            "risk-safe",
            "risk-suspicious",
            "risk-dangerous",
            "risk-unknown"
        );

        status.classList.add(
            level.includes("danger")
                ? "risk-dangerous"
                : level.includes("suspicious")
                    ? "risk-suspicious"
                    : level.includes("safe")
                        ? "risk-safe"
                        : "risk-unknown"
        );
    }
}


// ============================================================
// 8. CURRENT WEBSITE DETECTION
// ============================================================

async function detectCurrentWebsite() {
    try {
        const tab = await getSourceTab();

        if (!tab || !tab.url) {
            updateText(
                "currentWebsite",
                "No website detected"
            );

            updateText(
                "websiteStatus",
                "Unable to detect website"
            );

            return;
        }

        updateText("currentWebsite", tab.url);

        const input = getElement("urlInput");

if (
    input &&
    /^https?:\/\//i.test(tab.url) &&
    (
        !input.value.trim() ||
        !isCompletePublicWebsiteURL(
            /^https?:\/\//i.test(input.value.trim())
                ? input.value.trim()
                : `https://${input.value.trim()}`
        )
    )
) {
    input.value = tab.url;
}

        if (!/^https?:\/\//i.test(tab.url)) {
            updateText(
                "websiteStatus",
                "Browser internal page"
            );

            return;
        }

        updateText(
            "websiteStatus",
            "Website detected"
        );

        scheduleLiveUrlChecks();

    } catch (error) {
        console.error(
            "Website detection error:",
            error
        );

        updateText(
            "currentWebsite",
            "Detection failed"
        );

        updateText(
            "websiteStatus",
            "Unable to detect website"
        );
    }
}


// ============================================================
// 9. URL ANALYSIS RENDERING
// ============================================================

function formatDomainStatus(status) {
    if (!status) return "Analyzed";

    return String(status).toLowerCase().includes("unrecognized")
        ? "Not on recognition list (neutral)"
        : status;
}

function renderUrlChecks(
    checks,
    emptyMessage = "Live URL checks are unavailable. Restart the backend and retry."
) {
    const safeChecks = Array.isArray(checks)
        ? checks
        : [];

    renderDynamicUrlAnalysis(
        safeChecks,
        emptyMessage
    );

    const list = getElement("urlCheckResults");

    if (!list) return;

    list.replaceChildren();

    if (!safeChecks.length) {
        const item = document.createElement("li");

        item.className = "url-check-empty";
        item.textContent = emptyMessage;

        list.appendChild(item);

        return;
    }

    safeChecks.forEach(check => {
        const item = document.createElement("li");

        item.className = "url-check-item";

        const header = document.createElement("div");

        header.className = "url-check-item-heading";

        const label = document.createElement("strong");

        label.textContent = check.label || "URL check";

        const status = document.createElement("span");

        const isReview = check.status === "review";

        status.className =
            `url-check-status ${isReview ? "review" : "clear"}`;

        status.textContent = isReview
            ? "Review"
            : "Clear";

        header.append(label, status);

        const detail = document.createElement("p");

        detail.textContent =
            check.detail || "No additional detail was provided.";

        item.append(header, detail);

        list.appendChild(item);
    });
}

function renderAiUrlSignals(checks) {
    const list = getElement("aiUrlSignals");
    if (!list) return;

    const byKey = new Map(
        (Array.isArray(checks) ? checks : []).map(check => [check.key, check])
    );
    const brand = byKey.get("impersonation");
    const structure = byKey.get("domain_structure");
    const entropy = byKey.get("url_entropy");

    list.replaceChildren();

    const addSignal = (title, detail, status = "clear") => {
        const item = document.createElement("li");
        item.className = `ai-url-signal ${status}`;
        const heading = document.createElement("strong");
        heading.textContent = `${title}: `;
        item.append(heading, document.createTextNode(detail));
        list.appendChild(item);
    };

    if (!brand && !structure && !entropy) {
        addSignal("URL signals", "These details were not returned for this scan.", "pending");
        return;
    }

    if (brand) {
        const detectedBrand = brand.brandDetected;
        const indicator = brand.impersonationIndicator;
        const risk = brand.riskLevel || (brand.status === "review" ? "Moderate" : "Low");
        const detail = detectedBrand
            ? `${detectedBrand} detected; ${indicator || "lookalike pattern"}. Risk: ${risk}. ${brand.detail || ""}`
            : `No configured brand lookalike detected. Risk: ${risk}. ${brand.detail || ""}`;
        addSignal("Brand impersonation", detail, brand.status === "review" ? "review" : "clear");
    } else {
        addSignal("Brand impersonation", "No result returned for this scan.", "pending");
    }

    if (structure) {
        const assessment = structure.assessment || {};
        const reasons = Array.isArray(assessment.reasons) ? assessment.reasons : [];
        const subdomainCount = Number(assessment.subdomainCount) || 0;
        const facts = [
            `${assessment.assessment || "Unknown"} concern`,
            `${subdomainCount} subdomain level${subdomainCount === 1 ? "" : "s"}`,
            assessment.isIpAddress ? "IP address used" : "hostname used",
            assessment.punycodeDetected ? "punycode detected" : "no punycode detected",
            assessment.homographIndicator || (assessment.unicodeHostnameDetected ? "Unicode hostname needs visual review" : "no Unicode homograph signal")
        ];
        if (assessment.brandInSubdomain) facts.push(`${assessment.brandInSubdomain} appears in a subdomain`);
        if (reasons.length) facts.push(`Findings: ${reasons.join("; ")}`);
        addSignal(
            "Domain structure",
            `${facts.join(" · ")}. ${structure.detail || ""}`,
            structure.status === "review" ? "review" : "clear"
        );
    } else {
        addSignal("Domain structure", "No result returned for this scan.", "pending");
    }

    if (entropy) {
        const score = Number(entropy.entropyScore);
        const scoreText = Number.isFinite(score) ? `${score.toFixed(2)} bits per character` : "score unavailable";
        addSignal(
            "URL entropy",
            `${scoreText}; ${entropy.classification || "classification unavailable"} anomaly. ${entropy.detail || ""}`,
            entropy.status === "review" ? "review" : "clear"
        );
    } else {
        addSignal("URL entropy", "No result returned for this scan.", "pending");
    }
}

function renderDynamicUrlAnalysis(checks, emptyMessage) {

    const safeChecks = Array.isArray(checks)
        ? checks
        : [];

    const groups = {
        structure: ["structure"],
        hostname: ["ip", "subdomains", "domain", "domain_structure"],
        encoding: ["characters", "punycode"],
        length: ["length", "keywords"],
        impersonation: ["impersonation"],
        entropy: ["url_entropy"],
        transport: ["transport"],
        model: ["model"]
    };

    const explanations = {

        structure:
            "Why this matters: Embedded credentials or unusual ports can make a URL more difficult to interpret and verify.",

        hostname:
            "Why this matters: The hostname helps identify the actual destination. IP-based addresses and unusual subdomain structures deserve closer inspection.",

        encoding:
            "Why this matters: Unusual characters and encoded hostnames can make a deceptive address look different from what a user expects.",

        length:
            "Why this matters: URL length and selected keywords provide context, but neither is sufficient on its own to identify a phishing website.",

        impersonation:
            "Why this matters: Brand-like hostname patterns may indicate impersonation. This check is limited to the configured brand patterns.",

        entropy:
            "Why this matters: Entropy measures character variety in the hostname and path. Random-looking URLs can be legitimate, so this signal is considered alongside other evidence.",

        transport:
            "Why this matters: HTTPS protects the connection through encryption, but a phishing website can also use HTTPS.",

        model:
            "Why this matters: The trained model evaluates URL patterns learned from its training data. Its output is an estimate, not proof that a website is malicious or legitimate."
    };

    const checksByKey = new Map(
        safeChecks.map(check => [check.key, check])
    );

    Object.entries(groups).forEach(([groupName, keys]) => {

        const result = document.querySelector(
            `[data-url-signal="${groupName}"]`
        );

        if (!result) return;

        const matchedChecks = keys
            .map(key => checksByKey.get(key))
            .filter(Boolean);

        result.classList.remove(
            "clear",
            "review",
            "pending"
        );

        if (!matchedChecks.length) {

            result.classList.add("pending");

            result.textContent = safeChecks.length
                ? "This check was not returned by the backend."
                : emptyMessage || "Waiting for a valid URL.";

            return;
        }

        const hasReview = matchedChecks.some(
            check => check.status === "review"
        );

        result.classList.add(
            hasReview ? "review" : "clear"
        );

        const evidence = matchedChecks
            .map(check => check.detail)
            .filter(Boolean)
            .join(" ");

        const statusMessage = hasReview
            ? "This check identified a pattern that deserves further review."
            : "No configured warning was identified by this check.";

        result.textContent =
            `${statusMessage} Evidence: ${evidence} ${explanations[groupName]}`;

    });
}


// ============================================================
// 10. LIVE URL CHECKS
// ============================================================

function scheduleLiveUrlChecks() {
    clearTimeout(liveUrlCheckTimer);

    liveUrlCheckTimer = setTimeout(
        updateLiveUrlChecks,
        350
    );
}

async function updateLiveUrlChecks() {
    const input = getElement("urlInput");

    const value = input?.value?.trim() || "";

    const requestId = ++latestLiveUrlCheckRequest;

    if (!value) {
        updateText("urlSignalCount", "--");
        updateText("domainStatusValue", "Not scanned");

        updateText(
            "urlResult",
            "Enter a website URL to evaluate its security signals."
        );

        renderList(
            "urlEvidence",
            [],
            "URL evidence will appear here."
        );

        renderUrlChecks(
            [],
            "Enter a website URL to evaluate its security signals."
        );

        renderUrlRiskAlert("");
        updateUrlRiskMetric("Waiting");

        return;
    }

    const url = /^https?:\/\//i.test(value)
        ? value
        : `https://${value}`;

    console.log("LIVE URL DEBUG:", {
        inputValue: value,
        normalizedURL: url,
        isValidURL: validateURL(url),
        isCompleteDomain: isCompletePublicWebsiteURL(url)
    });

    // Validate complete public website URL
    if (
        !validateURL(url) ||
        !isCompletePublicWebsiteURL(url)
    ) {
        const errorMessage =
            "Enter a complete public website domain, such as example.com.";

        updateText("urlSignalCount", "--");

        updateText(
            "domainStatusValue",
            "Waiting for a valid URL"
        );

        updateText(
            "urlResult",
            errorMessage
        );

        renderList(
            "urlEvidence",
            [],
            "Waiting for a valid website address."
        );

        renderUrlChecks(
            [],
            errorMessage
        );

        renderUrlRiskAlert("");

        updateUrlRiskMetric("Enter full URL");

        return;
    }

    updateText("urlSignalCount", "…");
    updateText("domainStatusValue", "Checking…");

    updateText("currentWebsite", url);

    updateText(
        "urlResult",
        "Evaluating URL security signals..."
    );

    updateUrlRiskMetric("Checking…");

    renderUrlChecks(
        [],
        "Checking URL..."
    );

    try {
        // Make ONE request to the backend.
        const response = await fetch(
            URL_CHECKS_API_URL,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url
                }),

                signal: AbortSignal.timeout(15000)
            }
        );

        // Parse backend response safely.
        let urlChecksData;

        try {
            urlChecksData = await response.json();
        } catch {
            throw new Error(
                "Backend returned an invalid JSON response."
            );
        }

        // Ignore outdated requests.
        if (requestId !== latestLiveUrlCheckRequest) {
            return;
        }

        // Validate backend response.
        if (
            !response.ok ||
            !urlChecksData.success
        ) {
            throw new Error(
                urlChecksData.error ||
                "URL checks failed."
            );
        }

        // Extract URL checks.
        const checks = Array.isArray(
            urlChecksData.urlChecks
        )
            ? urlChecksData.urlChecks
            : [];

        const flagged = checks.filter(
            check => check.status === "review"
        );

        // Update signal count.
        updateText(
            "urlSignalCount",
            String(
                Number(urlChecksData.signalsFound) ||
                flagged.length
            )
        );

        // Update domain status.
        updateText(
            "domainStatusValue",
            formatDomainStatus(
                urlChecksData.domainStatus
            )
        );

        updateText(
            "currentWebsite",
            urlChecksData.url || url
        );

        // Risk information.
        const riskMessage =
            `URL risk: ${urlChecksData.riskScore}/100. ` +
            `Model: ${urlChecksData.modelRiskScore}/100. ` +
            `Structural: ${urlChecksData.structuralRiskScore}/100.`;

        updateUrlRiskMetric(
            urlChecksData.riskLevel,
            urlChecksData.riskScore
        );

        renderUrlRiskAlert(
            urlChecksData.riskLevel,
            riskMessage
        );

        // URL result.
        updateText(
            "urlResult",
            flagged.length
                ? flagged.map(
                    check => check.detail
                ).join(" • ")
                : "No configured URL warning signals were detected. This does not guarantee safety."
        );

        // URL evidence.
        renderList(
            "urlEvidence",
            [
                ...flagged.map(
                    check => check.detail
                ),

                `Hostname: ${urlChecksData.domain || "unavailable"}`,

                `Registered domain: ${urlChecksData.registeredDomain || "unavailable"}`,

                `Transport: ${String(
                    urlChecksData.url || url
                ).startsWith("https:")
                    ? "HTTPS"
                    : "HTTP"}`
            ],
            "No URL evidence is available."
        );

        // Render individual security checks.
        renderUrlChecks(checks);

        console.log(
            "LIVE URL CHECKS COMPLETED:",
            urlChecksData
        );

    } catch (error) {
        if (requestId !== latestLiveUrlCheckRequest) {
            return;
        }

        console.error(
            "Live URL checks failed:",
            error
        );

        updateText(
            "urlSignalCount",
            "--"
        );

        updateText(
            "domainStatusValue",
            "Checks unavailable"
        );

        updateText(
            "urlResult",
            `Live URL checks unavailable: ${error.message}`
        );

        renderUrlChecks(
            [],
            `Live checks unavailable: ${error.message}`
        );

        renderUrlRiskAlert("");

        updateUrlRiskMetric("Unavailable");
    }
}

// ============================================================
// 11. XAI — EXPLAINABLE AI
// ============================================================

function xaiCheckMap(data) {
    return new Map((Array.isArray(data?.urlChecks) ? data.urlChecks : [])
        .map(check => [check.key, check]));
}

function setXaiInvestigationRunning(url) {
    const timeline = getElement("xaiInvestigationTimeline");
    if (!timeline) return;
    window.speechSynthesis?.cancel();
    getElement("xaiVoiceCore")?.classList.remove("speaking");
    latestXaiNarration = "";
    updateText("xaiSubtitles", "Investigation is running. Narration will be ready when results arrive.");
    const replay = getElement("xaiReplayButton");
    if (replay) replay.disabled = true;
    const pause = getElement("xaiPauseButton");
    if (pause) { pause.disabled = true; pause.textContent = "Pause"; }
    updateText("xaiSpeakButton", "Play");
    timeline.classList.add("is-scanning");
    getElement("xaiRadarSignals")?.closest(".xai-radar-layout")?.querySelector(".xai-radar")?.classList.add("scanning");
    timeline.querySelectorAll("li").forEach((item, index) => {
        item.className = index === 0 ? "active" : "pending";
        item.querySelector("small").textContent = index === 0
            ? `Inspecting ${url}`
            : "Queued for scan response";
        item.querySelector("time").textContent = "";
    });
}

function setXaiInvestigationFailed(message) {
    const timeline = getElement("xaiInvestigationTimeline");
    if (!timeline) return;
    timeline.classList.remove("is-scanning");
    getElement("xaiRadarSignals")?.closest(".xai-radar-layout")?.querySelector(".xai-radar")?.classList.remove("scanning");
    const stamp = new Date().toLocaleTimeString();
    timeline.querySelectorAll("li").forEach(item => {
        item.className = "unavailable";
        item.querySelector("small").textContent = message || "Scan did not return analysis data";
        item.querySelector("time").textContent = stamp;
    });
}

function renderXaiInvestigation(data) {
    const timeline = getElement("xaiInvestigationTimeline");
    if (!timeline) return;
    timeline.classList.remove("is-scanning");
    const checks = xaiCheckMap(data);
    const structure = checks.get("domain_structure");
    const brand = checks.get("impersonation");
    const entropy = checks.get("url_entropy");
    const modelAvailable = data?.mlPrediction && data.mlPrediction !== "Unavailable";
    const explanationAvailable = Boolean(data?.mlPrediction && data.mlPrediction !== "Unavailable" && data?.explanation && (data.explanation.phishing_signals?.length || data.explanation.legitimate_signals?.length));
    const stages = {
        domain: data?.domain
            ? { status: "clear", text: `Registered domain: ${data.registeredDomain || data.domain}` }
            : { status: "unavailable", text: "Domain information unavailable" },
        brand: brand
            ? { status: brand.status === "review" ? "review" : "clear", text: brand.brandDetected ? `${brand.brandDetected} pattern: ${brand.impersonationIndicator || "possible lookalike"}` : "No configured brand lookalike detected" }
            : { status: "unavailable", text: "Brand check unavailable" },
        structure: structure
            ? { status: structure.status === "review" ? "review" : "clear", text: structure.detail }
            : { status: "unavailable", text: "Structure check unavailable" },
        entropy: entropy
            ? { status: entropy.status === "review" ? "review" : "clear", text: `${entropy.entropyScore ?? "?"} bits/character; ${entropy.classification || "classified"}` }
            : { status: "unavailable", text: "Entropy check unavailable" },
        model: modelAvailable
            ? { status: "clear", text: `Model returned ${data.mlPrediction} (${Number(data.phishingProbability).toFixed(1)}% phishing estimate)` }
            : { status: "unavailable", text: "ML prediction unavailable" },
        reasoning: explanationAvailable
            ? { status: "clear", text: "Model contributions and URL checks are available" }
            : { status: "unavailable", text: "Model explanation unavailable" }
    };
    const stamp = new Date().toLocaleTimeString();
    timeline.querySelectorAll("li").forEach(item => {
        const stage = stages[item.dataset.stage] || { status: "unavailable", text: "No result returned" };
        item.className = stage.status;
        item.querySelector("small").textContent = stage.text || "Analysis complete";
        item.querySelector("time").textContent = stamp;
    });
}

function renderXaiRadar(data) {
    const list = getElement("xaiRadarSignals");
    if (!list) return;
    const checks = xaiCheckMap(data);
    const getStatus = check => {
        if (!check) return "unavailable";
        if (check.status !== "review") return "clear";
        const level = String(check.riskLevel || check.assessment?.assessment || "").toLowerCase();
        return level === "high" || level === "dangerous" ? "strong" : "review";
    };
    const modelPercent = Number(data?.phishingProbability);
    const modelStatus = !data?.mlPrediction || data.mlPrediction === "Unavailable"
        ? "unavailable"
        : modelPercent >= 70 ? "strong" : modelPercent >= 35 ? "review" : "clear";
    const flagged = Array.isArray(data?.urlChecks) && data.urlChecks.some(check => check.status === "review");
    const overall = String(data?.riskLevel || "").toLowerCase();
    const securityStatus = !Array.isArray(data?.urlChecks) ? "unavailable"
        : overall.includes("danger") ? "strong"
            : overall.includes("suspicious") || flagged ? "review" : "clear";
    const signals = [
        ["Brand impersonation", getStatus(checks.get("impersonation"))],
        ["Domain structure", getStatus(checks.get("domain_structure"))],
        ["URL entropy", getStatus(checks.get("url_entropy"))],
        ["ML prediction", modelStatus],
        ["URL security signals", securityStatus]
    ];
    list.replaceChildren();
    signals.forEach(([label, status], index) => {
        const item = document.createElement("li");
        item.className = status;
        item.dataset.radar = ["brand", "structure", "entropy", "model", "security"][index];
        item.dataset.label = label;
        item.dataset.explanation = [
            checks.get("impersonation")?.detail,
            checks.get("domain_structure")?.detail,
            checks.get("url_entropy")?.detail,
            data?.mlPrediction && data.mlPrediction !== "Unavailable" ? `The model prediction is ${data.mlPrediction}. The phishing estimate is ${modelPercent.toFixed(1)} percent.` : "The ML model did not return a prediction.",
            data?.securityAlert || "URL security checks were not returned."
        ][index] || "No analysis detail was returned for this signal.";
        item.tabIndex = 0;
        item.setAttribute("role", "button");
        item.setAttribute("aria-label", `${label}: ${({ clear: "Clear", review: "Review", strong: "Strong warning", unavailable: "Unavailable" })[status]}. Select to hear details.`);
        const dot = document.createElement("i");
        const name = document.createTextNode(label);
        const result = document.createElement("span");
        result.textContent = ({ clear: "Clear", review: "Review", strong: "Strong warning", unavailable: "Unavailable" })[status];
        item.append(dot, name, result);
        list.appendChild(item);
    });
    const radar = list.closest(".xai-radar-layout")?.querySelector(".xai-radar");
    radar?.classList.remove("scanning");
    radar?.querySelectorAll(".radar-dot").forEach(dot => {
        const index = ["brand", "structure", "entropy", "model", "security"].indexOf(dot.dataset.signal);
        dot.className = `radar-dot radar-${dot.dataset.signal} ${signals[index]?.[1] || "unavailable"}`;
    });
}

function renderXaiAnatomy(data) {
    const container = getElement("xaiUrlAnatomy");
    const explanation = getElement("xaiAnatomyExplanation");
    const explainButton = getElement("xaiExplainComponent");
    if (!container || !data?.url) return;
    container.replaceChildren();
    selectedXaiComponent = null;
    explainButton.disabled = true;
    explanation.textContent = "Select a URL component to inspect it.";
    try {
        const parsed = new URL(data.url);
        const checks = xaiCheckMap(data);
        const brand = checks.get("impersonation");
        const structure = checks.get("domain_structure")?.assessment || {};
        const normalizedBrand = String(brand?.brandDetected || "").toLowerCase();
        const normalizeLookalike = value => value.toLowerCase().replace(/[0134578]/g, character => ({ "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b" })[character]);
        const isBrandLike = label => {
            if (!normalizedBrand) return false;
            const candidates = label.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).map(normalizeLookalike);
            return candidates.some(candidate => {
                if (candidate.includes(normalizedBrand)) return true;
                const longer = candidate.length >= normalizedBrand.length ? candidate : normalizedBrand;
                const shorter = candidate.length >= normalizedBrand.length ? normalizedBrand : candidate;
                if (shorter.length < 5 || longer.length - shorter.length > 1) return false;
                let distance = 0;
                for (let index = 0; index < shorter.length; index++) if (shorter[index] !== longer[index + (distance ? 1 : 0)]) distance++;
                distance += longer.length - shorter.length;
                return distance <= 1 && 1 - distance / longer.length >= 0.82;
            });
        };
        const parts = [
            { value: `${parsed.protocol}//`, label: "Scheme", reason: parsed.protocol === "https:" ? "HTTPS encrypts the connection, but it does not prove the site is trustworthy." : "HTTP does not encrypt the connection between your browser and the site." }
        ];
        const hostLabels = parsed.hostname.split(".");
        const registeredDomain = String(data.registeredDomain || "");
        const registeredLabels = registeredDomain.split(".");
        const registeredStart = hostLabels.length - registeredLabels.length;
        const hasRegisteredSuffix = registeredStart >= 0 && hostLabels.slice(registeredStart).join(".") === registeredDomain;
        hostLabels.slice(0, hasRegisteredSuffix ? registeredStart : hostLabels.length).forEach((label, index) => {
            const suspicious = Boolean(brand?.brandDetected && isBrandLike(label));
            parts.push({
                value: `${label}.`,
                label: "Subdomain label",
                suspicious,
                reason: suspicious
                    ? `Possible ${brand.brandDetected} lookalike: ${brand.impersonationIndicator || "the hostname resembles a configured brand"}. Verify the registered domain independently.`
                    : label.startsWith("xn--")
                        ? "This subdomain label uses punycode; inspect its Unicode display for visually confusable characters."
                    : `This is a subdomain label. The registered domain is ${registeredDomain || "unavailable"}.`
            });
        });
        if (hasRegisteredSuffix) {
            const registeredPunycode = registeredLabels.some(label => label.startsWith("xn--"));
            parts.push({
                value: registeredDomain,
                label: "Registered domain",
                suspicious: false,
                reason: registeredPunycode
                    ? `The registered domain is reported as ${registeredDomain}. It contains punycode; inspect its Unicode display for visually confusable characters.`
                    : `This is the registered domain reported by the scanner: ${registeredDomain}. Check that it is the organization’s actual domain.`
            });
        } else if (hostLabels.length) {
            parts.push({ value: parsed.hostname, label: "Hostname", reason: `The registered domain could not be isolated from ${parsed.hostname}; review the hostname carefully.` });
        }
        if (parsed.pathname && parsed.pathname !== "/") parts.push({ value: parsed.pathname, label: "Path", reason: "The path identifies a resource on the host. Login or account words can provide context but are not proof of phishing." });
        if (parsed.search) parts.push({ value: parsed.search, label: "Query", reason: "Query parameters can carry navigation or tracking data. Review unexpected redirects or sensitive values." });
        parts.forEach(part => {
            const button = document.createElement("button");
            button.type = "button";
            button.className = `xai-url-part${part.suspicious ? " suspicious" : ""}`;
            button.dataset.reason = part.reason;
            button.dataset.value = part.value;
            const value = document.createElement("strong");
            value.textContent = part.value;
            const label = document.createElement("small");
            label.textContent = part.label;
            button.append(value, label);
            container.appendChild(button);
        });
    } catch {
        container.textContent = "The scanned address could not be broken into URL components.";
    }
}

function renderXaiHeuristics(data) {
    const list = getElement("xaiHeuristicSignals");
    if (!list) return;
    const checks = xaiCheckMap(data);
    const rows = [
        ["HTTPS indicator", checks.get("transport")],
        ["Hostname length", checks.get("length")],
        ["URL entropy", checks.get("url_entropy")],
        ["Domain structure", checks.get("domain_structure")],
        ["Brand similarity", checks.get("impersonation")],
        ["Hostname recognition", data?.isKnownHostname === undefined ? null : { status: data.isKnownHostname ? "clear" : "neutral", display: data.isKnownHostname ? "Recognized hostname" : "Not in recognition list", detail: data.isKnownHostname ? "Hostname is in the local recognized-host list." : "Hostname is not in the local recognized-host list; this alone is not a warning." }]
    ];
    list.replaceChildren();
    rows.forEach(([label, check]) => {
        const item = document.createElement("li");
        const status = !check ? "unavailable" : check.status === "review" ? "review" : "clear";
        item.className = status;
        const text = document.createElement("span");
        text.textContent = label;
        const state = document.createElement("strong");
        state.textContent = !check ? "Unavailable" : check.display || (check.status === "review" ? "Review" : "No configured warning");
        item.append(text, state);
        if (check?.detail) {
            item.title = check.detail;
            item.dataset.explanation = check.detail;
            item.tabIndex = 0;
            item.setAttribute("role", "button");
        }
        list.appendChild(item);
    });
}

function buildXaiNarration(data) {
    const checks = xaiCheckMap(data);
    const brand = checks.get("impersonation");
    const keywords = checks.get("keywords");
    const structure = checks.get("domain_structure");
    const risk = String(data?.riskLevel || "needs review").toLowerCase();
    const phishingPercent = Number(data?.phishingProbability);
    const parts = [`The URL has been analyzed. The registered domain is ${data?.registeredDomain || data?.domain || "unavailable"}.`];
    if (brand?.brandDetected) parts.push(`A possible ${brand.brandDetected} lookalike was detected. ${brand.impersonationIndicator || "The hostname resembles a configured brand."}`);
    else if (brand) parts.push("No configured brand impersonation pattern was detected.");
    if (keywords?.status === "review") parts.push(keywords.detail);
    if (structure?.status === "review") parts.push(`Domain structure needs review. ${structure.detail}`);
    else if (structure) parts.push("No configured major domain structure anomaly was detected.");
    if (Number.isFinite(phishingPercent) && data?.mlPrediction && data.mlPrediction !== "Unavailable") parts.push(`The machine learning model classified this URL as ${data.mlPrediction} and estimates phishing risk at ${phishingPercent.toFixed(1)} percent.`);
    else if (Number.isFinite(phishingPercent)) parts.push(`The machine learning prediction is unavailable. The available URL heuristic estimate is ${phishingPercent.toFixed(1)} percent; this is not a model probability.`);
    if (risk.includes("danger") || risk.includes("suspicious")) parts.push("Recommendation: avoid entering credentials or payment information until you verify the address independently.");
    else parts.push("A lower risk estimate does not guarantee that a website is safe.");
    return parts.join(" ");
}

function renderXaiDecisionSummary(data) {
    const explanation = data?.explanation || {};
    const phishing = Array.isArray(explanation.phishing_signals) ? explanation.phishing_signals : [];
    const legitimate = Array.isArray(explanation.legitimate_signals) ? explanation.legitimate_signals : [];
    const flagged = (Array.isArray(data?.urlChecks) ? data.urlChecks : [])
        .filter(check => check.status === "review")
        .map(check => check.label);
    const phishingPercent = Number(data?.phishingProbability);
    const model = data?.mlPrediction && data.mlPrediction !== "Unavailable"
        ? `The ML model prediction is ${data.mlPrediction} with a ${Number.isFinite(phishingPercent) ? phishingPercent.toFixed(1) : "unavailable"}% phishing estimate.`
        : `The ML model prediction is unavailable${Number.isFinite(phishingPercent) ? `; the URL heuristic estimate is ${phishingPercent.toFixed(1)}%, not a model probability` : ""}.`;
    const modelReasons = [];
    if (phishing.length) modelReasons.push(`Model contributions supporting phishing include ${phishing.slice(0, 3).map(item => item.feature).join(", ")}.`);
    if (legitimate.length) modelReasons.push(`Model contributions supporting legitimate include ${legitimate.slice(0, 3).map(item => item.feature).join(", ")}.`);
    if (!modelReasons.length) modelReasons.push("No individual model contribution details were returned.");
    const heuristicText = flagged.length
        ? `Separate URL checks marked ${flagged.join(", ")} for review.`
        : "No configured URL checks returned a review finding.";
    updateText("xaiDecisionSummary", `${model} ${modelReasons.join(" ")} ${heuristicText} Model contributions and heuristic findings are separate evidence sources.`);
    const risk = String(data?.riskLevel || "").toLowerCase();
    const recommendation = risk.includes("danger") || risk.includes("suspicious")
        ? (data?.securityAlert || "Avoid entering credentials or payment details until you verify the address independently.")
        : "No high URL risk was detected in this scan. This does not guarantee safety; verify the domain before entering sensitive information.";
    updateText("xaiSecurityRecommendation", recommendation);
}

function speakXaiText(text, replay = false) {
    if (!window.speechSynthesis || typeof SpeechSynthesisUtterance === "undefined") {
        updateText("xaiSubtitles", "Speech synthesis is not available in this browser. " + text);
        return;
    }
    const synthesis = window.speechSynthesis;
    if (replay) synthesis.cancel();
    if (synthesis.paused && !replay) {
        synthesis.resume();
        return;
    }
    if (synthesis.speaking && !replay) return;
    const utterance = new SpeechSynthesisUtterance(text);
    const voiceSelect = getElement("xaiVoiceSelect");
    const voices = synthesis.getVoices();
    const voice = voices[Number(voiceSelect?.value)];
    if (voice) utterance.voice = voice;
    utterance.rate = Number(getElement("xaiVoiceRate")?.value) || 1;
    utterance.lang = voice?.lang || "en-IN";
    utterance.onstart = () => {
        getElement("xaiVoiceCore")?.classList.add("speaking");
        const pauseButton = getElement("xaiPauseButton");
        if (pauseButton) { pauseButton.disabled = false; pauseButton.textContent = "Pause"; }
        updateText("xaiSpeakButton", "Speaking");
    };
    utterance.onpause = () => updateText("xaiPauseButton", "Resume");
    utterance.onresume = () => updateText("xaiPauseButton", "Pause");
    utterance.onend = utterance.onerror = () => {
        getElement("xaiVoiceCore")?.classList.remove("speaking");
        const pauseButton = getElement("xaiPauseButton");
        if (pauseButton) { pauseButton.disabled = true; pauseButton.textContent = "Pause"; }
        updateText("xaiSpeakButton", "Play");
    };
    updateText("xaiSubtitles", text);
    synthesis.speak(utterance);
}

function initializeXaiNarrator() {
    const synthesis = window.speechSynthesis;
    const select = getElement("xaiVoiceSelect");
    const populateVoices = () => {
        if (!synthesis || !select) return;
        const previous = select.value;
        select.replaceChildren(new Option("Default", ""));
        synthesis.getVoices().forEach((voice, index) => select.add(new Option(`${voice.name} (${voice.lang})`, String(index))));
        if ([...select.options].some(option => option.value === previous)) select.value = previous;
    };
    populateVoices();
    synthesis?.addEventListener?.("voiceschanged", populateVoices);
    getElement("xaiSpeakButton")?.addEventListener("click", () => speakXaiText(latestXaiNarration || "Run a URL scan before asking me to explain its results."));
    getElement("xaiPauseButton")?.addEventListener("click", () => {
        if (!synthesis) return;
        if (synthesis.paused) synthesis.resume(); else synthesis.pause();
    });
    getElement("xaiReplayButton")?.addEventListener("click", () => speakXaiText(latestXaiNarration || "Run a URL scan before replaying its results.", true));
    getElement("xaiVoiceRate")?.addEventListener("input", event => updateText("xaiVoiceRateValue", `${Number(event.target.value).toFixed(1)}×`));
    document.addEventListener("click", event => {
        const part = event.target.closest(".xai-url-part");
        if (part) {
            selectedXaiComponent = { value: part.dataset.value, reason: part.dataset.reason };
            updateText("xaiAnatomyExplanation", `${part.dataset.value} — ${part.dataset.reason}`);
            getElement("xaiExplainComponent").disabled = false;
            document.querySelectorAll(".xai-url-part.selected").forEach(item => item.classList.remove("selected"));
            part.classList.add("selected");
            return;
        }
        const heuristic = event.target.closest("#xaiHeuristicSignals li[data-explanation]");
        if (heuristic) speakXaiText(`${heuristic.querySelector("span")?.textContent}. ${heuristic.dataset.explanation}`);
        const radarSignal = event.target.closest("#xaiRadarSignals li[data-explanation]");
        if (radarSignal) speakXaiText(`${radarSignal.dataset.label}. ${radarSignal.dataset.explanation}`);
    });
    document.addEventListener("keydown", event => {
        const item = event.target.closest("#xaiRadarSignals li[role='button']");
        if (item && (event.key === "Enter" || event.key === " ")) {
            event.preventDefault();
            speakXaiText(`${item.dataset.label}. ${item.dataset.explanation}`);
        }
        const heuristic = event.target.closest("#xaiHeuristicSignals li[role='button']");
        if (heuristic && (event.key === "Enter" || event.key === " ")) {
            event.preventDefault();
            speakXaiText(`${heuristic.querySelector("span")?.textContent}. ${heuristic.dataset.explanation}`);
        }
    });
    

    getElement("xaiExplainComponent")?.addEventListener("click", () => {
        if (selectedXaiComponent) speakXaiText(`${selectedXaiComponent.value}. ${selectedXaiComponent.reason}`);
    });
}

function displayXAIResults(data) {
    renderXaiInvestigation(data);
    renderXaiRadar(data);
    renderXaiAnatomy(data);
    renderXaiHeuristics(data);
    renderXaiDecisionSummary(data);
    latestXaiNarration = buildXaiNarration(data);
    updateText("xaiSubtitles", latestXaiNarration);
    const replayButton = getElement("xaiReplayButton");
    if (replayButton) replayButton.disabled = false;

    const container = getElement("xaiReasons");

    if (!container) return;

    container.replaceChildren();

    const explanation = data.explanation || {};

    const phishingSignals = Array.isArray(
        explanation.phishing_signals
    )
        ? explanation.phishing_signals
        : [];

    const legitimateSignals = Array.isArray(
        explanation.legitimate_signals
    )
        ? explanation.legitimate_signals
        : [];

    function renderGroup(
        title,
        signals,
        kind,
        emptyMessage
    ) {
        const heading = document.createElement("li");

        heading.className =
            `xai-group-title xai-${kind}`;

        heading.textContent = title;

        container.appendChild(heading);

        if (!signals.length) {
            const empty = document.createElement("li");

            empty.className = "xai-empty";
            empty.textContent = emptyMessage;

            container.appendChild(empty);

            return;
        }

        const maxContribution = Math.max(
            ...signals.map(item =>
                Math.abs(Number(item.contribution) || 0)
            ),
            0.0001
        );

        signals.slice(0, 5).forEach(signal => {
            const value =
                Number(signal.contribution) || 0;

            const row = document.createElement("li");

            row.className = `xai-row xai-${kind}`;

            const label = document.createElement("span");

            label.className = "xai-feature-name";

            label.textContent =
                signal.feature || "Model feature";

            const valueLabel = document.createElement("span");

            valueLabel.className = "xai-value";

            valueLabel.textContent = value.toFixed(3);

            const track = document.createElement("span");

            track.className = `xai-track ${value >= 0 ? "positive" : "negative"}`;

            const center = document.createElement("span");
            center.className = "xai-track-center";

            const fill = document.createElement("span");

            fill.className = "xai-fill";

            fill.style.width = `${Math.max(4, Math.abs(value) / maxContribution * 50)}%`;
            if (value >= 0) fill.style.left = "50%";
            else fill.style.right = "50%";

            track.append(center, fill);

            row.append(label, valueLabel, track);

            container.appendChild(row);
        });
    }

    renderGroup(
        "Features supporting phishing",
        phishingSignals,
        "risk",
        "No strong phishing-supporting feature contributions."
    );

    renderGroup(
        "Features supporting legitimate",
        legitimateSignals,
        "safe",
        "No strong legitimate-supporting feature contributions."
    );

    if (explanation.note) {
        const note = document.createElement("li");

        note.className = "xai-note";
        note.textContent = explanation.note;

        container.appendChild(note);
    }
}


// ============================================================
// 12. AI CYBER COACH
// ============================================================

function displayRecommendations(data) {
    const container = getElement("recommendations");

    if (!container) return;

    container.replaceChildren();

    const risk = String(
        data.riskLevel || ""
    ).toLowerCase();

    let recommendations = [];

    if (risk.includes("danger")) {
        recommendations = [
            "Avoid entering personal information on this website.",
            "Do not enter passwords, OTPs or banking details.",
            "Avoid downloading suspicious files.",
            "Verify the website using its official domain."
        ];

    } else if (risk.includes("suspicious")) {
        recommendations = [
            "Be careful before interacting with this website.",
            "Avoid sharing sensitive information.",
            "Verify the website address before proceeding."
        ];

    } else if (risk.includes("safe")) {
        recommendations = [
            "No high phishing risk was detected by the URL model.",
            "Continue browsing carefully.",
            "Verify website URLs before entering sensitive information."
        ];

    } else {
        recommendations = [
            "Further website verification is recommended.",
            "Avoid sharing sensitive information until verification."
        ];
    }

    recommendations.forEach((text, index) => {
        const item = document.createElement("li");

        item.className = "coach-card";

        const step = document.createElement("span");

        step.className = "coach-step";
        step.textContent = String(index + 1).padStart(2, "0");

        const advice = document.createElement("span");

        advice.textContent = text;

        item.append(step, advice);

        container.appendChild(item);
    });
}


// ============================================================
// 13. URL SCAN RESULT DISPLAY
// ============================================================

function renderTrustFeatures(data) {
    const levelBadge = getElement("trustLevelBadge");
    const websiteStatus = getElement("trustWebsiteStatus");
    const modelRisk = getElement("trustModelRisk");
    const structuralRisk = getElement("trustStructuralRisk");
    const scoreRing = getElement("trustScoreRing");
    const summary = getElement("trustAnalysisSummary");
    const list = getElement("trustBreakdown");
    if (!list) return;

    if (!data) {
        if (scoreRing) { scoreRing.style.setProperty("--trust-score", "0%"); scoreRing.setAttribute("aria-valuenow", "0"); scoreRing.dataset.level = "unavailable"; }
        if (levelBadge) { levelBadge.textContent = "Not Analysed"; levelBadge.className = "trust-level-badge unavailable"; }
        if (websiteStatus) websiteStatus.textContent = "Waiting for URL analysis";
        if (modelRisk) modelRisk.textContent = "Not Analysed";
        if (structuralRisk) structuralRisk.textContent = "Not Analysed";
        if (summary) summary.textContent = "A summary will appear after the URL is analysed.";
        list.replaceChildren();
        const item = document.createElement("li");
        item.className = "not-analysed";
        item.textContent = "Run a URL scan to evaluate each indicator.";
        list.appendChild(item);
        return;
    }

    const score = data.trustScore === null || data.trustScore === undefined
        ? NaN
        : Number(data.trustScore);
    const trustLevel = !Number.isFinite(score) ? "Not Analysed"
        : score >= 90 ? "Highly Trusted"
            : score >= 70 ? "Generally Trusted"
                : score >= 40 ? "Moderate Trust"
                    : score >= 20 ? "Low Trust" : "Very Low Trust";
    if (scoreRing) {
        const boundedScore = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;
        scoreRing.style.setProperty("--trust-score", `${boundedScore}%`);
        scoreRing.setAttribute("aria-valuenow", String(Math.round(boundedScore)));
        scoreRing.dataset.level = !Number.isFinite(score) ? "unavailable" : score >= 70 ? "good" : score >= 40 ? "review" : "high-risk";
    }
    if (levelBadge) {
        levelBadge.textContent = trustLevel;
        levelBadge.className = `trust-level-badge ${trustLevel === "Not Analysed" ? "unavailable" : score >= 70 ? "good" : score >= 40 ? "review" : "high-risk"}`;
    }

    const checks = new Map((Array.isArray(data.urlChecks) ? data.urlChecks : []).map(check => [check.key, check]));
    const modelAvailable = data.scoringMethod === "ML model estimate" && data.mlPrediction && data.mlPrediction !== "Unavailable";
    if (modelRisk) modelRisk.textContent = data.modelRiskScore !== null && data.modelRiskScore !== undefined && Number.isFinite(Number(data.modelRiskScore)) && modelAvailable ? `${Math.round(Number(data.modelRiskScore))}/100` : "Not Analysed";
    if (structuralRisk) structuralRisk.textContent = data.structuralRiskScore !== null && data.structuralRiskScore !== undefined && Number.isFinite(Number(data.structuralRiskScore)) ? `${Math.round(Number(data.structuralRiskScore))}/100` : "Not Analysed";

    const indicators = [
        ["HTTPS connection", checks.get("transport")],
        ["URL length", checks.get("length")],
        ["Suspicious keywords", checks.get("keywords")],
        ["IP address usage", checks.get("ip")],
        ["Brand impersonation", checks.get("impersonation")],
        ["ML phishing analysis", modelAvailable ? checks.get("model") : null]
    ];
    list.replaceChildren();
    let flagged = 0;
    let unavailable = 0;
    indicators.forEach(([label, check]) => {
        const item = document.createElement("li");
        const name = document.createElement("strong");
        name.textContent = label;
        const result = document.createElement("span");
        const badge = document.createElement("em");
        if (!check) {
            item.className = "not-analysed";
            result.textContent = "Not Analysed";
            badge.textContent = "Unavailable";
            unavailable++;
        } else if (check.status === "review") {
            item.className = "review";
            result.textContent = check.detail || "Review this indicator.";
            badge.textContent = "Review";
            flagged++;
        } else {
            item.className = "safe";
            result.textContent = check.detail || "No configured warning detected.";
            badge.textContent = "Safe";
        }
        item.append(name, result, badge);
        list.appendChild(item);
    });

    let statusText;
    const combinedRiskLevel = String(data.riskLevel || "").toLowerCase();
    if (!Number.isFinite(score)) statusText = "Trust score not analysed";
    else if (combinedRiskLevel.includes("danger")) statusText = "High combined URL risk detected";
    else if (combinedRiskLevel.includes("suspicious")) statusText = "Combined URL risk needs review";
    else if (flagged) statusText = `${flagged} displayed indicator${flagged === 1 ? "" : "s"} need review`;
    else if (unavailable) statusText = `No warnings among available displayed checks; ${unavailable} not analysed`;
    else statusText = "No significant risks detected by the combined URL analysis";
    if (websiteStatus) websiteStatus.textContent = statusText;

    const scoreLabel = Number.isFinite(score) ? `${Math.round(score)}/100 (${trustLevel})` : "unavailable";
    const modelText = modelAvailable
        ? `ML model risk ${data.modelRiskScore}/100`
        : data.modelRiskScore !== null && data.modelRiskScore !== undefined && Number.isFinite(Number(data.modelRiskScore))
            ? `URL heuristic risk ${data.modelRiskScore}/100 (ML unavailable)`
            : "ML risk unavailable";
    const structureText = data.structuralRiskScore !== null && data.structuralRiskScore !== undefined && Number.isFinite(Number(data.structuralRiskScore)) ? `structural risk ${data.structuralRiskScore}/100` : "structural risk unavailable";
    if (summary) {
        summary.textContent = `Sentinel AI analysed the available URL indicators. ${statusText}. The estimated trust score is ${scoreLabel}; the backend combines ${modelText} and ${structureText}, with recognized-host handling. Webpage content, reputation, and ownership are not included. This result does not guarantee safety.`;
    }
}

function alertSourceForChecks(checks, includeContent, scoringMethod) {
    const sources = new Set();
    checks.forEach(check => {
        if (check.key === "impersonation") sources.add("Domain Intelligence");
        else if (check.key === "model" && scoringMethod === "ML model estimate") sources.add("ML Model");
        else if (check.key === "model") sources.add("URL Heuristics");
        else sources.add("URL Analysis");
    });
    if (includeContent) sources.add("Content Analysis");
    return sources.size ? [...sources].join(" · ") : "Not analysed";
}

function setAlertCenterEmpty(status, url = "") {
    updateText("alertLiveStatus", status);
    updateText("alertLiveWebsite", url || "No website analysed yet");
    updateText("alertWebsite", url || "Scan a website to see its alert status.");
    updateText("alertTitle", status === "Waiting for a website scan" ? "No alert raised" : status);
    let domain = "Not analysed";
    try { if (url) domain = new URL(url).hostname; } catch { /* keep unavailable label */ }
    updateText("alertDomain", domain);
    updateText("alertSeverityBadge", "Informational");
    const badge = getElement("alertSeverityBadge");
    if (badge) badge.className = "alert-severity-badge informational";
    const card = getElement("alertLatestCard");
    if (card) card.dataset.severity = "none";
    const liveDot = getElement("alertLiveIndicator");
    liveDot?.classList.remove("critical", "high", "medium", "low", "scanning");
    if (status.toLowerCase().includes("scanning")) liveDot?.classList.add("scanning");
    updateText("alertSource", "Detection source: Available URL checks");
    updateText("alertTimestamp", new Date().toLocaleString());
    updateText("alertMessage", status);
    const evidence = getElement("alertEvidence");
    if (evidence) {
        evidence.replaceChildren();
        const item = document.createElement("li");
        item.textContent = "No triggered URL or webpage indicators are available.";
        evidence.appendChild(item);
    }
    renderSuggestions("alertSuggestions", ["Verify the address before sharing sensitive information."]);
    updateText("alertExplanationText", "No alert was raised because the available checks did not return a configured warning. A clean screening result does not guarantee that a website is safe.");
    const explainButton = getElement("alertExplainButton");
    if (explainButton) { explainButton.disabled = true; explainButton.setAttribute("aria-expanded", "false"); }
    const explanation = getElement("alertExplanation");
    if (explanation) explanation.hidden = true;
}

function renderSecurityAlertCenter(urlData = latestUrlScanData, contentData = latestContentAlertData) {
    latestUrlScanData = urlData || null;
    latestContentAlertData = contentData || null;
    if (!urlData) {
        setAlertCenterEmpty("Waiting for a website scan");
        return;
    }

    const url = String(urlData.url || urlData.domain || "Unknown website");
    updateText("alertLiveWebsite", url);
    updateText("alertWebsite", url);
    updateText("alertDomain", urlData.domain || (() => { try { return new URL(url).hostname; } catch { return "Not analysed"; } })());
    const checks = Array.isArray(urlData.urlChecks) ? urlData.urlChecks : [];
    const urlFindings = checks.filter(check => check.status === "review");
    const contentEnabled = Boolean(contentData);
    const contentNotAnalysed = !contentData;
    const contentScore = contentEnabled ? Math.max(0, Number(contentData.scamProbability) || 0) : 0;
    const contentIndicators = contentEnabled && Array.isArray(contentData.indicators) ? contentData.indicators : [];
    const contentCategories = contentEnabled && Array.isArray(contentData.categories) ? contentData.categories : [];
    const contentSignals = contentEnabled && Array.isArray(contentData.signals) ? contentData.signals : [];
    const hasContentFinding = contentScore > 0 || contentIndicators.length > 0 || contentCategories.length > 0 || contentSignals.length > 0;
    const evidenceCount = urlFindings.length + (hasContentFinding ? Math.max(1, contentIndicators.length + contentCategories.length + contentSignals.length) : 0);
    const modelCheck = urlFindings.find(check => check.key === "model");
    const brandCheck = urlFindings.find(check => check.key === "impersonation" && check.brandDetected);
    const modelScore = urlData.scoringMethod === "ML model estimate" ? Number(urlData.modelRiskScore) || 0 : 0;
    const structuralScore = Math.min(95, urlFindings.reduce((sum, check) => sum + (Number(check.riskPoints) || 0), 0));
    const urlRiskScore = urlData.isKnownHostname
        ? (modelScore < 50 ? structuralScore : Math.max(structuralScore, Math.min(modelScore, 69)))
        : Math.max(modelScore, structuralScore);
    const maxScore = Math.max(urlRiskScore, contentScore);
    const severity = evidenceCount === 0 ? null
        : maxScore >= 70 || (brandCheck && modelScore >= 50 && contentScore >= 35) ? "Critical"
            : maxScore >= 50 || contentScore >= 70 || (brandCheck && evidenceCount >= 2) ? "High"
                : maxScore >= 35 || contentScore >= 35 || evidenceCount >= 2 ? "Medium" : "Low";

    const alertEnabled = Boolean(severity);
    const badge = getElement("alertSeverityBadge");
    const card = getElement("alertLatestCard");
    const now = new Date();
    updateText("alertTimestamp", now.toLocaleString());

    if (!alertEnabled) {
        const status = contentNotAnalysed ? "URL scan complete; webpage content not analysed" : "No configured warning indicators detected";
        updateText("alertLiveStatus", status);
        updateText("alertTitle", "No alert raised");
        updateText("alertSeverityBadge", "Informational");
        if (badge) badge.className = "alert-severity-badge informational";
        if (card) card.dataset.severity = "none";
        updateText("alertSource", "Detection source: Available URL and content checks");
        updateText("alertMessage", contentNotAnalysed ? "No URL check returned a warning. Webpage content is not analysed yet, so this status does not assess page text or forms." : "No URL or webpage check returned a warning. Scanning a website alone does not trigger an alert.");
        const evidence = getElement("alertEvidence");
        if (evidence) {
            evidence.replaceChildren();
            const items = [...urlFindings.map(check => check.detail || check.label), ...contentIndicators.map(text => `Page phrase: “${text}”`), ...contentCategories.map(item => `Content category: ${typeof item === "string" ? item : item.name || item.category || item.label || "Detected indicator"}`), ...contentSignals.map(text => `Page signal: ${text}`)];
            if (!items.length) items.push("No triggered URL or webpage indicators are available.");
            items.forEach(text => { const li = document.createElement("li"); li.textContent = text; evidence.appendChild(li); });
        }
        renderSuggestions("alertSuggestions", ["No action is required based on the configured checks; verify the site before sharing sensitive information."]);
        updateText("alertExplanationText", contentNotAnalysed ? "No URL warning was returned. Page content analysis did not return data, so this explanation does not assess page text, forms, or links." : "No alert was raised because no configured check returned a warning. This screening result does not prove the site is safe.");
        const explainButton = getElement("alertExplainButton");
        if (explainButton) { explainButton.disabled = true; explainButton.setAttribute("aria-expanded", "false"); }
        const explanation = getElement("alertExplanation");
        if (explanation) explanation.hidden = true;
        updateText("alertLiveIndicator", "");
        getElement("alertLiveIndicator")?.classList.remove("critical", "high", "medium", "low", "scanning");
        const securityWarning = getElement("securityWarning");
        if (securityWarning) securityWarning.hidden = true;
        return;
    }

    const contents = [...contentCategories.map(item => typeof item === "string" ? item : item.name || item.category || item.label || "Content indicator"), ...contentSignals];
    const brandLabel = brandCheck?.brandDetected;
    const accountContent = contents.some(item => /credential|account|verification|payment|password/i.test(item)) || contentIndicators.some(item => /password|credential|otp|account|verify/i.test(item));
    const title = brandLabel && modelScore >= 35 ? "Potential Brand Impersonation and Phishing"
        : brandLabel ? `Possible ${brandLabel} Brand Impersonation`
            : contents.some(item => /credential|password/i.test(item)) ? "Credential Theft Warning"
                : contents.some(item => /payment|financial/i.test(item)) ? "Financial Scam Warning"
                    : contents.some(item => /reward|prize/i.test(item)) ? "Suspicious Reward Warning"
                        : contents.some(item => /urgency|urgent/i.test(item)) ? "Urgency and Pressure Warning"
                            : modelScore >= 50 ? "High ML Phishing Risk"
                                : "Suspicious Website Indicators";
    const severityText = severity.toUpperCase();
    const readableCategories = contentCategories.map(item => typeof item === "string" ? item : item.name || item.category || item.label || "Content indicators");
    const message = brandLabel && accountContent
        ? `This hostname may imitate ${brandLabel} and the page or URL contains account-related indicators. The combination can be associated with phishing, but does not prove malicious intent.`
        : brandLabel
            ? `This domain may be impersonating ${brandLabel}. Check the independently verified official domain before signing in.`
            : hasContentFinding
            ? `Webpage analysis returned ${readableCategories.length ? readableCategories.join(", ") : "content indicators"}. Phrases alone do not prove a scam; review the surrounding page context.`
                : `Sentinel AI detected ${urlFindings.length} configured URL warning indicator${urlFindings.length === 1 ? "" : "s"}. Review the evidence before interacting.`;
    const sources = alertSourceForChecks(urlFindings, hasContentFinding, urlData.scoringMethod);
    const evidenceItems = [
        ...urlFindings.map(check => check.detail || check.label),
        ...contentCategories.map(item => `Content category: ${typeof item === "string" ? item : item.name || item.category || item.label || "Detected indicator"}`),
        ...contentIndicators.map(phrase => `Matched page phrase: “${phrase}”`),
        ...contentSignals.map(signal => `Page structure: ${signal}`)
    ];
    if (modelCheck && !evidenceItems.some(item => /phishing risk estimate/i.test(item)) && modelCheck.detail) evidenceItems.push(modelCheck.detail);
    const uniqueEvidence = [...new Set(evidenceItems)];
    updateText("alertLiveStatus", `${severity} security alert detected`);
    updateText("alertTitle", `${severityText} — ${title}`);
    updateText("alertSeverityBadge", severity);
    if (badge) badge.className = `alert-severity-badge ${severity.toLowerCase()}`;
    if (card) card.dataset.severity = severity.toLowerCase();
    updateText("alertSource", `Detection source: ${sources}`);
    updateText("alertMessage", message);
    const evidence = getElement("alertEvidence");
    if (evidence) {
        evidence.replaceChildren();
        uniqueEvidence.forEach(text => { const li = document.createElement("li"); li.textContent = text; evidence.appendChild(li); });
    }
    const actions = [];
    if (brandLabel) actions.push(`Open ${brandLabel}'s official website using a saved bookmark or independently verified address.`);
    if (accountContent || urlFindings.some(check => /login|account|credential|password/i.test(`${check.key} ${check.detail}`))) actions.push("Do not enter passwords, OTPs, or verification codes on this page.");
    if (contents.some(item => /payment|financial/i.test(item)) || urlFindings.some(check => /payment/i.test(check.detail || ""))) actions.push("Do not submit payment or banking details until the request is verified.");
    if (urlFindings.some(check => check.key === "transport")) actions.push("Avoid sending sensitive information over this unencrypted connection.");
    if (contents.some(item => /download|file/i.test(item))) actions.push("Avoid downloading files unless you can verify the source independently.");
    if (!actions.length) actions.push("Verify the website address independently before entering sensitive information.");
    renderSuggestions("alertSuggestions", [...new Set(actions)]);
    const consequence = brandLabel && accountContent
        ? "If this is a deceptive page, entering credentials or payment information could expose account access or financial details."
        : contentCategories.length
            ? "If you follow a deceptive request, you could disclose personal information, send money, or act under pressure. The content indicators are not proof by themselves."
            : "If the site is malicious, interacting with it could expose account or personal information. The scan cannot establish site ownership.";
    updateText("alertExplanationText", `Sentinel AI detected: ${uniqueEvidence.join(" ") || message} Why it matters: ${consequence} The warning uses ${sources}. Next: ${actions.join(" ")}`);
    const explainButton = getElement("alertExplainButton");
    if (explainButton) { explainButton.disabled = false; explainButton.setAttribute("aria-expanded", "false"); }
    const explanation = getElement("alertExplanation");
    if (explanation) explanation.hidden = true;
    updateText("alertLiveIndicator", "");
    const indicator = getElement("alertLiveIndicator");
    if (indicator) indicator.className = `alert-live-dot ${severity.toLowerCase()}`;

}

function initializeSecurityAlertCentre() {
    getElement("alertExplainButton")?.addEventListener("click", event => {
        const explanation = getElement("alertExplanation");
        if (!explanation) return;
        explanation.hidden = !explanation.hidden;
        event.currentTarget.setAttribute("aria-expanded", String(!explanation.hidden));
    });
    getElement("alertViewEvidenceButton")?.addEventListener("click", () => getElement("alertEvidence")?.scrollIntoView({ behavior: "smooth", block: "center" }));
    getElement("alertRescanButton")?.addEventListener("click", () => {
        const url = getElement("urlInput")?.value || latestUrlScanData?.url || "";
        if (url) scanWebsite(url);
    });
}

function displayScanResults(data, requestId) {
    if (requestId !== latestScanRequest) return;

    console.log(
        "Sentinel AI Backend Response:",
        data
    );

    const website =
        data.domain || data.url || "Unknown";

    const phishing =
        getPercentage(data.phishingProbability);

    const legitimate =
        getPercentage(data.legitimateProbability);

    const trust =
        getScore(data.trustScore);

    const riskScore =
        getScore(data.riskScore);

    latestUrlRiskScore =
        Number(data.riskScore) || 0;

    latestContentRiskScore = null;

    const risk = data.riskLevel || "Needs Review";
    latestUrlRiskLevel = risk;

    const prediction =
        data.prediction || "Needs Review";

    const reasons = Array.isArray(data.reasons)
        ? data.reasons
        : [];

    // MAIN RESULT

    const resultBox = getElement("scanResult");

    if (resultBox) {
        resultBox.style.whiteSpace = "pre-line";

        resultBox.textContent =
            "✅ SCANNING COMPLETED\n\n" +
            `Website: ${website}\n\n` +
            `Malicious URL Score: ${phishing}\n\n` +
            `Website Authenticity: ${legitimate}\n\n` +
            `Risk Level: ${risk}\n\n` +
            `Website Trust Score: ${trust}`;
    }

    // WEBSITE STATUS

    updateText(
        "currentWebsite",
        data.url || website
    );

    updateText(
        "websiteStatus",
        risk
    );

    updateUrlRiskMetric(
        risk,
        data.riskScore
    );

    renderUrlRiskAlert(
        risk,
        data.securityAlert || ""
    );

    if (risk.toLowerCase().includes("safe")) {
        const warning = getElement("securityWarning");

        if (warning) {
            warning.hidden = true;
        }
    } else {
        showSecurityWarning(
            data.securityAlert ||
            "Review the risk details before sharing sensitive information.",
            risk
        );
    }

    // URL ANALYSIS

    const checks = Array.isArray(data.urlChecks)
        ? data.urlChecks
        : [];

    const urlSignals = reasons.filter(
        reason =>
            !String(reason).toLowerCase().includes(
                "no common suspicious"
            )
    );

    const flaggedChecks = checks.filter(
        check => check.status === "review"
    );

    const urlEvidence = [...new Set([
        ...urlSignals,
        ...flaggedChecks
            .map(check => check.detail)
            .filter(Boolean)
    ])];

    updateText(
        "urlResult",
        urlEvidence.length
            ? urlEvidence.join(" • ")
            : "No configured URL warning signals were detected. This does not guarantee safety."
    );

    updateText(
        "urlSignalCount",
        String(
            checks.length
                ? flaggedChecks.length
                : urlSignals.length
        )
    );

    updateText(
        "domainStatusValue",
        formatDomainStatus(data.domainStatus)
    );

    renderList(
        "urlEvidence",
        [
            ...urlEvidence,
            `Hostname: ${data.domain || "unavailable"}`,
            `Registered domain: ${data.registeredDomain || "unavailable"}`,
            `Transport: ${String(data.url || "").startsWith("https:")
                ? "HTTPS"
                : "HTTP"}`
        ],
        "No URL evidence is available."
    );

    renderUrlChecks(checks);

    // AI / ML DETECTION

    renderAiUrlSignals(checks);

    updateText(
        "aiPrediction",
        `Prediction: ${prediction} ML Prediction`
    );

    updateText(
        "phishingProbability",
        `${data.phishingProbabilityType || "Phishing Probability"}: ${phishing}`
    );

    updateText(
        "predictionBadge",
        prediction
    );

    const predictionBadge =
        getElement("predictionBadge");

    if (predictionBadge) {
        predictionBadge.className = "result-badge";

        predictionBadge.classList.add(
            risk.toLowerCase().includes("danger")
                ? "badge-danger"
                : risk.toLowerCase().includes("suspicious")
                    ? "badge-review"
                    : risk.toLowerCase().includes("safe")
                        ? "badge-safe"
                        : "badge-review"
        );
    }

    const phishingScore =
        Number(data.phishingProbability) || 0;

    const legitimateScore =
        Number(data.legitimateProbability) || 0;

    setMeter("phishingMeter", phishingScore);
    setMeter("legitimateMeter", legitimateScore);

    updateText(
        "phishingBarLabel",
        `${phishingScore.toFixed(1)}%`
    );

    updateText(
        "legitimateBarLabel",
        `${legitimateScore.toFixed(1)}%`
    );

    // XAI

    displayXAIResults(data);

    // TRUST SCORE

    updateText(
        "trustValue",
        trust
    );

    setMeter(
        "trustMeter",
        data.trustScore
    );

    updateText(
        "trustDescription",
        `URL trust estimate: 100 minus combined URL risk (${data.riskScore}/100). The backend combines model and structural risk, with recognized-host handling. This does not guarantee safety.`
    );

    renderTrustFeatures(data);

    renderSecurityAlertCenter(data, null);
    if (getElement("alertLatestCard")?.dataset.severity === "none") {
        const warning = getElement("securityWarning");
        if (warning) warning.hidden = true;
    }

    // RISK CLASSIFICATION

    updateText(
        "riskLevel",
        risk
    );

    setRiskColor(risk);

    setMeter(
        "riskMeter",
        data.riskScore
    );

    updateText(
        "riskDescription",
        `URL risk: ${riskScore}. Model estimate: ${data.modelRiskScore ?? data.riskScore}/100; structural indicators: ${data.structuralRiskScore ?? 0}/100.`
    );

    displayRecommendations(data);

    // CONTENT ANALYSIS STATUS

    updateText(
        "contentResult",
        "Reading the active webpage for scam indicators..."
    );

    updateText(
        "scamProbability",
        "Scam Indicator Score: Pending"
    );

    updateText(
        "contentAdvice",
        "Webpage content analysis is running..."
    );

    console.log(
        "STEP 1: URL scan completed."
    );
}


// ============================================================
// 14. MANUAL WEBSITE SCANNER
// ============================================================

async function scanWebsite(url) {
    
    const requestId = ++latestScanRequest;

    latestUrlRiskScore = 0;
    latestContentRiskScore = null;
    latestUrlScanData = null;
    latestContentAlertData = null;

    if (!url || !url.trim()) {
        alert("Please enter a website URL.");
        return;
    }

    url = url.trim();

    if (!/^https?:\/\//i.test(url)) {
        url = "https://" + url;
    }

   if (
    !validateURL(url) ||
    !isCompletePublicWebsiteURL(url)
) {
    alert(
        "Enter a complete public website address, such as example.com."
    );
    return;
}

    setAlertCenterEmpty("Scanning URL", url);
    getElement("alertLiveIndicator")?.classList.add("scanning");

    // Request permission while the Scan button user gesture is active.
let pageAccessGranted = false;

try {
    const parsedUrl = new URL(url);

    // Allow only HTTP and HTTPS websites.
    if (!["http:", "https:"].includes(parsedUrl.protocol)) {
        throw new Error(
            "Only HTTP and HTTPS websites can be inspected."
        );
    }

    // Construct a valid Chrome host permission pattern.
    const permissionPattern =
        `${parsedUrl.protocol}//${parsedUrl.hostname}/*`;

    // Request permission when the user initiates scanning.
    pageAccessGranted = await chrome.permissions.request({
        origins: [permissionPattern]
    });

    console.log(
        "Website inspection permission:",
        pageAccessGranted ? "Granted" : "Denied"
    );

    if (!pageAccessGranted) {
        console.warn(
            "Website access permission denied by the user."
        );
    }

} catch (permissionError) {

    pageAccessGranted = false;

    console.error(
        "Website inspection permission error:",
        permissionError
    );
}

    const button = getElement("scanButton");

    const warningBanner =
        getElement("securityWarning");

    if (warningBanner) {
        warningBanner.hidden = true;
    }

    renderUrlRiskAlert("");

    setXaiInvestigationRunning(url);

    updateUrlRiskMetric("Scanning…");

    updateText(
        "websiteStatus",
        "Scanning website..."
    );

    updateText(
        "scanResult",
        "Sentinel AI is analyzing the website..."
    );

    updateText(
        "aiPrediction",
        "Waiting for analysis..."
    );

    updateText(
        "phishingProbability",
        "Phishing Probability: --"
    );

    updateText(
        "trustValue",
        "--/100"
    );

    setMeter("trustMeter", 0);
    updateText("trustDescription", "Waiting for URL risk analysis.");
    renderTrustFeatures(null);

    updateText(
        "riskLevel",
        "Waiting for analysis..."
    );

    updateText(
        "contentResult",
        "Waiting for webpage analysis..."
    );

    updateText(
        "scamProbability",
        "Scam Indicator Score: Pending"
    );

    if (button) {
        button.disabled = true;
        button.textContent = "Scanning...";
    }

    try {
        const installId = await getLocalInstallId();

        const response = await fetch(
            API_URL,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url,
                    installId,
                    recordHistory: localStorage.getItem("sentinelCyberTwinHistory") !== "off"
                }),
                signal: AbortSignal.timeout(30000)
            }
        );

        let data;

        try {
            data = await response.json();
        } catch {
            throw new Error(
                "Backend returned an invalid response."
            );
        }

        if (requestId !== latestScanRequest) {
            return;
        }

        if (!response.ok || !data.success) {
            throw new Error(
                data.error || "Website analysis failed."
            );
        }

        displayScanResults(
            data,
            requestId
        );

        console.log(
            "STEP 2: Starting webpage content extraction."
        );

       
        
        await extractCurrentPageContent(
            data,
            requestId,
            pageAccessGranted
        );

        if (requestId === latestScanRequest) {
            if (data.eventId) sessionStorage.setItem("sentinelCurrentTwinEvent", data.eventId);
            else sessionStorage.removeItem("sentinelCurrentTwinEvent");
            loadCyberProfile();
        }

    } catch (error) {
        if (requestId !== latestScanRequest) {
            return;
        }

        console.error(
            "Sentinel AI scanning error:",
            error
        );

        const errorMessage =
            error instanceof TypeError
                ? "Cannot reach Sentinel AI at 127.0.0.1:5004. Start the backend using python app.py from the backend folder."
                : error.message;

        updateText(
            "websiteStatus",
            "Scan failed"
        );

        updateText(
            "scanResult",
            "SCANNING FAILED\n\n" + errorMessage
        );

        updateText(
            "aiPrediction",
            "Prediction unavailable"
        );

        setAlertCenterEmpty("URL analysis failed", url);

        setXaiInvestigationFailed(errorMessage);
        latestXaiNarration = `The URL investigation did not complete. ${errorMessage}`;
        updateText("xaiSubtitles", latestXaiNarration);

        updateText(
            "phishingProbability",
            "Phishing Probability: --"
        );

        updateText(
            "trustValue",
            "--/100"
        );

        setMeter("trustMeter", 0);
        updateText("trustDescription", "Trust score unavailable because the URL scan failed.");
        renderTrustFeatures(null);

        updateText(
            "riskLevel",
            "Unavailable"
        );

        updateText(
            "riskDescription",
            errorMessage
        );

        updateUrlRiskMetric("Unavailable");

        updateText(
            "contentResult",
            "Content analysis could not be completed because the URL scan failed."
        );

        updateText(
            "scamProbability",
            "Not analyzed"
        );

    } finally {
        if (
            requestId === latestScanRequest &&
            button
        ) {
            button.disabled = false;
            button.textContent = "Scan Website";
        }
    }
}

// ============================================================
// 15. WEBPAGE CONTENT EXTRACTION
// ============================================================

// Wait until a temporary browser tab finishes loading.
function waitForTabToLoad(tabId, timeoutMs = 30000) {

    return new Promise((resolve, reject) => {

        let completed = false;

        const cleanup = () => {
            chrome.tabs.onUpdated.removeListener(listener);
            clearTimeout(timeout);
        };

        const finish = (callback, value) => {

            if (completed) return;

            completed = true;

            cleanup();

            callback(value);
        };

        const listener = (updatedTabId, changeInfo, tab) => {

            if (updatedTabId !== tabId) return;

            if (changeInfo.status === "complete") {

                finish(resolve, tab);

            }
        };

        const timeout = setTimeout(() => {

            finish(
                reject,
                new Error("Website loading timed out.")
            );

        }, timeoutMs);

        chrome.tabs.onUpdated.addListener(listener);

        // Check whether the tab already finished loading.
        chrome.tabs.get(tabId)
            .then(tab => {

                if (tab.status === "complete") {
                    finish(resolve, tab);
                }

            })
            .catch(error => {
                finish(reject, error);
            });

    });
}


// ============================================================
// MAIN WEBPAGE EXTRACTION FUNCTION
// SENTINEL AI - IMPROVED PAGE LOADING AND EXTRACTION
// ============================================================

async function extractCurrentPageContent(
    scanData,
    requestId,
    pageAccessGranted = false
) {

    let temporaryTabId = null;

    try {

        if (requestId !== latestScanRequest) return;

        // ----------------------------------------------------
        // STEP 1: VALIDATE SCANNED URL
        // ----------------------------------------------------

        if (!scanData.url || !validateURL(scanData.url)) {

            throw new Error(
                "The scanned URL returned by the backend is invalid."
            );

        }

        const scannedUrl = new URL(scanData.url);
        const websiteOrigin = scannedUrl.origin;


        // ----------------------------------------------------
        // STEP 2: GET SOURCE BROWSER TAB
        // ----------------------------------------------------

        let sourceTab = await getSourceTab();

        if (requestId !== latestScanRequest) return;

        console.log(
            "STEP 3: Active source tab:",
            sourceTab
        );


        // ----------------------------------------------------
        // STEP 3: CHECK WHETHER WEBSITE IS ALREADY OPEN
        // ----------------------------------------------------

        const normalizedHost = host =>
            host.toLowerCase().replace(/^www\./, "");

        const normalizedPath = path =>
            path.replace(/\/+$/, "") || "/";

        let samePage = false;

        if (
            sourceTab &&
            sourceTab.id &&
            sourceTab.url &&
            validateURL(sourceTab.url)
        ) {

            const activeUrl = new URL(sourceTab.url);
            const comparisonUrl = new URL(scannedUrl.href);

            activeUrl.hash = "";
            comparisonUrl.hash = "";

            samePage =
                comparisonUrl.protocol === activeUrl.protocol &&
                normalizedHost(comparisonUrl.hostname) ===
                    normalizedHost(activeUrl.hostname) &&
                normalizedPath(comparisonUrl.pathname) ===
                    normalizedPath(activeUrl.pathname) &&
                comparisonUrl.search === activeUrl.search;

        }


        // ----------------------------------------------------
        // STEP 4: OPEN TEMPORARY TAB IF REQUIRED
        // ----------------------------------------------------

        if (samePage) {

            console.log(
                "STEP 3: Website already open. Using existing tab."
            );

        } else {

            console.log(
                "STEP 3: Opening temporary inspection tab."
            );

            if (!pageAccessGranted) {

                updateText(
                    "contentResult",
                    "URL analysis completed. Website access permission was not granted, so webpage content could not be inspected."
                );

                updateText(
                    "scamProbability",
                    "Scam Indicator Score: Not analyzed"
                );

                updateText(
                    "contentAdvice",
                    "Allow Sentinel AI to access this website and scan again."
                );

                return;
            }


            const newTab = await chrome.tabs.create({

                url: scannedUrl.href,
                active: false

            });

            temporaryTabId = newTab.id;

            if (!temporaryTabId) {

                throw new Error(
                    "Could not create a temporary inspection tab."
                );

            }


            updateText(
                "contentResult",
                "Opening webpage and preparing security inspection..."
            );


            // ------------------------------------------------
            // IMPROVED LOADING CHECK
            // Wait for DOM INTERACTIVE instead of complete.
            // ------------------------------------------------

            console.log(
                "STEP 3: Waiting for webpage DOM readiness."
            );

            const loadingTimeout = 20000;
            const startTime = Date.now();

            let pageReady = false;

            while (
                Date.now() - startTime < loadingTimeout
            ) {

                if (requestId !== latestScanRequest) return;

                try {

                    sourceTab = await chrome.tabs.get(
                        temporaryTabId
                    );

                    if (
                        !sourceTab ||
                        !sourceTab.url ||
                        !validateURL(sourceTab.url)
                    ) {

                        await new Promise(resolve =>
                            setTimeout(resolve, 500)
                        );

                        continue;

                    }


                    // Check whether the document is readable.
                    const readiness =
                        await chrome.scripting.executeScript({

                            target: {
                                tabId: temporaryTabId
                            },

                            func: () => ({

                                readyState: document.readyState,

                                hasBody: Boolean(document.body),

                                hasContent: Boolean(
                                    document.body &&
                                    document.body.innerText
                                )

                            })

                        });


                    const pageState =
                        readiness?.[0]?.result;


                    if (
                        pageState &&
                        (
                            pageState.readyState === "interactive" ||
                            pageState.readyState === "complete"
                        ) &&
                        pageState.hasBody
                    ) {

                        pageReady = true;

                        console.log(
                            "STEP 3: Webpage DOM is ready:",
                            pageState
                        );

                        break;

                    }

                } catch (loadingError) {

                    // The page may not be ready for script
                    // injection yet. Retry until timeout.

                    console.log(
                        "Waiting for webpage readiness:",
                        loadingError.message
                    );

                }


                await new Promise(resolve =>
                    setTimeout(resolve, 500)
                );

            }


            if (!pageReady) {

                throw new Error(
                    "Website did not become readable within 20 seconds. The website may be blocking inspection or taking too long to load."
                );

            }


            if (requestId !== latestScanRequest) return;


            // ------------------------------------------------
            // STEP 5: VERIFY REDIRECTED WEBSITE
            // ------------------------------------------------

            sourceTab = await chrome.tabs.get(
                temporaryTabId
            );

            if (
                !sourceTab.url ||
                !validateURL(sourceTab.url)
            ) {

                throw new Error(
                    "The website redirected to a page that cannot be inspected."
                );

            }

            const loadedUrl = new URL(sourceTab.url);

            if (loadedUrl.origin !== websiteOrigin) {

                throw new Error(
                    "The website redirected to another domain. Inspection stopped for security."
                );

            }

            console.log(
                "STEP 3: Temporary inspection tab ready:",
                sourceTab.url
            );

        }


        // ----------------------------------------------------
        // STEP 6: VALIDATE SOURCE TAB
        // ----------------------------------------------------

        if (
            !sourceTab ||
            !sourceTab.id ||
            !sourceTab.url
        ) {

            throw new Error(
                "Browser tab could not be accessed."
            );

        }

        if (!validateURL(sourceTab.url)) {

            updateText(
                "contentResult",
                "URL analysis completed. Chrome internal pages cannot be inspected."
            );

            updateText(
                "scamProbability",
                "Scam Indicator Score: Not analyzed"
            );

            updateText(
                "contentAdvice",
                "Open a normal HTTP or HTTPS website to enable webpage content analysis."
            );

            return;
        }


        // ----------------------------------------------------
        // STEP 7: DISPLAY EXTRACTION STATUS
        // ----------------------------------------------------

        updateText(
            "contentResult",
            "Extracting webpage text, forms and links..."
        );

        console.log(
            "STEP 4: Starting webpage extraction."
        );


        // ----------------------------------------------------
        // STEP 8: EXTRACT WEBPAGE INFORMATION
        // ----------------------------------------------------

        const results = await chrome.scripting.executeScript({

            target: {
                tabId: sourceTab.id
            },

            func: () => {

                const forms = Array.from(
                    document.forms || []
                );

                const currentUrl = new URL(
                    window.location.href
                );


                // --------------------------------------------
                // FORM ANALYSIS
                // --------------------------------------------

                const getFormAction = form => {

                    try {

                        const action = new URL(
                            form.action || window.location.href,
                            window.location.href
                        );

                        return {

                            url: action,

                            isExternal:
                                action.origin !== currentUrl.origin

                        };

                    } catch {

                        return {

                            url: null,
                            isExternal: false

                        };

                    }

                };


                const formDetails = forms.map(form => ({

                    form,

                    ...getFormAction(form)

                }));


                const externalFormCount =
                    formDetails.filter(
                        item => item.isExternal
                    ).length;


                const loginCue =
                    /log\s?in|sign\s?in|authenticate|account access/i;


                const sensitiveInputPatterns =
                    /password|passcode|otp|one.?time|verification.?code|security.?code|credit.?card|card.?number|cvv|cvc|social.?security|\bssn\b|bank.?account|routing.?number|phone|email/i;


                const isSensitiveField = field => {

                    const type = String(
                        field.type || ""
                    ).toLowerCase();

                    const metadata = [

                        field.name,
                        field.id,
                        field.autocomplete,
                        field.placeholder,
                        field.getAttribute("aria-label")

                    ]
                        .filter(Boolean)
                        .join(" ");


                    return (

                        ["password", "email", "tel"].includes(type) ||

                        sensitiveInputPatterns.test(metadata)

                    );

                };


                const formHasSensitiveField = form =>

                    Array.from(
                        form.querySelectorAll(
                            "input, textarea, select"
                        )
                    ).some(isSensitiveField);



                // --------------------------------------------
                // LOGIN FORM DETECTION
                // --------------------------------------------

                const loginFormCount =
                    formDetails.filter(({ form }) => {

                        const hasPassword = Boolean(
                            form.querySelector(
                                'input[type="password"]'
                            )
                        );


                        const formText = [

                            form.id,
                            form.name,
                            form.action,
                            form.autocomplete,
                            form.innerText

                        ]
                            .filter(Boolean)
                            .join(" ");


                        const hasUsername = Boolean(
                            form.querySelector(
                                'input[type="email"], input[autocomplete*="username"], input[name*="user" i]'
                            )
                        );


                        return (

                            hasPassword ||

                            (
                                loginCue.test(formText) &&
                                hasUsername
                            )

                        );

                    }).length;



                // --------------------------------------------
                // EXTERNAL SENSITIVE FORMS
                // --------------------------------------------

                const externalPasswordFormCount =
                    formDetails.filter(
                        ({ form, isExternal }) =>

                            isExternal &&
                            Boolean(
                                form.querySelector(
                                    'input[type="password"]'
                                )
                            )

                    ).length;


                const externalSensitiveFormCount =
                    formDetails.filter(
                        ({ form, isExternal }) =>

                            isExternal &&
                            formHasSensitiveField(form)

                    ).length;



                // --------------------------------------------
                // SENSITIVE FIELD DETECTION
                // --------------------------------------------

                const sensitiveInputCount =
                    Array.from(
                        document.querySelectorAll(
                            "input, textarea"
                        )
                    ).filter(isSensitiveField).length;



                // --------------------------------------------
                // SUSPICIOUS LINK ANALYSIS
                // --------------------------------------------

                const shortenerHosts = new Set([

                    "bit.ly",
                    "t.co",
                    "tinyurl.com",
                    "tiny.cc",
                    "is.gd",
                    "ow.ly",
                    "buff.ly",
                    "cutt.ly",
                    "shorturl.at",
                    "rebrand.ly",
                    "lnkd.in"

                ]);


                const links = Array.from(
                    document.querySelectorAll("a[href]")
                ).slice(0, 500);


                let suspiciousLinkCount = 0;


                const suspiciousLinkTypes = {

                    shortener: 0,
                    credentialUrl: 0,
                    rawIp: 0,
                    punycode: 0,
                    httpDowngrade: 0

                };


                links.forEach(link => {

                    try {

                        const target = new URL(
                            link.href,
                            window.location.href
                        );


                        const targetHost =
                            target.hostname.toLowerCase()
                                .replace(/^www\./, "");


                        const isIpv4 =
                            /^(?:\d{1,3}\.){3}\d{1,3}$/.test(
                                target.hostname
                            );


                        const isIpv6 =
                            target.hostname.includes(":");


                        const isPunycode =
                            target.hostname
                                .split(".")
                                .some(label =>
                                    label.startsWith("xn--")
                                );


                        const insecureFromHttps =
                            currentUrl.protocol === "https:" &&
                            target.protocol === "http:";


                        const types = {

                            shortener:
                                shortenerHosts.has(targetHost),

                            credentialUrl:
                                Boolean(
                                    target.username ||
                                    target.password
                                ),

                            rawIp:
                                isIpv4 || isIpv6,

                            punycode:
                                isPunycode,

                            httpDowngrade:
                                insecureFromHttps

                        };


                        const matchedTypes =
                            Object.keys(types).filter(
                                type => types[type]
                            );


                        if (matchedTypes.length) {

                            suspiciousLinkCount++;

                            matchedTypes.forEach(type => {

                                suspiciousLinkTypes[type]++;

                            });

                        }

                    } catch {

                        suspiciousLinkCount++;

                    }

                });



                // --------------------------------------------
                // RETURN EXTRACTED PAGE INFORMATION
                // --------------------------------------------

                return {

                    url: window.location.href,

                    title: document.title,

                    text: document.body

                        ? document.body.innerText.substring(
                            0,
                            15000
                        )

                        : "",


                    pageSignals: {

                        url: window.location.href,

                        isHttps:
                            window.location.protocol === "https:",

                        passwordInputCount:
                            document.querySelectorAll(
                                'input[type="password"]'
                            ).length,

                        loginFormCount,

                        sensitiveInputCount,

                        externalFormCount,

                        externalPasswordFormCount,

                        externalSensitiveFormCount,

                        totalFormCount: forms.length,

                        suspiciousLinkCount,

                        suspiciousLinkTypes

                    }

                };

            }

        });


        if (requestId !== latestScanRequest) return;


        // ----------------------------------------------------
        // STEP 9: VALIDATE EXTRACTED INFORMATION
        // ----------------------------------------------------

        const pageData = results?.[0]?.result;


        console.log(
            "STEP 4: Extracted webpage data:",
            pageData
        );


        if (!pageData || !pageData.url) {

            throw new Error(
                "Unable to retrieve webpage details."
            );

        }


        if (!pageData.pageSignals) {

            throw new Error(
                "Webpage security signals could not be collected."
            );

        }


        // ----------------------------------------------------
        // STEP 10: UPDATE LIVE SECURITY INTERFACE
        // ----------------------------------------------------

        updateContentLiveStatus(
            "Webpage extracted successfully",
            "active"
        );


        renderPageSecuritySignals(
            pageData.pageSignals
        );


        updateContentAnalysisTime();


        const pageText = pageData.text || "";


        const hasInspectableSignals =

            pageData.pageSignals.totalFormCount > 0 ||

            pageData.pageSignals.suspiciousLinkCount > 0 ||

            pageData.pageSignals.passwordInputCount > 0 ||

            pageData.pageSignals.sensitiveInputCount > 0;



        // ----------------------------------------------------
        // STEP 11: CHECK WHETHER CONTENT IS AVAILABLE
        // ----------------------------------------------------

        if (
            !pageText.trim() &&
            !hasInspectableSignals
        ) {

            updateText(
                "contentResult",
                "No readable webpage text, forms or suspicious links were exposed. URL analysis completed, but page content could not be scored."
            );

            updateText(
                "scamProbability",
                "Scam Indicator Score: Not analyzed"
            );

            updateText(
                "contentAdvice",
                "The website did not expose enough readable information for content analysis."
            );

            return;

        }



        // ----------------------------------------------------
        // STEP 12: SEND WEBPAGE DATA TO BACKEND
        // ----------------------------------------------------

        console.log(
            "STEP 5: Sending webpage to content analysis API."
        );


        await analyzePageContent(
            pageData,
            scanData.eventId,
            requestId
        );


    } catch (error) {

        if (requestId !== latestScanRequest) return;


        console.error(
            "Content extraction error:",
            error
        );


        updateContentLiveStatus(
            "Webpage analysis failed",
            "error"
        );


        updateText(
            "contentResult",
            "URL analysis completed, but webpage content could not be read: " +
            error.message
        );


        updateText(
            "scamProbability",
            "Scam Indicator Score: Not analyzed"
        );


        updateText(
            "contentAdvice",
            "Check website permissions, page loading and browser access."
        );


    } finally {


        // ----------------------------------------------------
        // STEP 13: CLOSE TEMPORARY INSPECTION TAB
        // ----------------------------------------------------

        if (temporaryTabId !== null) {

            try {

                await chrome.tabs.remove(
                    temporaryTabId
                );

                console.log(
                    "STEP 6: Temporary inspection tab closed."
                );

            } catch (closeError) {

                console.warn(
                    "Could not close temporary inspection tab:",
                    closeError
                );

            }

        }

    }

}

// ============================================================
// 16. WEBPAGE CONTENT ANALYSIS API
// ============================================================

async function analyzePageContent(
    pageData,
    eventId,
    requestId
) {
    try {
        const installId = await getLocalInstallId();

        const response = await fetch(
            CONTENT_API_URL,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url: pageData.url,
                    title: pageData.title,
                    content: pageData.text,
                    pageSignals: pageData.pageSignals || {},
                    installId,
                    eventId
                }),
                signal: AbortSignal.timeout(30000)
            }
        );

        let data;

        try {
            data = await response.json();
        } catch {
            throw new Error(
                "Content analysis backend returned invalid JSON."
            );
        }

        if (requestId !== latestScanRequest) return;

        if (!response.ok || !data.success) {
            throw new Error(
                data.error || "Content analysis failed."
            );
        }

        console.log(
            "STEP 6: Content analysis completed.",
            data
        );

        displayContentAnalysis(data);


    } catch (error) {
        if (requestId !== latestScanRequest) return;

        console.error(
            "Content analysis error:",
            error
        );

        updateText(
            "contentResult",
            "Content analysis failed: " + error.message
        );

        updateText(
            "scamProbability",
            "Scam Indicator Score: Unavailable"
        );

        updateText(
            "contentAdvice",
            "Check the backend connection and the analyze-content endpoint."
        );
        latestContentAlertData = null;
        renderSecurityAlertCenter(latestUrlScanData, null);
    }
}

// ============================================================
// CONTENT ANALYSIS - DYNAMIC UI HELPERS
// ============================================================


// ------------------------------------------------------------
// 1. LIVE ANALYSIS STATUS
// ------------------------------------------------------------

function updateContentLiveStatus(status, state = "active") {

    updateText("contentLiveStatus", status);

    const indicator = getElement("contentLiveIndicator");

    if (indicator) {

        indicator.classList.remove(
            "active",
            "warning",
            "danger"
        );

        if (state) {
            indicator.classList.add(state);
        }
    }
}


// ------------------------------------------------------------
// 2. LAST ANALYSIS TIME
// ------------------------------------------------------------

function updateContentAnalysisTime() {

    const now = new Date();

    updateText(
        "contentLastAnalyzed",
        `Last checked: ${now.toLocaleTimeString()}`
    );
}


// ------------------------------------------------------------
// 3. PAGE SECURITY SIGNALS
// ------------------------------------------------------------

function renderPageSecuritySignals(pageSignals = {}) {

    updateText(
        "loginFormCount",
        pageSignals.loginFormCount ?? 0
    );

    updateText(
        "sensitiveFieldCount",
        pageSignals.sensitiveInputCount ?? 0
    );

    updateText(
        "suspiciousLinkCount",
        pageSignals.suspiciousLinkCount ?? 0
    );

    updateText(
        "externalFormCount",
        pageSignals.externalFormCount ?? 0
    );

}


// ------------------------------------------------------------
// 4. CONTENT DETECTION CATEGORIES
// ------------------------------------------------------------

function renderContentCategories(categories = []) {

    const container = getElement("contentCategories");

    if (!container) return;

    container.replaceChildren();

    if (!Array.isArray(categories) || !categories.length) {

        const tag = document.createElement("span");

        tag.className = "category-tag";
        tag.textContent = "No configured categories detected";

        container.appendChild(tag);

        return;
    }

    categories.forEach(category => {

        const tag = document.createElement("span");

        tag.className = "category-tag";

        // Support both strings and objects returned by the backend.
        if (typeof category === "string") {

            tag.textContent = category;

        } else {

            tag.textContent =
                category.name ||
                category.category ||
                category.label ||
                "Detected indicator";

        }

        container.appendChild(tag);

    });

}


// ------------------------------------------------------------
// 5. RESET CONTENT ANALYSIS UI
// ------------------------------------------------------------

function resetContentAnalysisUI() {

    updateContentLiveStatus(
        "Waiting for webpage analysis",
        ""
    );

    updateText(
        "contentLastAnalyzed",
        "Not analyzed yet"
    );

    updateText(
        "contentThreatLevel",
        "Awaiting Analysis"
    );

    updateText(
        "scamProbability",
        "Not analyzed"
    );

    updateText(
        "contentResult",
        "Scan a webpage to analyze its content for potential threats."
    );

    updateText(
        "contentAdvice",
        "Review the webpage before entering passwords, OTPs or payment information."
    );

    setMeter("contentMeter", 0);

    const threat = getElement("contentThreatLevel");

    if (threat) {
        threat.classList.remove(
            "safe",
            "suspicious",
            "dangerous"
        );
    }

    renderContentCategories([]);

    renderList(
        "contentEvidence",
        [],
        "No webpage evidence collected yet."
    );

    renderPageSecuritySignals({});

}


// ============================================================
// 17. DISPLAY CONTENT ANALYSIS RESULTS
// ============================================================

function displayContentAnalysis(data) {

    const result = data.result || {};
    latestContentAlertData = data;

    updateContentLiveStatus(
        "Content analysis completed",
        "active"
    );

    updateContentAnalysisTime();

    renderContentCategories(
        data.categories || []
    );

    // ============================================
    // VALIDATE CONTENT INDICATOR SCORE
    // ============================================

    const rawScore = data.scamProbability;

    const score =
        rawScore === null ||
        rawScore === undefined ||
        rawScore === ""
            ? NaN
            : Number(rawScore);

   if (!Number.isFinite(score)) {

    updateContentLiveStatus(
    "Content score unavailable",
    "warning"
);

updateText(
    "contentThreatLevel",
    "Not Assessed"
);

    latestContentRiskScore = null;

    updateText(
        "contentResult",
        "Content analysis returned no valid indicator score."
    );

    updateText(
        "scamProbability",
        "Scam Indicator Score: Unavailable"
    );

    setMeter(
        "contentMeter",
        0
    );

    renderList(
        "contentEvidence",
        [],
        "No valid content evidence is available."
    );

    updateText(
        "contentAdvice",
        "The backend did not return a valid content indicator score. Webpage content risk could not be assessed."
    );

    updateText("contentIndicatorScore", "Unavailable");
updateText("contentRiskClassification", "Not Assessed");
updateText("contentUrlTrust", "--/100");
updateText("contentOverallRisk", "Not Assessed");
    latestContentAlertData = null;
    renderSecurityAlertCenter(latestUrlScanData, null);
    return;
}

const indicatorMeter = getElement("contentIndicatorMeter");

if (indicatorMeter) {
    indicatorMeter.style.width = "0%";
}

[
    getElement("contentRiskClassification"),
    getElement("contentOverallRisk")
].forEach(element => {
    if (!element) return;

    element.classList.remove(
        "safe",
        "suspicious",
        "dangerous"
    );

    element.classList.add("pending");
});

    const probability = Math.max(
        0,
        Math.min(100, score)
    );

    latestContentRiskScore = probability;

    // ============================================
    // VALIDATE URL RISK SCORE
    // ============================================

    const rawUrlScore = Number(latestUrlRiskScore);

    const urlRiskScore = Number.isFinite(rawUrlScore)
        ? Math.max(0, Math.min(100, rawUrlScore))
        : 0;

    // ============================================
    // EXTRACT CONTENT EVIDENCE
    // ============================================

    const indicators = Array.isArray(data.indicators)
        ? data.indicators
        : [];

    const categories = Array.isArray(data.categories)
        ? data.categories
        : [];

    const signals = Array.isArray(data.signals)
        ? data.signals
        : [];

    // ============================================
    // DISPLAY CONTENT ANALYSIS
    // ============================================

    updateText(
        "contentResult",
        `${result.classification || "Analysis completed"} · ${data.url || "Current page"}`
    );

    renderList(
        "contentEvidence",
        [
            ...categories.map(value => {
    const categoryName =
        typeof value === "string"
            ? value
            : value.name ||
              value.category ||
              value.label ||
              "Detected indicator";

    return `Risk category: ${categoryName}`;
}),

            ...indicators.map(
                value => `Matched phrase: "${value}"`
            ),

            ...signals.map(
                value => `Page structure: ${value}`
            )
        ],
        "No configured text, form, link or brand-mismatch indicators were detected. This is not proof the page is safe."
    );

    updateText(
        "scamProbability",
        `${Math.round(probability)}/100`
    );

    setMeter(
        "contentMeter",
        probability
    );

    // ============================================
    // CONTENT ADVICE
    // ============================================

    let advice =
        "No configured indicators were detected. This does not prove the page is safe. Verify the website before sharing sensitive information.";

    if (probability >= 70) {

        advice =
            "High webpage content indicator score. Do not enter passwords, OTPs or payment details. Verify the website through its official address.";

    } else if (probability >= 35) {

        advice =
            "Several webpage warning indicators were detected. Verify the domain and the page's requests before continuing.";

    } else if (probability > 0) {

        advice =
            "A limited webpage warning indicator was detected. Review the evidence and check the page context before acting.";
    }

    updateText(
        "contentAdvice",
        advice
    );

    // ============================================
    // INDEPENDENT RISK CLASSIFICATION
    // ============================================

    // URL model risk classification.
    function getRiskLevel(score) {

        if (score >= 70) {
            return "Dangerous";
        }

        if (score >= 35) {
            return "Suspicious";
        }

        return "Safe";
    }

    function normalizeRiskLevel(level, score) {

    const normalized = String(level || "").toLowerCase();

    if (
        normalized.includes("danger") ||
        normalized.includes("high")
    ) {
        return "Dangerous";
    }

    if (
        normalized.includes("suspicious") ||
        normalized.includes("review") ||
        normalized.includes("medium")
    ) {
        return "Suspicious";
    }

    if (
        normalized.includes("safe") ||
        normalized.includes("low")
    ) {
        return "Safe";
    }

    return getRiskLevel(score);
}

const urlRiskLevel = normalizeRiskLevel(
    latestUrlRiskLevel,
    urlRiskScore
);

    // Webpage content indicator classification.
    // These are screening thresholds, not calibrated probabilities.
    const contentRiskLevel = getRiskLevel(probability);

    // ============================================
    // OVERALL RISK CLASSIFICATION
    // ============================================

    const riskPriority = {
        Safe: 0,
        Suspicious: 1,
        Dangerous: 2
    };

    const combinedRisk =
        riskPriority[urlRiskLevel] >= riskPriority[contentRiskLevel]
            ? urlRiskLevel
            : contentRiskLevel;

    // Display overall threat classification.

updateText(
    "contentThreatLevel",
    combinedRisk
);

const threatElement = getElement("contentThreatLevel");

if (threatElement) {

    threatElement.classList.remove(
        "safe",
        "suspicious",
        "dangerous"
    );

    threatElement.classList.add(
        combinedRisk.toLowerCase()
    );
}    

    // ============================================
    // URL-BASED TRUST INDICATOR
    // ============================================

    // Trust score is derived only from the URL model.
    // It is not a combined URL + content probability.

    const urlTrustScore = 100 - urlRiskScore;

    updateText(
        "trustValue",
        `${Math.round(urlTrustScore)}/100`
    );

    setMeter(
        "trustMeter",
        urlTrustScore
    );

    updateText(
        "trustDescription",
        `URL trust estimate: 100 minus combined URL risk (${Math.round(urlRiskScore)}/100). Model and structural URL risk are combined; webpage content indicators are assessed separately. This score does not guarantee safety.`
    );

    // ============================================
    // DISPLAY OVERALL RISK
    // ============================================

    updateText(
        "riskLevel",
        combinedRisk
    );

    updateText(
        "websiteStatus",
        combinedRisk
    );

    setRiskColor(combinedRisk);



    // Risk meter represents classification severity,
    // not a combined probability.
    const riskMeterValue = {
        Safe: 20,
        Suspicious: 55,
        Dangerous: 85
    }[combinedRisk];

    setMeter(
        "riskMeter",
        riskMeterValue
    );

    updateText(
        "riskDescription",
        `Overall classification: ${combinedRisk}. URL risk: ${Math.round(urlRiskScore)}/100 (${urlRiskLevel}); webpage content indicator score: ${Math.round(probability)}/100 (${contentRiskLevel}). The content indicator score is not a calibrated probability.`
    );

    // Security Alert Centre receives the actual URL and content outputs.
    const warningRisk = combinedRisk;
    if (warningRisk === "Dangerous") {
        showSecurityWarning("Dangerous risk indicators were returned by URL or webpage analysis. Avoid entering sensitive information.", "high");
    } else if (warningRisk === "Suspicious") {
        showSecurityWarning("Suspicious URL or webpage indicators were returned. Review the evidence before interacting.", "suspicious");
    } else if (urlRiskLevel === "Safe") {
        const warning = getElement("securityWarning");
        if (warning) warning.hidden = true;
    }

 // ============================================
// UPDATE CONTENT RISK SUMMARY UI
// ============================================

// Content indicator score
updateText(
    "contentIndicatorScore",
    Math.round(probability)
);

// Content score visual meter
const contentIndicatorMeter = getElement("contentIndicatorMeter");

if (contentIndicatorMeter) {
    contentIndicatorMeter.style.width =
        `${Math.round(probability)}%`;
}

// Content risk classification
updateText(
    "contentRiskClassification",
    contentRiskLevel
);

// URL trust indicator
updateText(
    "contentUrlTrust",
    Math.round(urlTrustScore)
);

// Overall risk classification
updateText(
    "contentOverallRisk",
    combinedRisk
);

// Apply risk colours
const contentRiskElement = getElement("contentRiskClassification");
const overallRiskElement = getElement("contentOverallRisk");

[contentRiskElement, overallRiskElement].forEach(element => {

    if (!element) return;

    element.classList.remove(
        "safe",
        "suspicious",
        "dangerous",
        "pending"
    );

    element.classList.add(
        combinedRisk === "Safe" ? "safe" :
        combinedRisk === "Suspicious" ? "suspicious" :
        "dangerous"
    );
});
    // ============================================
    // UPDATE AI RECOMMENDATIONS
    // ============================================

    displayRecommendations({
        riskLevel: combinedRisk
    });

    renderSecurityAlertCenter(latestUrlScanData, data);
    if (getElement("alertLatestCard")?.dataset.severity === "none") {
        const warning = getElement("securityWarning");
        if (warning) warning.hidden = true;
    }

    // ============================================
    // DEBUG INFORMATION
    // ============================================

    console.log(
        "Sentinel AI Content Analysis:",
        {
            urlRiskScore,
            urlRiskLevel,
            contentIndicatorScore: probability,
            contentRiskLevel,
            urlTrustScore,
            overallRisk: combinedRisk
        }
    );
}


// ============================================================
// 18. CYBER TWIN — PROFILE
// ============================================================

async function loadCyberProfile() {
    try {
        const installId = await getLocalInstallId();

        const response = await fetch(
            `${PROFILE_API_URL}?installId=${encodeURIComponent(installId)}`
        );

        const profile = await response.json();

        if (!response.ok || !profile.success) {
            throw new Error(
                profile.error || "Profile unavailable."
            );
        }

        renderCyberProfile(profile);

    } catch (error) {
        console.error(
            "Cyber profile error:",
            error
        );

        updateText(
            "cyberRiskDescription",
            "Profile unavailable: " + error.message
        );

        updateText(
            "behaviorResult",
            "Local behavior history is unavailable. Start the backend to load it."
        );
    }
}

let currentCyberTwinProfile = null;

function cyberTwinDate(value) {
    if (!value) return null;
    const date = new Date(String(value).replace(" ", "T") + "Z");
    return Number.isNaN(date.getTime()) ? null : date;
}

function renderCyberTwinDimensions(dimensions = {}) {
    const container = getElement("twinDimensions");
    if (!container) return;
    const labels = {
        phishing: "Phishing Exposure",
        suspiciousDomain: "Suspicious Domain Exposure",
        unsafeConnection: "Unsafe Connection Exposure",
        brandImpersonation: "Brand Impersonation Exposure",
        suspiciousContent: "Suspicious Content Exposure",
        downloadRisk: "Download Risk Exposure"
    };
    container.replaceChildren();
    Object.entries(labels).forEach(([key, label]) => {
        const result = dimensions[key] || { status: "Insufficient Data", score: null };
        const row = document.createElement("div");
        row.className = "twin-dimension";
        const heading = document.createElement("div");
        const title = document.createElement("strong");
        title.textContent = label;
        const status = document.createElement("span");
        status.textContent = result.score == null ? "Insufficient Data" : `${result.status} · ${result.exposed}/${result.measured} scans`;
        heading.append(title, status);
        const track = document.createElement("div");
        track.className = "twin-dimension-track";
        const fill = document.createElement("span");
        fill.style.width = `${Math.max(0, Math.min(100, Number(result.score) || 0))}%`;
        fill.classList.toggle("has-data", result.score != null);
        track.appendChild(fill);
        row.append(heading, track);
        container.appendChild(row);
    });
}

function getFilteredCyberTwinEvents(events) {
    const filter = getElement("cyberTwinHistoryFilter")?.value || "all";
    if (filter === "all") return events;
    const now = new Date();
    const start = new Date(now);
    if (filter === "today") start.setHours(0, 0, 0, 0);
    else start.setDate(start.getDate() - Number(filter) + 1);
    return events.filter(item => {
        const date = cyberTwinDate(item.date);
        return date && date >= start && date <= now;
    });
}

function renderCyberTwinTimeline(events) {
    const list = getElement("cyberTwinHistory");
    const chart = getElement("twinTrendChart");
    const filtered = getFilteredCyberTwinEvents(events);
    if (chart) {
        chart.replaceChildren();
        const buckets = new Map();
        [...filtered].reverse().forEach(item => {
            const date = cyberTwinDate(item.date);
            if (!date) return;
            const key = date.toLocaleDateString();
            const bucket = buckets.get(key) || { safe: 0, suspicious: 0, dangerous: 0 };
            const statusKey = String(item.classification || "safe").toLowerCase();
            bucket[statusKey] = (bucket[statusKey] || 0) + 1;
            buckets.set(key, bucket);
        });
        [...buckets.entries()].slice(-10).forEach(([date, counts]) => {
            const group = document.createElement("div");
            group.className = "twin-chart-day";
            const bars = document.createElement("div");
            bars.className = "twin-chart-bars";
            [["safe", "safe"], ["suspicious", "suspicious"], ["dangerous", "dangerous"]].forEach(([key, klass]) => {
                const bar = document.createElement("i");
                bar.className = `twin-bar ${klass}`;
                bar.style.height = `${Math.min(42, (counts[key] || 0) * 12)}px`;
                bar.hidden = !counts[key];
                bar.title = `${key}: ${counts[key] || 0}`;
                bars.appendChild(bar);
            });
            const label = document.createElement("small");
            label.textContent = date;
            group.append(bars, label);
            chart.appendChild(group);
        });
        if (!buckets.size) chart.textContent = "No scans in this time range.";
    }
    if (!list) return;
    list.replaceChildren();
    filtered.slice(0, 30).forEach(item => {
        const row = document.createElement("li");
        row.className = "history-item";
        const heading = document.createElement("strong");
        heading.textContent = item.hostname || "Unknown hostname";
        const detail = document.createElement("span");
        const date = cyberTwinDate(item.date)?.toLocaleString() || "Date unavailable";
        const categories = Array.isArray(item.threatCategories) ? item.threatCategories : [];
        detail.textContent = `${item.classification || "Scanned"} · URL ${Number(item.riskScore) || 0}/100` +
            (item.contentScore == null ? "" : ` · Page ${item.contentScore}/100`) +
            (categories.length ? ` · Indicators: ${categories.join(", ")}` : "") +
            (item.seenBefore ? " · Seen previously" : "") + ` · ${date}`;
        row.append(heading, detail);
        if (item.eventId) {
            const remove = document.createElement("button");
            remove.type = "button";
            remove.className = "twin-delete-event";
            remove.textContent = "Delete record";
            remove.addEventListener("click", () => deleteCyberTwinEvent(item.eventId));
            row.appendChild(remove);
        }
        list.appendChild(row);
    });
    if (!filtered.length) {
        const empty = document.createElement("li");
        empty.className = "history-empty";
        empty.textContent = events.length ? "No scans match this time range." : "No scans recorded yet. Run a scan to begin the profile.";
        list.appendChild(empty);
    }
}

async function deleteCyberTwinEvent(eventId) {
    if (!confirm("Delete this scan record from the local Cyber Twin history?")) return;
    try {
        const installId = await getLocalInstallId();
        const response = await fetch(`${PROFILE_API_URL}/events/${encodeURIComponent(eventId)}`, {
            method: "DELETE", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ installId })
        });
        const profile = await response.json();
        if (!response.ok || !profile.success) throw new Error(profile.error || "Could not delete record.");
        renderCyberProfile(profile);
    } catch (error) {
        updateText("cyberTwinProfile", `Could not delete history record: ${error.message}`);
    }
}

function pdfTextSafe(value) {
    return String(value ?? "")
        .replace(/[\u2010-\u2015]/g, "-")
        .replace(/[\u2018\u2019]/g, "'")
        .replace(/[\u201c\u201d]/g, '"')
        .replace(/\u2022/g, "-")
        .replace(/[^\x20-\x7E]/g, "?");
}

function pdfEscape(value) {
    return pdfTextSafe(value).replace(/([\\()])/g, "\\$1");
}

function wrapPdfText(value, maxChars = 58) {
    const words = pdfTextSafe(value).split(/\s+/);
    const lines = [];
    let line = "";
    for (const word of words) {
        const next = line ? `${line} ${word}` : word;
        if (next.length > maxChars && line) {
            lines.push(line);
            line = word;
        } else {
            line = next;
        }
    }
    if (line) lines.push(line);
    return lines.length ? lines : [""];
}

async function exportCyberTwinData() {
    if (!currentCyberTwinProfile) return;
    const profile = currentCyberTwinProfile;
    const events = getFilteredCyberTwinEvents(Array.isArray(profile.history) ? profile.history : []);
    const dimensions = profile.dimensions || {};
    const generatedAt = new Date().toLocaleString();
    const reportLines = [];
    const section = text => reportLines.push({ text: pdfTextSafe(text), section: true });
    const line = text => wrapPdfText(text).forEach(textLine => reportLines.push({ text: textLine }));

    section("CYBER TWIN SECURITY SUMMARY");
    line(`Generated: ${generatedAt}`);
    line(`Profile: ${profile.profileLevel || profile.riskLevel || "No history"}`);
    line(`Personal Cybersecurity Score: ${profile.personalSecurityScore == null ? "Insufficient Data" : `${profile.personalSecurityScore}/100`}`);
    line(`Cyber Risk Score: ${profile.cyberRiskScore ?? "Not available"}/100`);
    line(`Scans in profile window: ${profile.scanCount || 0} (latest 30 saved scans)`);
    line(`Safe: ${profile.safeScans || 0}    Suspicious: ${profile.suspiciousScans || 0}    Dangerous: ${profile.dangerousScans || 0}`);
    line(`Unique hostnames: ${profile.uniqueHostnames || 0}    Unique elevated hostnames: ${profile.uniqueSuspiciousHostnames || 0}`);
    line(`Repeated elevated encounters: ${profile.repeatedSuspiciousEncounters || 0}`);
    line(`Historical trend: ${profile.trend?.status || "Insufficient Data"} - ${profile.trend?.description || "No trend summary available."}`);
    reportLines.push({ text: "" });

    section("RISK EXPOSURE BREAKDOWN");
    const dimensionNames = {
        phishing: "Phishing exposure",
        suspiciousDomain: "Suspicious domain exposure",
        unsafeConnection: "Unsafe connection exposure",
        brandImpersonation: "Brand impersonation exposure",
        suspiciousContent: "Suspicious content exposure",
        downloadRisk: "Download risk exposure"
    };
    Object.entries(dimensionNames).forEach(([key, label]) => {
        const item = dimensions[key] || {};
        line(`${label}: ${item.score == null ? "Insufficient Data" : `${item.status} (${item.exposed}/${item.measured} scans)`}`);
    });
    reportLines.push({ text: "" });

    section("OBSERVED SECURITY PATTERNS");
    (Array.isArray(profile.behaviorInsights) && profile.behaviorInsights.length
        ? profile.behaviorInsights
        : ["No recorded behavior insights."]).forEach(line);
    reportLines.push({ text: "" });

    section("PREVIOUSLY ENCOUNTERED THREATS");
    const threats = Array.isArray(profile.threatMemory) ? profile.threatMemory : [];
    if (!threats.length) line("No repeated elevated hostnames recorded.");
    threats.forEach(item => {
        line(`${item.hostname} - ${item.encounters} elevated encounter(s); latest status ${item.latestStatus || item.lastClassification}, URL risk ${item.latestRiskScore ?? item.riskScore}/100.`);
        line(`First elevated detection: ${cyberTwinDate(item.firstDetected)?.toLocaleString() || "Unknown"}; last elevated detection: ${cyberTwinDate(item.lastElevated)?.toLocaleString() || "Unknown"}.`);
        if (Array.isArray(item.categories) && item.categories.length) line(`Indicators: ${item.categories.join(", ")}.`);
    });
    reportLines.push({ text: "" });

    section(`YOUR SECURITY JOURNEY (${events.length} SCAN RECORDS)`);
    if (!events.length) line("No scan records in the selected time range.");
    events.forEach(item => {
        line(`${cyberTwinDate(item.date)?.toLocaleString() || "Unknown date"} | ${item.hostname || "Unknown hostname"} | ${item.classification || "Scanned"}`);
        line(`URL risk ${Number(item.riskScore) || 0}/100${item.contentScore == null ? "" : ` | Page indicator score ${item.contentScore}/100`}${item.seenBefore ? " | Hostname seen before" : ""}`);
        const categories = Array.isArray(item.threatCategories) ? item.threatCategories : [];
        if (categories.length) line(`Recorded indicators: ${categories.join(", ")}`);
        reportLines.push({ text: "" });
    });

    reportLines.push({ text: "This report covers explicit scans saved in Sentinel AI's local backend database. It does not include full URL paths or webpage text. Historical detections are not proof of current risk." });

    const logo = new Image();
    logo.src = chrome.runtime.getURL("assets/sentinel-mark.png");
    await new Promise(resolve => {
        logo.onload = resolve;
        logo.onerror = resolve;
    });
    const canvas = document.createElement("canvas");
    canvas.width = 96;
    canvas.height = 96;
    const context = canvas.getContext("2d");
    context.fillStyle = "#ffffff";
    context.fillRect(0, 0, canvas.width, canvas.height);
    if (logo.complete && logo.naturalWidth) context.drawImage(logo, 0, 0, canvas.width, canvas.height);
    else {
        context.fillStyle = "#34244c";
        context.fillRect(0, 0, canvas.width, canvas.height);
        context.fillStyle = "#ffffff";
        context.font = "bold 42px Arial";
        context.fillText("S", 31, 60);
    }
    const jpegData = atob(canvas.toDataURL("image/jpeg", 0.9).split(",")[1]);

    const pageHeight = 595;
    const pageWidth = 420;
    const pageCapacity = 34;
    const pages = [];
    for (let index = 0; index < reportLines.length; index += pageCapacity) {
        pages.push(reportLines.slice(index, index + pageCapacity));
    }
    const objects = [];
    const setObject = (id, body) => { objects[id] = body; };
    setObject(1, "<< /Type /Catalog /Pages 2 0 R >>");
    setObject(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    setObject(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");
    setObject(5, `<< /Type /XObject /Subtype /Image /Width 96 /Height 96 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpegData.length} >>\nstream\n${jpegData}\nendstream`);

    const pageIds = pages.map((_, index) => 6 + index * 2);
    setObject(2, `<< /Type /Pages /Kids [${pageIds.map(id => `${id} 0 R`).join(" ")}] /Count ${pages.length} >>`);
    pages.forEach((pageLines, pageIndex) => {
        const pageId = pageIds[pageIndex];
        const contentId = pageId + 1;
        const commands = [
            "1 1 1 rg 0 0 420 595 re f",
            "0.18 0.12 0.27 rg",
            "q 36 0 0 36 30 540 cm /Im1 Do Q",
            "BT /F2 18 Tf 1 0 0 1 78 560 Tm (Sentinel AI) Tj ET",
            "BT /F1 8 Tf 1 0 0 1 78 545 Tm (CYBER TWIN SECURITY REPORT) Tj ET",
            "0.7 G 30 532 m 390 532 l S"
        ];
        let y = 515;
        pageLines.forEach(item => {
            if (item.section) {
                commands.push(`0.20 0.13 0.30 rg BT /F2 10 Tf 1 0 0 1 30 ${y} Tm (${pdfEscape(item.text)}) Tj ET`);
                y -= 15;
            } else if (item.text) {
                commands.push(`0.12 0.12 0.16 rg BT /F1 8 Tf 1 0 0 1 30 ${y} Tm (${pdfEscape(item.text)}) Tj ET`);
                y -= 11;
            } else {
                y -= 5;
            }
        });
        commands.push(`0.7 G 30 31 m 390 31 l S`);
        commands.push(`0.35 0.32 0.4 rg BT /F1 7 Tf 1 0 0 1 30 19 Tm (Sentinel AI | Explicit scan history | Page ${pageIndex + 1} of ${pages.length}) Tj ET`);
        const stream = commands.join("\n");
        setObject(pageId, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> /XObject << /Im1 5 0 R >> >> /Contents ${contentId} 0 R >>`);
        setObject(contentId, `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
    });

    let pdf = "%PDF-1.4\n";
    const offsets = [0];
    for (let id = 1; id < objects.length; id++) {
        if (!objects[id]) continue;
        offsets[id] = pdf.length;
        pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
    }
    const xrefOffset = pdf.length;
    pdf += `xref\n0 ${objects.length}\n0000000000 65535 f \n`;
    for (let id = 1; id < objects.length; id++) {
        pdf += `${String(offsets[id] || 0).padStart(10, "0")} 00000 ${offsets[id] ? "n" : "f"} \n`;
    }
    pdf += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
    const bytes = new Uint8Array(pdf.length);
    for (let index = 0; index < pdf.length; index++) bytes[index] = pdf.charCodeAt(index) & 0xff;
    const url = URL.createObjectURL(new Blob([bytes], { type: "application/pdf" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "sentinel-ai-cyber-twin-slip.pdf";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function normalizeCyberTwinProfile(profile) {
    const events = Array.isArray(profile.history) ? profile.history : [];
    const rows = events.map(event => {
        const score = event.combinedScore != null && Number.isFinite(Number(event.combinedScore))
            ? Number(event.combinedScore)
            : Math.max(Number(event.riskScore) || 0, Number(event.contentScore) || 0);
        const rawClass = String(event.classification || "").toLowerCase();
        const classification = rawClass === "safe" ? "Safe"
            : rawClass === "suspicious" ? "Suspicious"
                : rawClass === "dangerous" ? "Dangerous"
                    : score >= 70 ? "Dangerous" : score >= 35 ? "Suspicious" : "Safe";
        const checks = Array.isArray(event.urlIndicators) ? event.urlIndicators : [];
        const status = event.urlStatus || Object.fromEntries(checks.filter(item => item?.key).map(item => [item.key, item.status]));
        return {
            ...event,
            combinedScore: score,
            classification,
            urlIndicators: checks,
            urlStatus: status,
            contentCategories: Array.isArray(event.contentCategories) ? event.contentCategories : [],
            contentSignals: Array.isArray(event.contentSignals) ? event.contentSignals : [],
            suspiciousKeys: Array.isArray(event.suspiciousKeys) ? event.suspiciousKeys : [],
            isElevated: event.isElevated ?? score >= 35
        };
    });
    const hosts = new Set(rows.map(item => item.hostname).filter(Boolean));
    const elevatedHosts = new Map();
    rows.forEach(item => {
        if (item.isElevated) elevatedHosts.set(item.hostname, (elevatedHosts.get(item.hostname) || 0) + 1);
    });
    const counts = {
        safe: rows.filter(item => item.classification === "Safe").length,
        suspicious: rows.filter(item => item.classification === "Suspicious").length,
        dangerous: rows.filter(item => item.classification === "Dangerous").length
    };
    const repeated = [...elevatedHosts.values()].reduce((sum, count) => sum + Math.max(0, count - 1), 0);
    const dimension = (relevant, flagged) => {
        const subset = rows.filter(relevant);
        if (!subset.length) return { status: "Insufficient Data", score: null, exposed: 0, measured: 0 };
        const exposed = subset.filter(flagged).length;
        return { status: exposed ? "Exposure Recorded" : "No Recorded Exposure", score: Math.round(exposed * 100 / subset.length), exposed, measured: subset.length };
    };
    const structuralKeys = ["ip", "subdomains", "domain", "domain_structure", "punycode"];
    const derivedDimensions = {
        phishing: dimension(() => true, item => item.combinedScore >= 35 || item.urlStatus.model === "review"),
        suspiciousDomain: dimension(item => structuralKeys.some(key => key in item.urlStatus), item => structuralKeys.some(key => item.urlStatus[key] === "review")),
        unsafeConnection: dimension(item => "transport" in item.urlStatus, item => item.urlStatus.transport === "review"),
        brandImpersonation: dimension(item => "impersonation" in item.urlStatus, item => item.urlStatus.impersonation === "review"),
        suspiciousContent: dimension(item => item.contentScore != null, item => Number(item.contentScore) > 0),
        downloadRisk: dimension(item => item.contentScore != null, item => [...item.contentSignals, ...item.contentCategories].some(value => /download|suspicious link/i.test(String(value))))
    };
    const chronological = [...rows].reverse();
    let trend = { status: "Insufficient Data", description: "Record at least four scans to compare earlier and more recent exposure." };
    if (chronological.length >= 4) {
        const middle = Math.floor(chronological.length / 2);
        const avg = list => list.reduce((total, item) => total + item.combinedScore, 0) / list.length;
        const change = avg(chronological.slice(middle)) - avg(chronological.slice(0, middle));
        trend.status = change >= 5 ? "Increasing" : change <= -5 ? "Improving" : "Stable";
        trend.description = trend.status === "Increasing"
            ? "Recent recorded scans have higher average risk indicators than earlier scans."
            : trend.status === "Improving"
                ? "Recent recorded scans have lower average risk indicators than earlier scans."
                : "Recent and earlier recorded scans have similar average risk indicators.";
    }
    let totalWeight = 0;
    const risk = rows.reduce((sum, item, index) => {
        const weight = 1 / (index + 1);
        totalWeight += weight;
        return sum + item.combinedScore * weight;
    }, 0);
    const riskScore = profile.cyberRiskScore == null ? (totalWeight ? Math.round(risk / totalWeight) : 0) : Number(profile.cyberRiskScore);
    const memory = [...elevatedHosts.keys()].map(hostname => {
        const flagged = rows.filter(item => item.hostname === hostname && item.isElevated);
        const latest = rows.find(item => item.hostname === hostname);
        return { hostname, encounters: flagged.length, firstDetected: flagged[flagged.length - 1]?.date, lastElevated: flagged[0]?.date, lastSeen: latest?.date, latestStatus: latest?.classification, latestRiskScore: latest?.combinedScore, categories: [...new Set(flagged.flatMap(item => [...item.suspiciousKeys, ...item.contentCategories]))] };
    });
    const coachingPlan = [];
    if (repeated) {
        const priorHost = memory[0]?.hostname || "a hostname in your history";
        coachingPlan.push({ priority: "High", title: "Pause before returning to a flagged hostname", observation: "Your history includes " + repeated + " repeat elevated encounter(s), including " + priorHost + ".", action: "Before signing in or paying, open the brand's address from a trusted bookmark or type its official address yourself. Re-scan because an earlier warning is historical evidence, not its current verdict.", evidence: repeated + " repeated elevated encounter(s)" });
    }
    if (derivedDimensions.brandImpersonation.exposed) {
        const count = derivedDimensions.brandImpersonation.exposed;
        coachingPlan.push({ priority: "High", title: "Check the registered domain before signing in", observation: "Possible brand lookalikes appeared in " + count + " of your recorded scan(s).", action: "Read the hostname from right to left and confirm the registered domain belongs to the real service. A familiar brand word in a subdomain or page title is not proof of ownership.", evidence: count + " possible brand indicator(s)" });
    }
    if (derivedDimensions.unsafeConnection.exposed) {
        const count = derivedDimensions.unsafeConnection.exposed;
        coachingPlan.push({ priority: "High", title: "Keep sensitive details off HTTP pages", observation: count + " scanned page(s) used an unencrypted HTTP connection.", action: "Do not enter passwords, payment details, or one-time codes on an HTTP page. HTTPS encrypts a connection but does not establish that a site is legitimate.", evidence: count + " HTTP finding(s)" });
    }
    if (derivedDimensions.suspiciousContent.exposed) {
        const count = derivedDimensions.suspiciousContent.exposed;
        coachingPlan.push({ priority: "Review", title: "Slow down on urgent requests", observation: "Content indicators were recorded on " + count + " analysed page(s).", action: "Treat urgent payment, account recovery, or verification language as a reason to verify through the service's official app or contact channel. Page phrases alone do not prove a scam.", evidence: count + " content indicator result(s)" });
    }
    if (trend.status === "Increasing") {
        coachingPlan.push({ priority: "Review", title: "Add a verification pause to your next scans", observation: trend.description, action: "Before continuing on an unfamiliar site, check its registered domain and navigate to the service independently instead of following an urgent link.", evidence: "Increasing historical scan trend" });
    }
    if (!coachingPlan.length && rows.length >= 3) {
        coachingPlan.push({ priority: "Keep going", title: "Keep the verification habit", observation: "Recent scans show few strong indicators in the checks that were available.", action: "Continue checking the registered domain and page context before trusting a site. Treat model scores as screening signals, not guarantees.", evidence: rows.length + " recent scan(s); no repeated elevated pattern identified" });
    }
    if (!coachingPlan.length) {
        coachingPlan.push({ priority: "Start here", title: "Build a useful security profile", observation: "There is not enough recorded scan history to identify a personal pattern yet.", action: "Scan a few websites you want to check. When page analysis is available, include it so the coach can use both URL and page indicators.", evidence: rows.length + " recent scan(s) recorded" });
    }
    rows.forEach((item, index) => {
        item.seenBefore = rows.slice(index + 1).some(older => older.hostname === item.hostname);
        item.seenBeforeElevated = rows.slice(index + 1).some(older => older.hostname === item.hostname && older.isElevated);
        item.threatCategories = [...item.suspiciousKeys, ...item.contentCategories];
    });
    const countValue = (key, fallback) => {
        const value = Number(profile[key]);
        return profile[key] == null || (rows.length && value === 0 && fallback > 0) ? fallback : value;
    };
    const apiInsights = Array.isArray(profile.behaviorInsights)
        ? profile.behaviorInsights.map(value => String(value).trim()).filter(value => value && value !== "-")
        : [];
    return {
        ...profile,
        history: rows,
        scanCount: countValue("scanCount", rows.length),
        safeScans: countValue("safeScans", counts.safe),
        suspiciousScans: countValue("suspiciousScans", counts.suspicious),
        dangerousScans: countValue("dangerousScans", counts.dangerous),
        uniqueHostnames: countValue("uniqueHostnames", hosts.size),
        uniqueSuspiciousHostnames: countValue("uniqueSuspiciousHostnames", elevatedHosts.size),
        repeatedSuspiciousEncounters: countValue("repeatedSuspiciousEncounters", repeated),
        cyberRiskScore: riskScore,
        personalSecurityScore: profile.personalSecurityScore ?? (rows.length ? 100 - riskScore : null),
        dimensions: Object.fromEntries(Object.keys(derivedDimensions).map(key => {
            const stored = profile.dimensions?.[key];
            const computed = derivedDimensions[key];
            return [key, !stored || (stored.score == null && computed.score != null) ? computed : stored];
        })),
        trend: profile.trend?.status && profile.trend.status !== "Insufficient Data" ? profile.trend : trend,
        threatMemory: Array.isArray(profile.threatMemory) && profile.threatMemory.length ? profile.threatMemory : memory,
        coachingPlan: Array.isArray(profile.coachingPlan) && profile.coachingPlan.length ? profile.coachingPlan : coachingPlan.slice(0, 4),
        coachingSummary: profile.coachingSummary || "Coaching uses " + rows.length + " explicit recent scan(s) and the indicators available in those records. It does not infer intent or guarantee a website's safety.",
        behaviorInsights: apiInsights.length ? apiInsights : [
            ...(repeated ? ["Repeated elevated hostname encounters appear in the saved scan history."] : []),
            ...(trend.status === "Increasing" || trend.status === "Improving" ? [trend.description] : []),
            ...(!repeated && trend.status !== "Increasing" && trend.status !== "Improving" ? ["No repeated elevated exposure pattern was identified in the available scan history."] : [])
        ],
        profileLevel: profile.profileLevel || (riskScore <= 10 ? "Strong Security Profile" : riskScore <= 25 ? "Good Security Profile" : riskScore <= 50 ? "Moderate Exposure" : riskScore <= 75 ? "High Exposure" : "Critical Exposure")
    };
}

function renderCyberProfile(profile) {
    profile = normalizeCyberTwinProfile(profile);
    currentCyberTwinProfile = profile;
    const cyberRiskScore =
        Number(profile.cyberRiskScore) || 0;

    updateText(
        "cyberRiskValue",
        `${cyberRiskScore}/100`
    );

    setMeter(
        "cyberRiskMeter",
        cyberRiskScore
    );

    updateText(
        "cyberRiskDescription",
        `${profile.riskLevel || "Unknown"} profile risk. ${profile.method || ""}`
    );

    updateText(
        "behaviorResult",
        `${profile.scanCount || 0} explicit scan(s) recorded. ${profile.profile || ""}`
    );

    const events = Array.isArray(profile.history)
        ? profile.history
        : [];

    const smartRecommendations = getElement("alertBehaviorRecommendations");
    if (smartRecommendations) {
        smartRecommendations.replaceChildren();
        const recommendations = Array.isArray(profile.recommendations) ? profile.recommendations : [];
        if (recommendations.length) {
            recommendations.slice(0, 4).forEach(text => {
                const item = document.createElement("li");
                item.textContent = text;
                smartRecommendations.appendChild(item);
            });
        } else {
            const empty = document.createElement("li");
            empty.textContent = "No behaviour-based recommendation is available yet.";
            smartRecommendations.appendChild(empty);
        }
    }

    updateText(
        "behaviorScanCount",
        String(profile.scanCount || 0)
    );

    updateText(
        "behaviorElevatedCount",
        String(
            events.filter(item =>
                Math.max(
                    Number(item.riskScore) || 0,
                    Number(item.contentScore) || 0
                ) >= 35
            ).length
        )
    );

    updateText(
        "cyberTwinProfile",
        `${profile.profileLevel || profile.riskLevel || "Unknown"} · ${profile.scanCount || 0} recorded scan(s) across ${profile.uniqueHostnames || 0} unique hostnames. ${profile.profile || ""}`
    );

    [
        ["twinTotalScans", profile.scanCount], ["twinSafeScans", profile.safeScans],
        ["twinSuspiciousScans", profile.suspiciousScans], ["twinDangerousScans", profile.dangerousScans],
        ["twinUniqueHosts", profile.uniqueHostnames], ["twinUniqueElevatedHosts", profile.uniqueSuspiciousHostnames],
        ["twinRepeatEncounters", profile.repeatedSuspiciousEncounters]
    ].forEach(([id, value]) => updateText(id, String(value || 0)));
    updateText("twinPersonalScore", profile.personalSecurityScore == null ? "Insufficient Data" : `${profile.personalSecurityScore}/100`);
    updateText("twinTrendStatus", profile.trend?.status || "Insufficient Data");
    updateText("twinTrendDescription", profile.trend?.description || "Trend data is not available.");
    const insightList = getElement("twinBehaviorInsights");
    if (insightList) {
        insightList.replaceChildren();
        (Array.isArray(profile.behaviorInsights) ? profile.behaviorInsights : []).forEach(text => {
            const item = document.createElement("li");
            item.textContent = text;
            insightList.appendChild(item);
        });
    }
    renderCyberTwinDimensions(profile.dimensions || {});

    const memory = getElement("twinThreatMemory");
    const repeatWarning = getElement("twinRepeatWarning");
    const currentEventId = sessionStorage.getItem("sentinelCurrentTwinEvent");
    const currentEvent = events.find(item => item.eventId === currentEventId);
    if (repeatWarning) {
        const shouldWarn = Boolean(currentEvent?.seenBeforeElevated && currentEvent?.isElevated);
        repeatWarning.hidden = !shouldWarn;
        repeatWarning.textContent = shouldWarn
            ? `Previously flagged hostname: ${currentEvent.hostname} has appeared in your security history with elevated indicators. This is historical evidence; review the current scan before interacting.`
            : "";
        if (currentEventId && currentEvent) sessionStorage.removeItem("sentinelCurrentTwinEvent");
    }
    if (memory) {
        memory.replaceChildren();
        (Array.isArray(profile.threatMemory) ? profile.threatMemory : []).forEach(item => {
            const row = document.createElement("li");
            row.className = "history-item";
            const heading = document.createElement("strong");
            heading.textContent = `Previously flagged: ${item.hostname}`;
            const details = document.createElement("span");
            const firstSeen = cyberTwinDate(item.firstDetected)?.toLocaleString() || "unknown";
            const lastSeen = cyberTwinDate(item.lastSeen)?.toLocaleString() || "unknown";
            const lastElevated = cyberTwinDate(item.lastElevated)?.toLocaleString() || "unknown";
            details.textContent = `${item.encounters} elevated encounter(s) · First detected ${firstSeen} · Latest recorded scan ${lastSeen}: ${item.latestStatus} (${item.latestRiskScore}/100) · Last elevated finding ${lastElevated} · ${Array.isArray(item.categories) && item.categories.length ? item.categories.join(", ") : "Recorded elevated indicators"}. Historical evidence only; re-scan for current status.`;
            row.append(heading, details);
            memory.appendChild(row);
        });
        if (!memory.children.length) memory.innerHTML = "<li>No repeated elevated hostnames recorded.</li>";
    }

    // CYBER TWIN HISTORY
    renderCyberTwinTimeline(events);

    // CYBER COACH RECOMMENDATIONS

    const recommendations =
        getElement("recommendations");

    if (recommendations) {
        recommendations.replaceChildren();
        const plan = Array.isArray(profile.coachingPlan) ? profile.coachingPlan : [];
        updateText("coachProfileHeadline", plan[0]?.title || "Your security coaching");
        updateText("coachProfileSummary", profile.coachingSummary || "Recommendations adapt to your recorded scan history.");
        updateText("coachNextHabit", plan[0]?.action || "Check the registered domain before sharing sensitive information.");
        plan.forEach((entry, index) => {
            const item = document.createElement("li");
            item.className = "coach-card coach-plan-card";
            const step = document.createElement("span");
            step.className = "coach-step";
            step.textContent = String(index + 1).padStart(2, "0");
            const body = document.createElement("div");
            body.className = "coach-plan-content";
            const title = document.createElement("strong");
            title.textContent = entry.title || "Personalized recommendation";
            const priority = document.createElement("span");
            priority.className = "coach-priority";
            priority.textContent = entry.priority || "Focus";
            const observation = document.createElement("p");
            observation.textContent = entry.observation || "Based on your available scan history.";
            const action = document.createElement("p");
            action.className = "coach-action";
            action.textContent = entry.action || "Verify the site independently before sharing sensitive information.";
            const evidence = document.createElement("small");
            evidence.textContent = "Profile evidence: " + (entry.evidence || "explicit scan history");
            body.append(title, priority, observation, action, evidence);
            item.append(step, body);
            recommendations.appendChild(item);
        });
    }
}


// ============================================================
// 19. CLEAR CYBER TWIN PROFILE
// ============================================================

async function clearCyberProfile() {
    if (!confirm(
        "Permanently delete all Cyber Twin scan records for this browser profile from the local backend database?"
    )) {
        return;
    }

    try {
        const installId = await getLocalInstallId();

        const response = await fetch(
            `${PROFILE_API_URL}/reset`,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    installId
                })
            }
        );

        const profile = await response.json();

        if (!response.ok || !profile.success) {
            throw new Error(
                profile.error || "Could not clear profile."
            );
        }

        renderCyberProfile(profile);

    } catch (error) {
        console.error(
            "Profile reset failed:",
            error
        );

        updateText(
            "cyberTwinProfile",
            "Could not clear profile: " + error.message
        );
    }
}


// ============================================================
// 20. MANUAL SCANNER INITIALIZATION
// ============================================================

function initializeManualScanner() {
    const button = getElement("scanButton");

    const input = getElement("urlInput");

    if (!button || !input) {
        console.error(
            "Scanner elements not found."
        );

        return;
    }

    button.addEventListener("click", () => {
        scanWebsite(input.value);
    });

    input.addEventListener(
        "input",
        scheduleLiveUrlChecks
    );

    input.addEventListener("keydown", event => {
        if (event.key === "Enter") {
            event.preventDefault();

            scanWebsite(input.value);
        }
    });
}


// ============================================================
// 21. SCROLL REVEAL
// ============================================================

function initializeScrollReveal() {
    const targets = document.querySelectorAll(
        ".reveal-on-scroll, .feature-card"
    );

    document.body.classList.add("motion-ready");

    if (
        window.matchMedia(
            "(prefers-reduced-motion: reduce)"
        ).matches ||
        !("IntersectionObserver" in window)
    ) {
        targets.forEach(target => {
            target.classList.add("is-visible");
        });

        return;
    }

    const observer = new IntersectionObserver(
        entries => {
            entries.forEach(entry => {
                if (!entry.isIntersecting) return;

                entry.target.classList.add("is-visible");

                observer.unobserve(entry.target);
            });
        },
        {
            threshold: 0.08
        }
    );

    targets.forEach(target => {
        observer.observe(target);
    });
}



// ============================================================
// 22. COSMIC SPARKLES – PREMIUM ANIMATED EFFECT
// ============================================================

function initializeCosmicSparkles() {

    const canvas = getElement("ambientSparkles");
    const context = canvas?.getContext("2d", {
        alpha: true
    });

    if (
        !canvas ||
        !context ||
        window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
        return;
    }

    // --------------------------------------------------------
    // CONFIGURATION
    // --------------------------------------------------------

    let width = 0;
    let height = 0;
    let pixelRatio = 1;

    let animationFrame = null;
    let lastTime = 0;
    let lastX = null;
    let lastY = null;
    let lastEmission = 0;

    const particles = [];

    const MAX_PARTICLES = 90;
    const EMISSION_INTERVAL = 18;
    const PARTICLE_COUNT = 2;

    const colors = [
        "#ff8fc8",
        "#d8a5ff",
        "#a78bfa",
        "#8ed9ff",
        "#ffd084",
        "#ffb6e6",
        "#c4b5fd",
        "#67e8f9"
    ];

    // --------------------------------------------------------
    // RESIZE CANVAS
    // --------------------------------------------------------

    function resize() {

        width = window.innerWidth;
        height = window.innerHeight;

        pixelRatio = Math.min(
            window.devicePixelRatio || 1,
            2
        );

        canvas.width = Math.round(width * pixelRatio);
        canvas.height = Math.round(height * pixelRatio);

        canvas.style.width = `${width}px`;
        canvas.style.height = `${height}px`;

        context.setTransform(
            pixelRatio,
            0,
            0,
            pixelRatio,
            0,
            0
        );
    }

    // --------------------------------------------------------
    // CREATE STAR PARTICLES
    // --------------------------------------------------------

    function createParticle(x, y) {

        const angle = Math.random() * Math.PI * 2;

        const speed = 0.15 + Math.random() * 0.55;

        const life = 35 + Math.random() * 30;

        return {

            x: x + (Math.random() - 0.5) * 5,
            y: y + (Math.random() - 0.5) * 5,

            vx: Math.cos(angle) * speed,
            vy: Math.sin(angle) * speed,

            size: 1 + Math.random() * 2,

            life,
            maxLife: life,

            color: colors[
                Math.floor(Math.random() * colors.length)
            ],

            rotation: Math.random() * Math.PI,
            rotationSpeed: (Math.random() - 0.5) * 0.025,

            twinkle: Math.random() * Math.PI * 2,

            type: Math.random() > 0.35 ? "star" : "dot"
        };
    }

    // --------------------------------------------------------
    // DRAW FOUR-POINT STAR
    // --------------------------------------------------------

    function drawStar(x, y, size, rotation) {

        context.save();

        context.translate(x, y);
        context.rotate(rotation);

        context.beginPath();

        context.moveTo(0, -size * 2.5);
        context.quadraticCurveTo(
            size * 0.25,
            -size * 0.25,
            size * 2.5,
            0
        );

        context.quadraticCurveTo(
            size * 0.25,
            size * 0.25,
            0,
            size * 2.5
        );

        context.quadraticCurveTo(
            -size * 0.25,
            size * 0.25,
            -size * 2.5,
            0
        );

        context.quadraticCurveTo(
            -size * 0.25,
            -size * 0.25,
            0,
            -size * 2.5
        );

        context.closePath();
        context.fill();

        context.restore();
    }

    // --------------------------------------------------------
    // ANIMATE PARTICLES
    // --------------------------------------------------------

    function animate(timestamp) {

        animationFrame = null;

        const delta = lastTime
            ? Math.min((timestamp - lastTime) / 16.67, 2)
            : 1;

        lastTime = timestamp;

        context.clearRect(0, 0, width, height);

        context.save();

        context.globalCompositeOperation = "lighter";

        for (
            let index = particles.length - 1;
            index >= 0;
            index--
        ) {

            const particle = particles[index];

            // Smooth particle movement
            particle.x += particle.vx * delta;
            particle.y += particle.vy * delta;

            particle.vx *= Math.pow(0.985, delta);
            particle.vy *= Math.pow(0.985, delta);

            particle.rotation +=
                particle.rotationSpeed * delta;

            particle.twinkle += 0.07 * delta;

            particle.life -= delta;

            // Fade and twinkle
            const fade = Math.max(
                0,
                particle.life / particle.maxLife
            );

            const glow =
                0.65 +
                Math.sin(particle.twinkle) * 0.25;

            const alpha = fade * glow;

            context.globalAlpha = alpha;

            context.fillStyle = particle.color;

            context.shadowColor = particle.color;

            context.shadowBlur = particle.size * 4;

            // Draw star or glowing dot
            if (particle.type === "star") {

                drawStar(
                    particle.x,
                    particle.y,
                    particle.size,
                    particle.rotation
                );

            } else {

                context.beginPath();

                context.arc(
                    particle.x,
                    particle.y,
                    particle.size,
                    0,
                    Math.PI * 2
                );

                context.fill();
            }

            // Remove expired particles
            if (
                particle.life <= 0 ||
                particle.x < -20 ||
                particle.x > width + 20 ||
                particle.y < -20 ||
                particle.y > height + 20
            ) {

                particles.splice(index, 1);
            }
        }

        context.restore();

        // Stop rendering when no particles remain.
        if (particles.length > 0) {

            animationFrame =
                requestAnimationFrame(animate);

        } else {

            lastTime = 0;
        }
    }

    // --------------------------------------------------------
    // START ANIMATION
    // --------------------------------------------------------

    function startAnimation() {

        if (animationFrame === null) {

            animationFrame =
                requestAnimationFrame(animate);

        }
    }

    // --------------------------------------------------------
    // SMOOTH CURSOR STAR TRAIL
    // --------------------------------------------------------

    function handlePointerMove(event) {

        if (
            event.pointerType &&
            event.pointerType !== "mouse"
        ) {
            return;
        }

        const x = event.clientX;
        const y = event.clientY;

        // First cursor position
        if (lastX === null || lastY === null) {

            lastX = x;
            lastY = y;

            return;
        }

        const dx = x - lastX;
        const dy = y - lastY;

        const distance = Math.sqrt(
            dx * dx + dy * dy
        );

        const now = performance.now();

        // Avoid excessive particle creation.
        if (
            distance < 2 ||
            now - lastEmission < EMISSION_INTERVAL
        ) {
            lastX = x;
            lastY = y;

            return;
        }

        lastEmission = now;

        // Interpolate particle positions for a smoother trail.
        const steps = Math.min(
            Math.ceil(distance / 12),
            3
        );

        for (let step = 1; step <= steps; step++) {

            const progress = step / steps;

            const particleX = lastX + dx * progress;
            const particleY = lastY + dy * progress;

            for (
                let index = 0;
                index < PARTICLE_COUNT;
                index++
            ) {

                particles.push(
                    createParticle(particleX, particleY)
                );

            }
        }

        lastX = x;
        lastY = y;

        // Enforce particle limit
        if (particles.length > MAX_PARTICLES) {

            particles.splice(
                0,
                particles.length - MAX_PARTICLES
            );
        }

        startAnimation();
    }

    // --------------------------------------------------------
    // RESET CURSOR POSITION
    // --------------------------------------------------------

    function handlePointerLeave() {

        lastX = null;
        lastY = null;
    }

    // --------------------------------------------------------
    // CLEANUP WHEN POPUP IS HIDDEN
    // --------------------------------------------------------

    function handleVisibilityChange() {

        if (document.hidden) {

            if (animationFrame !== null) {

                cancelAnimationFrame(animationFrame);
                animationFrame = null;
            }

            particles.length = 0;

            lastX = null;
            lastY = null;
            lastTime = 0;

            context.clearRect(0, 0, width, height);
        }
    }

    // --------------------------------------------------------
    // INITIALIZATION
    // --------------------------------------------------------

    resize();

    window.addEventListener(
        "resize",
        resize,
        { passive: true }
    );

    document.addEventListener(
        "pointermove",
        handlePointerMove,
        { passive: true }
    );

    document.addEventListener(
        "pointerleave",
        handlePointerLeave,
        { passive: true }
    );

    document.addEventListener(
        "visibilitychange",
        handleVisibilityChange
    );

    console.log(
        "Sentinel AI: Premium Interactive Star Trail Activated."
    );
}


// ============================================================
// 23. INITIALIZE SENTINEL AI
// ============================================================

document.addEventListener(
    "DOMContentLoaded",
    () => {
        console.log(
            "Sentinel AI initialized."
        );

        initializeFeatureCards();

        initializeDynamicFeatureGrid();

        initializeManualScanner();

        initializeXaiNarrator();

        initializeSecurityAlertCentre();

        initializeScrollReveal();

        initializeCosmicSparkles();

        if (
            new URLSearchParams(location.search)
                .get("view") === "expanded"
        ) {
            document.body.classList.add(
                "expanded-view"
            );
        }

        getElement("expandDashboard")
            ?.addEventListener(
                "click",
                openExpandedDashboard
            );

        getElement("clearProfileButton")
            ?.addEventListener(
                "click",
                clearCyberProfile
            );

        const historyToggle = getElement("twinHistoryCollection");
        if (historyToggle) {
            historyToggle.checked = localStorage.getItem("sentinelCyberTwinHistory") !== "off";
            historyToggle.addEventListener("change", () => {
                localStorage.setItem("sentinelCyberTwinHistory", historyToggle.checked ? "on" : "off");
            });
        }
        getElement("cyberTwinHistoryFilter")?.addEventListener("change", () => {
            renderCyberTwinTimeline(currentCyberTwinProfile?.history || []);
        });
        getElement("exportProfileButton")?.addEventListener("click", exportCyberTwinData);

        detectCurrentWebsite();

        loadCyberProfile();
    }
);

console.log(
    "Sentinel AI: Upgraded Website Scanner Loaded."
);


// ============================================
// SENTINEL AI - URL ANALYSIS VOICE ASSISTANT
// ============================================

document.addEventListener("click", function (event) {

    const voiceButton = event.target.closest(".card-voice-btn");

    if (!voiceButton) return;

    const currentCard = voiceButton.closest(".url-signal-detail");

    if (!currentCard) return;

    // If this card is already speaking, stop it.
    if (voiceButton.classList.contains("speaking")) {

        window.speechSynthesis.cancel();

        document.querySelectorAll(".card-voice-btn").forEach(button => {
            button.classList.remove("speaking");
            button.textContent = "🎙️";
        });

        return;
    }

    // Stop any previously playing card.
    window.speechSynthesis.cancel();

    document.querySelectorAll(".card-voice-btn").forEach(button => {
        button.classList.remove("speaking");
        button.textContent = "🎙️";
    });

    const title = currentCard.querySelector("strong")?.innerText || "";

    const result = currentCard.querySelector(".url-signal-result")?.innerText || "";

    const explanation = currentCard.querySelector("small")?.innerText || "";

    // Build the speech for this card only.
    const speechText = `
        ${title}.
        ${result}.
        ${explanation}
    `;

    const speech = new SpeechSynthesisUtterance(speechText);

    speech.lang = "en-IN";
    speech.rate = 1.2;
    speech.pitch = 1;

    speech.onstart = () => {
        voiceButton.classList.add("speaking");
        voiceButton.textContent = "🔇";
    };

    speech.onend = () => {
        voiceButton.classList.remove("speaking");
        voiceButton.textContent = "🔊";
    };

    speech.onerror = () => {
        voiceButton.classList.remove("speaking");
        voiceButton.textContent = "🔊";
    };

    window.speechSynthesis.speak(speech);

});
