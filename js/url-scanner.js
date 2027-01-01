
/* ==========================================================
   SCAMSENTRY — URL SCANNER ENGINE
   Client-side rule-based URL analysis
   ========================================================== */

document.addEventListener("DOMContentLoaded", () => {
    "use strict";

    const form = document.getElementById("urlScanForm");
    const input = document.getElementById("urlInput");
    const clearButton = document.getElementById("clearUrlButton");
    const scanButton = document.getElementById("urlScanButton");
    const errorBox = document.getElementById("urlError");
    const characterCount = document.getElementById("urlCharacterCount");

    const loading = document.getElementById("urlLoading");
    const results = document.getElementById("urlResults");

    const riskRing = document.getElementById("urlRiskRing");
    const riskScore = document.getElementById("urlRiskScore");
    const riskLevel = document.getElementById("urlRiskLevel");
    const riskSummary = document.getElementById("urlRiskSummary");

    const indicatorCount = document.getElementById("urlIndicatorCount");
    const analysedUrl = document.getElementById("analysedUrl");
    const domainOutput = document.getElementById("urlDomain");
    const protocolOutput = document.getElementById("urlProtocol");
    const subdomainOutput = document.getElementById("urlSubdomains");

    const findingsTotal = document.getElementById("urlFindingsTotal");
    const findingsList = document.getElementById("urlFindingsList");
    const recommendationsList = document.getElementById("urlRecommendations");

    const scanAnotherButton = document.getElementById("scanAnotherUrl");

    if (
        !form || !input || !clearButton || !scanButton ||
        !errorBox || !characterCount || !loading || !results ||
        !riskRing || !riskScore || !riskLevel || !riskSummary ||
        !indicatorCount || !analysedUrl || !domainOutput ||
        !protocolOutput || !subdomainOutput || !findingsTotal ||
        !findingsList || !recommendationsList || !scanAnotherButton
    ) {
        console.error("ScamSentry URL Scanner: Required elements are missing.");
        return;
    }

    const SHORTENERS = [
        "bit.ly", "tinyurl.com", "t.co", "is.gd",
        "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy",
        "ow.ly", "buff.ly", "lnkd.in", "tiny.cc",
        "soo.gd", "s.id"
    ];

    const SUSPICIOUS_TLDS = [
        "zip", "mov", "top", "xyz", "click", "work",
        "country", "gq", "tk", "ml", "cf", "rest",
        "buzz", "cam", "support", "icu"
    ];

    const BRAND_DOMAINS = {
        google: ["google.com"],
        microsoft: ["microsoft.com", "live.com", "outlook.com"],
        apple: ["apple.com", "icloud.com"],
        amazon: ["amazon.com", "amazon.in"],
        paypal: ["paypal.com"],
        facebook: ["facebook.com", "fb.com"],
        instagram: ["instagram.com"],
        whatsapp: ["whatsapp.com"],
        netflix: ["netflix.com"],
        sbi: ["sbi.co.in"],
        "state bank": ["sbi.co.in"],
        "hdfc bank": ["hdfcbank.com"],
        "icici bank": ["icicibank.com"],
        "axis bank": ["axisbank.com"],
        "india post": ["indiapost.gov.in"],
        "income tax": ["incometax.gov.in"],
        phonepe: ["phonepe.com"],
        paytm: ["paytm.com"]
    };

    function addFinding(findings, title, description, severity, points) {
        findings.push({ title, description, severity, points });
    }

    function isIPHostname(hostname) {
        const ipv4Pattern =
            /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

        const ipv6Pattern = /^\[[0-9a-f:]+\]$/i;

        return ipv4Pattern.test(hostname) || ipv6Pattern.test(hostname);
    }

    function isPrivateOrLocalHost(hostname) {
        const host = hostname.toLowerCase();

        return (
            host === "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.startsWith("127.") ||
            host.startsWith("10.") ||
            host.startsWith("192.168.") ||
            /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
            host === "[::1]"
        );
    }

    function getRegistrableDomain(hostname) {
        if (isIPHostname(hostname)) {
            return hostname;
        }

        const parts = hostname.toLowerCase().split(".");

        if (parts.length <= 2) {
            return hostname.toLowerCase();
        }

        // Handle common two-part public suffixes.
        const twoPartSuffixes = [
            "co.uk", "org.uk", "ac.uk",
            "com.au", "net.au", "org.au",
            "co.in", "firm.in", "net.in",
            "com.br", "co.jp", "co.nz"
        ];

        const lastTwo = parts.slice(-2).join(".");

        if (twoPartSuffixes.includes(lastTwo) && parts.length >= 3) {
            return parts.slice(-3).join(".");
        }

        return parts.slice(-2).join(".");
    }

    function getSubdomainCount(hostname) {
        if (isIPHostname(hostname)) return 0;

        const parts = hostname.split(".");
        return Math.max(0, parts.length - 2);
    }

    function isKnownShortener(hostname) {
        return SHORTENERS.some(shortener =>
            hostname === shortener ||
            hostname.endsWith("." + shortener)
        );
    }

    function containsBrandImpersonation(hostname) {
        const labels = hostname.toLowerCase().split(/[.-]/);
        const detectedBrands = [];

        for (const [brand, officialDomains] of Object.entries(BRAND_DOMAINS)) {
            const compactBrand = brand.replace(/\s+/g, "");

            const mentionsBrand = labels.some(label =>
                label === compactBrand ||
                label === brand
            );

            if (!mentionsBrand) continue;

            const isOfficial = officialDomains.some(official =>
                hostname === official ||
                hostname.endsWith("." + official)
            );

            if (!isOfficial) {
                detectedBrands.push(brand);
            }
        }

        return [...new Set(detectedBrands)];
    }

    function containsHomographRisk(hostname) {
        return (
            hostname.startsWith("xn--") ||
            hostname.includes(".xn--") ||
            /[^\x00-\x7F]/.test(hostname)
        );
    }

    function analyseURL(rawValue) {
        const findings = [];
        const recommendations = [];

        let score = 0;

        let normalized = rawValue.trim();

        if (!/^https?:\/\//i.test(normalized)) {
            normalized = "https://" + normalized;
        }

        let parsed;

        try {
            parsed = new URL(normalized);
        } catch {
            throw new Error("Please enter a valid website URL.");
        }

        if (!["http:", "https:"].includes(parsed.protocol)) {
            throw new Error("Only HTTP and HTTPS website URLs can be analysed.");
        }

        if (
            !parsed.hostname ||
            parsed.hostname.includes(" ") ||
            !parsed.hostname.includes(".") && !isIPHostname(parsed.hostname)
        ) {
            throw new Error("The URL does not contain a valid domain name.");
        }

        if (parsed.username || parsed.password) {
            throw new Error("URLs containing embedded username or password information are not supported.");
        }

        const hostname = parsed.hostname.toLowerCase();
        const fullURL = parsed.href;
        const domain = getRegistrableDomain(hostname);
        const subdomains = getSubdomainCount(hostname);

        // 1. IP address instead of a domain
        if (isIPHostname(hostname)) {
            if (isPrivateOrLocalHost(hostname)) {
                score += 5;

                addFinding(
                    findings,
                    "Private or local IP address",
                    "This address points to a private or local network rather than a typical public website.",
                    "info",
                    5
                );
            } else {
                score += 25;

                addFinding(
                    findings,
                    "IP address used instead of a domain",
                    "The website uses a numeric IP address instead of a recognizable domain. This can make its identity harder to verify.",
                    "danger",
                    25
                );
            }
        }

        // 2. URL shortener
        if (isKnownShortener(hostname)) {
            score += 18;

            addFinding(
                findings,
                "URL shortener detected",
                "This shortened address hides its final destination. The actual website cannot be determined from the visible URL alone.",
                "warning",
                18
            );
        }

        // 3. HTTP connection
        if (parsed.protocol === "http:") {
            score += 8;

            addFinding(
                findings,
                "Connection does not use HTTPS",
                "The URL uses HTTP rather than HTTPS. Data exchanged with the website may not be protected in transit.",
                "warning",
                8
            );
        }

        // HTTPS is deliberately not counted as a risk indicator.
        // It is not proof that a website is legitimate.

        // 4. Suspicious domain structure
        if (subdomains >= 4) {
            score += 18;

            addFinding(
                findings,
                "Unusually long subdomain structure",
                "The hostname contains several subdomain levels. Examine the actual registered domain carefully.",
                "warning",
                18
            );
        } else if (subdomains >= 2) {
            score += 8;

            addFinding(
                findings,
                "Multiple subdomains detected",
                "The URL contains multiple subdomains. This is not necessarily malicious, but the actual registered domain should be checked.",
                "warning",
                8
            );
        }

        // 5. Possible brand impersonation
        const impersonatedBrands = containsBrandImpersonation(hostname);

        if (impersonatedBrands.length > 0) {
            score += 28;

            addFinding(
                findings,
                "Possible brand impersonation",
                "The hostname contains a recognizable brand name but does not match its known official domain. Mentioned brand: " +
                    impersonatedBrands.join(", ") + ".",
                "danger",
                28
            );
        }

        // 6. Punycode / internationalized hostname
        if (containsHomographRisk(hostname)) {
            score += 22;

            addFinding(
                findings,
                "Internationalized or encoded hostname",
                "The domain contains non-ASCII or Punycode characters. Similar-looking characters can sometimes be used to imitate legitimate domains.",
                "warning",
                22
            );
        }

        // 7. Uncommon domain extension
        const tld = hostname.split(".").pop();

        if (!isIPHostname(hostname) && SUSPICIOUS_TLDS.includes(tld)) {
            score += 10;

            addFinding(
                findings,
                "Less commonly used domain extension",
                "The website uses the ." + tld +
                    " extension. Some risky websites use uncommon extensions, although the extension alone does not prove malicious activity.",
                "warning",
                10
            );
        }

        // 8. Suspicious keywords and combinations
        const suspiciousKeywords = [
            "verify",
            "verification",
            "verify-account",
            "secure-login",
            "account-update",
            "update-password",
            "free-gift",
            "claim-prize",
            "reward",
            "wallet-update",
            "kyc",
            "bank-update",
            "signin",
            "password-reset",
            "urgent",
            "suspended",
            "confirm-account",
            "refund"
        ];

        const searchableURL = (
            hostname + parsed.pathname + parsed.search
        ).toLowerCase();

        const matchedKeywords = suspiciousKeywords.filter(keyword =>
            searchableURL.includes(keyword)
        );

        if (matchedKeywords.length > 0) {
            let points;

            if (matchedKeywords.length >= 3) {
                points = 24;
            } else if (matchedKeywords.length === 2) {
                points = 16;
            } else {
                points = 8;
            }

            score += points;

            addFinding(
                findings,
                "Potentially deceptive URL keywords",
                "The address contains terms commonly associated with account verification, login or urgent actions: " +
                    matchedKeywords.join(", ") +
                    ". Multiple terms together deserve additional attention, but do not prove malicious activity.",
                "warning",
                points
            );
        }

        // 9. Excessive hyphens or digits
        const domainLabel = hostname.split(".")[0];

        const hyphenCount = (domainLabel.match(/-/g) || []).length;
        const digitCount = (domainLabel.match(/\d/g) || []).length;

        if (hyphenCount >= 3 || digitCount >= 5) {
            score += 10;

            addFinding(
                findings,
                "Unusual domain naming pattern",
                "The domain contains an unusual number of hyphens or digits. This can sometimes be used to create deceptive website names.",
                "warning",
                10
            );
        }

        // 10. Executable or application download
        if (/\.(?:exe|apk|scr|bat|cmd|msi|jar|dmg)(?:$|\/)/i.test(parsed.pathname)) {
            score += 25;

            addFinding(
                findings,
                "Executable or application download path",
                "The URL appears to point to an executable or installable file. Unexpected downloads from unknown sources can be dangerous.",
                "danger",
                25
            );
        }

        // 11. Sensitive-looking query parameters
        const sensitiveParameters = [
            "password", "passwd", "token", "auth",
            "session", "api_key", "secret", "otp"
        ];

        const matchedParameters = [];

        for (const key of parsed.searchParams.keys()) {
            if (sensitiveParameters.includes(key.toLowerCase())) {
                matchedParameters.push(key);
            }
        }

        if (matchedParameters.length > 0) {
            score += 15;

            addFinding(
                findings,
                "Sensitive-looking URL parameters",
                "The URL contains parameter names that may represent authentication or sensitive data: " +
                    matchedParameters.join(", ") +
                    ". Avoid sharing URLs containing private tokens.",
                "warning",
                15
            );
        }

        // 12. Non-standard port
        if (parsed.port && !["80", "443"].includes(parsed.port)) {
            score += 8;

            addFinding(
                findings,
                "Non-standard network port",
                "The URL uses port " + parsed.port +
                    " instead of the usual web ports. This is not automatically malicious but deserves attention.",
                "warning",
                8
            );
        }

        // 13. Excessively long hostname
        if (hostname.length > 55) {
            score += 8;

            addFinding(
                findings,
                "Unusually long hostname",
                "The hostname is unusually long, which can make it difficult to identify the actual domain.",
                "warning",
                8
            );
        }

        // Final score
        score = Math.min(100, score);

        // Risk classification
        let level;
        let riskClass;
        let summary;

        if (score >= 60) {
            level = "High Risk";
            riskClass = "high";
            summary =
                "Multiple concerning URL characteristics were identified. Avoid opening this link or entering personal information.";
        } else if (score >= 35) {
            level = "Suspicious";
            riskClass = "moderate";
            summary =
                "Several warning signs were detected. Verify the website independently before interacting with it.";
        } else if (score >= 15) {
            level = "Use Caution";
            riskClass = "caution";
            summary =
                "Some characteristics deserve attention. Check the website address carefully before proceeding.";
        } else {
            level = "No Major Indicators Found";
            riskClass = "low";
            summary =
                "The automated checks found few or no major warning signs. This does not establish that the website is safe.";
        }

        // Recommendations
        if (score >= 35) {
            recommendations.push(
                "Avoid opening this link until you have independently verified its destination."
            );
        }

        if (isKnownShortener(hostname)) {
            recommendations.push(
                "Use a reputable link-expansion service if you need to inspect the destination. Do not enter credentials on an unknown page."
            );
        }

        if (impersonatedBrands.length > 0) {
            recommendations.push(
                "Visit the brand's official website by typing its verified address yourself instead of using this link."
            );
        }

        if (parsed.protocol === "http:") {
            recommendations.push(
                "Do not enter passwords, payment details or personal information on an unencrypted connection."
            );
        }

        if (isIPHostname(hostname) && !isPrivateOrLocalHost(hostname)) {
            recommendations.push(
                "Be cautious with websites accessed through unfamiliar IP addresses."
            );
        }

        recommendations.push(
            "Never share OTPs, passwords, UPI PINs or banking credentials through a link."
        );

        recommendations.push(
            "If the link claims to come from a bank or service provider, verify it through that organisation's official app or website."
        );

        if (score < 35) {
            recommendations.push(
                "A low score is not proof of safety. Check the website's identity and purpose before sharing any information."
            );
        }

        return {
            original: rawValue.trim(),
            normalized: fullURL,
            hostname,
            domain,
            protocol: parsed.protocol.replace(":", "").toUpperCase(),
            subdomains,
            score,
            level,
            riskClass,
            summary,
            findings,
            recommendations
        };
    }

    function createFindingElement(finding) {
        const article = document.createElement("article");
        article.className = "url-finding " + finding.severity;

        const indicator = document.createElement("span");
        indicator.className = "finding-indicator";
        indicator.setAttribute("aria-hidden", "true");

        const content = document.createElement("div");

        const title = document.createElement("h4");
        title.textContent = finding.title;

        const description = document.createElement("p");
        description.textContent = finding.description;

        content.append(title, description);
        article.append(indicator, content);

        return article;
    }

    function renderResults(data) {
        riskScore.textContent = data.score;
        riskLevel.textContent = data.level;
        riskSummary.textContent = data.summary;

        riskLevel.className = data.riskClass;
        riskRing.className = "url-risk-ring " + data.riskClass;

        riskRing.style.setProperty(
            "--url-ring-progress",
            (data.score * 3.6) + "deg"
        );

        const actualIndicators = data.findings.filter(
            item => item.points > 0
        );

        indicatorCount.textContent = actualIndicators.length;
        findingsTotal.textContent = actualIndicators.length;

        analysedUrl.textContent = data.normalized;
        domainOutput.textContent = data.domain;
        protocolOutput.textContent = data.protocol;
        subdomainOutput.textContent = data.subdomains;

        findingsList.replaceChildren();

        if (actualIndicators.length === 0) {
            const message = document.createElement("div");
            message.className = "no-findings";
            message.textContent =
                "No major URL warning patterns were identified by the current checks. HTTPS may provide an encrypted connection, but this does not mean the website has been verified or is guaranteed safe.";

            findingsList.appendChild(message);
        } else {
            actualIndicators.forEach(finding => {
                findingsList.appendChild(createFindingElement(finding));
            });
        }

        recommendationsList.replaceChildren();

        data.recommendations.forEach(recommendation => {
            const li = document.createElement("li");
            li.textContent = recommendation;
            recommendationsList.appendChild(li);
        });

        results.hidden = false;

        setTimeout(() => {
            results.scrollIntoView({
                behavior: window.matchMedia(
                    "(prefers-reduced-motion: reduce)"
                ).matches ? "auto" : "smooth",
                block: "start"
            });
        }, 100);
    }

    function showError(message) {
        errorBox.textContent = message;
        errorBox.classList.add("visible");
        input.setAttribute("aria-invalid", "true");
    }

    function clearError() {
        errorBox.textContent = "";
        errorBox.classList.remove("visible");
        input.removeAttribute("aria-invalid");
    }

    function resetResults() {
        results.hidden = true;
        loading.classList.remove("active");
        riskRing.style.setProperty("--url-ring-progress", "0deg");
    }

    // Character counter
    input.addEventListener("input", () => {
        characterCount.textContent = input.value.length + " / 2048";
        clearError();
    });

    // Clear URL
    clearButton.addEventListener("click", () => {
        input.value = "";
        characterCount.textContent = "0 / 2048";

        clearError();
        resetResults();
        input.focus();
    });

    // Sample URLs
    document.querySelectorAll(".url-sample").forEach(button => {
        button.addEventListener("click", () => {
            input.value = button.dataset.url || "";
            characterCount.textContent = input.value.length + " / 2048";

            clearError();
            resetResults();
            input.focus();
        });
    });

    // Scan URL
    form.addEventListener("submit", async event => {
        event.preventDefault();

        clearError();
        resetResults();

        const rawValue = input.value.trim();

        if (!rawValue) {
            showError("Please enter a website URL to analyse.");
            input.focus();
            return;
        }

        if (rawValue.length > 2048) {
            showError("The URL is too long. Please enter a shorter address.");
            return;
        }

        if (/\s/.test(rawValue)) {
            showError("The URL contains spaces. Please check the address and try again.");
            input.focus();
            return;
        }

        scanButton.disabled = true;

        const buttonText = scanButton.querySelector(".scan-button-text");

        buttonText.textContent = "Analysing...";
        loading.classList.add("active");

        try {
            await new Promise(resolve => setTimeout(resolve, 850));

            const analysis = analyseURL(rawValue);

            loading.classList.remove("active");
            renderResults(analysis);

        } catch (error) {
            loading.classList.remove("active");

            showError(
                error instanceof Error
                    ? error.message
                    : "Unable to analyse this URL. Please check the address."
            );

        } finally {
            scanButton.disabled = false;
            buttonText.textContent = "Analyse URL";
        }
    });

    // Scan another URL
    scanAnotherButton.addEventListener("click", () => {
        input.value = "";
        characterCount.textContent = "0 / 2048";

        clearError();
        resetResults();

        document.getElementById("urlScanner").scrollIntoView({
            behavior: window.matchMedia(
                "(prefers-reduced-motion: reduce)"
            ).matches ? "auto" : "smooth",
            block: "start"
        });

        setTimeout(() => input.focus(), 400);
    });

    console.log("ScamSentry URL Scanner initialized successfully.");
});
