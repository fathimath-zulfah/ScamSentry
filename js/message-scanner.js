document.addEventListener("DOMContentLoaded", () => {
    "use strict";

    // =========================================================
    // 1. ELEMENT REFERENCES
    // =========================================================

    const messageInput = document.getElementById("messageInput");
    const characterCount = document.getElementById("characterCount");
    const clearButton = document.getElementById("clearButton");
    const scanButton = document.getElementById("scanButton");
    const scannerError = document.getElementById("scannerError");

    const resultsSection = document.getElementById("resultsSection");
    const riskRing = document.getElementById("riskRing");
    const riskScore = document.getElementById("riskScore");
    const riskLevel = document.getElementById("riskLevel");
    const riskSummary = document.getElementById("riskSummary");

    const findingsList = document.getElementById("findingsList");
    const findingCount = document.getElementById("findingCount");
    const recommendationList = document.getElementById("recommendationList");
    const nextActionPanel = document.getElementById("nextActionPanel");

    const requiredElements = [
        messageInput,
        scanButton,
        resultsSection,
        riskRing,
        riskScore,
        riskLevel,
        riskSummary,
        findingsList,
        findingCount,
        recommendationList
    ];

    if (requiredElements.some(element => !element)) {
        console.error("ScamSentry: Required scanner elements are missing.");
        return;
    }

    const prefersReducedMotion = window.matchMedia(
        "(prefers-reduced-motion: reduce)"
    );

    let scoreAnimationFrame = null;

    // =========================================================
    // 2. SAMPLE MESSAGES
    // =========================================================

    const samples = {
        otp: "Dear customer, your bank account will be suspended today. To prevent account closure, send your OTP immediately to our verification agent.",

        kyc: "URGENT: Your bank KYC has expired. Your account will be blocked within 24 hours. Verify your details using this link immediately: https://bank-kyc-update.example.com",

        lottery: "Congratulations! You have won a cash prize of Rs. 5,00,000. Pay a small processing fee now to claim your reward.",

        normal: "Dear students, our college seminar on digital literacy will be conducted tomorrow at 10:00 AM in the auditorium. All students are requested to attend."
    };

    // =========================================================
    // 3. GENERAL HELPERS
    // =========================================================

    function getSentences(message) {
        return message
            .replace(/\r/g, "\n")
            .split(/(?<=[.!?])\s+|\n+/)
            .map(sentence => sentence.trim())
            .filter(Boolean);
    }

    function containsPossibleOTP(message) {
        return /\b(?:OTP|one[- ]time password|verification code|security code|login code)\b[\s:=-]*(?:is\s*)?\d{4,8}\b/i.test(message);
    }

    function redactSensitiveText(text) {
        return text
            .replace(
                /\b(?:OTP|one[- ]time password|verification code|security code|login code)\b[\s:=-]*(?:is\s*)?\d{4,8}\b/gi,
                "OTP [REDACTED]"
            )
            .replace(
                /\b(?:password|passcode|PIN|UPI PIN|CVV|CVC)\b[\s:=-]*(?:is\s*)?[\w-]{3,}/gi,
                "sensitive credential [REDACTED]"
            )
            .replace(
                /\b\d{12,19}\b/g,
                "[POSSIBLE CARD NUMBER REDACTED]"
            )
            .replace(
                /([?&](?:token|key|auth|session|code|otp)=)[^&\s]+/gi,
                "$1[REDACTED]"
            )
            .slice(0, 260);
    }

    function hasNegationBefore(text, index) {
        const precedingText = text.slice(
            Math.max(0, index - 65),
            index
        );

        return /\b(?:never|don't|do not|doesn't|does not|shouldn't|should not|must not|mustn't|cannot|can't|avoid|without|not to|no one should)\b/i.test(precedingText);
    }

    function hasProtectiveDisclosureContext(sentence) {
        return (
            /\b(?:never|don't|do not|does not|should not|shouldn't|must not|mustn't|avoid)\b.{0,65}\b(?:share|send|tell|reveal|disclose|forward|provide|give)\b.{0,50}\b(?:OTP|one[- ]time password|PIN|UPI PIN|password|CVV|card details|bank details|credentials)\b/i.test(sentence)
        ) || (
            /\b(?:bank|we|our staff|our employees)\b.{0,35}\b(?:will never|never|will not|won't)\b.{0,35}\b(?:ask|request|demand)\b.{0,35}\b(?:OTP|PIN|password|CVV|credentials)\b/i.test(sentence)
        );
    }

    function isNegatedInstruction(sentence, phrase) {
        const index = sentence.toLowerCase().indexOf(
            phrase.toLowerCase()
        );

        return index !== -1 && hasNegationBefore(sentence, index);
    }

    function containsLink(message) {
        return /\b(?:https?:\/\/|www\.)[^\s<>"']+/i.test(message);
    }

    function extractLinks(message) {
        return message.match(
            /\b(?:https?:\/\/|www\.)[^\s<>"']+/gi
        ) || [];
    }

    function isSuspiciousURL(url) {
        return (
            /(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|shorturl\.at)/i.test(url)
        ) || (
            /@/i.test(url)
        ) || (
            /xn--/i.test(url)
        ) || (
            /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i.test(url)
        );
    }

    function addFinding(collection, finding) {
        if (!collection.some(item => item.id === finding.id)) {
            collection.push(finding);
        }
    }

    // =========================================================
    // 4. DETECTION RULES
    // =========================================================

    const detectionRules = [

        {
            id: "otp-disclosure",
            category: "OTP disclosure request",
            severity: "Critical",
            weight: 45,
            title: "Request to disclose an OTP",

            explanation: "The message appears to instruct you to share, forward, or reveal a one-time password to another person or representative. OTPs should never be disclosed to anyone.",

            pattern: /\b(?:share|send|tell|forward|reveal|disclose|provide|give|read out|confirm)\b.{0,65}\b(?:OTP|one[- ]time password|verification code|login code)\b|\b(?:OTP|one[- ]time password|verification code|login code)\b.{0,65}\b(?:share|send|tell|forward|reveal|disclose|provide|give|read out)\b/i,

            isDangerous(sentence, match) {
                const index = sentence.toLowerCase().indexOf(
                    match[0].toLowerCase()
                );

                if (index !== -1 && hasNegationBefore(sentence, index)) {
                    return false;
                }

                if (hasProtectiveDisclosureContext(sentence)) {
                    return false;
                }

                return /\b(?:with|to|our|my|the|this|that|agent|representative|executive|support|customer care|link|website|caller|person)\b/i.test(sentence);
            }
        },

        {
            id: "credential-request",
            category: "Credential request",
            severity: "Critical",
            weight: 40,
            title: "Sensitive credential request",

            explanation: "The message appears to request a password, PIN, CVV, UPI PIN, or other confidential banking credential. Never disclose these details to another person or enter them through an unverified link.",

            pattern: /\b(?:share|send|tell|provide|reveal|disclose|forward|enter|submit|confirm|give)\b.{0,65}\b(?:password|PIN|UPI PIN|CVV|CVC|card details|bank credentials|login credentials)\b|\b(?:password|UPI PIN|CVV|CVC)\b.{0,65}\b(?:share|send|tell|provide|reveal|disclose|forward|enter|submit|confirm|give)\b/i,

            isDangerous(sentence, match) {
                const index = sentence.toLowerCase().indexOf(
                    match[0].toLowerCase()
                );

                if (index !== -1 && hasNegationBefore(sentence, index)) {
                    return false;
                }

                return !hasProtectiveDisclosureContext(sentence);
            }
        },

        {
            id: "kyc-pressure",
            category: "KYC manipulation",
            severity: "High",
            weight: 22,
            title: "Urgent KYC verification pressure",

            explanation: "The message uses KYC or verification language to push you into taking immediate action. Verify account-related requests independently through your bank's official app or website.",

            pattern: /\b(?:KYC|know your customer|account verification|re-?verification)\b.{0,100}\b(?:expired|suspended|blocked|deactivated|update|verify|complete|urgent|immediately|within \d+ hours?)\b|\b(?:update|verify|complete)\b.{0,65}\b(?:KYC|account details|bank details)\b/i,

            isDangerous(sentence, match) {
                return !isNegatedInstruction(sentence, match[0]);
            }
        },

        {
            id: "account-threat",
            category: "Account threat",
            severity: "High",
            weight: 17,
            title: "Threat of account suspension or closure",

            explanation: "The message uses a threat of account blocking, suspension, or closure to pressure you into acting. Do not use contact details or links supplied in an unexpected message.",

            pattern: /\b(?:account|bank account|card|wallet|SIM)\b.{0,70}\b(?:will be|has been|is being|may be)?\s*(?:blocked|suspended|closed|deactivated|frozen|disabled)\b|\b(?:blocked|suspended|deactivated|frozen)\b.{0,65}\b(?:account|card|wallet|SIM)\b/i,

            isDangerous(sentence, match) {
                return !isNegatedInstruction(sentence, match[0]);
            }
        },

        {
            id: "prize-claim",
            category: "Prize or reward claim",
            severity: "High",
            weight: 20,
            title: "Unexpected prize or reward claim",

            explanation: "The message claims you have won a prize or reward. Unexpected winnings should be independently verified, especially when the message asks for money or personal information.",

            pattern: /\b(?:you have won|you've won|congratulations|lucky winner|selected as winner|claim your prize|cash prize|lottery winner|reward winner)\b/i,

            isDangerous(sentence, match) {
                return !isNegatedInstruction(sentence, match[0]);
            }
        },

        {
            id: "advance-fee",
            category: "Advance payment request",
            severity: "High",
            weight: 25,
            title: "Advance fee requested",

            explanation: "The message appears to request payment before you can receive a prize, reward, benefit, or promised amount. Verify the organisation and payment requirement independently.",

            pattern: /\b(?:pay|send|transfer|deposit|submit|clear)\b.{0,70}\b(?:processing fee|registration fee|release fee|claim fee|advance fee|delivery fee|activation fee|tax|charges)\b|\b(?:processing fee|registration fee|release fee|claim fee|advance fee|delivery fee|activation fee)\b.{0,65}\b(?:pay|send|transfer|deposit|claim|receive)\b/i,

            isDangerous(sentence, match) {
                return !isNegatedInstruction(sentence, match[0]);
            }
        },

        {
            id: "remote-access",
            category: "Remote access request",
            severity: "High",
            weight: 30,
            title: "Remote access or screen-sharing instruction",

            explanation: "The message appears to direct you to install remote-access software or share your screen. Do not give unknown callers or senders access to your device, especially during banking activity.",

            pattern: /\b(?:install|download|open|use)\b.{0,65}\b(?:anydesk|teamviewer|remote access|screen sharing|screen share|remote support|apk)\b|\b(?:anydesk|teamviewer|remote access|screen sharing|screen share)\b.{0,65}\b(?:install|download|open|connect|allow|share)\b/i,

            isDangerous(sentence, match) {
                return !isNegatedInstruction(sentence, match[0]);
            }
        },

        {
            id: "urgency",
            category: "Urgency and pressure",
            severity: "Moderate",
            weight: 8,
            title: "Urgency or pressure language",

            explanation: "The message creates pressure to act quickly. Urgency alone does not prove fraud, but it is worth slowing down and verifying the request.",

            pattern: /\b(?:immediately|urgent|act now|last chance|within \d+ minutes?|within \d+ hours?|today only|expires today|final warning|limited time)\b/i,

            isDangerous(sentence, match) {
                return !isNegatedInstruction(sentence, match[0]);
            }
        },

        {
            id: "authority-pressure",
            category: "Authority impersonation",
            severity: "Moderate",
            weight: 10,
            title: "Authority or official-sounding pressure",

            explanation: "The message invokes an official-sounding authority or department. Verify the sender through a known official channel rather than relying on the message itself.",

            pattern: /\b(?:police|CBI|RBI|income tax department|court|government officer|customs officer|bank manager|legal department)\b.{0,80}\b(?:demand|pay|transfer|verify|arrest|penalty|fine|account|immediately)\b/i,

            isDangerous(sentence, match) {
                return !isNegatedInstruction(sentence, match[0]);
            }
        }

    ];

    // =========================================================
    // 5. MESSAGE ANALYSIS ENGINE
    // =========================================================

    function analyseMessage(message) {

        const sentences = getSentences(message);
        const findings = [];
        const recommendations = [];

        const otpPresent = containsPossibleOTP(message);
        const linkPresent = containsLink(message);
        const links = extractLinks(message);

        let score = 0;

        sentences.forEach(sentence => {

            detectionRules.forEach(rule => {

                const match = sentence.match(rule.pattern);

                if (!match) return;

                if (rule.isDangerous && !rule.isDangerous(sentence, match)) {
                    return;
                }

                addFinding(findings, {
                    id: rule.id,
                    category: rule.category,
                    severity: rule.severity,
                    title: rule.title,
                    explanation: rule.explanation,
                    evidence: redactSensitiveText(sentence),
                    weight: rule.weight
                });

            });

        });

        // Text-only URL analysis. ScamSentry does not open links.
        if (linkPresent && links.some(isSuspiciousURL)) {

            addFinding(findings, {
                id: "suspicious-url",
                category: "Suspicious URL structure",
                severity: "Moderate",
                title: "Link contains a suspicious URL pattern",

                explanation: "The link contains a pattern sometimes associated with misleading or concealed destinations. This does not prove that the link is malicious. Do not open it unless you independently verify the destination.",

                evidence: "A link with a potentially misleading URL structure was detected.",
                weight: 12
            });

        }

        const hasOTPDisclosure = findings.some(
            item => item.id === "otp-disclosure"
        );

        const hasCredentialRequest = findings.some(
            item => item.id === "credential-request"
        );

        const hasAccountThreat = findings.some(
            item =>
                item.id === "account-threat" ||
                item.id === "kyc-pressure"
        );

        const hasPrize = findings.some(
            item => item.id === "prize-claim"
        );

        const hasFee = findings.some(
            item => item.id === "advance-fee"
        );

        if (hasOTPDisclosure && hasAccountThreat) {
            score += 12;
        }

        if (hasPrize && hasFee) {
            score += 10;
        }

        findings.forEach(finding => {
            score += finding.weight;
        });

        score = Math.min(100, score);

        const hasCriticalFinding = findings.some(
            item => item.severity === "Critical"
        );

        const hasHighFinding = findings.some(
            item => item.severity === "High"
        );

        let classification;
        let riskClass;
        let summary;

        if (
            hasCriticalFinding ||
            score >= 60 ||
            (hasPrize && hasFee)
        ) {

            classification = "High Risk";
            riskClass = "high-risk";

            summary = "This message contains a serious warning sign. Do not follow the requested instructions or share sensitive information.";

        } else if (hasHighFinding || score >= 30) {

            classification = "Suspicious";
            riskClass = "moderate-risk";

            summary = "The message contains suspicious patterns. Pause and independently verify the request before taking action.";

        } else if (findings.length > 0) {

            classification = "Uncertain — Verify Independently";
            riskClass = "caution-risk";

            summary = "Some warning signs were detected. This does not establish fraud, but you should verify the message through an official channel.";

        } else if (otpPresent) {

            classification = "OTP Notification — Verify Context";
            riskClass = "low-indicator-risk";

            summary = "An OTP or verification code appears in this message. If you did not request it, do not share it and check your account through the official app.";

        } else if (sentences.some(hasProtectiveDisclosureContext)) {

            classification = "Protective / Informational";
            riskClass = "low-indicator-risk";

            summary = "The message appears to contain advice warning against sharing sensitive credentials. The text alone cannot authenticate its sender.";

        } else {

            classification = "No Matching Warning Signs";
            riskClass = "low-indicator-risk";

            summary = "No matching warning patterns were detected by the current rules. This does not guarantee that the message or sender is genuine.";

        }

        // =====================================================
        // RECOMMENDATIONS
        // =====================================================

        if (hasOTPDisclosure || hasCredentialRequest) {

            recommendations.push({
                priority: "Immediate",
                text: "Do not share your OTP, UPI PIN, password, CVV, or banking credentials with anyone."
            });

        }

        if (hasAccountThreat) {

            recommendations.push({
                priority: "Important",
                text: "Do not use the message's link or contact number to resolve an account or KYC issue. Open your bank's official app or type its website address yourself."
            });

        }

        if (hasPrize || hasFee) {

            recommendations.push({
                priority: "Important",
                text: "Do not pay an advance or processing fee to claim an unexpected prize or reward. Verify the offer independently."
            });

        }

        if (findings.some(item => item.id === "remote-access")) {

            recommendations.push({
                priority: "Immediate",
                text: "Do not install remote-access apps or share your screen with an unknown caller or sender."
            });

        }

        if (linkPresent) {

            recommendations.push({
                priority: "Caution",
                text: "Avoid opening links in unexpected messages. Verify the organisation using its official app, website, or a known contact number."
            });

        }

        if (otpPresent && !hasOTPDisclosure && !hasCredentialRequest) {

            recommendations.push({
                priority: "Caution",
                text: "If you did not initiate the login, transaction, or verification, do not share or use the code. Check your account through its official app."
            });

        }

        if (findings.some(item =>
            item.id === "urgency" ||
            item.id === "authority-pressure"
        )) {

            recommendations.push({
                priority: "Caution",
                text: "Do not let threats or deadlines rush you. Contact the organisation using independently verified details."
            });

        }

        if (recommendations.length === 0) {

            recommendations.push({
                priority: "Good practice",
                text: "Verify unexpected requests through an official channel before sharing information or taking action."
            });

        }

        const uniqueRecommendations = [
            ...new Map(
                recommendations.map(item => [item.text, item])
            ).values()
        ];

        const analysisSummary = buildAnalysisSummary({
            classification,
            findings,
            otpPresent,
            linkPresent,
            hasCriticalFinding
        });

        return {
            score,
            classification,
            riskClass,
            summary,
            analysisSummary,
            findings,
            recommendations: uniqueRecommendations,
            otpPresent,
            linkPresent,
            assessmentType: "Local rule-based analysis"
        };

    }

    // =========================================================
    // 6. ANALYSIS SUMMARY
    // =========================================================

    function buildAnalysisSummary(data) {

        if (data.hasCriticalFinding) {

            return "The analysis found a direct request involving sensitive credentials. This is a serious warning sign because legitimate organisations should not ask you to disclose confidential authentication details. Treat the instruction as unsafe.";

        }

        if (data.classification === "Protective / Informational") {

            return "The message appears to warn users against disclosing sensitive information. Protective wording is not proof that the sender is genuine. Verify the sender independently, particularly if the message also contains a link.";

        }

        if (data.classification === "OTP Notification — Verify Context") {

            return "A labelled OTP or verification code was detected, but the current rules did not find a direct request to disclose it. OTPs can be generated during legitimate or unauthorised attempts. Check whether you initiated the action.";

        }

        if (data.findings.length > 0) {

            return "The scanner identified one or more patterns that deserve attention. These are rule-based indicators, not proof of fraud. Review the detailed findings and verify the sender or request independently.";

        }

        return "The current detection rules did not identify a matching suspicious pattern. Automated text analysis cannot confirm the identity of a sender, authenticate a message, or guarantee that a link is safe.";

    }

    // =========================================================
    // 7. CREATE SUMMARY-FIRST RESULTS UI
    // =========================================================

    const resultsCard = document.querySelector(".results-card");
    const overview = document.querySelector(".result-overview");
    const evidenceSection = document.querySelector(".evidence-section");
    const disclaimer = document.querySelector(".result-disclaimer");

    let summaryStats;
    let analysisSummaryElement;
    let breakdownButton;
    let detailsPanel;

    function createResultsEnhancements() {

        if (!resultsCard || !overview) return;

        // Summary statistics
        summaryStats = document.createElement("div");
        summaryStats.className = "result-stats";

        summaryStats.innerHTML = `
            <div class="result-stat">
                <span class="result-stat-label">Suspicious indicators</span>
                <strong class="result-stat-value" id="summaryIndicatorCount">0</strong>
            </div>

            <div class="result-stat">
                <span class="result-stat-label">Analysis method</span>
                <strong class="result-stat-value">Rule-based with AI explanation</strong>
            </div>
        `;

        overview.insertAdjacentElement("afterend", summaryStats);

        // Analysis Summary
        analysisSummaryElement = document.createElement("div");
        analysisSummaryElement.className = "analysis-summary";

        analysisSummaryElement.innerHTML = `
            <div class="analysis-summary-heading">

                <span class="analysis-summary-icon" aria-hidden="true">
                    <svg
                        viewBox="0 0 24 24"
                        fill="none"
                        xmlns="http://www.w3.org/2000/svg"
                    >
                        <path
                            d="M12 2.5L20 5.5V11.2C20 16.2 16.6 20 12 22C7.4 20 4 16.2 4 11.2V5.5L12 2.5Z"
                            stroke="currentColor"
                            stroke-width="1.7"
                            stroke-linejoin="round"
                        />

                        <path
                            d="M8.5 12L10.8 14.3L15.8 9.3"
                            stroke="currentColor"
                            stroke-width="1.7"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                        />
                    </svg>
                </span>

                <h3>Analysis Summary</h3>

            </div>

            <p id="analysisSummaryText"></p>
        `;

        // Detailed Breakdown button
        breakdownButton = document.createElement("button");

        breakdownButton.type = "button";
        breakdownButton.className = "breakdown-toggle";
        breakdownButton.setAttribute("aria-expanded", "false");

        breakdownButton.innerHTML = `
            <span>View Detailed Breakdown</span>
            <span class="breakdown-chevron" aria-hidden="true"></span>
        `;

        // Detailed findings container
        detailsPanel = document.createElement("div");
        detailsPanel.className = "details-panel";
        detailsPanel.id = "scannerDetailsPanel";
        detailsPanel.hidden = true;

        breakdownButton.setAttribute(
            "aria-controls",
            detailsPanel.id
        );

        if (evidenceSection) {
            detailsPanel.appendChild(evidenceSection);
        }

        if (disclaimer) {
            detailsPanel.appendChild(disclaimer);
        }

        // Summary-first order:
        // Overview → Statistics → Analysis Summary
        // → Recommended Actions → Detailed Breakdown

        summaryStats.insertAdjacentElement(
            "afterend",
            analysisSummaryElement
        );

        if (nextActionPanel) {

            nextActionPanel.insertAdjacentElement(
                "afterend",
                breakdownButton
            );

        } else {

            analysisSummaryElement.insertAdjacentElement(
                "afterend",
                breakdownButton
            );

        }

        breakdownButton.insertAdjacentElement(
            "afterend",
            detailsPanel
        );

        // Toggle detailed breakdown
        breakdownButton.addEventListener("click", () => {

            const isExpanded =
                breakdownButton.getAttribute("aria-expanded") === "true";

            breakdownButton.setAttribute(
                "aria-expanded",
                String(!isExpanded)
            );

            detailsPanel.hidden = isExpanded;

            const label = breakdownButton.querySelector("span");

            if (label) {

                label.textContent = isExpanded
                    ? "View Detailed Breakdown"
                    : "Hide Detailed Breakdown";

            }

        });

    }

    createResultsEnhancements();

    // =========================================================
    // 8. SYNCHRONISED SCORE AND RING ANIMATION
    // =========================================================

    function animateScore(targetScore) {

        if (scoreAnimationFrame !== null) {

            cancelAnimationFrame(scoreAnimationFrame);
            scoreAnimationFrame = null;

        }

        const safeScore = Math.max(
            0,
            Math.min(100, Number(targetScore) || 0)
        );

        riskScore.textContent = "0";

        riskRing.style.setProperty(
            "--ring-progress",
            "0deg"
        );

        if (prefersReducedMotion.matches) {

            riskScore.textContent = safeScore;

            riskRing.style.setProperty(
                "--ring-progress",
                `${safeScore * 3.6}deg`
            );

            return;

        }

        const duration = 1200;
        const startTime = performance.now();

        function update(currentTime) {

            const elapsed = currentTime - startTime;
            const progress = Math.min(elapsed / duration, 1);

            const easedProgress = 1 - Math.pow(1 - progress, 4);

            const currentScore = safeScore * easedProgress;

            riskScore.textContent = Math.round(currentScore);

            riskRing.style.setProperty(
                "--ring-progress",
                `${currentScore * 3.6}deg`
            );

            if (progress < 1) {

                scoreAnimationFrame = requestAnimationFrame(update);

            } else {

                riskScore.textContent = safeScore;

                riskRing.style.setProperty(
                    "--ring-progress",
                    `${safeScore * 3.6}deg`
                );

                scoreAnimationFrame = null;

            }

        }

        scoreAnimationFrame = requestAnimationFrame(update);

    }

    // =========================================================
    // 9. RENDER FINDINGS
    // =========================================================

    function renderFindings(findings) {

        findingsList.replaceChildren();

        findingCount.textContent = findings.length;

        if (findings.length === 0) {

            const emptyState = document.createElement("div");
            emptyState.className = "no-findings";

            const heading = document.createElement("strong");
            heading.textContent = "No matching suspicious indicators";

            const description = document.createElement("p");

            description.textContent =
                "The current rules did not identify a matching warning pattern. This does not guarantee that the message is genuine.";

            emptyState.append(heading, description);
            findingsList.appendChild(emptyState);

            return;

        }

        findings.forEach((finding, index) => {

            const card = document.createElement("article");
            card.className = "finding-card";
            card.style.animationDelay = `${index * 90}ms`;

            const header = document.createElement("div");
            header.className = "finding-header";

            const category = document.createElement("span");
            category.className = "finding-category";
            category.textContent = finding.category;

            const severity = document.createElement("span");

            severity.className =
                `finding-severity severity-${finding.severity.toLowerCase()}`;

            severity.textContent = finding.severity;

            header.append(category, severity);

            const title = document.createElement("h4");
            title.textContent = finding.title;

            const explanation = document.createElement("p");
            explanation.className = "finding-explanation";
            explanation.textContent = finding.explanation;

            const evidence = document.createElement("div");
            evidence.className = "finding-evidence";

            const evidenceLabel = document.createElement("span");
            evidenceLabel.textContent = "DETECTED TEXT";

            const evidenceText = document.createElement("p");
            evidenceText.textContent = finding.evidence;

            evidence.append(evidenceLabel, evidenceText);

            card.append(
                header,
                title,
                explanation,
                evidence
            );

            findingsList.appendChild(card);

        });

    }

    // =========================================================
    // 10. RENDER RECOMMENDATIONS
    // =========================================================

    function renderRecommendations(recommendations) {

        recommendationList.replaceChildren();

        recommendations.forEach((recommendation, index) => {

            const item = document.createElement("li");

            item.style.animationDelay = `${index * 100}ms`;

            const priority = document.createElement("span");
            priority.className = "action-priority";
            priority.textContent = recommendation.priority;

            const text = document.createElement("p");
            text.textContent = recommendation.text;

            item.append(priority, text);

            recommendationList.appendChild(item);

        });

    }

    // =========================================================
    // 11. RENDER COMPLETE RESULTS
    // =========================================================

    function renderResults(result) {

        resultsSection.hidden = false;

        riskLevel.textContent = result.classification;
        riskSummary.textContent = result.summary;

        riskRing.dataset.risk = result.riskClass;

        if (nextActionPanel) {
            nextActionPanel.dataset.risk = result.riskClass;
        }

        resultsSection.dataset.risk = result.riskClass;

        const ringColours = {
            "high-risk": "#ff5c68",
            "moderate-risk": "#ffad5c",
            "caution-risk": "#f5cf65",
            "low-indicator-risk": "#4ed6a0"
        };

        const ringColour =
            ringColours[result.riskClass] || "#4ed6a0";

        riskRing.style.setProperty(
            "--risk-colour",
            ringColour
        );

        animateScore(result.score);

        if (summaryStats) {

            const indicatorCount =
                summaryStats.querySelector("#summaryIndicatorCount");

            if (indicatorCount) {
                indicatorCount.textContent = result.findings.length;
            }

        }

        const analysisText =
            document.getElementById("analysisSummaryText");

        if (analysisText) {
            analysisText.textContent = result.analysisSummary;
        }
        if (analysisText) analysisText.textContent = "Generating AI explanation...";
fetch("/.netlify/functions/explain", {
  method: "POST",
  headers: {"Content-Type":"application/json"},
  body: JSON.stringify({score:result.score, classification:result.classification, findings:result.findings})
}).then(r=>r.json()).then(data=>{
  if(data.explanation && analysisText) analysisText.textContent = data.explanation;
}).catch(()=>{});
        if (breakdownButton && detailsPanel) {

            breakdownButton.setAttribute(
                "aria-expanded",
                "false"
            );

            detailsPanel.hidden = true;

            const label = breakdownButton.querySelector("span");

            if (label) {
                label.textContent = "View Detailed Breakdown";
            }

        }

        renderFindings(result.findings);
        renderRecommendations(result.recommendations);

        resultsSection.scrollIntoView({
            behavior: prefersReducedMotion.matches ? "auto" : "smooth",
            block: "start"
        });

    }

    // =========================================================
    // 12. INPUT AND CHARACTER COUNTER
    // =========================================================

    function updateCharacterCount() {

        if (!characterCount) return;

        characterCount.textContent =
            `${messageInput.value.length} / 5000`;

    }

    messageInput.addEventListener("input", () => {

        updateCharacterCount();

        if (scannerError) {
            scannerError.textContent = "";
        }

        resultsSection.hidden = true;

    });

    // =========================================================
    // 13. SAMPLE BUTTONS
    // =========================================================

    document.querySelectorAll(".sample-button").forEach(button => {

        button.addEventListener("click", () => {

            const sampleText = samples[button.dataset.sample];

            if (!sampleText) return;

            messageInput.value = sampleText;

            updateCharacterCount();

            if (scannerError) {
                scannerError.textContent = "";
            }

            resultsSection.hidden = true;

            messageInput.focus();

        });

    });

    // =========================================================
    // 14. CLEAR BUTTON
    // =========================================================

    if (clearButton) {

        clearButton.addEventListener("click", () => {

            messageInput.value = "";

            updateCharacterCount();

            resultsSection.hidden = true;

            if (scannerError) {
                scannerError.textContent = "";
            }

            messageInput.focus();

        });

    }

    // =========================================================
    // 15. SCAN BUTTON
    // =========================================================

    scanButton.addEventListener("click", () => {

        const message = messageInput.value.trim();

        if (scannerError) {
            scannerError.textContent = "";
        }

        if (message.length < 10) {

            if (scannerError) {

                scannerError.textContent =
                    "Please enter a message containing at least 10 characters.";

            }

            messageInput.focus();

            return;

        }

        if (message.length > 5000) {

            if (scannerError) {

                scannerError.textContent =
                    "The message is too long. Please keep it within 5,000 characters.";

            }

            return;

        }

        scanButton.disabled = true;
        scanButton.classList.add("is-scanning");

        const originalButtonText = scanButton.textContent;

        scanButton.textContent = "Analysing message...";

        resultsSection.hidden = true;

        window.setTimeout(() => {

            try {

                const result = analyseMessage(message);

                renderResults(result);

            } catch (error) {

                console.error("ScamSentry analysis error:", error);

                if (scannerError) {

                    scannerError.textContent =
                        "Something went wrong while analysing this message. Please try again.";

                }

            } finally {

                scanButton.disabled = false;
                scanButton.classList.remove("is-scanning");
                scanButton.textContent = originalButtonText;

            }

        }, 900);

    });

    // =========================================================
    // 16. INITIALISE
    // =========================================================

    riskRing.style.setProperty(
        "--ring-progress",
        "0deg"
    );

    updateCharacterCount();

    console.log("ScamSentry Message Scanner initialised.");

});