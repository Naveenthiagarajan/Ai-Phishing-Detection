/**
 * Email Scanner and Combined Joint Scanner Controller
 */

document.addEventListener("DOMContentLoaded", () => {
    const emailForm = document.getElementById("form-email-scan");
    if (emailForm) {
        emailForm.addEventListener("submit", handleEmailScan);
    }

    const combinedForm = document.getElementById("form-combined-scan");
    if (combinedForm) {
        combinedForm.addEventListener("submit", handleCombinedScan);
    }
});

/**
 * Handle POST /scan/email Scanner submission
 */
async function handleEmailScan(e) {
    e.preventDefault();

    const inputEmail = document.getElementById("input-email-body");
    const scanBtn = document.getElementById("btn-email-scan");
    const btnText = scanBtn.querySelector(".btn-text");
    const btnLoader = scanBtn.querySelector(".btn-loader");
    const resultBox = document.getElementById("email-scan-result");

    const emailValue = inputEmail.value.trim();
    if (!emailValue) return;

    // Loading State
    scanBtn.disabled = true;
    btnText.classList.add("hidden");
    btnLoader.classList.remove("hidden");
    resultBox.classList.add("hidden");

    try {
        const response = await fetch(`${window.API_BASE_URL}/scan/email`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ email: emailValue })
        });

        if (response.status === 422) {
            const errData = await response.json();
            throw new Error(errData.detail || "Validation Error (422): Email body cannot be empty.");
        }

        if (!response.ok) {
            throw new Error(`Server returned HTTP status ${response.status}`);
        }

        const data = await response.json();
        
        renderEmailResult(data);
        resultBox.classList.remove("hidden");

    } catch (err) {
        console.error("Email scan failed:", err);
        window.showErrorToast("Email Scan Failure", err.message || "Failed to analyze email content. Ensure API is running.");
    } finally {
        scanBtn.disabled = false;
        btnText.classList.remove("hidden");
        btnLoader.classList.add("hidden");
    }
}

/**
 * Updates UI with email scanner results
 */
function renderEmailResult(data) {
    const predictionText = document.getElementById("email-result-prediction");
    const riskLevelText = document.getElementById("email-result-risk-level");
    const confidenceText = document.getElementById("email-result-confidence");
    const combinedScoreText = document.getElementById("email-result-combined-score");
    const latencyText = document.getElementById("email-result-latency");
    const banner = document.getElementById("email-verdict-banner");
    const explanationText = document.getElementById("email-result-explanation");
    const keywordsContainer = document.getElementById("email-threat-keywords");
    const urlsTbody = document.getElementById("email-extracted-urls-list");

    const isPhish = data.prediction === "Phishing";

    // Verdict Display
    predictionText.textContent = data.prediction.toUpperCase();
    riskLevelText.textContent = `${data.risk_level.toUpperCase()} RISK RATING`;
    confidenceText.textContent = `${(data.confidence * 100).toFixed(1)}%`;
    combinedScoreText.textContent = data.combined_score.toFixed(4);
    latencyText.textContent = `${data.processing_time_ms.toFixed(1)} ms`;
    explanationText.textContent = data.explanation;

    // Set Verdict banner class styles
    banner.className = isPhish ? "verdict-banner verdict-phish" : "verdict-banner verdict-legit";
    const bannerIcon = banner.querySelector(".verdict-icon");
    bannerIcon.className = isPhish ? "fa-solid fa-circle-exclamation verdict-icon" : "fa-solid fa-circle-check verdict-icon";

    // Render Keywords Badges
    keywordsContainer.innerHTML = "";
    if (data.threat_keywords && data.threat_keywords.length > 0) {
        data.threat_keywords.forEach(word => {
            const badge = document.createElement("span");
            badge.className = "keyword-badge danger";
            badge.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> ${word}`;
            keywordsContainer.appendChild(badge);
        });
    } else {
        keywordsContainer.innerHTML = `<span class="keyword-badge">None detected</span>`;
    }

    // Render Extracted URLs Table list
    urlsTbody.innerHTML = "";
    if (data.url_predictions && data.url_predictions.length > 0) {
        data.url_predictions.forEach(urlReport => {
            const tr = document.createElement("tr");
            const isUrlPhish = urlReport.prediction === "Phishing";
            const badgeClass = isUrlPhish ? "badge danger" : "badge success";
            
            // Source Tag Emoji
            let srcLabel = "🧠 Model";
            if (urlReport.prediction_source === "Prediction Cache") srcLabel = "⚡ Cache";
            else if (urlReport.prediction_source === "Local Reputation Database") srcLabel = "🛡 Reputation";

            // Escape URL for output rendering security
            const cleanUrl = document.createElement("div");
            cleanUrl.textContent = urlReport.url;

            tr.innerHTML = `
                <td class="url-col" title="${urlReport.url}">${cleanUrl.innerHTML}</td>
                <td><span class="${badgeClass}">${urlReport.prediction}</span></td>
                <td><strong>${urlReport.confidence.toFixed(1)}%</strong></td>
                <td><span class="badge neutral">${srcLabel}</span></td>
            `;
            urlsTbody.appendChild(tr);
        });
    } else {
        urlsTbody.innerHTML = `<tr><td colspan="4" class="text-center text-muted" style="padding: 20px;">No links extracted from email body.</td></tr>`;
    }
}

/**
 * Handle POST /scan/combined joint scan submission
 */
async function handleCombinedScan(e) {
    e.preventDefault();

    const inputUrl = document.getElementById("input-combined-url");
    const inputEmail = document.getElementById("input-combined-email");
    const scanBtn = document.getElementById("btn-combined-scan");
    const btnText = scanBtn.querySelector(".btn-text");
    const btnLoader = scanBtn.querySelector(".btn-loader");
    const resultBox = document.getElementById("combined-scan-result");

    const urlValue = inputUrl.value.trim();
    const emailValue = inputEmail.value.trim();

    if (!urlValue && !emailValue) {
        window.showErrorToast("Validation Warning", "At least one of URL or Email body must be provided for combined scanning.");
        return;
    }

    // Loading State
    scanBtn.disabled = true;
    btnText.classList.add("hidden");
    btnLoader.classList.remove("hidden");
    resultBox.classList.add("hidden");

    try {
        const response = await fetch(`${window.API_BASE_URL}/scan/combined`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                url: urlValue || null,
                email: emailValue || null
            })
        });

        if (response.status === 422) {
            const errData = await response.json();
            throw new Error(errData.detail || "Validation Error (422): At least one parameter is required.");
        }

        if (!response.ok) {
            throw new Error(`Server returned HTTP status ${response.status}`);
        }

        const data = await response.json();
        
        renderCombinedResult(data);
        resultBox.classList.remove("hidden");

    } catch (err) {
        console.error("Combined scanning failed:", err);
        window.showErrorToast("Combined Scan Failure", err.message || "Failed to execute combined risk engine. Ensure API is running.");
    } finally {
        scanBtn.disabled = false;
        btnText.classList.remove("hidden");
        btnLoader.classList.add("hidden");
    }
}

/**
 * Updates UI with combined scanner results
 */
function renderCombinedResult(data) {
    const predictionText = document.getElementById("combined-result-prediction");
    const riskLevelText = document.getElementById("combined-result-risk-level");
    const scoreText = document.getElementById("combined-result-score");
    const ratingText = document.getElementById("combined-result-rating");
    const latencyText = document.getElementById("combined-result-latency");
    const reasoningText = document.getElementById("combined-result-reasoning");
    const banner = document.getElementById("combined-verdict-banner");

    const isPhish = data.final_decision === "Phishing";

    // Verdict Display
    predictionText.textContent = data.final_decision.toUpperCase();
    riskLevelText.textContent = `${data.threat_level.toUpperCase()} THREAT RATING`;
    scoreText.textContent = data.overall_risk_score.toFixed(4);
    ratingText.textContent = `${data.threat_level} Threat Risk`;
    latencyText.textContent = `${data.processing_time_ms.toFixed(1)} ms`;
    reasoningText.textContent = data.reasoning;

    // Set Verdict banner styles
    banner.className = isPhish ? "verdict-banner verdict-phish" : "verdict-banner verdict-legit";
    const bannerIcon = banner.querySelector(".verdict-icon");
    bannerIcon.className = isPhish ? "fa-solid fa-circle-exclamation verdict-icon" : "fa-solid fa-circle-check verdict-icon";
}
