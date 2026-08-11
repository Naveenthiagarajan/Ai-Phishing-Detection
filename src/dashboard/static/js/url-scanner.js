/**
 * URL Scanner Controller
 */

document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("form-url-scan");
    if (form) {
        form.addEventListener("submit", handleUrlScan);
    }
});

async function handleUrlScan(e) {
    e.preventDefault();

    const inputUrl = document.getElementById("input-url");
    const scanBtn = document.getElementById("btn-url-scan");
    const btnText = scanBtn.querySelector(".btn-text");
    const btnLoader = scanBtn.querySelector(".btn-loader");
    const resultBox = document.getElementById("url-scan-result");

    const urlValue = inputUrl.value.trim();
    if (!urlValue) return;

    // Loading State
    scanBtn.disabled = true;
    btnText.classList.add("hidden");
    btnLoader.classList.remove("hidden");
    resultBox.classList.add("hidden");

    try {
        const response = await fetch(`${window.API_BASE_URL}/scan/url`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url: urlValue })
        });

        if (response.status === 422) {
            const errData = await response.json();
            throw new Error(errData.detail || "Validation Error (422): Malformed URL query.");
        }

        if (!response.ok) {
            throw new Error(`Server returned HTTP status ${response.status}`);
        }

        const data = await response.json();
        
        // Render Output scorecard
        renderUrlScorecard(data);
        
        // Show result box
        resultBox.classList.remove("hidden");

    } catch (err) {
        console.error("URL Scanning failed:", err);
        window.showErrorToast("URL Scan Failure", err.message || "Failed to analyze target URL. Ensure API is running.");
    } finally {
        // Reset button
        scanBtn.disabled = false;
        btnText.classList.remove("hidden");
        btnLoader.classList.add("hidden");
    }
}

/**
 * Updates UI result cards, circular gauge, feature lists, and SHAP charts
 */
function renderUrlScorecard(data) {
    const predictionText = document.getElementById("url-result-prediction");
    const riskLevelText = document.getElementById("url-result-risk-level");
    const confidenceText = document.getElementById("url-result-confidence");
    const sourceText = document.getElementById("url-result-source");
    const latencyText = document.getElementById("url-result-latency");
    const thresholdText = document.getElementById("url-result-threshold");
    
    const gaugeFill = document.getElementById("gauge-fill");
    const gaugeText = document.getElementById("gauge-text");

    const isPhish = data.prediction === "Phishing";

    // Set Verdict colors
    predictionText.textContent = data.prediction.toUpperCase();
    predictionText.style.color = isPhish ? "var(--color-phish)" : "var(--color-legit)";
    
    const riskScorePercent = Math.round(data.prob_phishing * 100);
    riskLevelText.textContent = isPhish ? `High Threat (Score: ${riskScorePercent}%)` : `Safe / Low Risk (Score: ${riskScorePercent}%)`;
    confidenceText.textContent = `${data.confidence.toFixed(1)}%`;
    latencyText.textContent = `${data.processing_time_ms.toFixed(1)} ms`;
    thresholdText.textContent = data.optimal_threshold.toFixed(2);

    // Source Label mapping with Emojis
    let sourceEmoji = "🧠";
    if (data.prediction_source === "Prediction Cache") sourceEmoji = "⚡";
    else if (data.prediction_source === "Local Reputation Database") sourceEmoji = "🛡";
    
    sourceText.textContent = `${sourceEmoji} ${data.prediction_source}`;

    // Update Circular Gauge
    gaugeFill.setAttribute("stroke-dasharray", `${riskScorePercent}, 100`);
    gaugeText.textContent = `${riskScorePercent}%`;
    
    // Gauge color scheme class
    gaugeFill.className.baseVal = "circle"; // reset
    if (riskScorePercent > 70) {
        gaugeFill.classList.add("phish-color");
    } else if (riskScorePercent >= 35) {
        gaugeFill.classList.add("warn-color");
    } else {
        gaugeFill.classList.add("legit-color");
    }

    // Render Features Grid
    renderFeatureGrid(data.features);

    // Render Threat indicators list
    renderThreatIndicators(data.threat_indicators);

    // Renders SHAP Explanations
    renderShapOutput(data);
}

/**
 * Populates the features table/grid, highlighting anomalous items
 */
function renderFeatureGrid(features) {
    const grid = document.getElementById("feature-grid-list");
    grid.innerHTML = ""; // Clear existing grid items
    
    if (!features) return;

    const friendlyNames = {
        "url_length": "URL Length",
        "domain_length": "Domain Length",
        "dot_count": "Dot Count",
        "hyphen_count": "Hyphen Count",
        "slash_count": "Slash Count",
        "digit_count": "Digit Count",
        "special_char_count": "Special Characters",
        "having_at": "Presence of '@'",
        "having_https": "HTTPS Enforced",
        "having_ip": "Presence of IP",
        "subdomain_count": "Subdomain Count",
        "suspicious_keywords_count": "Suspicious Keywords",
        "url_entropy": "Shannon Entropy",
        "path_length": "Path Length",
        "query_length": "Query Length",
        "tld": "TLD Extracted"
    };

    Object.entries(features).forEach(([key, val]) => {
        if (!friendlyNames[key]) return; // Skip internal names not in friendly map
        
        const box = document.createElement("div");
        box.className = "feature-box";
        
        // Critical feature warnings/styling based on security thresholds
        if (key === "url_length" && val > 75) box.classList.add("high-risk");
        if (key === "domain_length" && val > 25) box.classList.add("high-risk");
        if (key === "dot_count" && val > 3) box.classList.add("high-risk");
        if (key === "hyphen_count" && val > 2) box.classList.add("high-risk");
        if (key === "slash_count" && val > 5) box.classList.add("high-risk");
        if (key === "digit_count" && val > 10) box.classList.add("high-risk");
        if (key === "special_char_count" && val > 5) box.classList.add("high-risk");
        if (key === "subdomain_count" && val >= 3) box.classList.add("high-risk");
        if (key === "suspicious_keywords_count" && val > 0) box.classList.add("high-risk");
        if (key === "url_entropy" && val > 4.2) box.classList.add("high-risk");
        if (key === "path_length" && val > 50) box.classList.add("high-risk");
        if (key === "query_length" && val > 30) box.classList.add("high-risk");
        if (key === "having_ip" && val === 1) box.classList.add("high-risk");
        if (key === "having_at" && val === 1) box.classList.add("high-risk");
        if (key === "having_https" && val === 0) box.classList.add("high-risk");
        if (key === "having_https" && val === 1) box.classList.add("protective");

        // Format values
        let displayVal = val;
        if (key === "having_https" || key === "having_ip" || key === "having_at") {
            displayVal = val === 1 ? "Yes" : "No";
        } else if (typeof val === "number" && !Number.isInteger(val)) {
            displayVal = val.toFixed(4);
        }

        box.innerHTML = `
            <span class="feat-lbl">${friendlyNames[key]}</span>
            <strong class="feat-val">${displayVal}</strong>
        `;
        grid.appendChild(box);
    });
}

/**
 * Populates threat list badges
 */
function renderThreatIndicators(indicators) {
    const container = document.getElementById("threat-indicators-list");
    container.innerHTML = "";

    if (!indicators || indicators.length === 0) {
        container.innerHTML = `<div class="no-indicator-msg"><i class="fa-solid fa-check-double text-green"></i> No critical threat anomalies detected.</div>`;
        return;
    }

    indicators.forEach(ind => {
        const badge = document.createElement("div");
        badge.className = "threat-indicator-badge";
        
        // Format names nicely
        let cleanName = ind.replace(/_/g, " ").toUpperCase();
        
        badge.innerHTML = `
            <i class="fa-solid fa-triangle-exclamation"></i>
            <span>CRITICAL FLAG: ${cleanName} DETECTED</span>
        `;
        container.appendChild(badge);
    });
}

/**
 * Dynamic SHAP canvas plot or cache bypass warning
 */
function renderShapOutput(data) {
    const canvas = document.getElementById("chart-shap");
    const placeholder = document.getElementById("shap-placeholder");

    const isBypassed = data.prediction_source === "Prediction Cache" || data.prediction_source === "Local Reputation Database";
    const shapData = data.shap_explanation ? data.shap_explanation.contributions : null;

    if (isBypassed || !shapData || Object.keys(shapData).length === 0) {
        // Display Cache/Reputation Bypassed explanation
        canvas.classList.add("hidden");
        placeholder.classList.remove("hidden");
        
        placeholder.innerHTML = `
            <i class="fa-solid fa-bolt text-green" style="font-size: 32px; color: var(--color-primary); margin-bottom: 12px;"></i>
            <p style="font-size: 14px; max-width: 320px; line-height: 1.5; color: var(--text-muted);">
                SHAP explanation unavailable because this result was resolved instantly from the local ${data.prediction_source.toLowerCase()}.
            </p>
        `;
    } else {
        // Show Canvas & Plot Chart
        placeholder.classList.add("hidden");
        canvas.classList.remove("hidden");
        
        if (window.renderSHAPChart) {
            window.renderSHAPChart("chart-shap", shapData);
        }
    }
}
