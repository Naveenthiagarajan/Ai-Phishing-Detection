/**
 * Telemetry and Metrics Controller
 */

/**
 * Fetch and update overview statistics cards and charts
 */
async function loadOverviewMetrics() {
    try {
        const response = await fetch(`${window.API_BASE_URL}/metrics/summary`);
        if (!response.ok) throw new Error("Could not fetch metrics summary");
        
        const data = await response.json();

        // Update Overview Cards
        document.getElementById("stat-total-scans").textContent = data.total_requests.toLocaleString();
        document.getElementById("stat-phishing-count").textContent = data.phishing_detected.toLocaleString();
        document.getElementById("stat-legitimate-count").textContent = data.legitimate_detected.toLocaleString();
        document.getElementById("stat-avg-latency").textContent = `${data.average_latency_ms.toFixed(1)} ms`;
        document.getElementById("stat-cache-ratio").textContent = `${(data.cache_hit_ratio * 100).toFixed(2)}%`;

        // Render Overview Charts
        if (window.renderThreatDistributionChart) {
            window.renderThreatDistributionChart(
                "chart-threats", 
                data.phishing_detected, 
                data.legitimate_detected
            );
        }
        if (window.renderCachePerformanceChart) {
            window.renderCachePerformanceChart(
                "chart-cache", 
                data.cache_hits, 
                data.cache_misses
            );
        }
        if (window.renderScanTypesChart) {
            window.renderScanTypesChart(
                "chart-scantypes", 
                data.url_scans, 
                data.email_scans
            );
        }

    } catch (err) {
        console.error("Failed to load overview metrics telemetry:", err);
        window.showErrorToast("Metrics Telemetry Failure", "Could not query active system metrics from the FastAPI service.");
    }
}

/**
 * Fetch and update Cache statistics and Recent Scans history table
 */
async function loadCacheAndHistory() {
    try {
        // 1. Fetch Cache Stats
        const statsRes = await fetch(`${window.API_BASE_URL}/cache/stats`);
        if (statsRes.ok) {
            const stats = await statsRes.json();
            document.getElementById("cache-stat-urls-count").textContent = stats.cached_urls_count.toLocaleString();
            document.getElementById("cache-stat-reputation-count").textContent = stats.reputation_domains_count.toLocaleString();
            document.getElementById("cache-stat-hits").textContent = stats.cache_hits.toLocaleString();
            document.getElementById("cache-stat-misses").textContent = stats.cache_misses.toLocaleString();
        }

        // 2. Fetch History logs
        const historyRes = await fetch(`${window.API_BASE_URL}/cache/history`);
        if (historyRes.ok) {
            const historyList = await historyRes.json();
            const tbody = document.getElementById("history-logs-tbody");
            tbody.innerHTML = ""; // Clear existing rows

            if (historyList.length === 0) {
                tbody.innerHTML = `<tr><td colspan="6" class="text-center">No recent query transactions logged in cache.</td></tr>`;
                return;
            }

            historyList.forEach(log => {
                const tr = document.createElement("tr");
                
                // Format timestamp
                let dateStr = "N/A";
                if (log.created_at) {
                    try {
                        const date = new Date(log.created_at);
                        dateStr = date.toISOString().replace("T", " ").substring(0, 19);
                    } catch (e) {
                        dateStr = log.created_at;
                    }
                }

                // Verdict Badge
                const verdictClass = log.prediction === "Phishing" ? "badge danger" : "badge success";
                
                // Escape URL to prevent XSS
                const safeUrl = document.createElement('div');
                safeUrl.textContent = log.url;

                tr.innerHTML = `
                    <td class="url-col" title="${log.url}">${safeUrl.innerHTML}</td>
                    <td><span class="${verdictClass}">${log.prediction}</span></td>
                    <td><strong>${log.confidence.toFixed(1)}%</strong></td>
                    <td>${(log.risk_score * 100).toFixed(1)}%</td>
                    <td><span class="badge neutral">${log.model_name || "Unknown"}</span></td>
                    <td><span class="text-muted">${dateStr}</span></td>
                `;
                tbody.appendChild(tr);
            });
        }

    } catch (err) {
        console.error("Failed to load Cache & History details:", err);
        window.showErrorToast("Database Query Failure", "Failed to retrieve cache stats or recent transaction logs.");
    }
}

// Bind load functions to window
window.loadOverviewMetrics = loadOverviewMetrics;
window.loadCacheAndHistory = loadCacheAndHistory;
