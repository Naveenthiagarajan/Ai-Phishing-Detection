// Configuration: Unified API Gateway Base URL
const API_BASE_URL = "http://127.0.0.1:8000";

// Global Chart Instances mapping
window.chartInstances = {};

document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    checkHealth();
    
    // Refresh health and metrics stats periodically (every 10 seconds)
    setInterval(checkHealth, 10000);
});

/**
 * Tab Navigation Router System
 */
function initNavigation() {
    const menuItems = document.querySelectorAll(".menu-item");
    const panels = document.querySelectorAll(".panel");
    const pageTitle = document.getElementById("page-title");
    const pageSubtitle = document.getElementById("page-subtitle");

    const tabMeta = {
        "overview": {
            title: "Dashboard Overview",
            subtitle: "Real-time threat intelligence and metrics telemetry overview",
            onLoad: () => {
                if (window.loadOverviewMetrics) window.loadOverviewMetrics();
            }
        },
        "url-scan": {
            title: "URL Threat Scanner",
            subtitle: "Analyze individual domains and paths using AI classifiers and reputation databases"
        },
        "email-scan": {
            title: "Email NLP Threat Scanner",
            subtitle: "Detect social engineering urgency cues and evaluate embedded links"
        },
        "combined-scan": {
            title: "Joint Combined Scanner",
            subtitle: "Correlate email content with explicit landing pages for deep forensic audits"
        },
        "cache-history": {
            title: "Cache Telemetry & Transaction Logs",
            subtitle: "Inspect low-latency database levels and the last 10 scan queries",
            onLoad: () => {
                if (window.loadCacheAndHistory) window.loadCacheAndHistory();
            }
        }
    };

    menuItems.forEach(item => {
        item.addEventListener("click", (e) => {
            e.preventDefault();
            const tabId = item.getAttribute("data-tab");

            // Update active menu items
            menuItems.forEach(mi => mi.classList.remove("active"));
            item.classList.add("active");

            // Update visible panels
            panels.forEach(p => p.classList.remove("active"));
            const targetPanel = document.getElementById(`panel-${tabId}`);
            if (targetPanel) targetPanel.classList.add("active");

            // Update Header texts
            if (tabMeta[tabId]) {
                pageTitle.textContent = tabMeta[tabId].title;
                pageSubtitle.textContent = tabMeta[tabId].subtitle;
                if (tabMeta[tabId].onLoad) tabMeta[tabId].onLoad();
            }
        });
    });

    // Run initial tab load
    tabMeta["overview"].onLoad();
}

/**
 * Queries /health status endpoint and updates top status indicators
 */
async function checkHealth() {
    const apiDot = document.querySelector("#health-api .status-dot");
    const modelDot = document.querySelector("#health-model .status-dot");
    const dbDot = document.querySelector("#health-database .status-dot");

    try {
        const response = await fetch(`${API_BASE_URL}/health`);
        if (!response.ok) throw new Error("Health check failed");
        
        const data = await response.json();
        
        // Update API Status
        apiDot.className = "status-dot online";
        
        // Update AI Engine Status
        if (data.status === "healthy" || data.status === "warning") {
            const hasModels = data.model_names && data.model_names.length > 0;
            modelDot.className = hasModels ? "status-dot online" : "status-dot warning";
        } else {
            modelDot.className = "status-dot offline";
        }
        
        // Update Database status
        const cacheOnline = data.cache_status && data.cache_status.status === "online";
        const dbOnline = data.database_status && data.database_status.status === "online";
        
        if (cacheOnline && dbOnline) {
            dbDot.className = "status-dot online";
        } else if (cacheOnline || dbOnline) {
            dbDot.className = "status-dot warning";
        } else {
            dbDot.className = "status-dot offline";
        }

    } catch (err) {
        // Mark all offline
        apiDot.className = "status-dot offline";
        modelDot.className = "status-dot offline";
        dbDot.className = "status-dot offline";
        console.error("Health check error:", err);
    }
}

/**
 * Toast helper to display connection or validation errors to the user
 */
function showErrorToast(title, message) {
    const toast = document.getElementById("error-toast");
    const toastTitle = toast.querySelector("h4");
    const toastDesc = document.getElementById("toast-error-message");
    const closeBtn = document.getElementById("btn-close-toast");

    toastTitle.textContent = title;
    toastDesc.textContent = message;
    
    toast.classList.remove("hidden");

    const closeToast = () => {
        toast.classList.add("hidden");
    };

    closeBtn.onclick = closeToast;
    
    // Auto close after 6 seconds
    setTimeout(closeToast, 6000);
}

// Attach utilities globally
window.API_BASE_URL = API_BASE_URL;
window.showErrorToast = showErrorToast;
