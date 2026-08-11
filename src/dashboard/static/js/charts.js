/**
 * Dashboard Charting Library (Chart.js wrapper)
 */

/**
 * Renders or updates a Doughnut chart for Threat Distribution
 */
function renderThreatDistributionChart(canvasId, phishing, legitimate) {
    if (typeof Chart === 'undefined') {
        console.warn("Chart.js is offline. Skipping threat distribution render.");
        return;
    }

    const ctx = document.getElementById(canvasId).getContext('2d');
    
    if (window.chartInstances[canvasId]) {
        window.chartInstances[canvasId].data.datasets[0].data = [phishing, legitimate];
        window.chartInstances[canvasId].update();
        return;
    }

    window.chartInstances[canvasId] = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Phishing', 'Legitimate'],
            datasets: [{
                data: [phishing, legitimate],
                backgroundColor: ['#f43f5e', '#10b981'],
                borderColor: '#111928',
                borderWidth: 2,
                hoverOffset: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#94a3b8',
                        font: { family: 'Outfit', size: 12 }
                    }
                }
            },
            cutout: '65%'
        }
    });
}

/**
 * Renders or updates a Doughnut chart for Cache Performance
 */
function renderCachePerformanceChart(canvasId, hits, misses) {
    if (typeof Chart === 'undefined') {
        console.warn("Chart.js is offline. Skipping cache chart render.");
        return;
    }

    const ctx = document.getElementById(canvasId).getContext('2d');

    if (window.chartInstances[canvasId]) {
        window.chartInstances[canvasId].data.datasets[0].data = [hits, misses];
        window.chartInstances[canvasId].update();
        return;
    }

    window.chartInstances[canvasId] = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Cache Hits', 'Cache Misses'],
            datasets: [{
                data: [hits, misses],
                backgroundColor: ['#38bdf8', '#fb7185'],
                borderColor: '#111928',
                borderWidth: 2,
                hoverOffset: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#94a3b8',
                        font: { family: 'Outfit', size: 12 }
                    }
                }
            },
            cutout: '65%'
        }
    });
}

/**
 * Renders or updates a Bar chart for Scan Types Distribution
 */
function renderScanTypesChart(canvasId, urlScans, emailScans) {
    if (typeof Chart === 'undefined') {
        console.warn("Chart.js is offline. Skipping scan types chart render.");
        return;
    }

    const ctx = document.getElementById(canvasId).getContext('2d');

    if (window.chartInstances[canvasId]) {
        window.chartInstances[canvasId].data.datasets[0].data = [urlScans, emailScans];
        window.chartInstances[canvasId].update();
        return;
    }

    window.chartInstances[canvasId] = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ['URL Scans', 'Email Scans'],
            datasets: [{
                label: 'Scans Done',
                data: [urlScans, emailScans],
                backgroundColor: 'rgba(56, 189, 248, 0.45)',
                borderColor: '#38bdf8',
                borderWidth: 1.5,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    grid: { display: false },
                    ticks: { color: '#94a3b8', font: { family: 'Outfit' } }
                },
                y: {
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    ticks: { color: '#94a3b8', font: { family: 'Outfit' }, precision: 0 }
                }
            }
        }
    });
}

/**
 * Renders a Horizontal Bar Chart showing SHAP Feature Contributions
 */
function renderSHAPChart(canvasId, shapData) {
    if (typeof Chart === 'undefined') {
        console.warn("Chart.js is offline. Skipping SHAP chart render.");
        return;
    }

    const ctx = document.getElementById(canvasId).getContext('2d');

    // Extract features and values sorted by impact
    const sortedFeatures = Object.entries(shapData).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
    const labels = sortedFeatures.map(item => item[0]);
    const values = sortedFeatures.map(item => item[1]);

    // Dynamic color coding: Red for driving towards phishing (> 0), Green for protective (< 0)
    const backgroundColors = values.map(val => val > 0 ? 'rgba(244, 63, 94, 0.65)' : 'rgba(16, 185, 129, 0.65)');
    const borderColors = values.map(val => val > 0 ? '#f43f5e' : '#10b981');

    // Destroy existing instance to prevent overlapping hover glitches
    if (window.chartInstances[canvasId]) {
        window.chartInstances[canvasId].destroy();
    }

    window.chartInstances[canvasId] = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'SHAP Attribution Value',
                data: values,
                backgroundColor: backgroundColors,
                borderColor: borderColors,
                borderWidth: 1.5,
                borderRadius: 4
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const val = context.raw;
                            const desc = val > 0 ? "Towards Phishing" : "Towards Legitimate";
                            return `Impact: ${val > 0 ? '+' : ''}${val.toFixed(4)} (${desc})`;
                        }
                    }
                }
            },
            scales: {
                x: {
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    ticks: { color: '#94a3b8', font: { family: 'Outfit' } }
                },
                y: {
                    grid: { display: false },
                    ticks: { color: '#f1f5f9', font: { family: 'Outfit', size: 11 } }
                }
            }
        }
    });
}

// Attach charts to window object
window.renderThreatDistributionChart = renderThreatDistributionChart;
window.renderCachePerformanceChart = renderCachePerformanceChart;
window.renderScanTypesChart = renderScanTypesChart;
window.renderSHAPChart = renderSHAPChart;
