# Phishing Detection Framework - Cybersecurity Dashboard

This module implements **Module 2D: Premium Glassmorphic Web Dashboard**, providing a modern, visual Security Operations Center (SOC)-style visual interface for evaluating phishing URLs, scanning email bodies, checking prediction telemetry, and verifying model explanations.

---

## 1. Dashboard Architecture
The dashboard is designed as a high-performance **Single Page Application (SPA)** written using clean, standard **HTML5**, **CSS3**, and **Vanilla JavaScript** (without React or Node compilation requirements). It leverages **Chart.js** to render dynamic telemetry and model explanations.

The dashboard integrates directly with the existing FastAPI Security Gateway to fetch health checks, retrieve cached transaction history logs, execute Single URL classifications, run email body parsing + NLP trigger audits, and combine multiple threat scores.

---

## 2. Folder Structure
```text
src/dashboard/
├── static/
│   ├── css/
│   │   └── styles.css        # Premium SOC dark theme, glassmorphic styles, gauges
│   └── js/
│       ├── app.js            # Main router, navigation handlers, and api base settings
│       ├── charts.js         # Chart.js initialization for SHAP bar graphs and telemetry
│       ├── email-scanner.js  # Controller for email text NLP and combined joint scans
│       ├── metrics.js        # Controller fetching summary stats and populating tables
│       └── url-scanner.js    # Controller for URL scans, gauge meters, and features grids
│
├── templates/
│   └── index.html            # Main SPA page container containing layout panels
│
├── __init__.py               # Package initialization
├── interface.py              # Telemetry connector placeholder module
└── README.md                 # Dashboard architectural and user guides (This file)
```

---

## 3. How to Start the Backend
The dashboard is served directly from the FastAPI server root at `http://127.0.0.1:8000/`.

Ensure you are in the project root directory, then run:
```bash
uvicorn app:app --reload
```

---

## 4. How to Open the Dashboard
Once the FastAPI server is running:
1. Open your browser.
2. Navigate to: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)

---

## 5. API Endpoints Consumed
The dashboard is completely dynamic, loading all values and decisions directly from the Unified Security Gateway endpoints:
*   `GET /health`: Diagnoses status lights (API, AI Model Engine, Reputation Database).
*   `GET /metrics/summary`: Drives overview cards (Blocked count, Safe count, Hit Ratio, Average Latency) and populates telemetry charts.
*   `GET /cache/history` & `GET /cache/stats`: Drives the cache database telemetry cards and loads the last 10 scan transactions in the history table.
*   `POST /scan/url`: Evaluates single URLs, returning features lists, positive SHAP attributions, and source bypass tags.
*   `POST /scan/email`: Processes text bodies, extracts embedded links, queries link scan verdicts, and combines NLP results.
*   `POST /scan/combined`: Resolves combined threats, running joint scans for landing pages and source emails.

---

## 6. Dashboard Features
*   **API status header**: Interactive colored status dots (Green = Online, Orange = Warn, Red = Offline) querying `/health`.
*   **Overview Panel**: Total queries count, phishing rate, hit ratios, and Chart.js threat distributions.
*   **URL Scanner Panel**: Form submission, circular verdict gauge meter, lexical indicators checklist, features table, and a horizontal bar chart displaying SHAP feature contributions.
*   **Cache Bypass Awareness**: When a URL is resolved via the prediction cache or local reputation database, the SHAP plot displays a bypass message explaining that model execution was skipped.
*   **Email Scanner Panel**: Multi-line email body textbox, threat trigger keywords highlights list, and tabular results showing the status of each extracted URL.
*   **Combined Scanner Panel**: Joint scanner correlating email bodies with explicitly passed landing pages.
*   **Cache & Logs Panel**: SQLite stats showing cached URLs, seeded reputation domain counts, hit ratios, and recent transaction history tables.
*   **Error Toast Alerts**: Friendly popup toast notifications preventing unhandled network/422 validation errors from crashing the page.

---

## 7. Testing Procedure
To test the visual dashboard:
1. Start FastAPI and navigate to [http://127.0.0.1:8000/](http://127.0.0.1:8000/).
2. Confirm the three health indicators (API Gateway, AI Engine, Reputation DB) show green.
3. Switch to the **URL Scanner** tab:
   *   Scan a legitimate URL (e.g. `https://chatgpt.com`). Confirm the verdict is `LEGITIMATE`, risk score is low, and SHAP is loaded.
   *   Scan a phishing decoy URL (e.g. `http://paypal-login-verification.example/login`). Confirm the verdict is `PHISHING` with high threat scoring.
   *   Scan the same URL again. Confirm that the **Prediction Source** changes to `Prediction Cache` and the SHAP plot is gracefully bypassed.
4. Switch to the **Email Scanner** tab:
   *   Paste a phishing message (e.g., *"Your account has been suspended. Verify your account immediately. http://paypal-login-verification.example/login"*).
   *   Analyze and confirm that NLP text trigger keywords (e.g., `verify`, `suspended`) are highlighted, and the extracted URL is displayed in the link audits table.
5. Switch to the **Cache & History** tab and verify that your latest transactions are logged correctly in the table.

---

## 8. Known Limitations
*   **Chart.js CDN dependency**: If the user runs the dashboard in a completely offline sandbox without internet access, Chart.js will fail to load from the CDN. In this case, the dashboard is designed to fall back gracefully, console warnings will log, and charts will simply hide while other tabular statistics and scorecard details remain fully functional.
