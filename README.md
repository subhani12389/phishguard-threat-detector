# PhishGuard — Smart Phishing Website Detection & Cyber Threat Alert System

A Flask-based web security dashboard that analyzes submitted URLs for phishing indicators, suspicious patterns, brand impersonation, and malicious structure — explaining *why* each link was flagged, recommending protective actions, and persisting every scan in SQLite.

> **Safe Static Analysis:** PhishGuard performs purely local structural and heuristic URL inspection. It never fetches, visits, or executes submitted URLs.

---

## Features

- **URL Submission & Bulk Scanning** — Analyze individual URLs or scan batches of up to 25 URLs at once, with instant quick-test sample links.
- **Python Feature Extraction & Pattern Detection (`analyzer.py`)**
  - Dangerous URI schemes (`javascript:`, `data:`, `file:`, `vbscript:`)
  - Missing HTTPS & insecure sensitive keyword flows
  - Embedded `@` credential trick hiding the real host
  - Raw IPv4, IPv6, decimal, hexadecimal, and octal obfuscated IP hosts
  - Non-standard network ports (e.g., `:8080`, `:4444`)
  - Punycode (`xn--`) and mixed-script Unicode homograph attacks (Cyrillic/Greek lookalikes)
  - Brand impersonation & typosquatting (subdomain spoofing, domain stuffing, leetspeak normalization, Levenshtein edit distance, and path spoofing)
  - High-risk / frequently abused TLDs and URL shortening services
  - Double-slash redirects, external open-redirect query parameters, and Base64 payload lures
  - Double file extensions (e.g., `.pdf.exe`) and direct executable/script download links
  - URL length, subdomain depth, hyphen stuffing, digit ratio, percent-encoding density, and Shannon entropy
- **Explainable Risk Assessment Engine**
  - Weighted `0–100` risk score across 4 tiers: **Safe** (`0–19`), **Suspicious** (`20–44`), **High Risk** (`45–69`), and **Critical Threat** (`70–100`)
  - Exact matched evidence snippet and plain-English explanation for every triggered rule
  - Positive trust signals for balanced assessment
  - Tailored, prioritized security recommendations
- **Interactive Security Dashboard**
  - Animated SVG radial risk gauge & alert verdict banner
  - Color-coded **URL Anatomy Breakdown** highlighting the true registered domain
  - Extracted structural features matrix
  - Persistent **Scan History Archive** with search, risk-tier filters, pagination, re-scan, delete, and formula-safe **CSV export**
  - **Threat Analytics** view with risk distribution donut chart, top threat categories, risk trend chart, and most flagged domains
  - Strict XSS protection (`escapeHtml` + CSP) and security response headers

---

## Project Structure

```text
phishing-detector/
├── app.py                  # Flask server, REST API & security headers
├── analyzer.py             # URL feature extraction, heuristics & risk engine
├── database.py             # SQLite persistence layer, stats & CSV export
├── requirements.txt        # Python dependencies (Flask)
├── templates/
│   └── index.html          # Semantic HTML5 dashboard template
├── static/
│   ├── css/styles.css      # Responsive dark SOC dashboard styling
│   └── js/app.js           # Client interactions, SVG gauge & charts
└── tests/
    └── test_analyzer.py    # Unit & Flask API integration tests
```

---

## Quick Start

1. **Navigate to the project folder**
   ```powershell
   cd phishing-detector
   ```

2. **Activate the virtual environment** (or create one with `python -m venv .venv` and install `pip install -r requirements.txt`)
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

3. **Run the Flask server**
   ```powershell
   python app.py
   ```

4. Open **http://127.0.0.1:5000** in your browser.

---

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Engine health status |
| `POST` | `/api/scan` | Analyze a single URL (`{"url": "..."}`) and store in SQLite |
| `POST` | `/api/scan/bulk` | Analyze up to 25 URLs (`{"urls": [...]}`) and store each |
| `GET` | `/api/history` | Paginated history (`?q=&level=&limit=&offset=`) |
| `GET` | `/api/history/<id>` | Full report details for one scan |
| `DELETE` | `/api/history/<id>` | Delete a scan record |
| `DELETE` | `/api/history` | Clear all scan history |
| `GET` | `/api/stats` | Aggregate KPIs, risk distribution, top threats & trend |
| `GET` | `/api/export/csv` | Download filtered scan history as a safe CSV |
