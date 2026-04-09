# Threat Intelligence Analyzer

A web application that analyzes IPs, file hashes, domains, and URLs across multiple threat intelligence sources and returns a unified verdict.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-0.115-green) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

## Features

- **Auto-detects input type** — paste anything (IP, MD5/SHA1/SHA256 hash, domain, or URL) and it figures out what to query
- **Multi-source analysis** — queries up to 3 APIs concurrently and combines results into a single threat score
- **Verdict system** — MALICIOUS / SUSPICIOUS / CLEAN / UNKNOWN with a 0–100 threat score
- **Per-source cards** — detection ratio bar, flagged engine names, abuse score, urlscan screenshot, and direct report links

| Input Type | VirusTotal | AbuseIPDB | urlscan.io |
|------------|:----------:|:---------:|:----------:|
| IP address | ✅ | ✅ | — |
| File hash (MD5 / SHA1 / SHA256) | ✅ | — | — |
| Domain | ✅ | — | ✅ |
| URL | ✅ | — | ✅ |

---

## Requirements

- Python 3.10 or newer
- Free API keys from the services below (takes ~5 minutes to register)

---

## API Keys

You need to register for free accounts to get API keys:

| Service | Free Tier | Sign-up Link |
|---------|-----------|--------------|
| VirusTotal | 4 requests/min, 500/day | https://www.virustotal.com/gui/join-us |
| AbuseIPDB | 1,000 requests/day | https://www.abuseipdb.com/register |
| urlscan.io | 100 scans/day | https://urlscan.io/user/signup |

> The app works with any combination — services without a key will show a "disabled" card instead of erroring out.

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/IbrahimEkimIsik/TI_source.git
cd TI_source
```

### 2. Create a virtual environment (recommended)

```bash
python3 -m venv venv

# Activate it:
# On Windows:
venv\Scripts\activate
# On macOS / Linux:
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

> **Python 3.14 users:** If `pydantic-core` fails to install, run this first:
> ```bash
> pip install pydantic-core --pre
> ```
> Then re-run `pip install -r requirements.txt`.

### 4. Configure API keys

Copy the example environment file and fill in your keys:

```bash
cp .env.example .env
```

Open `.env` in any text editor:

```env
VIRUSTOTAL_API_KEY=your_virustotal_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
URLSCAN_API_KEY=your_urlscan_key_here
```

Leave a value empty if you don't have that key — the service will simply be skipped.

### 5. Start the server

```bash
python3 -m uvicorn main:app --reload --port 8000
```

### 6. Open the app

Go to **http://127.0.0.1:8000** in your browser.

---

## Usage

1. Paste an IP address, file hash, domain, or URL into the search box
2. Click **Analyze** (or press Enter)
3. Wait for results — urlscan.io scans take up to 30 seconds
4. Review the verdict banner and per-source detail cards
5. Click **View on VirusTotal / AbuseIPDB / urlscan.io** to open the full report

---

## Project Structure

```
TI_source/
├── main.py                  # FastAPI app entry point
├── config.py                # Loads API keys from .env
├── requirements.txt
├── .env.example             # API key template (copy to .env)
├── models/
│   └── schemas.py           # Pydantic request/response models
├── routers/
│   └── analyze.py           # POST /analyze — orchestrates all services
├── services/
│   ├── detector.py          # Input type detection (IP / hash / domain / URL)
│   ├── virustotal.py        # VirusTotal v3 API client
│   ├── abuseipdb.py         # AbuseIPDB v2 API client
│   └── urlscan.py           # urlscan.io submit + poll client
└── frontend/
    ├── index.html
    ├── style.css
    └── app.js
```

---

## How the Threat Score Works

The final score (0–100) is a weighted average across available sources:

- **VirusTotal** — `(malicious + 0.5 × suspicious) / total_engines × 100`, weight **0.60**
- **AbuseIPDB** — confidence score field (0–100), weight **0.40** (IP only)
- **urlscan.io** — verdict score field (0–100), weight **0.35** (domain/URL only)

| Score | Verdict |
|-------|---------|
| 70 – 100 | MALICIOUS |
| 25 – 69 | SUSPICIOUS |
| 0 – 24 | CLEAN |
| No data | UNKNOWN |

---

## License

MIT
