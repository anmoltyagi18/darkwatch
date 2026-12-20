# DarkWatch Lite

<div align="center">

[![Python](https://img.shields.io/badge/Python-3.13+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Tor](https://img.shields.io/badge/Tor-supported-7D4698?logo=torbrowser&logoColor=white)](https://www.torproject.org/)
[![License](https://img.shields.io/badge/license-TBD-lightgrey)](#license)

**A text-only, authorization-first crawler for lawful research and reporting.**

It follows web links, records the link chain, and flags pages that may contain high-risk commercial activity.

</div>

> [!CAUTION]
> Only crawl material and networks you are explicitly authorized to investigate. Do not open or download suspected abusive media. Use an isolated virtual machine, keep Tor traffic within the law, and report suspected child sexual abuse material immediately to the appropriate authority.

---

## Why DarkWatch?

- **Discovers linked sites** while preserving the chain that led to each result
- **Limits network exposure** by reading text/HTML only and skipping media and document files
- **Supports Tor** with a SOCKS5 proxy and verifies traffic through Tor before crawling
- **Keeps automatic matches under human review** instead of treating a flag as a conclusion
- **Exports evidence** as CSV, using a content hash without storing the full page text
- **Runs as a local web app** with live crawl progress and stop controls

<details open>
<summary><strong>Choose a workflow</strong></summary>

| I want to... | Start here |
|---|---|
| Run the app locally | [Quick start](#quick-start) |
| Understand crawl limits | [Configuration](#configuration) |
| Review flagged pages safely | [Human review](#human-review) |
| Export a report | [CSV exports](#csv-exports) |
| Understand the architecture | [How it works](#how-it-works) |

</details>

---

## Quick start

<details open>
<summary><strong>Windows</strong></summary>

```powershell
# 1. Create and activate an isolated environment
py -3.13 -m venv venv
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start the app
uvicorn app:app --reload

# 4. Open
# http://127.0.0.1:8000
```

</details>

<details>
<summary><strong>Linux / macOS</strong></summary>

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --reload
```

Open **http://127.0.0.1:8000** in your browser.

</details>

<details>
<summary><strong>Enable Tor on port 9050</strong></summary>

Tor is optional for ordinary HTTP(S) sites, but `.onion` seeds automatically require it.

1. Start Tor locally and confirm SOCKS5 is available at `127.0.0.1:9050`.
2. Enable **Route through Tor** in the crawl form.
3. The app refuses to continue if it cannot verify that traffic is really using Tor.

> Tor routing is a network privacy tool, not authorization to access illegal or inaccessible material.

</details>

---

## Configuration

| Setting | Default | Meaning |
|---|---:|---|
| `seed_url` | required | First page or site that starts the crawl |
| `use_tor` | enabled | Routes requests through SOCKS5 at `127.0.0.1:9050` |
| `per_site` | `10` | Maximum queued pages per host; `0` means unlimited |
| `max_pages` | `0` | Maximum pages across the whole crawl; `0` means unlimited |
| `max_depth` | `0` | Maximum link depth from the seed; `0` means unlimited |
| `delay` | `2` seconds | Delay between requests; minimum enforced value is `1` |

Use limits and a low request rate for preliminary tests. The dashboard also provides a **Stop** control for running or queued jobs.

---

## Human review

<details open>
<summary><strong>How flags work</strong></summary>

A page is flagged only when the text appears to combine:

1. A commerce-related term, and
2. At least two terms in one category

Categories include drugs, stolen data, fake documents, weapons, and hacking services.

Every automatic result remains `pending` until a reviewer marks it:

- **Confirmed**: a person judged the evidence to be a real match
- **Dismissed**: a person judged it to be a false positive or irrelevant

</details>

<details>
<summary><strong>Safe review checklist</strong></summary>

- [ ] Confirm you are authorized to review the source
- [ ] Review only extracted text and displayed URLs
- [ ] Do not open flagged URLs directly
- [ ] Do not download, save, or redistribute suspect media
- [ ] Record a concise reviewer note
- [ ] Report confirmed illegal content through the relevant authority

</details>

---

## CSV exports

| Export | Contents |
|---|---|
| All sites | Host, URL, title, hop count, chain, status, page count, flag count |
| Confirmed report | URL, host, category, matched terms, first-seen UTC time, content SHA-256, reviewer note |

The app stores only text metadata and a SHA-256 fingerprint of extracted page text. It does not store the full extracted text.

---

## How it works

```mermaid
flowchart LR
    A[Seed URL] --> B{Tor check}
    B -->|Verified| C[Fetch HTML]
    B -->|Unavailable| X[Fail job safely]
    C --> D[Extract text and links]
    D --> E[Queue linked pages]
    D --> F[Match flag rules]
    F --> G[Human review]
    G -->|Confirmed| H[Report CSV]
    G -->|Dismissed| I[Keep review history]
    E --> C
```

The main implementation lives in [`app.py`](app.py). The web interface uses Jinja templates in [`templates/`](templates/). Runtime crawl and review data are stored in `darkwatch.db`, which is created automatically.

<details>
<summary><strong>Technology stack</strong></summary>

- FastAPI and Uvicorn
- SQLModel and SQLite
- HTTPX with SOCKS/Tor support
- Beautiful Soup
- Jinja2 and HTMX

</details>

---

## Safety and responsible use

- Obtain written authorization before scanning a third-party system.
- Keep review and reporting within the laws of your jurisdiction.
- Do not use the crawler to evade access controls or authentication.
- Do not open suspicious URLs or media merely to “verify” a flag.
- Report suspected child sexual abuse material to the [NCMEC CyberTipline](https://report.cybertip.org), [IWF](https://report.iwf.org.uk), or the local cybercrime authority.
- Report other confirmed criminal activity to the appropriate platform, provider, or law enforcement authority.

---

## License

No license is currently specified. Set a license before distributing or accepting contributions.
