<div align="center">

# 🔍 Competitor Website Analyzer

### See exactly where rivals are winning — and where you can take the lead.

Compare your website with competitors side by side: real public-page analysis, an explainable scorecard, content-gap keywords, snapshot history and CSV exports. Self-hosted, no framework, cPanel-friendly.

[![PHP](https://img.shields.io/badge/PHP-8.3-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![MySQL](https://img.shields.io/badge/MySQL-8-4479A1?logo=mysql&logoColor=white)](https://www.mysql.com/)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Try%20it-22d3ee)](https://shubhamgautambagde.github.io/competitor-website-analyzer/demo/)
[![No Composer](https://img.shields.io/badge/Dependencies-None-a3e635)](#-installation)

### 🚀 [Live Demo](https://shubhamgautambagde.github.io/competitor-website-analyzer/demo/)

**Try the working browser demo:** enter your domain plus competitors, run a labeled sample analysis, explore keyword gaps, save analyses and export CSV/JSON — no signup.

</div>

---

## ✨ Features

- **Comparison projects** — your site (marked "you") plus up to 11 competitor sites, with archive/delete, search, filters and per-owner isolation.
- **Real public-page analysis** — one polite, SSRF-safe fetch per site extracting title, meta description/keywords, canonical, language, viewport, H1–H3 headings, visible word count, internal/external links, image alt coverage, schema.org types, response headers and **tech hints with evidence** (WordPress, Nginx/Cloudflare, GTM/GA/Meta Pixel markers), labeled as heuristics.
- **SSRF-safe fetching** — http/https on default ports only, no URL credentials, every resolved IP must be public (private/reserved/loopback/link-local/CGNAT/cloud-metadata blocked), redirects re-validated, DNS pinned to the validated IP. Fetch failures are stored as honest error snapshots — metrics are never invented.
- **Side-by-side comparison** with identical metric definitions for every site and best-in-row highlighting.
- **Explainable 0–100 scorecard** — title, meta, H1, heading structure, content depth, internal links, alt coverage, canonical, viewport, schema and HTTPS, each with per-signal evidence.
- **Content-gap keywords** — enter or CSV-import keyword lists per site; see keywords competitors cover that you lack, plus shared and only-you lists.
- **Snapshot history + change detection** — per-site diffs for title/meta/score/words/links and headings/schema/tech added or removed.
- **CSV exports** for comparison and keyword gaps, with spreadsheet formula-injection protection.
- **Guest quick check** — analyze one public URL from the homepage without an account (rate-limited, not saved).
- **Scheduled re-analysis** — optional per-project auto re-analysis via cron.
- **Admin panel** — stats, user management, settings and audit log.

## 🛠 Tech Stack

| Layer | Technology |
|---|---|
| Backend | Core PHP 8.3 (no framework, no Composer) |
| Database | MySQL 8 in production (PDO prepared statements); labeled SQLite demo fallback |
| Frontend | Vanilla CSS + JavaScript |
| Fetching | cURL with SSRF validation and DNS pinning |
| Hosting | Any PHP 8.3 + MySQL host, including cPanel shared hosting |

## 💰 Pricing (Sample)

> Sample pricing for demonstration only — **no payment gateway is connected**, so nothing can be purchased or charged in this build.

| Plan | Price | Highlights |
|---|---|---|
| Free | ₹0/month | Guest quick check, 2 projects, manual re-analysis |
| Starter | ₹999/month | Unlimited projects (sample), scheduled re-analysis, CSV exports |
| Business | ₹2,499/month | Client reports (sample), licensed data API add-on when connected |

## 📦 Installation

### Quick demo (no MySQL needed)

```bash
git clone https://github.com/shubhamgautambagde/competitor-website-analyzer.git
cd competitor-website-analyzer
php -S localhost:8225 -t public
# open http://localhost:8225
```

Without `config.php` the app runs a clearly bannered **SQLite demo** with fictional sample data. Demo logins (change/remove in production): `admin@example.com / Admin@12345`, `user@example.com / User@12345`.

### Production (cPanel / shared hosting)

1. Select PHP 8.3+ with `pdo_mysql`, `curl` and `mbstring`. Create a MySQL database and a user with privileges on that database only.
2. Upload the project and point the domain/subdomain document root at `public/` if possible (the root `.htaccess` rewrites into `public/` as a fallback).
3. Visit `install.php`, enter the database details and your chosen admin password (10+ characters). It imports `database/schema.sql`, creates the admin and writes `config.php` in the project root (outside `public/`, chmod 0600). **Delete `public/install.php` afterwards.**
4. Enable HTTPS. In Admin → Settings, set the app name, timezone, currency and contact email.
5. Optional daily cron for opted-in scheduled re-analysis: `php /path/to/scripts/cron.php`

Manual alternative: import `database/schema.sql`, copy `config.example.php` to `config.php` with real credentials, and insert an admin user with a `password_hash()` value. The server needs outbound HTTPS and DNS for page fetching; some shared hosts block outbound requests, in which case analysis reports honest fetch errors.

## 🧪 Demo vs. Full App — Honest Limits

| Capability | Browser demo | Full app |
|---|---|---|
| Comparison table, charts, keyword gaps, exports | ✅ Working with **labeled sample metrics** | ✅ Working |
| Real public-page fetch (title/meta/headings/schema/tech) | ❌ Simulated only | ✅ SSRF-safe live fetch |
| Traffic / keyword-volume / backlink data | ❌ Sample estimates, labeled | ❌ **Not connected** — needs a licensed third-party API with your own key; numbers are never invented |
| Keyword gaps | Sample keywords | From lists you enter or CSV-import |
| Payments | ❌ Sample pricing only | ❌ Not connected — add a gateway with verified webhooks |
| Email (verification, resets, alerts) | ❌ | ❌ Not connected — admin can reset passwords |
| Saved analyses | Browser localStorage | MySQL, per-user ownership |

Sample project/sites/snapshots/keywords in demo mode are fictional and labeled "(Sample)". Privacy/Terms pages are placeholders for owner review. Analysis covers one page per site per run (the URL entered) — it is not a full-site crawler.

## 📁 Project Structure

```
public/index.php      Front controller + all pages/routes (?r=...)
public/install.php    Installer (delete after use)
public/assets/        Vanilla CSS/JS
app/lib.php           DB, SSRF-safe fetch, HTML analysis, scorecard, gap logic, cron
database/schema.sql   MySQL schema (InnoDB/utf8mb4, UTC datetimes)
scripts/cron.php      CLI cron entry for scheduled re-analysis
tests/run_tests.php   Test suite
config.example.php    MySQL config template (no secrets)
demo/index.html       Standalone working browser demo (GitHub Pages)
```

## 🔐 Security

- CSRF tokens on all POSTs, output escaping everywhere, PDO prepared statements.
- `password_hash` for credentials; session regeneration with HttpOnly/SameSite cookies.
- Ownership/IDOR checks on projects, snapshots and exports; rate limits on login, registration, quick check and analysis.
- SSRF defenses on every fetch, including redirect re-validation and DNS pinning.
- No secrets in this repo: `config.php`, `.env` and runtime data are covered by `.gitignore`; only `config.example.php` placeholders are committed. Demo logins are fictional and must be changed/removed in production.

## 🧪 Tests

```bash
php tests/run_tests.php
for f in $(find . -name '*.php'); do php -l "$f"; done
```

The suite covers URL normalization, SSRF IP blocking and validation, HTML extraction, scorecard math, keyword-gap logic, CSV formula-injection guarding, IDOR/ownership, change detection, cron behavior and rate limiting.

## 🗺 Roadmap

- Connect a licensed traffic/keyword/backlink API (server-side key, provider terms, source + date labeling on every estimate).
- Payment gateway with hosted checkout and verified signed webhooks before activating paid plans.
- Email provider for verification, password resets and change alerts.
- Multi-page sampling per site (sitemap-aware) beyond the single entered URL.

---

<div align="center">

Built by **Shubham Bagde**

[🚀 Live Demo](https://shubhamgautambagde.github.io/competitor-website-analyzer/demo/) · [Report an issue](https://github.com/shubhamgautambagde/competitor-website-analyzer/issues)

</div>
