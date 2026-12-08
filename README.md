<div align="center">

# 🚪 WEB ASSESSMENT: BEHIND EVERY DOOR

### Directory brute-forcing with Gobuster: from a hidden admin panel to plaintext credentials

![type](https://img.shields.io/badge/type-web%20assessment-00a896?style=flat-square&labelColor=1b1b1b)
![tool](https://img.shields.io/badge/tool-Gobuster%203.6-00a896?style=flat-square&labelColor=1b1b1b)
![severity](https://img.shields.io/badge/severity-critical-d00000?style=flat-square&labelColor=1b1b1b)
![result](https://img.shields.io/badge/result-admin%20access-00a896?style=flat-square&labelColor=1b1b1b)

</div>

---

## Report at a glance

| | |
|---|---|
| **Target** | A newspaper website and its CMS (`http://10.130.139.38`) |
| **Method** | Directory brute-forcing with Gobuster (dictionary attack), then reading a leaked file |
| **Result** | Hidden admin panel found, plaintext admin credentials read from a leaked `.env`, full CMS access |
| **Root causes** | Security through obscurity, a configuration file inside the web root, plaintext credentials |
| **Overall risk** | **Critical**: three small mistakes chained into full administrative access |

```mermaid
flowchart LR
    A["1. Run Gobuster<br/>with a wordlist"] --> B["2. Find the<br/>hidden folder<br/>/admin"]
    B --> C["3. Run Gobuster again<br/>hunting for files<br/>(-x env)"]
    C --> D["4. Find the leaked<br/>settings file<br/>/config.env"]
    D --> E["5. Read the<br/>password inside"]
    E --> F["6. Log in to the<br/>admin panel"]
    F --> G["7. Read the<br/>draft articles"]
```

*Each step only worked because the one before it did.*

## Contents

1. [Background: hidden pages and directory brute-forcing](#1-background-hidden-pages-and-directory-brute-forcing)
2. [Reconnaissance](#2-reconnaissance)
3. [Finding F-01: unlinked admin panel](#3-finding-f-01-unlinked-admin-panel)
4. [Finding F-02: configuration file in the web root](#4-finding-f-02-configuration-file-in-the-web-root)
5. [Finding F-03: plaintext credentials and admin access](#5-finding-f-03-plaintext-credentials-and-admin-access)
6. [Questions and answers](#6-questions-and-answers)
7. [Remediation and detection](#7-remediation-and-detection)
8. [MITRE ATT&CK mapping](#8-mitre-attck-mapping)
9. [Key takeaways](#9-key-takeaways)

---

## 1. Background: hidden pages and directory brute-forcing

A website's homepage is just one file among many on the server. Clicking a visible link opens another file or folder, but not every folder has a visible link pointing at it. A developer can leave an admin login page, a folder of backups or a leftover settings file on the server with no link to it anywhere on the public site. The page still works if you type its address directly: it is **unadvertised, not protected**.

**Directory brute-forcing** is the systematic way to find these unlinked pages. Instead of guessing addresses one at a time, a tool automatically tries thousands of common folder and file names against a target and reports which ones exist. There are two approaches:

| Approach | How it works | Trade-off |
|----------|--------------|-----------|
| **Dictionary attack** | Tries the names most likely to work first, from a curated wordlist of realistic names (`admin`, `login`, `backup`, `config`, ...). This is what Gobuster does by default. | Fast, because it is targeted |
| **Pure brute-force** | Tries every possible combination in order, with no assumptions about what is likely | Guaranteed to work eventually, but far slower. Reserved for when a dictionary attack comes up empty |

**Gobuster** needs two inputs: a **target URL** and a **wordlist** (a plain text file, one guessed name per line). It requests each name in turn and reports every response that is not a plain 404. The three status codes that matter here:

| Status | Meaning |
|--------|---------|
| `200` | Found and open: a real page |
| `301` | Found, but redirects elsewhere: still worth following |
| `403` | Found, but locked: interesting, but not accessible |

## 2. Reconnaissance

The homepage (`http://10.130.139.38`) shows nothing unusual: news articles, a search bar, **no visible login link anywhere**. A proper newsroom CMS needs some way for staff to publish articles, so that door has to exist somewhere unlinked.

## 3. Finding F-01: unlinked admin panel

**First scan, hunting for folders:**

```bash
gobuster dir -u http://10.130.139.38 -w /usr/share/wordlists/dirb/common.txt
```

Scan settings shown by Gobuster: method `GET`, 10 threads, wordlist `/usr/share/wordlists/dirb/common.txt`, negative status code `404`, user agent `gobuster/3.6`, timeout `10s`. The scan finished at progress 4614 of 4615 (99.98%).

![Gobuster scan 1, /admin discovered](images/01-gobuster-scan1-admin-found.png)

| Path | Status | Size | Comment |
|------|--------|------|---------|
| `/.htpasswd` | 403 | 278 | Expected noise, locked |
| **`/admin`** | **301** | **314** | **Redirects to `http://10.130.139.38/admin/`** |
| `/.hta` | 403 | 278 | Expected noise, locked |
| `/.htaccess` | 403 | 278 | Expected noise, locked |
| `/index.html` | 200 | 5548 | The homepage |
| `/server-status` | 403 | 278 | Expected noise, locked |

One result stands out from the expected noise:

```
/admin    (Status: 301) [Size: 314] [--> http://10.130.139.38/admin/]
```

A 301 redirect to `/admin/` is a real, working folder: the hidden door.

## 4. Finding F-02: configuration file in the web root

A folder is only half the problem: a password is still needed to get through the login on that admin page. Developers sometimes leave configuration files in public folders by mistake, so the next scan adds the `-x env` flag, which tries every wordlist entry **with a `.env` extension appended** as well:

```bash
gobuster dir -u http://10.130.139.38 -w /usr/share/wordlists/dirb/common.txt -x env
```

With the extension, every wordlist entry is tried twice (plain and with `.env`), so the scan runs 9230 requests instead of 4615 (progress 9228 of 9230, 99.98%).

![Gobuster scan 2, config.env discovered](images/02-gobuster-scan2-config-env-found.png)

| Path | Status | Size |
|------|--------|------|
| `/.htaccess.env`, `/.htaccess`, `/.hta.env`, `/.htpasswd`, `/.htpasswd.env`, `/.hta` | 403 | 278 |
| `/admin` | 301 | 314 (redirect to `/admin/`) |
| **`/config.env`** | **200** | **76** |
| `/index.html` | 200 | 5548 |
| `/server-status` | 403 | 278 |

A new line appears that the first scan could never have found, since it only exists as a **file**, not a folder:

```
/config.env    (Status: 200) [Size: 76]
```

Notice that the server returns 403 for `.htaccess` and `.htpasswd`, but 200 for `config.env`: the one file that should have been locked was not.

## 5. Finding F-03: plaintext credentials and admin access

**Reading the leaked file:**

```
http://10.130.139.38/config.env
```

![config.env raw contents](images/03-config-env-contents.png)

```
APP_NAME=Wareville Gazette CMS
CMS_USERNAME=admin
CMS_PASSWORD=Gazette2026!
```

A `.env` file is meant to be read only by the application's own backend code, to pull in settings such as database and admin credentials at startup. It was never meant to be reachable by a browser, but with no access restriction on the web server, requesting it directly returns its contents as plain text.

**Getting in.** The login form at `http://10.130.139.38/admin/`:

![Admin login page](images/04-admin-login-page.png)

Logging in with `admin` / `Gazette2026!` lands directly on the staff dashboard of the CMS:

- **3 drafts**, **128 published** articles and **1 pending review**.
- A draft list that starts with "Two Strangers Spotted Casing Downtown Storefronts", "Winter Farmers Market Vendor List Finalized" and "City Council Budget Follow-Up".
- A flag shown in the banner at the top of the dashboard: `THM{WEBSITE_HACKED001}`. In the screenshot below the banner is covered, because the source image was already redacted.

![Admin dashboard after login](images/05-admin-dashboard.png)

This is the exact control panel an attacker would be counting on nobody else finding first.

---

## 6. Questions and answers

**Part A: What is a hidden folder, really?**

| Question | Answer |
|----------|--------|
| What do we call it when a tool automatically tries thousands of possible folder and file names to find unlinked ones? | `directory brute-forcing` |

**Part B: Brute-forcing the site**

| Question | Answer |
|----------|--------|
| Path of the hidden admin panel Gobuster discovered | `/admin` |
| Admin password disclosed in `config.env` | `Gazette2026!` |
| Flag after logging into the admin dashboard | `THM{WEBSITE_HACKED001}` |

## 7. Remediation and detection

| Finding | Recommendation |
|---------|----------------|
| F-01 Unlinked admin panel | Do not rely on obscurity. Put the admin area behind authentication that is not guessable from outside, restrict it by network or IP where possible, and add rate limiting and MFA. |
| F-02 `.env` in the web root | Keep `.env` and similar configuration files **outside the web root**, or at least behind a server rule that returns 403 for them, exactly like `.htaccess` and `.htpasswd` already are on this server. |
| F-03 Plaintext credentials | Use secrets management or environment variables from the deployment system instead of a file next to the site. Rotate any credential that was ever exposed. |
| Detection | A directory brute-force is a loud burst of rapid, sequential requests, most of them 404. Alert on high volumes of 404s from one source and on the `gobuster/3.6` user agent. |

## 8. MITRE ATT&CK mapping

| Technique | ID | Where |
|-----------|----|-------|
| Active Scanning: Wordlist Scanning | T1595.003 | Gobuster against the site |
| Gather Victim Host Information | T1592 | Discovering the CMS and its folders |
| Exploit Public-Facing Application / exposed resource | T1190 | Reaching `/admin/` and `/config.env` from the internet |
| Unsecured Credentials: Credentials In Files | T1552.001 | `CMS_PASSWORD` in `config.env` |
| Valid Accounts | T1078 | Logging in as `admin` |

## 9. Key takeaways

- A page with no visible link is not a protected page, only an unadvertised one. "Security through obscurity" fails the moment anyone runs a wordlist against the site, which takes seconds.
- Running Gobuster with an extension flag (`-x env`, `-x php`, `-x bak`, ...) is essential. A bare directory scan will never surface a *file*, only folders and extension-less paths, so a leaked `.env` or `.bak` file can hide in plain sight from a default scan.
- `.env` and similar configuration files belong outside the web root entirely, or at minimum behind a server rule that returns 403 for them. Leaving one reachable turns a single misconfigured file into full admin access.
- A directory brute-force is a loud, easily fingerprinted burst of rapid sequential requests. Logging and alerting on that pattern is one of the more reliable, low-effort detections a defender can put in place.

---

<div align="center">

**exploitcartel ⚡ obscurity is not a lock**

</div>
