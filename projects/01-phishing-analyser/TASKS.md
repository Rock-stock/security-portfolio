# Build steps: Phishing Email Analyser

Work through one milestone at a time. Each one ends with a **"Done when"** check you can run yourself.
After each milestone: commit and push, and tick it off in [`README.md`](README.md).

---

## Milestone 0: Set up your laptop (about 30 minutes)

1. **Install Python** from python.org (latest 3.x). On the first installer screen, tick **"Add python.exe to PATH"**.
2. **Install VS Code** from code.visualstudio.com, then open it and install the **Python** extension (Extensions icon on the left).
3. **Install Git for Windows** from git-scm.com (the default options are fine).
4. Open a terminal (in VS Code: **Terminal → New Terminal**) and run:
   ```
   cd Documents
   git clone https://github.com/Rock-stock/security-portfolio.git
   cd security-portfolio/projects/01-phishing-analyser
   python phish_analyser.py samples/practice-01.eml
   ```
5. In VS Code, use **File → Open Folder** and open the `security-portfolio` folder.

**Done when:** the report prints. Most sections will say "(not found yet)". That's expected, and your job is to fill them in.

---

## Milestone 1: Read the key headers

**Learn first:** what each header tells an analyst.
- `From`: who the email *claims* to be from. Easy to fake.
- `Reply-To`: where replies go. Attackers set this to their own inbox.
- `Return-Path`: where bounces go. It shows the real sending system.
- `Message-ID`: a unique ID. Its domain often reveals the real sending server.

**Do:** open `samples/practice-01.eml` in VS Code (it's just text) and find each header. Then complete `get_basic_headers()`.

**Done when:** section [1] shows all six headers. Reply-To should be `it-helpdesk@fastmail-support.example`.

**Analyst question to answer in your notes:** the From domain, the Reply-To domain and the Return-Path domain are all different. What does that tell you?

---

## Milestone 2: SPF, DKIM and DMARC

**Learn first:**
- **SPF:** is this server allowed to send email for the domain?
- **DKIM:** was the email cryptographically signed by the domain, and is it unchanged?
- **DMARC:** do SPF/DKIM line up with the From domain, and what should happen if they fail?

**Do:** complete `get_auth_results()`. Use `re.search(r"spf=(\w+)", text)` to grab the word after `spf=`. Remember to `import re` at the top.

**Done when:** section [2] shows SPF `fail`, DKIM `none`, DMARC `fail`.

---

## Milestone 3: Find the real sender IP

**Learn first:** every mail server that handles an email adds a `Received` header **at the top**. So the bottom one is the oldest, closest to the attacker. Internal IPs (10.x, 172.16–31.x, 192.168.x) are your own company's servers.

**Do:** complete `get_sender_ip()`. Loop over the Received headers from the last one to the first, find IPs in square brackets, and return the first one that isn't internal. Read the hint in the function: don't use `.is_private`.

**Done when:** section [3] shows `203[.]0[.]113[.]45`.

---

## Milestone 4: Collect the indicators (links and attachments)

**Learn first:** links and attachment hashes are **IOCs** (indicators of compromise). Analysts share them so other teams can block them. Always **defang** them before sharing, so nobody clicks them by accident.

**Do:**
1. Complete `extract_urls()`.
2. Complete `get_attachments()`. Remember to `import hashlib`.

**Done when:**
- section [4] lists 3 defanged links, including `hxxps://login[.]microsoftonline[.]com`
- section [5] shows `Password_Policy.pdf.html` (text/html, 89 bytes) with a SHA256 starting `323f7d58`

**Analyst question:** why does a real Microsoft link appear in a phishing email? Hint: open the HTML part and look at the `<a href=...>` around it.

---

## Milestone 5: Spot the red flags

**Do:** complete `find_red_flags()`. Start with these:
- [ ] Any of SPF, DKIM or DMARC is not `pass`
- [ ] Reply-To domain is different from the From domain
- [ ] Display name mentions a brand (Microsoft, PayPal, DocuSign…) but the email domain doesn't
- [ ] Attachment has a risky type or a double extension (`.pdf.html`, `.html`, `.js`, `.iso`, `.zip`)
- [ ] Subject or body uses pressure words ("urgent", "expires today", "suspended", "verify")

Stretch goals:
- [ ] Lookalike domains: digits replacing letters (`micros0ft`)
- [ ] Link text shows one domain but the real link goes to another

**Done when:** section [6] lists at least 5 red flags for the practice email.

---

## Milestone 6: Check reputation online

**Learn first:** your tool now finds IOCs. Next, ask threat-intelligence services whether they're known to be bad. This is the same workflow you used with Cisco Talos at UST, now automated.

**Do:**
1. Create free accounts on **AbuseIPDB** (IP reputation) and **VirusTotal** (URLs, domains, file hashes), and copy your API keys.
2. In this folder, create a file called `.env` containing:
   ```
   ABUSEIPDB_KEY=your-key-here
   VIRUSTOTAL_KEY=your-key-here
   ```
   `.env` is already in `.gitignore`, so your keys will **never** be uploaded. Never paste keys into the code itself.
3. Run `pip install requests python-dotenv`.
4. Add `check_ip_reputation(ip)` and `check_url_reputation(url)` functions. Free plans only allow a few lookups a minute, so add a short pause between requests.

**Done when:** your report shows a reputation result for the sender IP and each link.

The practice email's IPs and domains are made up, so they'll come back "not found". That's correct. Real results come in Milestone 8.

---

## Milestone 7: Save a report file

**Do:** add a `--report` option that also saves the results as a Markdown file in a `reports/` folder (also git-ignored), with every IOC defanged.

**Done when:** `python phish_analyser.py samples/practice-01.eml --report` creates `reports/practice-01.md`.

---

## Milestone 8: Analyse real phishing emails

1. Go to the **phishing_pot** collection on GitHub (`github.com/rf-peixoto/phishing_pot`), open the folder of `.eml` samples, and download 3 different ones using the **Download raw file** button.
2. Save them in `samples/real/`. This folder is git-ignored, so real phishing emails never go into your public repo.
3. **Safety rules:**
   - Never open these files in Outlook or any email app. Only use your tool or VS Code.
   - Never open attachments or visit links from them.
   - If Windows Defender quarantines a file, let it and pick another sample. **Don't turn off your antivirus.**
4. Run your tool on each sample. Then write up 2–3 of them using `investigations/TEMPLATE.md`, in your own words, with IOCs defanged.

**Done when:** 2–3 investigation write-ups are in the `investigations/` folder.

---

## Milestone 9 (optional): AI summary

Add a `--summary` option that sends the headers and red flags (not the attachments) to an AI model and prints a plain-English verdict for a non-technical manager. It's good proof of "using AI in security operations". AI APIs usually cost money per request, so treat this as optional.

---

## When you're stuck

Send Claude the function you're working on and the error message or output. You'll get hints first, not the full answer.
