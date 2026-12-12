"""
Phishing Email Analyser
=======================
Reads a suspicious email saved as a .eml file and prints the evidence a SOC
analyst checks when triaging a reported phishing email.

Usage:
    python phish_analyser.py samples/practice-01.eml

Build it one milestone at a time. TASKS.md explains every step.

SAFETY: this tool only READS the email as text. It never opens attachments,
never runs anything inside the email, and never visits links.
"""

import argparse
import email
from email import policy


# ---------------------------------------------------------------------------
# Milestone 1: read the email and pull out the key headers
# ---------------------------------------------------------------------------

def load_email(path):
    """Read a .eml file into an EmailMessage object. (Done for you.)"""
    with open(path, "rb") as f:
        return email.message_from_binary_file(f, policy=policy.default)


def get_basic_headers(msg):
    """Return the headers an analyst looks at first.

    Hint: msg["From"] gives you the From header, or None if it is missing.
    """
    # TODO (Milestone 1): fill in the other five headers the same way as "From".
    return {
        "From": msg["From"],
        "Reply-To": None,
        "Return-Path": None,
        "Subject": None,
        "Date": None,
        "Message-ID": None,
    }


# ---------------------------------------------------------------------------
# Milestone 2: did the email pass SPF, DKIM and DMARC?
# ---------------------------------------------------------------------------

def get_auth_results(msg):
    """Return a dict like {"spf": "fail", "dkim": "none", "dmarc": "fail"}.

    Hint: the receiving mail server writes its verdicts into the
    "Authentication-Results" header, e.g. "spf=fail ... dkim=none ... dmarc=fail".
    Look for "spf=", "dkim=" and "dmarc=" and read the word that follows.
    """
    # TODO (Milestone 2)
    return {"spf": "not checked", "dkim": "not checked", "dmarc": "not checked"}


# ---------------------------------------------------------------------------
# Milestone 3: find the IP address the email really came from
# ---------------------------------------------------------------------------

def get_sender_ip(msg):
    """Return the first public IP address in the Received chain, or None.

    Hints:
    - msg.get_all("Received") returns every Received header as a list.
      The LAST one in the list is the oldest hop, closest to the sender.
    - A regular expression like r"\\[(\\d{1,3}(?:\\.\\d{1,3}){3})\\]" finds IPs in brackets.
    - Internal networks are 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16. Test with
      ipaddress.ip_address(ip) in ipaddress.ip_network("10.0.0.0/8") and so on.
      (Don't use .is_private here: Python also counts the documentation IPs used
      in the practice email, like 203.0.113.x, as "private".)
    """
    # TODO (Milestone 3)
    return None


# ---------------------------------------------------------------------------
# Milestone 4: collect the indicators: links and attachments
# ---------------------------------------------------------------------------

def extract_urls(msg):
    """Return a sorted list of unique URLs found in the email body.

    Hints:
    - msg.walk() loops over every part of the email.
    - For parts whose type is "text/plain" or "text/html" (and that are not
      attachments: check part.is_attachment()), part.get_content() gives you the text.
    - A simple pattern to start with: r"https?://[^\\s\"'<>]+"
    """
    # TODO (Milestone 4)
    return []


def get_attachments(msg):
    """Return a list of dicts: {"filename", "type", "size", "sha256"}.

    Hints:
    - msg.iter_attachments() loops over the attachments.
    - part.get_payload(decode=True) gives you the raw bytes. Hash them with
      hashlib.sha256(data).hexdigest(). NEVER save or open the attachment.
    """
    # TODO (Milestone 4)
    return []


def defang(text):
    """Make a URL, domain or IP safe to share by breaking it. (Done for you.)

    http://bad.example/x  ->  hxxp://bad[.]example/x
    """
    return text.replace("http", "hxxp").replace(".", "[.]")


# ---------------------------------------------------------------------------
# Milestone 5: spot the red flags
# ---------------------------------------------------------------------------

def find_red_flags(headers, auth, urls, attachments):
    """Return a list of plain-English warnings.

    Ideas to check (TASKS.md has more):
    - SPF, DKIM or DMARC did not pass
    - the Reply-To domain is different from the From domain
    - the display name mentions a brand (e.g. "Microsoft") but the address doesn't
    - risky attachment types (.html, .js, .iso, .zip, double extensions like .pdf.html)
    """
    flags = []
    # TODO (Milestone 5)
    return flags


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def print_report(path, headers, auth, sender_ip, urls, attachments, flags):
    print("=" * 70)
    print(f"PHISHING ANALYSIS REPORT: {path}")
    print("=" * 70)

    print("\n[1] Key headers")
    for name, value in headers.items():
        print(f"  {name:<12} {value if value else '(not found yet)'}")

    print("\n[2] Authentication")
    for check, result in auth.items():
        print(f"  {check.upper():<6} {result}")

    print("\n[3] Sender IP")
    print(f"  {defang(sender_ip) if sender_ip else '(not found yet)'}")

    print("\n[4] Links (defanged)")
    if urls:
        for url in urls:
            print(f"  - {defang(url)}")
    else:
        print("  (none found yet)")

    print("\n[5] Attachments")
    if attachments:
        for a in attachments:
            print(f"  - {a['filename']}  ({a['type']}, {a['size']} bytes)")
            print(f"    SHA256 {a['sha256']}")
    else:
        print("  (none found yet)")

    print("\n[6] Red flags")
    if flags:
        for flag in flags:
            print(f"  ! {flag}")
    else:
        print("  (none found yet)")
    print()


def main():
    parser = argparse.ArgumentParser(description="Analyse a suspicious .eml file.")
    parser.add_argument("eml_file", help="path to the .eml file to analyse")
    args = parser.parse_args()

    msg = load_email(args.eml_file)
    headers = get_basic_headers(msg)
    auth = get_auth_results(msg)
    sender_ip = get_sender_ip(msg)
    urls = extract_urls(msg)
    attachments = get_attachments(msg)
    flags = find_red_flags(headers, auth, urls, attachments)

    print_report(args.eml_file, headers, auth, sender_ip, urls, attachments, flags)


if __name__ == "__main__":
    main()
