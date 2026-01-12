#!/usr/bin/env python3
"""
UofTCTF 2026 Challenge Fetcher
Enumerates challenges, downloads files, and creates documentation.
"""

import requests
import json
import os
import re
from pathlib import Path

API_TOKEN = "ctfd_d4e6e67d718dc18a1ba4c9a36a77e9090ea586af566889e83c047499dd36a6c7"
BASE_URL = "https://play.uoftctf.org"
HEADERS = {
    "Authorization": f"Token {API_TOKEN}",
    "Content-Type": "application/json"
}
OUTPUT_DIR = Path("/home/kali/Downloads/UofTCTF2026")

def sanitize_name(name):
    """Convert challenge name to directory-safe format."""
    name = name.lower().strip()
    name = re.sub(r'[^a-z0-9\s_-]', '', name)
    name = re.sub(r'\s+', '_', name)
    return name

def fetch_challenges():
    """Fetch all challenges from CTFd API."""
    resp = requests.get(f"{BASE_URL}/api/v1/challenges", headers=HEADERS)
    if resp.status_code != 200:
        print(f"Error fetching challenges: {resp.status_code}")
        print(resp.text)
        return []
    data = resp.json()
    return data.get("data", [])

def fetch_challenge_details(challenge_id):
    """Fetch detailed info for a specific challenge."""
    resp = requests.get(f"{BASE_URL}/api/v1/challenges/{challenge_id}", headers=HEADERS)
    if resp.status_code != 200:
        return None
    return resp.json().get("data", {})

def download_file(url, dest_path):
    """Download a file from the CTFd platform."""
    if not url.startswith("http"):
        url = f"{BASE_URL}{url}"
    resp = requests.get(url, headers=HEADERS, stream=True)
    if resp.status_code == 200:
        with open(dest_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                f.write(chunk)
        return True
    return False

def create_readme(challenge, category_dir):
    """Create README.md for a challenge."""
    readme_content = f"""# {challenge.get('name', 'Unknown')}

**Category:** {challenge.get('category', 'Unknown')}
**Points:** {challenge.get('value', 'N/A')}
**Solves:** {challenge.get('solves', 0)}

## Description

{challenge.get('description', 'No description provided.')}

## Files

"""
    files = challenge.get('files', [])
    if files:
        for f in files:
            filename = f.split('/')[-1].split('?')[0]
            readme_content += f"- `{filename}`\n"
    else:
        readme_content += "_No files provided._\n"

    readme_content += """
## Flag Format

`uoftctf{printable_string_here}`

## Solution

_Notes and solution steps go here._

---
"""

    readme_path = category_dir / "README.md"
    with open(readme_path, "w") as f:
        f.write(readme_content)

def main():
    print("[*] Fetching challenges from UofTCTF 2026...")
    challenges = fetch_challenges()

    if not challenges:
        print("[-] No challenges found or CTF hasn't started.")
        return

    print(f"[+] Found {len(challenges)} challenges!")

    # Sort by points (low to high) for prioritization
    challenges.sort(key=lambda x: x.get('value', 0))

    for chall in challenges:
        chall_id = chall.get('id')
        name = chall.get('name', f'challenge_{chall_id}')
        category = chall.get('category', 'misc')
        points = chall.get('value', 0)

        print(f"\n[*] Processing: {name} ({category}, {points}pts)")

        # Fetch full details
        details = fetch_challenge_details(chall_id)
        if details:
            chall.update(details)

        # Create directory structure
        cat_dir = OUTPUT_DIR / sanitize_name(category)
        chall_dir = cat_dir / sanitize_name(name)
        chall_dir.mkdir(parents=True, exist_ok=True)

        # Download files
        files = chall.get('files', [])
        for file_url in files:
            filename = file_url.split('/')[-1].split('?')[0]
            dest = chall_dir / filename
            print(f"    [>] Downloading: {filename}")
            if download_file(file_url, dest):
                print(f"    [+] Saved: {dest}")
            else:
                print(f"    [-] Failed to download: {filename}")

        # Create README
        create_readme(chall, chall_dir)
        print(f"    [+] Created README.md")

    print("\n" + "="*50)
    print("[+] Challenge enumeration complete!")
    print(f"[+] Workspace: {OUTPUT_DIR}")

    # Print summary by category
    print("\n[*] Summary by category:")
    categories = {}
    for c in challenges:
        cat = c.get('category', 'misc')
        categories[cat] = categories.get(cat, 0) + 1
    for cat, count in sorted(categories.items()):
        print(f"    {cat}: {count} challenges")

if __name__ == "__main__":
    main()
