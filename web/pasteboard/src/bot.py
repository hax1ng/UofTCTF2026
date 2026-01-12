import time

from selenium import webdriver
from selenium.webdriver.chrome.options import Options

BASE_URL = "http://127.0.0.1:5000"
FLAG = "uoftctf{fake_flag}"

def visit_url(target_url):
    options = Options()
    options.add_argument("--headless=true")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-sandbox")
    driver = webdriver.Chrome(options=options)
    try:
        # First visit the base URL to set cookie
        driver.get(BASE_URL)
        driver.add_cookie({"name": "flag", "value": FLAG, "path": "/"})
        # Now visit the target URL
        driver.get(target_url)
        time.sleep(30)
    finally:
        driver.quit()
