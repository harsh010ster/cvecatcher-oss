"""FX rate client. Goes through an authenticated forward proxy, so CVE-2023-32681
(Proxy-Authorization leaked on redirect to an HTTPS origin) is relevant here."""
import os

import requests

PROXIES = {"https": os.environ.get("HTTPS_PROXY", "http://proxy.internal:3128")}


def fetch_rates(base: str = "EUR") -> dict:
    session = requests.Session()
    resp = session.get(
        "https://rates.example.com/v1/latest",
        params={"base": base},
        proxies=PROXIES,
        allow_redirects=True,
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()
