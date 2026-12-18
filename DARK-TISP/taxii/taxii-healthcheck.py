"""Container health probe for the medallion TAXII server.

The discovery endpoint requires HTTP Basic authentication, so an unauthenticated
probe that receives 401 proves the server is up and enforcing authentication.
"""
import sys
import urllib.error
import urllib.request

try:
    urllib.request.urlopen("http://127.0.0.1:5000/taxii2/", timeout=4)
    sys.exit(0)
except urllib.error.HTTPError as exc:
    sys.exit(0 if exc.code in (200, 401) else 1)
except Exception:
    sys.exit(1)
