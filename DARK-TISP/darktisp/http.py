"""HTTP access to TISP services.

* Gateway    - HTTPS through the nginx gateway (TLS verified against the TISP CA,
               vhost selected with the Host header, retries on 429/5xx).
* es_request - Elasticsearch REST calls executed inside the Elasticsearch
               container, authenticating with the container's own ELASTIC_PASSWORD
               so the secret never appears on a command line.
"""
from __future__ import annotations

import json
import time
from typing import Any

import requests
import urllib3

from darktisp import __version__, docker, pki

RETRY_STATUS = {429, 502, 503, 504}


class Gateway:
    def __init__(self, env: dict[str, str]) -> None:
        self.domain = env["DOMAIN"]
        self.address = env.get("TISP_GATEWAY", "127.0.0.1")
        self.base = f"https://{self.address}"
        self.verify: str | bool = str(pki.CA_CERT) if pki.CA_CERT.exists() else False
        if self.verify is False:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def session(self) -> requests.Session:
        s = requests.Session()
        s.verify = self.verify
        s.headers.update({"Host": self.domain, "User-Agent": f"DARK-TISP/{__version__}"})
        return s

    def request(self, method: str, path: str, *, session: requests.Session | None = None,
                headers: dict[str, str] | None = None, json_body: Any = None, data: Any = None,
                auth: tuple[str, str] | None = None, timeout: float = 30, retries: int = 6,
                retry_on: set[int] | None = None, files: Any = None) -> requests.Response:
        s = session or self.session()
        retry_on = RETRY_STATUS if retry_on is None else retry_on
        delay = 2.0
        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            try:
                resp = s.request(method, self.base + path, headers=headers, json=json_body, data=data,
                                 auth=auth, timeout=timeout, allow_redirects=False, files=files)
                if resp.status_code not in retry_on or attempt == retries:
                    return resp
            except requests.RequestException as exc:
                last_exc = exc
                if attempt == retries:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30)
        raise last_exc or RuntimeError("unreachable")

    def wait_for(self, path: str, ok_status: tuple[int, ...] = (200,), timeout: float = 600,
                 auth: tuple[str, str] | None = None, headers: dict[str, str] | None = None) -> requests.Response:
        deadline = time.monotonic() + timeout
        last: requests.Response | None = None
        while time.monotonic() < deadline:
            try:
                last = self.request("GET", path, auth=auth, headers=headers, retries=0, timeout=15)
                if last.status_code in ok_status:
                    return last
            except requests.RequestException:
                pass
            time.sleep(10)
        status = last.status_code if last is not None else "no response"
        raise TimeoutError(f"{path} did not return {ok_status} within {int(timeout)}s (last: {status})")


def json_or_none(resp: requests.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


_ES_SCRIPT = (
    'if [ "$2" = "body" ]; then '
    'curl -s -u "elastic:$ELASTIC_PASSWORD" -X "$0" -H "Content-Type: application/json" '
    '--data-binary @- -w "\\n%{http_code}" "http://localhost:9200$1"; '
    'else curl -s -u "elastic:$ELASTIC_PASSWORD" -X "$0" -w "\\n%{http_code}" "http://localhost:9200$1"; fi'
)


def es_request(method: str, path: str, body: Any = None, service: str = "elasticsearch",
               timeout: float = 60) -> tuple[int, Any]:
    payload = None if body is None else (body if isinstance(body, str) else json.dumps(body))
    proc = docker.exec_in(service, ["sh", "-c", _ES_SCRIPT, method, path,
                                    "body" if payload is not None else "none"],
                          input_text=payload, timeout=timeout)
    out = (proc.stdout or "").rstrip()
    text, _, code = out.rpartition("\n")
    try:
        status = int(code)
    except ValueError:
        return 0, out
    try:
        return status, json.loads(text) if text else None
    except json.JSONDecodeError:
        return status, text
