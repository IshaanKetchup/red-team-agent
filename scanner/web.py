from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import (
    HTTPRedirectHandler,
    Request,
    build_opener,
)

MAX_BODY_BYTES = 1_000_000
MAX_LINKS = 100
MAX_FORMS = 50
TIMEOUT = 5

WEB_PORTS = {
    80, 443, 3000, 5000, 8000, 8080,
    8443, 8888, 9000,
}

SECURITY_HEADERS = {
    "content-security-policy": "Missing Content-Security-Policy",
    "x-content-type-options": "Missing X-Content-Type-Options",
    "x-frame-options": "Missing X-Frame-Options",
    "referrer-policy": "Missing Referrer-Policy",
}


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self._in_title = False
        self._title_parts = []
        self.forms = []
        self.links = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "title":
            self._in_title = True

        elif tag == "form":
            if len(self.forms) < MAX_FORMS:
                self._form = {
                    "action": attrs.get("action", ""),
                    "method": attrs.get("method", "get").lower(),
                    "inputs": [],
                }
                self.forms.append(self._form)

        elif tag in {"input", "button", "select", "textarea"}:
            if self._form is not None:
                inputs = self._form["inputs"]
                if len(inputs) < 100:
                    inputs.append({
                        "tag": tag,
                        "type": attrs.get("type", ""),
                        "name": attrs.get("name", ""),
                    })

        elif tag == "a":
            href = attrs.get("href")
            if href and len(self.links) < MAX_LINKS:
                self.links.append(href)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
            self.title = " ".join(
                "".join(self._title_parts).split()
            )[:500]

        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self._title_parts.append(data)


class SameHostRedirectHandler(HTTPRedirectHandler):
    def __init__(self, original_host):
        super().__init__()
        self.original_host = original_host.casefold()

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        new_host = urlparse(newurl).hostname

        if not new_host or new_host.casefold() != self.original_host:
            return None

        return super().redirect_request(
            req, fp, code, msg, headers, newurl
        )

def test_ignores_rpc_over_http(self):
    service = {
        "host_ip": "192.168.56.10",
        "port": 593,
        "protocol": "tcp",
        "service": "ncacn_http",
        "product": "Microsoft Windows RPC over HTTP",
    }

    self.assertFalse(_is_web_service(service))

def _is_web_service(service):
    if str(service.get("protocol", "")).casefold() != "tcp":
        return False

    try:
        port = int(service.get("port"))
    except (TypeError, ValueError):
        return False

    name = str(service.get("service", "")).casefold()
    product = str(service.get("product", "")).casefold()
    if "ncacn_http" in name:
        return False
    return (
        port in WEB_PORTS
        or "http" in name
        or "http" in product
    )


def _base_url(host, port, service):
    name = str(service.get("service", "")).casefold()
    product = str(service.get("product", "")).casefold()

    https = (
        int(port) in {443, 8443}
        or "https" in name
        or "ssl" in name
        or "https" in product
    )

    scheme = "https" if https else "http"
    default_port = 443 if https else 80

    if int(port) == default_port:
        return f"{scheme}://{host}/"

    return f"{scheme}://{host}:{port}/"


def _request(url, host):
    opener = build_opener(
        SameHostRedirectHandler(host)
    )

    request = Request(
        url,
        headers={
            "User-Agent": "RedTeamAgent-WebDiscovery/1.0",
            "Accept": "text/html,application/xhtml+xml,*/*",
        },
        method="GET",
    )

    try:
        response = opener.open(request, timeout=TIMEOUT)
    except HTTPError as error:
        response = error

    with response:
        body = response.read(MAX_BODY_BYTES + 1)
        truncated = len(body) > MAX_BODY_BYTES
        body = body[:MAX_BODY_BYTES]

        return {
            "status_code": response.getcode(),
            "final_url": response.geturl(),
            "headers": {
                key.lower(): value
                for key, value in response.headers.items()
            },
            "body": body,
            "truncated": truncated,
        }


def scan_web_services(services, log=print):
    """Collect bounded HTTP metadata from discovered TCP services."""

    observations = []
    seen = set()

    for service in services:
        if not _is_web_service(service):
            continue

        host = service.get("host_ip")
        port = int(service["port"])
        protocol = str(service.get("protocol", "tcp")).casefold()

        key = (host, port, protocol)
        if key in seen:
            continue
        seen.add(key)

        url = _base_url(host, port, service)
        log(f"Checking web service {host}:{port}...")

        observation = {
            "host_ip": host,
            "port": port,
            "url": url,
            "status_code": None,
            "final_url": url,
            "headers": {},
            "title": "",
            "forms": [],
            "links": [],
            "technologies": [],
            "truncated": False,
            "error": "",
        }

        try:
            result = _request(url, host)

            observation.update({
                "status_code": result["status_code"],
                "final_url": result["final_url"],
                "headers": result["headers"],
                "truncated": result["truncated"],
            })

            content_type = result["headers"].get(
                "content-type", ""
            ).casefold()

            if (
                "html" in content_type
                or result["body"].lstrip().lower().startswith(
                    (b"<!doctype html", b"<html")
                )
            ):
                parser = PageParser()
                parser.feed(
                    result["body"].decode(
                        "utf-8", errors="replace"
                    )
                )

                final_url = result["final_url"]
                final_host = urlparse(final_url).hostname

                observation["title"] = parser.title
                observation["forms"] = parser.forms

                for href in parser.links:
                    absolute = urljoin(final_url, href)
                    parsed = urlparse(absolute)

                    if (
                        parsed.scheme in {"http", "https"}
                        and parsed.hostname == final_host
                    ):
                        observation["links"].append(absolute)

                observation["links"] = list(dict.fromkeys(
                    observation["links"]
                ))[:MAX_LINKS]

            server = result["headers"].get("server")
            if server:
                observation["technologies"].append(
                    f"Server header: {server}"
                )

            powered_by = result["headers"].get("x-powered-by")
            if powered_by:
                observation["technologies"].append(
                    f"X-Powered-By: {powered_by}"
                )

        except (URLError, OSError, TimeoutError, ValueError) as error:
            observation["error"] = str(error)[:500]

        observations.append(observation)

    return observations
