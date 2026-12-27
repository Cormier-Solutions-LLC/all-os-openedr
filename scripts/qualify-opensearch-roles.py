#!/usr/bin/env python3
"""Qualify the shipped OpenEDR ingest roles with disposable OpenSearch data."""

import argparse
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
from fnmatch import fnmatchcase
import json
from pathlib import Path
import secrets
import ssl
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)


SECURITY = "/_plugins/_security/api"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OpenSearch:
    def __init__(self, origin, tls, credentials=None):
        self.origin = origin
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=tls))
        self.headers = {"Content-Type": "application/json"}
        if credentials is not None:
            encoded = base64.b64encode(":".join(credentials).encode()).decode()
            self.headers["Authorization"] = f"Basic {encoded}"

    def request(self, method, path, body=None, *, statuses=(200,)):
        headers = self.headers.copy()
        if isinstance(body, bytes):
            headers["Content-Type"] = "application/x-ndjson"
        elif body is not None:
            body = json.dumps(body).encode()
        request = Request(self.origin + path, body, headers, method=method)
        try:
            with self.opener.open(request, timeout=15) as response:
                actual = response.status
                result = json.loads(response.read() or b"null")
        except HTTPError as error:
            actual = error.code
            error.close()
            result = None
        if actual not in statuses:
            raise RuntimeError(f"{method} {path} returned {actual}, expected {statuses}")
        return result


def load(directory, file):
    return json.loads((directory / file).read_text(encoding="utf-8"))


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def keep_only_test_index(role, index, pattern="openedr-alerts-v1-*"):
    permissions = role["index_permissions"]
    require(len(permissions) == 1, "Expected one index permission block in the shipped role")
    patterns = permissions[0]["index_patterns"]
    require(patterns == [pattern] and fnmatchcase(index, pattern),
            "Shipped role does not target the expected alert namespace")
    permissions[0]["index_patterns"] = [index]


def remove_temporary(admin, path):
    admin.request("DELETE", path, statuses=(200, 404))
    admin.request("GET", path, statuses=(404,))


def create_temporary(stack, admin, path, body):
    admin.request("GET", path, statuses=(404,))
    stack.callback(remove_temporary, admin, path)
    admin.request("PUT", path, body, statuses=(200, 201))


def temporary_client(stack, admin, client_tls, origin, name, role):
    create_temporary(stack, admin, f"{SECURITY}/roles/{name}", role)
    credentials = (name, "K2!" + secrets.token_urlsafe(32) + "a#")
    create_temporary(stack, admin, f"{SECURITY}/internalusers/{name}",
                     {"password": credentials[1], "opendistro_security_roles": [name]})
    return OpenSearch(origin, client_tls, credentials)


def same_mappings(actual, expected):
    # OpenSearch may render the boolean dynamic mode as a string.
    return ({**actual, "dynamic": str(actual.get("dynamic")).lower()}
            == {**expected, "dynamic": str(expected.get("dynamic")).lower()})


def stage_test_template(stack, admin, directory, index):
    shipped = load(directory, "openedr-index-template.json")
    name = "openedr-alerts-v1"
    installed = admin.request("GET", "/_index_template/" + name, statuses=(200, 404))
    if installed is None:
        staged = {**shipped, "index_patterns": [index]}
        create_temporary(stack, admin, "/_index_template/" + index, staged)
    else:
        live = installed["index_templates"][0]["index_template"]
        require(live["index_patterns"] == shipped["index_patterns"]
                and same_mappings(live["template"]["mappings"], shipped["template"]["mappings"]),
                "Installed OpenEDR template differs from the shipped scope or mappings")
    return shipped["template"]["mappings"]


def qualify(admin, reader_tls, origin, directory):
    nonce = secrets.token_hex(8)
    index = "openedr-alerts-v1-qualification-" + nonce
    control = "openedr-qualification-control-" + nonce
    event = load(directory, "process-observed.json")
    event.update(openedr_event_id=nonce, openedr_observed_at=datetime.now(timezone.utc).isoformat())
    document = {"data": event, "rule": {"id": "110101", "level": 3}, "agent": {"id": "001"}}
    with ExitStack() as cleanup:
        mappings = stage_test_template(cleanup, admin, directory, index)
        admin.request("GET", "/" + index, statuses=(404,))
        cleanup.callback(remove_temporary, admin, "/" + index)
        create_temporary(cleanup, admin, "/" + control, {})
        clients = {}
        for kind in ("writer", "reader"):
            name = f"openedr_qual_{kind}_{nonce}"
            role = load(directory, f"openedr-{kind}-role.json")
            keep_only_test_index(role, index)
            clients[kind] = temporary_client(cleanup, admin, reader_tls, origin, name, role)
        writer, reader = clients["writer"], clients["reader"]
        writer.request("GET", "/")
        payload = (
            json.dumps({"index": {"_index": index, "_id": nonce}}) + "\n"
            + json.dumps(document) + "\n"
        ).encode()
        for expected in (201, 200):
            result = writer.request("POST", "/_bulk?refresh=true", payload)
            require(not result["errors"] and result["items"][0]["index"]["status"] == expected,
                    "Writer could not index or replay the synthetic alert")
        actual = admin.request("GET", f"/{index}/_mapping")[index]["mappings"]
        require(same_mappings(actual, mappings),
                "The writer-created index did not inherit the shipped mappings")
        search = {"query": {"term": {"data.openedr_event_id": nonce}}, "track_total_hits": True}
        result = reader.request("POST", f"/{index}/_search", search)
        require(result["hits"]["total"]["value"] == 1 and result["hits"]["hits"][0]["_source"] == document,
                "Reader did not find exactly one unchanged synthetic alert after replay")
        writer.request("POST", f"/{index}/_search", search, statuses=(403,))
        reader.request("PUT", f"/{index}/_doc/denied-write", document, statuses=(403,))
        reader.request("POST", f"/{control}/_search", search, statuses=(403,))
        writer.request("PUT", f"/{control}/_doc/denied-write", document, statuses=(403,))
        outside_bulk = payload.replace(index.encode(), control.encode(), 1)
        result = writer.request("POST", "/_bulk?refresh=true", outside_bulk, statuses=(200, 403))
        require(result is None or (result["errors"] and result["items"][0]["index"]["status"] == 403),
                "Writer bulk request escaped the dedicated index scope")
    print("TLS, writer index creation and replay, inherited mappings, scoped access, and cleanup passed.")


def qualify_wazuh_reader(admin, reader_tls, origin, directory):
    nonce = secrets.token_hex(8)
    index = "wazuh-alerts-4.x-openedr-qualification-" + nonce
    archive = "wazuh-archives-4.x-openedr-qualification-" + nonce
    event = load(directory, "process-observed.json")
    event.update(openedr_event_id=nonce, openedr_observed_at=datetime.now(timezone.utc).isoformat())
    document = {"data": event, "rule": {"id": "110101", "level": 3}, "agent": {"id": "001"}}
    candidates = {
        "openedr": document,
        "other": {"data": {"openedr_source": "other-source"}},
        "similar": {"data": {"openedr_source": "all-os-openedr-other"}},
        "unmarked": {"data": {"message": "unrelated qualification fixture"}},
    }
    role = load(directory, "openedr-wazuh-reader-role.json")
    keep_only_test_index(role, index, "wazuh-alerts-4.x-*")
    with ExitStack() as cleanup:
        create_temporary(cleanup, admin, "/" + index, {})
        create_temporary(cleanup, admin, "/" + archive, {})
        for key, alert in candidates.items():
            admin.request("PUT", f"/{index}/_doc/{key}?refresh=true", alert, statuses=(201,))
        admin.request("PUT", f"/{archive}/_doc/openedr?refresh=true", document, statuses=(201,))
        mapped = admin.request("GET", f"/{index}/_mapping/field/data.openedr_source")
        source_mapping = mapped[index]["mappings"]["data.openedr_source"]["mapping"]["openedr_source"]
        require(source_mapping.get("type") == "keyword" and "normalizer" not in source_mapping,
                "The shared Wazuh source field must be an exact keyword")
        reader = temporary_client(cleanup, admin, reader_tls, origin, "openedr_qual_shared_" + nonce, role)
        search = {"query": {"match_all": {}}, "track_total_hits": True}
        result = reader.request("POST", f"/{index}/_search", search)
        require(result["hits"]["total"]["value"] == 1 and result["hits"]["hits"][0]["_source"] == document,
                "An unfiltered search did not return exactly the OpenEDR alert")
        reader.request("POST", f"/{archive}/_search", search, statuses=(403,))
        reader.request("PUT", f"/{index}/_doc/denied-write", document, statuses=(403,))
    print("Shared Wazuh reader verified exact document filtering, archive and write denial, and cleanup over TLS.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="HTTPS origin of the approved OpenSearch indexer")
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--admin-cert", required=True, type=Path)
    parser.add_argument("--admin-key", required=True, type=Path)
    parser.add_argument("--integration-dir", required=True, type=Path)
    parser.add_argument("--shared-wazuh", action="store_true",
                        help="qualify the read-only document filter on native Wazuh alert indices")
    options = parser.parse_args()
    url = urlsplit(options.url)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.path not in ("", "/") or url.query or url.fragment):
        parser.error("--url must be an HTTPS origin without credentials, query, or fragment")
    client_tls = ssl.create_default_context(cafile=str(options.ca))
    admin_tls = ssl.create_default_context(cafile=str(options.ca))
    admin_tls.load_cert_chain(options.admin_cert, options.admin_key)
    origin = options.url.rstrip("/")
    operation = qualify_wazuh_reader if options.shared_wazuh else qualify
    operation(OpenSearch(origin, admin_tls), client_tls, origin, options.integration_dir)


if __name__ == "__main__":
    main()
