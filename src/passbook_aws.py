# SPDX-License-Identifier: Apache-2.0
"""Requests to AWS, signed on this computer.

AWS never takes a secret key with a request: it takes a signature made with it (Signature Version 4), so a key filled
into a header is no use there. An agent names its keys, in this order, where the signature goes:

    Authorization: AWS4-HMAC-SHA256 {{AWS_ACCESS_KEY_ID}} {{AWS_SECRET_ACCESS_KEY}}

with a third, {{AWS_SESSION_TOKEN}}, for temporary keys. PassBook signs the request exactly as it sends it. The secret
goes into the signature and nowhere else: not to the agent, and not to AWS.

The service and region signed for are read from the address and never taken from the caller, and only AWS's own
addresses are signed for. A signature for one service sent to an address somebody else runs could be used by them.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Mapping

ALGORITHM = "AWS4-HMAC-SHA256"
HOW = ("AWS needs each request signed, and PassBook signs it for you. Send the header Authorization: "
       f"{ALGORITHM} {{{{ACCESS_KEY_ID}}}} {{{{SECRET_ACCESS_KEY}}}} with your two key names in that order (a session "
       "token's name goes third), to the service's own amazonaws.com address. PassBook adds the date, hash and "
       "signature. Set Content-Type and X-Amz-Target yourself where that service uses them.")

_NAME = r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"
_TEMPLATE = re.compile(rf"^\s*{ALGORITHM}\s+{_NAME}\s+{_NAME}(?:\s+{_NAME})?\s*$")
_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d{1,2}"
_ACCESS_ID = re.compile(r"^[A-Z0-9]{8,128}$")
_ACTION = re.compile(r"^[A-Za-z0-9]{1,64}$")
# Written here, over the request as it is sent.
_OURS = frozenset({"x-amz-date", "x-amz-content-sha256", "x-amz-security-token", "date"})
# Where the name in the address is not the name signed for.
_SIGNS_AS = {"email": "ses", "bedrock-runtime": "bedrock", "bedrock-agent": "bedrock",
             "bedrock-agent-runtime": "bedrock", "transcribestreaming": "transcribe", "pinpoint": "mobiletargeting",
             "marketplace": "aws-marketplace", "s3-control": "s3", "queue": "sqs"}
# Every action of a service is one address, most often one POST, so these are asked about whole and every time.
_SENSITIVE = frozenset({"iam", "sts", "organizations", "account", "sso", "identitystore", "secretsmanager", "ssm",
                        "kms"})
_PLAIN = "-_.~"


def _authorization(headers: Mapping[str, Any]) -> str:
    return next((str(value) for name, value in headers.items() if str(name).lower() == "authorization"), "")


def asked(headers: Mapping[str, Any]) -> bool:
    """Whether this request asks to be signed for AWS, rightly written or not."""
    return _authorization(headers).strip().upper().startswith("AWS4-")


def names(headers: Mapping[str, Any]) -> tuple[str, str, str]:
    """(access key id, secret, session token or "") as the key names the header holds."""
    match = _TEMPLATE.match(_authorization(headers))
    if not match:
        raise ValueError(HOW)
    return match.group(1), match.group(2), match.group(3) or ""


def target(url: str) -> tuple[str, str] | None:
    """(service, region) to sign for, read from an AWS address; None for any other."""
    try:
        host = (urllib.parse.urlsplit(str(url)).hostname or "").lower()
    except ValueError:
        return None
    for suffix, home in ((".amazonaws.com.cn", "cn-north-1"), (".amazonaws.com", "us-east-1")):
        if host.endswith(suffix):
            labels = [label for label in host[:-len(suffix)].split(".") if label != "dualstack"]
            break
    else:
        return None
    if not labels or "" in labels:
        return None
    if len(labels) > 1 and re.fullmatch(_REGION, labels[-1]):
        name, region = labels[-2], labels[-1]
    elif len(labels) > 1 and re.fullmatch(_REGION, labels[-2]):
        name, region = labels[-1], labels[-2]
    else:
        name, region = labels[-1], home
    older = re.fullmatch(rf"s3-({_REGION})", name)
    if older:
        name, region = "s3", older.group(1)
    name = name.removesuffix("-fips")
    return _SIGNS_AS.get(name, name), region


def sensitive(url: str) -> str:
    """The plain reason a request to this AWS service is asked about every time, or ""."""
    found = target(url)
    return "can change or reveal access to your AWS account" if found and found[0] in _SENSITIVE else ""


def action(url: str, headers: Mapping[str, Any], body: Any = None) -> str:
    """What the request does, in AWS's own word ("CreateRemoteAccessSession"), or "" where the address says it."""
    said = next((str(value) for name, value in headers.items() if str(name).lower() == "x-amz-target"), "")
    found = said.rpartition(".")[2]
    if not found:
        for text in (urllib.parse.urlsplit(url).query, body if isinstance(body, str) else ""):
            found = next((part[7:] for part in text.split("&") if part.startswith("Action=")), "")
            if found:
                break
    return found if _ACTION.match(found) else ""


def problem(url: str, headers: Mapping[str, Any]) -> str:
    """Why this request cannot be signed as written, for the agent, or ""."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return "That address is not valid."
    if parsed.scheme != "https" or target(url) is None or port is not None:
        return "PassBook signs AWS requests only for AWS's own https addresses, which end in amazonaws.com."
    if "{{" in url or "+" in parsed.query or not re.fullmatch(r"[!-~]*", url):
        return "In an AWS address, write a space as %20 and a plus as %2B, and put no key in it."
    if {".", ".."} & set(urllib.parse.unquote(parsed.path).split("/")):
        return "An AWS address cannot have . or .. in its path."
    try:
        first, second, third = names(headers)
    except ValueError as error:
        return str(error)
    if len({first, second, third}) != 3:
        return "Name the access key id, the secret and the session token as separate keys."
    lower = [str(name).lower() for name in headers]
    if len(set(lower)) != len(lower):
        return "A header is written twice in that request."
    ours = sorted(_OURS & set(lower))
    if ours:
        return f"Leave {', '.join(ours)} out: PassBook writes it when it signs the request."
    return ""


def signature(method: str, path: str, query: str, headers: Mapping[str, str], payload_hash: str, *, secret: str,
              stamp: str, region: str, service: str) -> tuple[str, str]:
    """(signed header names, signature) for a request already in AWS's canonical form."""
    lines = {name.lower(): " ".join(str(value).split()) for name, value in headers.items()}
    signed = ";".join(sorted(lines))
    canonical = "\n".join([method, path, query, *(f"{name}:{lines[name]}" for name in sorted(lines)), "", signed,
                           payload_hash])
    scope = f"{stamp[:8]}/{region}/{service}/aws4_request"
    text = "\n".join([ALGORITHM, stamp, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest()])
    key = ("AWS4" + secret).encode("utf-8")
    for part in (stamp[:8], region, service, "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    return signed, hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def ready(method: str, headers: dict[str, str], data: bytes | None) -> bytes | None:
    """The body to sign and send, with the Content-Type it needs added to `headers` when the caller named none."""
    lower = {name.lower() for name in headers}
    if data is None and method.upper() in ("POST", "PUT", "PATCH"):
        data = b""  # AWS wants a length on these even when there is nothing in them
    if data is not None and "content-type" not in lower:
        headers["Content-Type"] = ("application/x-amz-json-1.1" if "x-amz-target" in lower else
                                   "application/json" if data else "application/octet-stream")
    return data


def _plain(text: str, keep: str = "") -> str:
    return urllib.parse.quote(urllib.parse.unquote_to_bytes(text), safe=keep + _PLAIN)


def sign(method: str, url: str, headers: Mapping[str, str], data: bytes | None, values: Mapping[str, str], *,
         template: Mapping[str, Any], now: datetime | None = None) -> tuple[str, dict[str, str], str]:
    """(the address and headers to send, and the signature, to keep out of the reply). Raises ValueError, in words
    for the agent. `headers` are the request's others, filled in; `template` the ones the agent wrote."""
    wrong = problem(url, template)
    if wrong:
        raise ValueError(wrong)
    access_name, secret_name, token_name = names(template)
    access, secret = values[access_name].strip(), values[secret_name].strip()
    if not _ACCESS_ID.match(access):
        # The id is sent as it is. With the two names swapped, that would send the secret.
        raise ValueError(f"{access_name} does not hold an AWS access key id, so nothing was sent. Name the access key "
                         "id first and the secret second.")
    service, region = target(url) or ("", "")
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if service == "s3":
        path = canonical_path = _plain(parsed.path or "/", "/")
    else:
        path = "/".join(_plain(part) for part in (parsed.path or "/").split("/"))
        canonical_path = urllib.parse.quote(path, safe="/" + _PLAIN)  # encoded once more, everywhere but S3
    pairs = sorted((_plain(name), _plain(value)) for name, _, value in
                   (part.partition("=") for part in parsed.query.split("&") if part))
    query = "&".join(f"{name}={value}" for name, value in pairs)
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    payload_hash = hashlib.sha256(data or b"").hexdigest()
    out = {name: value for name, value in headers.items() if name.lower() != "authorization"}
    out.update({"X-Amz-Date": stamp, "X-Amz-Content-Sha256": payload_hash})
    if token_name:
        out["X-Amz-Security-Token"] = values[token_name].strip()
    cover = {name: value for name, value in out.items()
             if name.lower() in ("content-type", "content-md5") or name.lower().startswith("x-amz-")}
    signed, made = signature(method, canonical_path, query, {**cover, "Host": host}, payload_hash, secret=secret,
                             stamp=stamp, region=region, service=service)
    out["Authorization"] = (f"{ALGORITHM} Credential={access}/{stamp[:8]}/{region}/{service}/aws4_request, "
                            f"SignedHeaders={signed}, Signature={made}")
    return urllib.parse.urlunsplit(("https", host, path, query, "")), out, made
