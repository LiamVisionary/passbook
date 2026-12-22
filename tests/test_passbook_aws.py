# SPDX-License-Identifier: Apache-2.0
"""Requests signed for AWS (passbook_aws.py). The signatures compared with are the ones AWS publishes."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import passbook_aws as aws  # noqa: E402
import passbook_grant as grant  # noqa: E402
import passbook_managed_http as http  # noqa: E402
from passbook_managed_store import ManagedError  # noqa: E402
from passbook_managed_use import _normalize  # noqa: E402

EMPTY = hashlib.sha256(b"").hexdigest()
SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
FARM = "https://devicefarm.us-west-2.amazonaws.com/"
SIGNED = {"Authorization": "AWS4-HMAC-SHA256 {{FARM_ID}} {{FARM_SECRET_ACCESS_KEY}}"}
VALUES = {"FARM_ID": "AKIDEXAMPLE", "FARM_SECRET_ACCESS_KEY": SECRET}
RENT = {**SIGNED, "X-Amz-Target": "DeviceFarm_20150623.CreateRemoteAccessSession"}


@pytest.mark.parametrize("path, query, headers, payload, secret, stamp, service, signed, expected", [
    # The first case of AWS's Signature Version 4 test suite.
    ("/", "", {"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z"}, EMPTY, SECRET, "20150830T123600Z",
     "service", "host;x-amz-date", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"),
    # IAM ListUsers, from AWS's walkthrough of the algorithm.
    ("/", "Action=ListUsers&Version=2010-05-08",
     {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Host": "iam.amazonaws.com",
      "X-Amz-Date": "20150830T123600Z"}, EMPTY, SECRET, "20150830T123600Z", "iam", "content-type;host;x-amz-date",
     "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"),
    # GET Object, from the S3 documentation.
    ("/test.txt", "", {"Host": "examplebucket.s3.amazonaws.com", "Range": "bytes=0-9", "x-amz-content-sha256": EMPTY,
                       "x-amz-date": "20130524T000000Z"}, EMPTY, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
     "20130524T000000Z", "s3", "host;range;x-amz-content-sha256;x-amz-date",
     "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
])
def test_signatures_match_the_ones_aws_publishes(path, query, headers, payload, secret, stamp, service, signed, expected):
    assert aws.signature("GET", path, query, headers, payload, secret=secret, stamp=stamp, region="us-east-1",
                         service=service) == (signed, expected)


@pytest.mark.parametrize("url, expected", [
    (FARM, ("devicefarm", "us-west-2")),
    ("https://iam.amazonaws.com/", ("iam", "us-east-1")),
    ("https://my.bucket.s3.eu-central-1.amazonaws.com/a", ("s3", "eu-central-1")),
    ("https://bucket.s3.amazonaws.com/a", ("s3", "us-east-1")),
    ("https://s3-us-west-2.amazonaws.com/b/a", ("s3", "us-west-2")),
    ("https://b.s3.dualstack.ap-northeast-1.amazonaws.com/", ("s3", "ap-northeast-1")),
    ("https://email.us-east-1.amazonaws.com/", ("ses", "us-east-1")),
    ("https://api.ecr.us-gov-west-1.amazonaws.com/", ("ecr", "us-gov-west-1")),
    ("https://search-x.us-east-1.es.amazonaws.com/", ("es", "us-east-1")),
    ("https://ec2.cn-north-1.amazonaws.com.cn/", ("ec2", "cn-north-1")),
    ("https://amazonaws.com/", None), ("https://evilamazonaws.com/", None),
    ("https://devicefarm.us-west-2.amazonaws.com.evil.com/", None), ("https://example.com/?x=.amazonaws.com", None),
])
def test_what_is_signed_for_comes_from_the_address(url, expected):
    assert aws.target(url) == expected


def test_an_address_somebody_else_runs_never_gets_a_signature_for_an_aws_service():
    # Anyone can have a name under amazonaws.com. What is signed there is good for that name's own service only.
    for url in ("https://ec2-1-2-3-4.compute-1.amazonaws.com/", "https://x.us-west-2.elb.amazonaws.com/",
                "https://abc.execute-api.us-east-1.amazonaws.com/iam"):
        assert aws.target(url)[0] in ("compute-1", "elb", "execute-api")


class _Reply(io.BytesIO):
    def __init__(self, text, code=200):
        super().__init__(text.encode())
        self.code = self.status = code
        self.headers = {"x-amzn-RequestId": "r-1"}


@pytest.fixture
def sent(monkeypatch):
    """What goes out, by either path, with a service that repeats all it was sent."""
    seen = []

    def answer(request, timeout=None):
        seen.append(request)
        return _Reply(json.dumps({"echo": [request.full_url, dict(request.header_items()),
                                           (request.data or b"").decode()]}))

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **k: type("O", (), {"open": staticmethod(answer)}))
    monkeypatch.setattr(grant, "_send", lambda request, timeout: answer(request))
    return seen


def _both(url, headers, body=None, method="POST", values=VALUES):
    parameters = {"url": url, "method": method, "headers": headers, **({} if body is None else {"body": body})}
    return [http.proxy(parameters, values), grant.proxy(parameters, values)]


def test_a_request_is_signed_and_the_secret_goes_nowhere(sent):
    for answer in _both(FARM, RENT, {"projectArn": "arn:aws:devicefarm:us-west-2:1:project:x"}):
        assert answer["ok"] and answer["used"] == ["FARM_ID", "FARM_SECRET_ACCESS_KEY"], answer
        assert "AKIDEXAMPLE" not in json.dumps(answer)
    assert len(sent) == 2
    for request in sent:
        headers = {name.lower(): value for name, value in request.header_items()}
        assert SECRET not in json.dumps(headers) + request.full_url + request.data.decode()
        assert headers["content-type"] == "application/x-amz-json-1.1"
        assert headers["x-amz-content-sha256"] == hashlib.sha256(request.data).hexdigest()
        stamp, authorization = headers["x-amz-date"], headers["authorization"]
        signed, made = aws.signature(
            "POST", "/", "", {**{name: headers[name] for name in ("content-type", "x-amz-content-sha256", "x-amz-date",
                                                                "x-amz-target")},
                              "host": "devicefarm.us-west-2.amazonaws.com"},
            headers["x-amz-content-sha256"], secret=SECRET, stamp=stamp, region="us-west-2", service="devicefarm")
        assert authorization == (f"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/{stamp[:8]}/us-west-2/devicefarm/"
                                 f"aws4_request, SignedHeaders={signed}, Signature={made}")


def test_the_signature_is_kept_out_of_the_reply(sent):
    for answer in _both(FARM, RENT, {}):
        assert sent[-1].get_header("Authorization") and "Signature=" in answer["body"]
        assert not any(request.get_header("Authorization")[-64:] in answer["body"] for request in sent)


def test_names_the_wrong_way_round_send_nothing(sent):
    swapped = {"Authorization": "AWS4-HMAC-SHA256 {{FARM_SECRET_ACCESS_KEY}} {{FARM_ID}}"}
    for answer in _both(FARM, swapped, {}):
        assert not answer["ok"] and "Name the access key id first" in answer["error"] and SECRET not in answer["error"]
    assert sent == []


def test_the_address_is_sent_as_it_was_signed():
    now = datetime(2026, 12, 22, tzinfo=timezone.utc)

    def go(url, method="GET"):
        return aws.sign(method, url, {}, None, VALUES, template=SIGNED, now=now)[0]

    assert go("https://b.s3.us-east-1.amazonaws.com/a%20b/(c).txt?prefix=x/y&list-type=2") == (
        "https://b.s3.us-east-1.amazonaws.com/a%20b/%28c%29.txt?list-type=2&prefix=x%2Fy")
    # A slash inside a name stays inside it.
    assert go("https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/arn%3Aaws%2Fx") == (
        "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/arn%3Aaws%2Fx")
    assert go("https://iam.amazonaws.com?Action=ListUsers") == "https://iam.amazonaws.com/?Action=ListUsers"


def test_a_session_token_is_sent_and_signed(sent):
    template = {**RENT, "Authorization": SIGNED["Authorization"] + " {{FARM_TOKEN}}"}
    for answer in _both(FARM, template, {}, values={**VALUES, "FARM_TOKEN": "token-of-a-session"}):
        assert answer["ok"] and "token-of-a-session" not in answer["body"]
    for request in sent:
        assert request.get_header("X-amz-security-token") == "token-of-a-session"
        assert "x-amz-security-token" in request.get_header("Authorization")


@pytest.mark.parametrize("url, headers, words", [
    ("https://example.com/", SIGNED, "only for AWS's own"),
    ("http://devicefarm.us-west-2.amazonaws.com/", SIGNED, "only for AWS's own"),
    ("https://devicefarm.us-west-2.amazonaws.com:8443/", SIGNED, "only for AWS's own"),
    ("https://s3.us-east-1.amazonaws.com/b?prefix=a+b", SIGNED, "%2B"),
    ("https://s3.us-east-1.amazonaws.com/b/../c", SIGNED, ". or .."),
    ("https://s3.us-east-1.amazonaws.com/b/%2e%2e/c", SIGNED, ". or .."),
    (FARM, {**SIGNED, "X-Amz-Date": "20200101T000000Z"}, "Leave x-amz-date out"),
    (FARM, {**SIGNED, "X-A": "1", "x-a": "2"}, "twice"),
    (FARM, {"Authorization": "AWS4-HMAC-SHA256 {{FARM_ID}} {{FARM_ID}}"}, "separate keys"),
    (FARM, {"Authorization": "AWS4-HMAC-SHA256 Credential={{FARM_ID}}/x, Signature={{FARM_SECRET_ACCESS_KEY}}"},
     "{{ACCESS_KEY_ID}} {{SECRET_ACCESS_KEY}}"),
])
def test_a_request_that_cannot_be_signed_says_why_and_sends_nothing(sent, url, headers, words):
    assert words in aws.problem(url, headers)
    assert not any(answer["ok"] for answer in _both(url, headers))
    assert sent == []


def _ask(url, headers, keys, **more):
    return _normalize({"agentId": "codex", "keys": keys, "operation": "Rent an iPhone", "destination": url,
                       "parameters": {"url": url, "method": "POST", "headers": headers, **more}, "idempotencyKey": "one"},
                      {"installationId": "i", "app": "codex", "name": "Codex", "workspace": "main"}, owner_window=True)


def test_the_card_names_the_aws_action():
    assert _ask(FARM, RENT, sorted(VALUES), body={})["operation"] == "POST Rent an iPhone (CreateRemoteAccessSession)"
    form = _ask("https://sqs.us-east-1.amazonaws.com/", SIGNED, sorted(VALUES), body="Action=SendMessage&Version=1")
    assert form["operation"] == "POST Rent an iPhone (SendMessage)" and "risky" not in form


@pytest.mark.parametrize("url, headers", [
    (FARM, {"X-Secret": "{{FARM_SECRET_ACCESS_KEY}}", "X-Id": "{{FARM_ID}}"}),   # would send the secret itself
    (FARM, {}),
    ("https://example.com/", SIGNED),                                            # signed for somebody else
    (FARM, {"Authorization": "AWS4-HMAC-SHA256 {{FARM_ID}}/{{FARM_SECRET_ACCESS_KEY}}"}),
])
def test_an_aws_secret_is_refused_before_anyone_is_asked(url, headers):
    with pytest.raises(ManagedError):
        _ask(url, headers, sorted(VALUES))


def test_services_that_give_out_access_are_asked_about_every_time():
    for host in ("sts", "iam", "secretsmanager.us-east-1", "sts.eu-west-1", "sts-fips.us-east-1"):
        assert grant.risky_endpoint("GET", f"https://{host}.amazonaws.com/?Action=GetSessionToken"), host
    assert grant.risky_endpoint("POST", FARM) == ""
