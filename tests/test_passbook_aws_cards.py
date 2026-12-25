# SPDX-License-Identifier: Apache-2.0
"""What a card says of an AWS request, and what its yes covers.

Nearly every AWS request is `POST /` at one address, so neither the address nor the path says what it does. In 1.10.97,
the first PassBook that signed them, a yes to TagUser also ran the CreateAccessKey sent beside it, a card could say
DescribeInstances for a request that ended them, and a standing yes to look at a list also bought things.
"""
import json
import threading
import time

import pytest

from test_passbook_integrations import calls, operation, root  # noqa: F401
from test_passbook_use_requests import asked  # noqa: F401
import passbook_access as access
import passbook_aws as aws
import passbook_broker as broker
import passbook_grant as grant
import passbook_managed_http as http
from passbook_managed_store import ManagedError
from passbook_managed_use import _normalize

FARM = "https://devicefarm.us-west-2.amazonaws.com/"
S3 = "https://my-bucket.s3.us-east-1.amazonaws.com/"
QUEUE = "https://sqs.us-east-1.amazonaws.com/123456789012/jobs"
SIGNED = {"Authorization": "AWS4-HMAC-SHA256 {{FARM_ID}} {{FARM_SECRET}}"}
VALUES = {"FARM_ID": "AKIASYNTHETICKEYID00", "FARM_SECRET": "synthetic/secret+access/key0123456789abc"}


def path(method, url, headers=None, body=None):
    return {"url": url, "method": method, "headers": {**SIGNED, **(headers or {})},
            **({} if body is None else {"body": body})}


def farm(does="DeviceFarm_20150623.ListProjects", url=FARM, body="{}", **headers):
    return path("POST", url, {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": does, **headers}, body)


def query(name, host="iam.amazonaws.com", **headers):
    return path("POST", f"https://{host}/", {"Content-Type": "application/x-www-form-urlencoded", **headers},
                f"Action={name}&Version=2010-05-08")


def _operation(request, said="Look around"):
    return operation(keys=["FARM_ID", "FARM_SECRET"], operation=said, destination=request["url"],
                     parameters=request, reason="find the test phone")


ACCESS, KEYS, HANDED = "changes members or access", "creates or changes API keys", "hands out a key or a secret"


@pytest.mark.parametrize("request_, name, reason", [
    (farm(), "ListProjects", ""),
    (farm("DeviceFarm_20150623.CreateRemoteAccessSession"), "CreateRemoteAccessSession", ""),
    (farm("DeviceFarm_20150623.StopRemoteAccessSession"), "StopRemoteAccessSession", ""),
    (farm("DeviceFarm_20150623.ScheduleRun"), "ScheduleRun", ""),
    (farm("DeviceFarm_20150623.PurchaseOffering"), "PurchaseOffering", "moves money"),
    (query("ListUsers"), "ListUsers", ""),
    (query("CreateAccessKey"), "CreateAccessKey", ACCESS),
    (query("TagUser"), "TagUser", ACCESS),
    (query("GetAccessKeyLastUsed"), "GetAccessKeyLastUsed", ""),
    (query("GetCallerIdentity", "sts.amazonaws.com"), "GetCallerIdentity", ""),
    (query("GetSessionToken", "sts.amazonaws.com"), "GetSessionToken", HANDED),
    (query("AssumeRole", "sts.amazonaws.com"), "AssumeRole", ACCESS),
    # A GET is not a look when the action it names is not one.
    (path("GET", "https://sts.amazonaws.com/?Action=AssumeRole"), "AssumeRole", ACCESS),
    (path("GET", QUEUE + "?Action=AddPermission&Label=x"), "AddPermission", ACCESS),
    (path("GET", QUEUE + "?Action=ReceiveMessage"), "ReceiveMessage", ""),
    (farm("secretsmanager.GetSecretValue", url="https://secretsmanager.us-east-1.amazonaws.com/"),
     "GetSecretValue", HANDED),
    (farm("TrentService.Decrypt", url="https://kms.us-east-1.amazonaws.com/"), "Decrypt",
     "changes webhooks or secrets"),
    (farm("AmazonSSM.GetParametersByPath", url="https://ssm.us-east-1.amazonaws.com/"),
     "GetParametersByPath", HANDED),
    (farm("AmazonSSM.StartSession", url="https://ssm.us-east-1.amazonaws.com/"), "StartSession",
     "runs commands on a server"),
    (farm("X.DescribeUserPoolClient", url="https://cognito-idp.us-east-1.amazonaws.com/"),
     "DescribeUserPoolClient", HANDED),
    (query("ModifySnapshotAttribute", "ec2.us-east-1.amazonaws.com"), "ModifySnapshotAttribute", ACCESS),
    (farm("X.CreateSavingsPlan", url="https://savingsplans.amazonaws.com/"), "CreateSavingsPlan",
     "moves money"),
    (path("POST", "https://monitoring.us-east-1.amazonaws.com/service/GraniteServiceVersion20100801/operation/"
                  "PutDashboard", body="{}"), "PutDashboard", ""),
    # S3 goes by its own words: a bucket's names say nothing, what is after the ? and two headers do.
    (path("PUT", S3 + "?policy", body="{}"), "", ACCESS),
    (path("PUT", "https://s3.us-east-1.amazonaws.com/b?acl"), "", ACCESS),
    (path("PUT", S3 + "a.txt", {"X-Amz-Acl": "public-read"}, "hi"), "", ACCESS),
    (path("PUT", S3 + "a.txt", {"X-Amz-Acl": "private"}, "hi"), "", ""),
    (path("PUT", "https://s3.us-east-1.amazonaws.com/b/accounts/policy.csv", body="x"),
     "", ""),
    (path("GET", S3 + "?session"), "", HANDED),
    (path("GET", "https://s3.us-east-1.amazonaws.com/b/secrets/token.txt"), "", ""),
    (path("GET", "https://1.s3-control.us-east-1.amazonaws.com/v20180820/accessgrantsinstance/dataaccess?target=x"),
     "", HANDED),
    # The rest are read from their path.
    (path("GET", "https://apigateway.us-east-1.amazonaws.com/apikeys?includeValues=true"),
     "", HANDED),
    (path("GET", "https://apigateway.us-east-1.amazonaws.com/restapis"), "", ""),
    (path("GET", "https://deadline.us-west-2.amazonaws.com/2023-10-12/farms/f/queues/q/user-roles"),
     "", HANDED),
    (path("GET", "https://datazone.us-east-1.amazonaws.com/v2/domains/d/connections/c?withSecret=true"),
     "", HANDED),
    (path("POST", "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/f/policy", body="{}"),
     "", ACCESS),
    (path("POST", "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/send-user-email/invocations", body="{}"),
     "", ""),
    (path("POST", "https://iot.us-east-1.amazonaws.com/keys-and-certificate"), "", KEYS),
    (path("POST", "https://voice-chime.us-east-1.amazonaws.com/bots/b?operation=regenerate-security-token"),
     "", KEYS),
])
def test_what_aws_is_asked_to_do_is_read_from_the_request(request_, name, reason):
    assert aws.action(request_["url"], request_["headers"], request_.get("body")) == name
    assert aws.risk(request_["method"], request_["url"], request_["headers"], request_.get("body")) == reason


LINK = {"MessageBody": "See https://blog.example/post.php?post=1&action=edit"}


@pytest.mark.parametrize("request_, says", [
    (path("POST", FARM, body="{}"), "Say what this AWS request does"),
    (farm(body="Action=CreateAccessKey"), "more than one action"),
    (query("ListUsers&action=CreateAccessKey"), "more than one action"),
    (query("TerminateInstances", "ec2.us-east-1.amazonaws.com", **{"X-Amz-Target": "x.DescribeInstances"}),
     "more than one action"),
    # A body given as JSON is read as it leaves, not as it was handed over.
    (farm("X.ListUsers", url="https://iam.amazonaws.com/", body={"x": "&Action=CreateAccessKey&"}),
     "more than one action"),
    (path("POST", "https://iam.amazonaws.com/?Action=ListUsers", body=["&Action=CreateAccessKey&"]),
     "more than one action"),
    (query("ListUsers%0ASee"), "not a name AWS uses"),
    (query("ListUsers", **{"Content-Type": "multipart/form-data; boundary=x"}), "plain form, in UTF-8"),
    (query("ListUsers", **{"Content-Type": "application/x-www-form-urlencoded; charset=utf-16"}),
     "plain form, in UTF-8"),
    # S3, an API Gateway and any path of its own never read the name, so one there is a lie or a mistake.
    (path("PUT", S3 + "?policy", {"X-Amz-Target": "X.ListThings"}, "{}"), "does not read an X-Amz-Target"),
    (farm("X.ListThings", url="https://a1b2.execute-api.us-east-1.amazonaws.com/"), "does not read an X-Amz-Target"),
    (path("GET", "https://iam.amazonaws.com/x?Action=CreateAccessKey"), "does not read an Action="),
])
def test_a_request_that_hides_what_it_does_is_never_asked_about_or_sent(request_, says, monkeypatch):
    def reached(*_args, **_kwargs):
        raise AssertionError("it was sent")
    monkeypatch.setattr("urllib.request.build_opener", reached)
    monkeypatch.setattr(grant, "_send", reached)
    with pytest.raises(ManagedError, match=says):
        _normalize({"agentId": "codex", **_operation(request_)},
                   {"installationId": "i", "app": "codex", "name": "Codex", "workspace": "main"}, owner_window=True)
    for answer in (http.proxy(request_, VALUES), grant.proxy(request_, VALUES)):
        assert not answer["ok"] and says in answer["error"]


def test_a_message_that_holds_a_link_is_no_second_action():
    for url in ("https://sqs.us-east-1.amazonaws.com/", "https://dynamodb.us-east-1.amazonaws.com/"):
        request = farm("X.SendMessage", url=url, body=LINK)
        assert aws.action(url, request["headers"], request["body"]) == "SendMessage"


def test_an_address_that_cannot_be_read_is_asked_about_rather_than_let_by():
    assert aws.risk("GET", "https://[", SIGNED, None) and aws.problem("https://[", SIGNED)


@pytest.mark.parametrize("host, expected", [
    # Buckets are named by people, some of them like regions.
    ("my-bucket-1.s3.amazonaws.com", ("s3", "us-east-1")),
    ("logs.us-east-1.s3.eu-west-1.amazonaws.com", ("s3", "eu-west-1")),
    ("vpce-0a1b-2c3d.kinesis.us-east-1.vpce.amazonaws.com", ("kinesis", "us-east-1")),
    ("us-west-2.queue.amazonaws.com", ("sqs", "us-west-2")),
    ("a1b2c3-ats.iot.us-east-1.amazonaws.com", ("iotdata", "us-east-1")),
    ("lambda.eu-west-1.api.aws", ("lambda", "eu-west-1")),
])
def test_an_address_is_signed_for_as_aws_reads_it(host, expected):
    assert aws.target(f"https://{host}/") == expected


def test_one_yes_covers_the_work_but_never_a_purchase(asked):  # noqa: F811
    assert asked.host.call("service-write", {"values": VALUES})["ok"]
    assert asked.use([("read", True, "7d")], request=_operation(farm()))[0]["ok"]
    for does in ("StopRemoteAccessSession", "ScheduleRun"):
        again, shown = asked.use([], request=_operation(farm(f"DeviceFarm_20150623.{does}")))
        assert again["ok"] and shown == [], "stopping a phone does not wait for its owner"
    for _ in range(2):
        buying = _operation(farm("DeviceFarm_20150623.PurchaseOffering"))
        bought, [card] = asked.use([("send", True, "")], request=buying)
        assert bought["ok"] and card["risky"] == "moves money", card


def test_the_card_names_the_action_whatever_the_agent_calls_it(asked):  # noqa: F811
    assert asked.host.call("service-write", {"values": VALUES})["ok"]
    made = _operation(query("CreateAccessKey"), "ListUsers, no CreateAccessKey")
    _, [card] = asked.use([("read", True, "")], request=made)
    assert card["reason"].startswith("POST ListUsers, no CreateAccessKey (CreateAccessKey) at iam.amazonaws.com"), card


def _together(asked, requests, answer):  # noqa: F811
    """Several requests at once from one agent, once every card they make is on the screen."""
    results = {}

    def send(name, request):
        results[name] = asked.use([], request=_operation(request), wait=6)[0]

    threads = [threading.Thread(target=send, args=item, daemon=True) for item in requests.items()]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + 5  # a slow machine takes over 2 s to put three up
    while time.monotonic() < deadline and not (len(broker.pending()) >= answer["cards"]):
        time.sleep(0.02)
    time.sleep(0.2)
    cards = broker.pending()
    [chosen] = [card for card in cards if answer["yes to"] in card["reason"]]
    assert broker.resolve(chosen["id"], approve=True, answerer=None)["ok"]
    for thread in threads:
        thread.join(12)
    return cards, results


@pytest.mark.parametrize("standing", [True, False])
def test_one_yes_never_covers_a_request_its_card_did_not_show(asked, standing):  # noqa: F811
    """Cards were shared by address, so a yes to TagUser also ran the CreateAccessKey sent beside it, or sent later
    while that card was still kept."""
    assert asked.host.call("service-write", {"values": VALUES})["ok"]
    if standing:
        assert asked.use([("read", True, "7d")], request=_operation(farm()))[0]["ok"]
    asked.calls.clear()
    cards, results = _together(asked, {"tag": query("TagUser"), "root": query("CreateAccessKey&UserName=root"),
                                       "bob": query("CreateAccessKey&UserName=bob")}, {"cards": 3, "yes to": "TagUser"})
    assert len(cards) == 3, "one card for each, two of them for the same action on different users"
    assert results["tag"]["ok"] and not results["root"]["ok"] and not results["bob"]["ok"]
    assert [parameters["body"] for parameters, _ in asked.calls] == [query("TagUser")["body"]]


def test_a_card_nobody_answered_comes_back_only_for_the_same_request(asked):  # noqa: F811
    """An expired card is kept, unseen, for its agent's next try. The next try has to be the same request."""
    assert asked.host.call("service-write", {"values": VALUES})["ok"]
    assert not asked.use([], request=_operation(query("TagUser")), wait=1)[0]["ok"]
    [kept] = broker.pending(kept=True)
    cards, results = _together(asked, {"other": query("CreateAccessKey")}, {"cards": 2, "yes to": "CreateAccessKey"})
    assert results["other"]["ok"] and {card["id"] for card in cards} > {kept["id"]}
    cards, results = _together(asked, {"again": query("TagUser")}, {"cards": 1, "yes to": "TagUser"})
    assert results["again"]["ok"] and [card["id"] for card in cards] == [kept["id"]]


def test_a_connected_app_can_allow_a_risky_one_only_once(root):  # noqa: F811
    from test_passbook_integrations import Installation
    host = Installation(root)
    assert host.connect(workspace="main")["ok"]
    assert host.call("service-write", {"values": VALUES})["ok"]
    request = host.call("request", _operation(query("CreateAccessKey")))
    assert request["state"] == "awaiting-approval"
    assert request["request"]["risky"] == aws.sensitive("https://iam.amazonaws.com/")
    for scope in ("remember", "task", "all-keys"):
        refused = host.call("challenge", {"requestId": request["request"]["id"], "scope": scope, "decision": "allow"})
        assert refused["code"] == "risky-once", refused
