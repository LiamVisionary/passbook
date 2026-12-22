# SPDX-License-Identifier: Apache-2.0
"""Requests to AWS, signed on this computer.

AWS never takes a secret key with a request: it takes a signature made with it (Signature Version 4), so a key filled
into a header is no use there. An agent names its keys, in this order, where the signature goes:

    Authorization: AWS4-HMAC-SHA256 {{AWS_ACCESS_KEY_ID}} {{AWS_SECRET_ACCESS_KEY}}

with a third, {{AWS_SESSION_TOKEN}}, for temporary keys. PassBook signs the request exactly as it sends it. The secret
goes into the signature and nowhere else: not to the agent, and not to AWS.

The service and region signed for are read from the address and never taken from the caller, and only AWS's own
addresses are signed for. A signature for one service sent to an address somebody else runs could be used by them.

Most AWS requests are a POST to "/", with what they do written in a header or the body. `action` reads it for the card
where the service itself reads it, and refuses a request that names two. `risk` says which of them are asked about
every time: making a key, handing out a token, changing who has access, spending money.
"""
from __future__ import annotations

import hashlib
import hmac
import json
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
_ACCESS_ID = re.compile(r"^[A-Z0-9]{8,128}$")
# Written here, over the request as it is sent.
_OURS = frozenset({"x-amz-date", "x-amz-content-sha256", "x-amz-security-token", "date"})
REGION = re.compile(r"(?:[a-z]{2}|eusc-de)(?:-gov|-iso[a-z]?)?-(?:north|south|central|east|west)(?:east|west)?-\d{1,2}")
LABEL = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
ACTION = re.compile(r"[A-Za-z][A-Za-z0-9]{0,127}")
SUFFIXES = (".amazonaws.com.cn", ".amazonaws.com", ".api.aws")
S3 = {"s3", "s3express", "s3-outposts", "s3-object-lambda"}
# These read a form for the action it names, whatever its type says; the rest take JSON, or go by path.
FORMS = set("""autoscaling cloudformation cloudsearch ec2 elasticache elasticbeanstalk elasticloadbalancing iam
               importexport monitoring rds redshift sdb ses sns sqs sts""".split())

# AWS signs most services under the first part of their address. These are the others, from the endpoint rules in AWS's
# own library (botocore 1.45).
SIGNS_AS = {label: name for name, labels in {
    "IoTSecuredTunneling": "tunneling.iot iot-tunneling", "agent-registry": "agent-registry-control",
    "account-access": "account-access-runtime", "appconfig": "appconfigdata appconfigcloudextension",
    "appstream": "appstream2", "appsync": "appsync-api", "awsssoportal": "portal.sso",
    "aws-marketplace": "marketplace agreement-marketplace "
    "catalog-marketplace deployment-marketplace discovery-marketplace entitlement-marketplace metering-marketplace "
    "reporting-marketplace", "bedrock": "bedrock-agent bedrock-agent-runtime bedrock-data-automation "
    "bedrock-data-automation-runtime bedrock-runtime", "bedrock-agentcore": "bedrock-agentcore-control",
    "cassandra": "cassandra-streams", "chime": "identity-chime media-pipelines-chime meetings-chime messaging-chime "
    "voice-chime", "cloudhsm": "cloudhsmv2", "cloudsearch": "cloudsearchdomain", "cloudwatch": "cloudwatch-omni",
    "connect": "contact-lens", "credentialbroker": "credentialbroker-control", "dynamodb": "streams-dynamodb",
    "elasticfilesystem": "efs", "elasticloadbalancing": "elb-proxy", "es": "aos", "events": "eventsv2",
    "execute-api": "participant.connect", "forecast": "forecastquery", "geo-maps": "maps.geo",
    "geo-places": "places.geo", "geo-routes": "routes.geo", "iam": "iam-toolbox", "iot-jobs-data": "jobs.iot",
    "iotdata": "data.iot ats.iot data-ats.iot", "ivs": "ivsrealtime", "kafka": "kafka-api", "lex": "models-v2-lex runtime-v2-lex",
    "memorydb": "memory-db", "mgh": "migrationhub-config", "mobiletargeting": "pinpoint",
    "partnercentral": "partnercentral-analytics partnercentral-prm",
    "personalize": "personalize-events personalize-runtime",
    "route53-recovery-control-config": "arc-recovery-control-config", "s3": "s3-accelerate s3-accesspoint s3-control "
    "s3-external-1", "servicecatalog": "servicecatalog-appregistry", "ses": "email mail-manager", "signer": "data-signer",
    "sms-voice": "sms-voice.pinpoint", "sqs": "queue", "sso-oauth": "oidc",
    "timestream": "timestream-ingest timestream-query", "transcribe": "transcribestreaming",
}.items() for label in labels.split()}

# Every action of a service is one address, most often one POST, so these are asked about whole and every time.
_SENSITIVE = frozenset({"iam", "sts", "organizations", "account", "sso", "identitystore", "secretsmanager", "ssm",
                        "kms"})
_PLAIN = "-_.~"


class AwsError(ValueError):
    """What is wrong with a request to sign, in words for whoever sent it."""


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


def _labels(host: str) -> tuple[list[str], str]:
    host = str(host or "").lower()
    suffix = next((end for end in SUFFIXES if host.endswith(end)), "")
    labels = host[:-len(suffix)].split(".") if suffix else []
    if not labels or not all(LABEL.fullmatch(label) for label in labels):
        raise AwsError("AWS signing works only with AWS's own addresses, such as "
                       "https://devicefarm.us-west-2.amazonaws.com/.")
    return labels, suffix


def where(host: str) -> tuple[str, str, bool]:
    """(service, region, whether the host says the region) as AWS signs for this host. Raises off AWS."""
    labels, suffix = _labels(host)
    at = max((i for i, label in enumerate(labels) if REGION.fullmatch(label)), default=None)
    old = re.fullmatch(r"s3-(.+)", labels[-1])
    if at is not None:
        region, after = labels[at], [label for label in labels[at + 1:] if label not in ("vpce", "global", "us-gov")]
        names = after or labels[:at]
    elif old and REGION.fullmatch(old[1]):
        return "s3", old[1], True  # bucket.s3-us-west-2.amazonaws.com, from before the dot
    else:
        # iam.amazonaws.com, sts.amazonaws.com, bucket.s3.amazonaws.com: one address for the whole partition,
        # signed for its home region. China's is not the same one, so there the region has to be given.
        names, region = labels, "" if suffix.endswith(".cn") else "us-east-1"
        if labels[-1] == "us-gov":
            region = "us-gov-west-1"
        names = [label for label in labels if label not in ("global", "us-gov")]
    names = [label[:-5] if label.endswith("-fips") else label for label in names if label not in ("dualstack", "fips")]
    if not names:
        raise AwsError("This AWS address does not say which service it is.")
    if names[-1] == "iot" and len(names) > 1 and names[-2].endswith("-ats"):
        return "iotdata", region, at is not None  # an account's own: a1b2c3-ats.iot.us-east-1.amazonaws.com
    if names[-1].startswith("s3express"):
        return "s3express", region, at is not None  # s3express-usw2-az1
    return SIGNS_AS.get(".".join(names[-2:])) or SIGNS_AS.get(names[-1], names[-1]), region, at is not None


def _is_control(host: str) -> bool:
    return any(label.startswith(("s3-control", "s3express-control")) for label in _labels(host)[0])


def _is_theirs(host: str) -> bool:
    """An address of a customer's own making (an API Gateway, a search domain): what a request to it does is up to
    them, so a name in it proves nothing."""
    labels = _labels(host)[0]
    at = max((i for i, label in enumerate(labels) if REGION.fullmatch(label)), default=0)
    after = [label for label in labels[at + 1:] if label not in ("vpce", "global", "us-gov")]
    return "execute-api" in labels or "data.mediastore" in ".".join(labels) or bool(at and after)


def target(url: str) -> tuple[str, str] | None:
    """(service, region) to sign for, read from an AWS address; None for any other."""
    try:
        service, region, _ = where(urllib.parse.urlsplit(str(url)).hostname or "")
    except ValueError:
        return None
    return service, region or "cn-north-1"


def sensitive(url: str) -> str:
    """The plain reason a request to this AWS service is asked about every time, or ""."""
    found = target(url)
    return "can change or reveal access to your AWS account" if found and found[0] in _SENSITIVE else ""


def _named(form: str, exactly: bool = False) -> set[str]:
    """Every Action= in a form, read wider than AWS reads it (any case, ";" as well as "&"), as a second one is refused.
    `exactly` for a body that is JSON: a message with a link in it (?post=1&action=edit) says nothing to AWS."""
    return {value for part in re.split("[&;]", form)
            for name, value in urllib.parse.parse_qsl(part, keep_blank_values=True)
            if name == "Action" or not exactly and name.strip().lower() == "action"}


def action(url: str, headers: Mapping[str, Any], body: Any = None) -> str:
    """What the request says it does, where the service it goes to reads that, or "" when its path says it.

    Every AWS service either takes its actions at "/" by name (X-Amz-Target, or Action= in the query or a form body)
    or by path. A name in the other kind of place means nothing to AWS, so it is refused, never shown."""
    parsed = urllib.parse.urlsplit(url)
    service = where(parsed.hostname or "")[0]
    path, text = parsed.path or "/", (body if isinstance(body, str) else "" if body is None else json.dumps(body))
    targets = {str(value).rsplit(".", 1)[-1] for name, value in headers.items() if name.lower() == "x-amz-target"}
    by_path = service in S3 or _is_theirs(parsed.hostname or "")
    if by_path or (path != "/" and service != "sqs"):
        if targets:
            raise AwsError("This AWS address does not read an X-Amz-Target header. Leave it out.")
        operation = re.fullmatch(r"/service/[^/]+/operation/([^/]+)", path) if not by_path else None
        named = {operation[1]} if operation else set()
        if not by_path and any(urllib.parse.unquote(part.partition("=")[0]).strip().lower() == "action"
                               for part in re.split("[&;]", parsed.query)):
            raise AwsError("This AWS address does not read an Action= there. Send it to the address with no path.")
    else:
        kind = next((str(value) for name, value in headers.items() if name.lower() == "content-type"), "").lower()
        if text and (kind.strip().startswith("multipart/") or ("charset" in kind and "utf-8" not in kind)):
            # Its fields are not where the name is read from, so the card could show one action and AWS be sent another.
            raise AwsError("Send this AWS request's body as JSON or as a plain form, in UTF-8.")
        named = targets | _named(parsed.query)
        if not text.lstrip().startswith("{"):
            named |= _named(text)
        elif service in FORMS:
            named |= _named(text, exactly=True)
        if not named and (path == "/" or text):
            raise AwsError("Say what this AWS request does: its X-Amz-Target header, or Action= in its body.")
    if len(named) > 1:
        raise AwsError("This AWS request names more than one action. Send one at a time.")
    one = next(iter(named), "")
    if named and not ACTION.fullmatch(one):
        raise AwsError("The action in this AWS request is not a name AWS uses.")
    return one


# The words of an action's name or path, for what whole segments say elsewhere (`passbook_grant.RISKY_SEGMENTS`, whose
# reasons these are). As wide, for the same reason: a mistake costs one more question. They were checked against every
# action in AWS's own library (botocore 1.45, 20,932 of them) for what a standing yes would let through.
_KEYS, _SECRETS, _ACCESS, _MONEY = ("creates or changes API keys", "changes webhooks or secrets",
                                    "changes members or access", "moves money")
_HANDS_OVER = "hands out a key or a secret"
RISKY_WORDS = {
    **dict.fromkeys("""key keys apikey apikeys token tokens credential credentials password passwords certificate
                       certificates clitoken webtoken signin oauth oauth2 presigned""".split(), _KEYS),
    **dict.fromkeys("secret secrets parameter parameters webhook webhooks decrypt".split(), _SECRETS),
    **dict.fromkeys("""user users role roles member members membership memberships group groups policy policies
                       permission permissions access acl acls grant grants invitation invitations invite identity
                       identities account accounts public assume login mfa principal principals profile share shares
                       sharing trust trusted delegate delegated administrator admin admins owner ownership federate
                       authorize authorizer authorization entitlement entitlements entries""".split(), _ACCESS),
    **dict.fromkeys("""purchase purchases renew buy billing payment payments budget budgets offering offerings
                       subscription subscriptions subscribe transfer transfers reserved savings order orders invoice
                       domain registration commitment agreement agreements""".split(), _MONEY),
}
# Of those, the ones that say as much in a path. The rest name what somebody called something there, or where it is
# kept: /accounts/1/reports, /functions/send-user-email.
SAID_BY_PATHS = set("""key keys apikey apikeys token tokens credential credentials password passwords certificate
                       certificates clitoken webtoken presigned secret secrets policy policies permission permissions
                       acl acls grant grants access principal principals assume federate share shares purchase
                       savings""".split())
# Named one by one: their words say nothing of what they do.
RISKY_ACTIONS = {
    **dict.fromkeys("""SetQueueAttributes SetTopicAttributes ModifySnapshotAttribute ModifyImageAttribute
                       ModifyDBSnapshotAttribute ModifyDBClusterSnapshotAttribute""".split(), _ACCESS),
    **dict.fromkeys("StartSession ResumeSession SendCommand ExecuteCommand StartSandboxConnection".split(),
                    "runs commands on a server"),
    **dict.fromkeys("""DescribeUserPoolClient DescribeIdentityProvider ListUserPoolClientSecrets ListAPIKeys
                       DescribeChapCredentials GetConnection GetConnections GetSessionEndpoint GetJobDetails
                       GetThirdPartyJobDetails PollForJobs GetInstanceAccessDetails GetInstanceAccess GetComputeAccess
                       GetBucketAccessKeys CreateBuild OpenTunnel""".split(), _HANDS_OVER),
}
# Here everything that is not a look at a list changes who can do what, or hands out what lets them.
GUARDED_SERVICES = {
    **dict.fromkeys(("iam", "organizations", "sso", "sso-oauth", "identitystore", "account", "sts", "cognito-idp",
                     "cognito-identity", "ram", "signin"), _ACCESS),
    **dict.fromkeys(("kms", "secretsmanager"), _SECRETS),
    **dict.fromkeys(("savingsplans", "aws-marketplace", "route53domains"), _MONEY),
}
READS = ("List", "Describe", "Get", "Head", "BatchGet", "Search", "Query", "Scan", "Lookup")
# A read that answers with something that opens a door: the owner's agents never see a key, and these would hand one over.
HANDED_OVER = set("""token tokens secret secrets credential credentials password passwords parameter parameters login
                     apikey apikeys dataaccess federate federation clitoken webtoken signin oauth oauth2
                     presigned""".split())
# Deadline Cloud's /farms/1/queues/2/user-roles, DataZone's /domains/1/connections/2, Wickr's /networks/1/oidc.
HANDED_OVER_AT = re.compile(r"-roles$|/connections/[^/]+$|/oidc$|/api-keys\b")
S3_ACCESS = {"acl", "policy", "publicaccessblock", "ownershipcontrols"}
KEPT_ACLS = {"private", "bucket-owner-full-control", "bucket-owner-read"}


def _words(text: str) -> set[str]:
    return {word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+\d?(?![a-z])|\d+", text)}


def risk(method: str, url: str, headers: Mapping[str, Any], body: Any) -> str:
    """A short plain reason to ask about this signed request every time, or "": what `risky_endpoint` is for paths."""
    if not asked(headers):
        return ""
    reading = method.upper() in ("GET", "HEAD")
    try:
        parsed = urllib.parse.urlsplit(url)
        service, doing = where(parsed.hostname or "")[0], action(url, headers, body)
        control = service in S3 and _is_control(parsed.hostname or "")
    except ValueError:
        return _ACCESS  # never reached by a request that was checked; asked about rather than let by
    asks = [urllib.parse.unquote(part).partition("=") for part in parsed.query.split("&") if part]
    named = {name.lower() for name, _, _ in asks}
    if service in S3 and not control:
        # The path is the bucket's own names, so only what S3 itself reads says anything: the query and two headers.
        if reading:
            return _HANDS_OVER if "session" in named else ""
        opened = any(name.lower().startswith("x-amz-grant-") or name.lower() == "x-amz-acl" and str(value) not in KEPT_ACLS
                     for name, value in headers.items())
        return _ACCESS if opened or named & S3_ACCESS else ""
    if doing:
        # A "remote access session" is a rented phone (Device Farm), not somebody's access.
        if doing in RISKY_ACTIONS:
            return RISKY_ACTIONS[doing]
        words, reading = _words(doing.replace("RemoteAccessSession", "Remote")), doing.startswith(READS)
    else:
        # Some paths say the rest in the query: /accounts/1/bots/2?operation=regenerate-security-token.
        words = _words(urllib.parse.unquote(parsed.path)).union(
            *(_words(value if name.lower() == "operation" else name) for name, _, value in asks)) & SAID_BY_PATHS.union(
                HANDED_OVER)
    if reading:
        # A List or a Describe says what there is. A Get answers with the thing itself.
        gets = doing.startswith(("Get", "BatchGet")) or not doing
        lends = not doing and HANDED_OVER_AT.search(parsed.path)
        return _HANDS_OVER if gets and words & HANDED_OVER or lends else ""
    return (GUARDED_SERVICES.get(service, "")
            or next((RISKY_WORDS[word] for word in sorted(words) if word in RISKY_WORDS), ""))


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
    # Read once more from what is about to leave, so no path to here can sign a request that says two things.
    action(url, template, None if data is None else data.decode("utf-8", "replace"))
    service, region = target(url) or ("", "")
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if service in S3:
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
