"""Gestione degli utenti esca con boto3: crea, elenca, controlla, cancella.

Un utente esca:
  - sta in un percorso IAM dedicato (default /automation/): la regola EventBridge fa
    scattare l'allarme per qualsiasi utente in quel percorso, quindi niente utenti veri li';
  - ha una policy che nega tutto, cosi' anche se qualcuno gli attaccasse per sbaglio una
    policy, la chiave resterebbe inutile (sts:GetCallerIdentity funziona comunque: e' la
    prima chiamata di chi prova una chiave rubata, e CloudTrail la registra);
  - ha un tag con il posto dove la chiave e' stata messa, che finisce nell'allarme.

La chiave segreta viene mostrata una volta sola e non viene salvata da nessuna parte.
"""

import json
import re
from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError

DENY_ALL = {"Version": "2012-10-17",
            "Statement": [{"Sid": "CanaryCanDoNothing", "Effect": "Deny", "Action": "*", "Resource": "*"}]}
POLICY_NAME = "canary-deny-all"
PLANTED_TAG = "canarykeys:planted-in"
MARKER_TAG = "canarykeys:canary"
NAME = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")
PATH = re.compile(r"^/([A-Za-z0-9+=,.@_-]+/)+$")
DEFAULT_PATH = "/automation/"


class CanaryError(Exception):
    pass


def check_name(name):
    if not NAME.match(name or ""):
        raise CanaryError(f"'{name}' is not a valid IAM user name "
                          "(letters, digits and +=,.@_- only, at most 64 characters)")


def check_path(path):
    if not PATH.match(path or "") or len(path) > 512:
        raise CanaryError(f"'{path}' is not a valid IAM path: it must start and end with / "
                          "and must not be just / (real users live there)")


def _error_code(exc):
    response = getattr(exc, "response", None) or {}
    return response.get("Error", {}).get("Code", exc.__class__.__name__)


def create(iam, name, planted_in, path=DEFAULT_PATH):
    """Crea utente, policy che nega tutto, tag e chiave. Restituisce (key_id, secret, arn)."""
    check_name(name)
    check_path(path)
    if not planted_in.strip():
        raise CanaryError("--planted-in is required: the alert must say where the key was")
    tags = [{"Key": MARKER_TAG, "Value": "true"},
            {"Key": PLANTED_TAG, "Value": planted_in.strip()[:256]},
            {"Key": "canarykeys:created", "Value": datetime.now(timezone.utc).strftime("%Y-%m-%d")}]
    try:
        user = iam.create_user(UserName=name, Path=path, Tags=tags)["User"]
    except (ClientError, BotoCoreError) as exc:
        if _error_code(exc) == "EntityAlreadyExists":
            raise CanaryError(f"a user called {name} already exists") from None
        raise CanaryError(f"cannot create the user: {_error_code(exc)}") from None
    try:
        iam.put_user_policy(UserName=name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(DENY_ALL))
        key = iam.create_access_key(UserName=name)["AccessKey"]
    except (ClientError, BotoCoreError) as exc:
        # niente utenti esca a meta': se la chiave non si crea, tolgo quello che ho creato
        _remove(iam, name)
        raise CanaryError(f"cannot finish creating the canary: {_error_code(exc)}") from None
    return key["AccessKeyId"], key["SecretAccessKey"], user["Arn"]


def canaries(iam, path=DEFAULT_PATH):
    """Gli utenti esca nel percorso: [(nome, arn, tag)]."""
    check_path(path)
    found = []
    for page in iam.get_paginator("list_users").paginate(PathPrefix=path):
        for user in page.get("Users", []):
            tags = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=user["UserName"]).get("Tags", [])}
            found.append((user["UserName"], user["Arn"], tags))
    return found


def usage(iam, name):
    """Per ogni chiave dell'utente: (id, stato, ultimo uso o None, servizio, regione).
    E' un secondo segnale, indipendente dalla catena CloudTrail -> EventBridge: AWS lo
    aggiorna con qualche ora di ritardo."""
    result = []
    for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
        info = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get("AccessKeyLastUsed", {})
        used = info.get("LastUsedDate")
        result.append((key["AccessKeyId"], key.get("Status", "?"), used,
                       info.get("ServiceName", "N/A"), info.get("Region", "N/A")))
    return result


def _remove(iam, name):
    for call in (lambda: [iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
                          for k in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", [])],
                 lambda: iam.delete_user_policy(UserName=name, PolicyName=POLICY_NAME),
                 lambda: iam.delete_user(UserName=name)):
        try:
            call()
        except (ClientError, BotoCoreError):   # pulizia "al meglio": l'errore vero e' gia' stato detto
            pass


def delete(iam, name, path=DEFAULT_PATH):
    """Cancella un utente esca, solo se e' davvero un esca (percorso e tag giusti)."""
    check_name(name)
    try:
        user = iam.get_user(UserName=name)["User"]
    except (ClientError, BotoCoreError) as exc:
        raise CanaryError(f"cannot find user {name}: {_error_code(exc)}") from None
    tags = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=name).get("Tags", [])}
    if user.get("Path") != path or tags.get(MARKER_TAG) != "true":
        raise CanaryError(f"{name} is not a canary created by this tool (path {user.get('Path')}, "
                          f"no {MARKER_TAG} tag): refusing to delete it")
    try:
        for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
            iam.delete_access_key(UserName=name, AccessKeyId=key["AccessKeyId"])
        for policy in iam.list_user_policies(UserName=name).get("PolicyNames", []):
            iam.delete_user_policy(UserName=name, PolicyName=policy)
        # policy gestite: di solito nessuna, ma se la chiave e' finita su GitHub pubblico AWS
        # attacca da sola una policy di quarantena (AWSCompromisedKeyQuarantine...)
        for policy in iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", []):
            iam.detach_user_policy(UserName=name, PolicyArn=policy["PolicyArn"])
        iam.delete_user(UserName=name)
    except (ClientError, BotoCoreError) as exc:
        code = _error_code(exc)
        if code == "DeleteConflict":
            raise CanaryError(f"cannot delete {name}: something else is still attached to it (a group, "
                              "a console password, an MFA device...). Remove it and run delete again.") from None
        raise CanaryError(f"cannot delete {name}: {code}") from None
