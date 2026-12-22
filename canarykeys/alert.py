"""La Lambda che manda l'allarme quando una chiave esca viene usata.

EventBridge la chiama con l'evento CloudTrail della chiamata fatta con la chiave. Lei legge
dai tag dell'utente esca dove era stata messa (es. "jenkins: ~/.aws/credentials"), compone
un messaggio leggibile e lo pubblica sul topic SNS (che lo manda per email).

Questo file viene impacchettato da solo nello zip della Lambda: usa solo la libreria
standard e boto3, che il runtime Python di Lambda ha gia'.
"""

import json
import os

PLANTED_TAG = "canarykeys:planted-in"
TRUNCATE = 300

_clients = {}


def _client(name):
    # creati alla prima chiamata e riusati: Lambda tiene vivo il processo tra un evento e l'altro
    if name not in _clients:
        import boto3
        _clients[name] = boto3.client(name)
    return _clients[name]


def clean(value, limit=TRUNCATE):
    """Testo scelto dall'attaccante (user agent, nomi): niente caratteri di controllo,
    lunghezza limitata. Finisce in un'email, ma meglio non fidarsi."""
    text = "".join(ch if ch.isprintable() else "?" for ch in str(value))
    return text if len(text) <= limit else text[:limit - 3] + "..."


def build_alert(event, tags=None):
    """Evento EventBridge (con dentro l'evento CloudTrail) -> (oggetto, testo dell'email)."""
    detail = event.get("detail") or {}
    identity = detail.get("userIdentity") or {}
    arn = str(identity.get("arn", "?"))
    name = arn.rsplit("/", 1)[-1] if "/" in arn else arn
    planted = (tags or {}).get(PLANTED_TAG, "")
    source = str(detail.get("eventSource", "?")).replace(".amazonaws.com", "")
    call = f"{source}:{detail.get('eventName', '?')}"
    error = detail.get("errorCode")
    result = f"denied ({clean(error, 80)})" if error else "allowed"
    console = event.get("detail-type") == "AWS Console Sign In via CloudTrail"

    subject = clean(f"Canary key used: {name} ({call})", 100)
    lines = [
        "A canary credential was used. Nobody should ever use it: whoever did found it where",
        "it was planted. Treat that place as compromised.",
        "",
        f"Canary:      {clean(name)} ({clean(arn)})",
        f"Planted in:  {clean(planted) if planted else '(no ' + PLANTED_TAG + ' tag on the user)'}",
        f"Access key:  {clean(identity.get('accessKeyId', '-'), 40)}",
        f"Call:        {'console sign-in' if console else clean(call, 120)} in "
        f"{clean(detail.get('awsRegion', '?'), 40)}, {result}",
        f"From:        {clean(detail.get('sourceIPAddress', '?'), 80)}",
        f"User agent:  {clean(detail.get('userAgent', '?'))}",
        f"Time:        {clean(detail.get('eventTime', event.get('time', '?')), 40)}",
        f"Event ID:    {clean(detail.get('eventID', event.get('id', '?')), 80)}",
        "",
        "What to do now:",
        "  1. Find out who had access to the place in 'Planted in' and since when.",
        "  2. Rotate the real secrets stored in the same place: the attacker has them too.",
        "  3. Search CloudTrail for other calls from the same IP address and user agent.",
        "  4. Keep the canary: deleting it tells the attacker they were seen.",
    ]
    return subject, "\n".join(lines)


def _tags(user_name):
    try:
        response = _client("iam").list_user_tags(UserName=user_name)
        return {t["Key"]: t["Value"] for t in response.get("Tags", [])}
    except Exception as exc:              # l'allarme deve partire comunque
        print(json.dumps({"warning": f"cannot read tags of {user_name}: {exc.__class__.__name__}"}))
        return {}


def handler(event, context):
    """Punto d'ingresso della Lambda."""
    identity = (event.get("detail") or {}).get("userIdentity") or {}
    arn = str(identity.get("arn", ""))
    user_name = arn.rsplit("/", 1)[-1] if ":user/" in arn else ""
    tags = _tags(user_name) if user_name else {}
    subject, message = build_alert(event, tags)
    # una riga nei log della Lambda per ogni allarme: resta anche se l'email si perde
    print(json.dumps({"alert": subject, "event_id": (event.get("detail") or {}).get("eventID")}))
    _client("sns").publish(TopicArn=os.environ["TOPIC_ARN"], Subject=subject, Message=message)
    return {"alerted": True, "subject": subject}
