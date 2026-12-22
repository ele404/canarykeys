"""I file esca: la chiave scritta nei formati in cui un attaccante la cercherebbe.

Un file esca deve sembrare vero: il profilo di credenziali di un server, un .env di
un'applicazione, un JSON di configurazione. Il contenuto e' una vera chiave AWS, ma
dell'utente esca, che non puo' fare niente.
"""

import json

FORMATS = ("credentials", "env", "json")


def render(fmt, key_id, secret, region="us-east-1", profile="default"):
    if fmt == "credentials":
        return (f"[{profile}]\n"
                f"aws_access_key_id = {key_id}\n"
                f"aws_secret_access_key = {secret}\n"
                f"region = {region}\n")
    if fmt == "env":
        return (f"AWS_ACCESS_KEY_ID={key_id}\n"
                f"AWS_SECRET_ACCESS_KEY={secret}\n"
                f"AWS_DEFAULT_REGION={region}\n")
    if fmt == "json":
        return json.dumps({"aws_access_key_id": key_id, "aws_secret_access_key": secret,
                           "region": region}, indent=2) + "\n"
    raise ValueError(f"unknown format {fmt!r} (choose from {', '.join(FORMATS)})")
