"""Riga di comando: create, list, check, delete, build-lambda.

Codici di uscita:
  0  tutto bene (per check: nessuna chiave esca e' mai stata usata)
  1  check: almeno una chiave esca risulta usata
  2  errore (nome non valido, AWS che rifiuta, file che non si puo' scrivere...)
"""

import argparse
import os
import sys
import zipfile
from pathlib import Path

from . import __version__
from .decoys import FORMATS, render

LAMBDA_SOURCE = Path(__file__).with_name("alert.py")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="canarykeys",
        description="Decoy AWS access keys that raise an alert when someone uses them.")
    parser.add_argument("--version", action="version", version=f"canarykeys {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def aws_options(p):
        p.add_argument("--profile", help="AWS CLI profile with IAM permissions (see docs/iam-policy.md)")
        p.add_argument("--path", default="/automation/",
                       help="IAM path that holds the canary users (default: /automation/); "
                            "must match canary_path in Terraform")

    p = sub.add_parser("create", help="create a canary user, its access key and a decoy file")
    p.add_argument("name", help="IAM user name, plausible for where it goes (e.g. jenkins-backup)")
    p.add_argument("--planted-in", required=True, metavar="WHERE",
                   help="where you will put the key; it is repeated in every alert")
    p.add_argument("--format", choices=FORMATS, default="credentials", help="decoy file format")
    p.add_argument("--out", metavar="FILE", help="write the decoy here (mode 600) instead of printing it")
    p.add_argument("--force", action="store_true", help="overwrite --out if it exists")
    p.add_argument("--file-region", default="us-east-1", help="region written in the decoy file")
    p.add_argument("--file-profile", default="default", help="profile name in a credentials decoy")
    aws_options(p)

    p = sub.add_parser("list", help="list the canary users and where they were planted")
    aws_options(p)

    p = sub.add_parser("check", help="report canary keys that AWS has seen used (slow but independent signal)")
    aws_options(p)

    p = sub.add_parser("delete", help="delete a canary user and its keys")
    p.add_argument("name")
    aws_options(p)

    p = sub.add_parser("build-lambda", help="build the zip of the alert Lambda for Terraform")
    p.add_argument("-o", "--out", default="lambda.zip", metavar="FILE", help="default: lambda.zip")
    return parser


def build_lambda(out):
    """Zip con alert.py alla radice (handler: alert.handler). Date fisse: stesso codice,
    stesso zip, quindi Terraform non vede cambiamenti finti."""
    info = zipfile.ZipInfo("alert.py", date_time=(2026, 1, 1, 0, 0, 0))
    info.external_attr = 0o644 << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(info, LAMBDA_SOURCE.read_bytes())


def write_secret_file(path, content, force):
    """Scrive il file esca leggibile solo dal proprietario. Non sovrascrive senza --force."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    # con --force il file esisteva gia' e terrebbe i suoi permessi (magari 644): li stringo
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def git_checkout_of(path):
    """La cartella del repo git in cui finirebbe path, o None. Non e' un divieto: un .env in un
    vecchio repo privato e' un posto sensato per un'esca, ma va scelto, non capitare."""
    for folder in Path(path).resolve().parents:
        if (folder / ".git").exists():
            return folder
    return None


def iam_client(profile):
    import boto3
    return boto3.Session(profile_name=profile).client("iam")


def main(argv=None, out=None, err=None, iam=None):
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)

    if args.command == "build-lambda":
        try:
            build_lambda(args.out)
        except OSError as exc:
            print(f"Error: cannot write {args.out}: {exc.strerror or exc}", file=err)
            return 2
        print(f"Wrote {args.out} (alert.py, handler alert.handler).", file=out)
        return 0

    from botocore.exceptions import BotoCoreError, ClientError

    from . import manage
    try:
        iam = iam or iam_client(args.profile)
        if args.command == "create":
            return _create(args, iam, manage, out, err)
        if args.command == "list":
            rows = manage.canaries(iam, args.path)
            if not rows:
                print(f"No canary users under {args.path}.", file=out)
            for name, _arn, tags in rows:
                planted = tags.get(manage.PLANTED_TAG, "(no planted-in tag)")
                marker = "" if tags.get(manage.MARKER_TAG) == "true" else "  [no canarykeys tag: a real user?]"
                print(f"{name:30} {planted}{marker}", file=out)
            return 0
        if args.command == "check":
            used = 0
            for name, _arn, tags in manage.canaries(iam, args.path):
                for key_id, status, last, service, region in manage.usage(iam, name):
                    if last:
                        used += 1
                        print(f"USED     {name} key {key_id} last used {last} ({service}, {region}). "
                              f"Planted in: {tags.get(manage.PLANTED_TAG, '?')}", file=out)
                    else:
                        print(f"unused   {name} key {key_id} ({status})", file=out)
            print(f"{used} canary key(s) used." if used else "No canary key has been used.", file=out)
            return 1 if used else 0
        if args.command == "delete":
            manage.delete(iam, args.name, args.path)
            print(f"Deleted {args.name} and its keys.", file=out)
            return 0
    except manage.CanaryError as exc:
        print(f"Error: {exc}", file=err)
        return 2
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "error")
        print(f"Error: AWS refused the request ({code}). See docs/iam-policy.md for the "
              "permissions needed.", file=err)
        return 2
    except BotoCoreError as exc:
        print(f"Error: cannot talk to AWS: {exc}", file=err)
        return 2
    return 2


def _create(args, iam, manage, out, err):
    if args.out and os.path.exists(args.out) and not args.force:
        print(f"Error: {args.out} exists (use --force to overwrite)", file=err)
        return 2
    key_id, secret, arn = manage.create(iam, args.name, args.planted_in, args.path)
    content = render(args.format, key_id, secret, args.file_region, args.file_profile)
    if args.out:
        try:
            write_secret_file(args.out, content, args.force)
        except OSError as exc:
            # la chiave esiste ma il file no: la tolgo, altrimenti resterebbe un esca mai piazzato
            manage.delete(iam, args.name, args.path)
            print(f"Error: cannot write {args.out}: {exc.strerror or exc}. The canary was removed.", file=err)
            return 2
        print(f"Created {arn}\nAccess key {key_id} written to {args.out} ({args.format}, mode 600).", file=out)
        checkout = git_checkout_of(args.out)
        if checkout:
            print(f"Warning: {args.out} is inside the Git repository {checkout} and holds a real key: "
                  "do not commit it unless that repository is where you want to plant it.", file=err)
    else:
        print("# The secret below is shown only once. Paste it where it goes, then clear your terminal.",
              file=err)
        print(content, end="", file=out)
        print(f"Created {arn} with access key {key_id}.", file=err)
    print("Test the alert once it is planted: use the key for 'aws sts get-caller-identity' "
          "and wait for the email.", file=err)
    return 0
