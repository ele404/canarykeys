# Responsible use

canarykeys is a detection tool. It creates IAM users in your own account and tells you when their keys are used. It does not scan, attack or touch anything outside that account.

- **Plant canaries only in systems you own or administer**, or where you have written permission. Putting a key on someone else's server, in someone else's repository or in a shared space you do not control is not monitoring your own assets.
- **They are real credentials of your account.** They can do nothing, but they still identify the account. Keep each decoy file in the one place you chose, delete local copies after planting it, and do not commit it anywhere else. Write it outside any Git checkout, in a folder only you can read (`mkdir -m 700 ~/canary`): `create` prints a warning when `--out` is inside one. As a safety net, the `.gitignore` of this repository ignores `decoy*`, `credentials`, `*.env` and `*.json` in every folder.
- **Not on public sites.** Keys published on GitHub or paste sites are tried by bots within minutes and quarantined by AWS; the alerts tell you nothing useful and fill your inbox.
- **Alerts contain personal data**: IP addresses and user agents of whoever used the key. Keep them, and the Lambda logs, only as long as you need them.
- **Tell the people who run the systems.** In a company, whoever operates a server or a pipeline should know that it contains a canary, so an alert is investigated and not dismissed, and so nobody "cleans up" the key by trying it.

I built this to learn how AWS events flow and to have an alarm on my own lab. The author takes no responsibility for misuse.
