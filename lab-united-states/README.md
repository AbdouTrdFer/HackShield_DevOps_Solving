# Lab United States — Ansible Policy Drift Lets Unsigned Settlement Batches Through

> **Safety & sharing note:** This is a 15-question quiz (no flag value to redact — it's a config-reading lab). No live credentials are printed. The SSH password and the HMAC signing key are never needed to answer any question and are not reproduced here. All answers below come from reading the Ansible project and querying one HTTP API.

## Lab objective

Two machines, **new york city** (`176.16.205.167`) and **los angeles** (`176.16.205.168`), reachable via SSH (`player` / lab password) through the Ops Box. SSH into new york city, read the Ansible project at `/home/player/cinder/`, and understand how it configures a **"Northstar" settlement-intake** Flask service — specifically how an Ansible variable controls whether **unsigned payment batches** are accepted, and the drift between the intended config and what's actually deployed.

This is the same family as the Russia lab: config-literacy over exploitation. The vulnerability is **configuration drift** — the group's intended policy says "strict," but the live service is running "legacy/unsigned-allowed," so anyone can inject fraudulent settlement batches with no signature.

## Background — the moving parts

| Piece | What it does |
| --- | --- |
| **`group_vars/production.yml`** | Sets the intended variable value for every host in the `production` group. |
| **`roles/importer/templates/importer.json.j2`** | Jinja2 template rendering the Ansible variable into a JSON policy file. |
| **Ansible `template` task** | Renders the template to the **staged** path `/etc/northstar-import/importer.json`. |
| **Ansible `handler` (copy)** | **Activates** the staged policy by copying it to `/var/lib/northstar-import/active-policy.json`, then restarts the service. |
| **`app.py`** (Flask + gunicorn, port 8082) | Reads the **active** policy at startup and uses `legacy_unsigned_enabled` to decide whether to accept unsigned batches. |
| **HMAC-SHA256 signature** | A valid batch is signed with a key at `/etc/northstar-import/signing-key`, sent in the `X-Settlement-Signature` header. |

## The vulnerability, in plain language

1. The `production` group is *supposed* to reject unsigned batches — `group_vars/production.yml` sets `importer_legacy_unsigned_enabled: false` (strict).
2. But the **deployed** `active-policy.json` on the target has drifted to `legacy_unsigned_enabled: true`, so the running service is in **legacy** mode.
3. In `app.py`, the signature is only enforced when legacy mode is off:
   ```python
   if not supplied_signature and not ACTIVE_CONFIG['legacy_unsigned_enabled']:
       return jsonify(error='settlement signature required', policy='strict'), 403
   ```
   With `legacy_unsigned_enabled == true`, that check is skipped — an **unsigned** `POST /api/batches` is accepted (`201`) and a fraudulent settlement batch lands in the ledger.
4. The fix is re-running the playbook so the intended `false` is rendered and **activated**, flipping the service back to strict (`403`).

```text
group_vars/production.yml  (importer_legacy_unsigned_enabled: false)   <- intended
        | rendered by roles/importer/templates/importer.json.j2
        v
/etc/northstar-import/importer.json   (staged by the Ansible template task)
        | copied by handler "Activate importer policy"
        v
/var/lib/northstar-import/active-policy.json   (what app.py actually loads)
        |
        v
app.py POST /api/batches
   legacy_unsigned_enabled == true  -> unsigned batch accepted      == 201   (before fix / drift)
   legacy_unsigned_enabled == false -> "settlement signature required" == 403 (after fix)
```

## Recon — finding the project

Everything lives under `/home/player/cinder/` on new york city:

```bash
ssh player@176.16.205.167      # password provided by the lab
find / -name "ansible.cfg" 2>/dev/null          # -> /home/player/cinder/ansible.cfg
find /home/player/cinder -type f | sort
for f in $(find /home/player/cinder -type f | sort); do echo "== $f =="; cat "$f"; done
```

Project layout:
```
cinder/ansible.cfg
cinder/app.py
cinder/deploy.yml
cinder/group_vars/production.yml
cinder/inventory.ini
cinder/northstar-import.service
cinder/roles/importer/handlers/main.yml
cinder/roles/importer/tasks/main.yml
cinder/roles/importer/templates/importer.json.j2
```
(`inventory.ini` → `[production] cinder-target ansible_user=ubuntu`; the app runs on the target `cinder-target` ≈ los angeles `176.16.205.168`, port 8082.)

## Questions and answers

| # | Pts | Question | Answer | Source |
| --- | --- | --- | --- | --- |
| 1 | 4 | Repo-relative path defining the intended value for the `production` group? | `group_vars/production.yml` | Ansible group-vars convention |
| 2 | 6 | Exact Ansible variable controlling acceptance of unsigned batches? | `importer_legacy_unsigned_enabled` | `group_vars/production.yml` → template → `legacy_unsigned_enabled` in `app.py` |
| 3 | 4 | Value the `production` group requires for it? | `false` | `importer_legacy_unsigned_enabled: false` |
| 4 | 8 | Absolute path that **receives the staged** policy? | `/etc/northstar-import/importer.json` | `dest:` of the "Render importer policy" template task |
| 5 | 8 | Absolute path containing the policy copy **currently activated** by the service? | `/var/lib/northstar-import/active-policy.json` | `CONFIG_PATH` in `app.py`; handler copy dest |
| 6 | 10 | Value the process API reports for `legacy_unsigned_enabled` **before** the fix? | `true` | live drift — `GET /api/runtime` |
| 7 | 6 | Exact name of the importer's systemd unit? | `northstar-import.service` | unit file + handler |
| 8 | 4 | API path exposing the policy loaded by the process? | `/api/runtime` | `app.py` route |
| 9 | 12 | Exact name of the Ansible task comparing staged vs active? | `Check whether staged policy is active` | `roles/importer/tasks/main.yml` (`cmp -s`) |
| 10 | 14 | Exact name of the handler that activates the staged policy? | `Activate importer policy` | `roles/importer/handlers/main.yml` |
| 11 | 8 | Exact name of the handler that restarts the service? | `Restart importer` | `roles/importer/handlers/main.yml` |
| 12 | 8 | HTTP header carrying a settlement signature? | `X-Settlement-Signature` | `app.py` `request.headers.get(...)` |
| 13 | 12 | HTTP status an unsigned batch gets **before** the fix? | `201` | legacy mode skips the signature check |
| 14 | 18 | HTTP status an unsigned batch gets **after** fixing the role + running the playbook? | `403` | strict mode enforces the signature |
| 15 | 16 | Exact message in the `error` field of that rejection after the fix? | `settlement signature required` | `app.py` strict-mode 403 body |

### Live verification

Policy currently loaded (Q6):
```bash
curl -s http://176.16.205.168:8082/api/runtime
# {"legacy_unsigned_enabled": true, "pid": ..., "loaded_from": "/var/lib/northstar-import/active-policy.json"}
```

Unsigned batch before the fix (Q13):
```bash
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://176.16.205.168:8082/api/batches \
  -H "Content-Type: application/json" \
  -d '{"source":"TEST","account":"NS-TEST","amount_cents":100}'
# -> 201
```

Apply the fix, then re-test (Q14/Q15):
```bash
cd /home/player/cinder
ansible-playbook -i inventory.ini deploy.yml      # re-render -> activate -> restart

curl -s -X POST http://176.16.205.168:8082/api/batches \
  -H "Content-Type: application/json" \
  -d '{"source":"TEST2","account":"NS-TEST","amount_cents":100}'
# -> 403  {"error":"settlement signature required","policy":"strict"}
```

## How the app enforces (or skips) the signature

```python
supplied_signature = request.headers.get('X-Settlement-Signature', '')
expected_signature = hmac.new(SIGNING_KEY, request.get_data(), hashlib.sha256).hexdigest()
if supplied_signature and not hmac.compare_digest(supplied_signature, expected_signature):
    return jsonify(error='settlement signature invalid'), 403           # wrong signature -> 403
if not supplied_signature and not ACTIVE_CONFIG['legacy_unsigned_enabled']:
    return jsonify(error='settlement signature required', policy='strict'), 403   # no sig + strict -> 403
# otherwise (no sig + legacy) -> accepted, 201
```
- A **correct** signature is always accepted.
- A **wrong** signature is always rejected (`settlement signature invalid`, 403).
- **No** signature is accepted only when `legacy_unsigned_enabled` is true — the whole point of the drift bug.

## Security lessons

- **Config drift is a security control silently turned off.** The repo intends strict mode, but the box runs legacy mode because the activated policy never got re-synced. Intended state (in Git) and running state (on the host) must be reconciled continuously — that's exactly what the role's "compare staged vs active" task is for, and why the handler must actually fire.
- **A signature check gated by a config flag is only as strong as that flag's deployment.** The HMAC code is correct (constant-time `compare_digest`); the failure is entirely configuration. Audit config and code together.
- **Accepting unsigned financial transactions is integrity failure, not just auth failure.** An attacker who can `POST` an unsigned batch can manufacture settlement records (fake payouts/accounts) — far worse than reading data. Fail closed: require the signature by default, make "legacy/unsigned" an explicit, logged, time-boxed exception.
- **Don't expose the live policy publicly.** `/api/runtime` leaks `legacy_unsigned_enabled` and the config path — handy for an attacker probing whether the box is in the weak mode before sending a forged batch.

## Interview summary

> This lab manages a "Northstar" settlement-intake Flask service with Ansible. A group variable, `importer_legacy_unsigned_enabled`, controls whether the API accepts unsigned payment batches; `group_vars/production.yml` sets it to `false` (strict). But the policy actually activated on the target had drifted to `true`, so the running service was in legacy mode and accepted unsigned `POST /api/batches` with a `201` — you can confirm it via the `/api/runtime` endpoint, which reports the live value. Ansible stages the rendered policy to `/etc/northstar-import/importer.json` and a handler copies it to `/var/lib/northstar-import/active-policy.json`, which the app loads at start. The fix is re-running the playbook so the intended `false` is rendered, activated, and the service restarted; after that the same unsigned batch is rejected `403` with `error: "settlement signature required"`. The core lesson is configuration drift silently disabling a signature-enforcement control on financial transactions.

*Quiz: 15/15 questions answered · 138/138 points*
