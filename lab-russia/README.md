# Lab Russia — Ansible `host_vars` Override Silently Disables API Auth

> **Safety & sharing note:** This lab is a 15-question quiz (156 points) about reading
> an Ansible project and a live Flask service, not a flag-capture lab. No real system
> credentials are included below — the one secret in this lab (the `service-token`
> file) is never read or needed to answer any question. The transaction/event/request
> IDs quoted here are random demo data generated fresh by the target on boot
> (`secrets.token_hex(...)`), so they will be **different on your own run** — don't
> copy them as answers, use them as *examples* of how to find your own.

## Lab objective

Two machines, **moscow** (`176.16.204.204`) and **saint petersburg** (`176.16.204.205`),
reachable via SSH (`player` / lab password) through the Ops Box. The quiz asks you to
read an Ansible deployment project living on `moscow`, understand how it configures a
small audit-logging web service on a target host (`mirage-target`), and explain a
misconfiguration that breaks that service's authentication.

No exploitation is required — every answer comes from **reading config files** and
**querying a live HTTP API**, which makes this a good lab for practicing "config
literacy": the skill of looking at an infrastructure-as-code project and immediately
spotting what it *actually* deploys versus what it was *supposed to* deploy.

## Background — concepts this lab tests

If you're new to Ansible/Flask/systemd, read this first; everything else will make
more sense.

| Concept | What it means here |
| --- | --- |
| **Ansible** | A tool that pushes configuration to remote servers by running numbered "tasks" (`tasks/main.yml`) against a list of hosts (`inventory.ini`). |
| **`group_vars/<group>.yml`** | Default variable values for *every host in a group* (here, the `production` group). |
| **`host_vars/<hostname>.yml`** | Variable values for *one specific host only*. **Ansible always lets `host_vars` win over `group_vars`** — a host-specific file silently overrides the group default, with no warning. This precedence rule is the entire bug in this lab. |
| **Jinja2 template (`.j2`)** | A text file with `{{ variable }}` placeholders. Ansible fills in the real values and writes the result to the target server. Here, `audit.json.j2` becomes the real `/etc/meridian-audit/audit.json` config file. |
| **systemd unit (`.service`)** | A config file telling Linux how to run and supervise a background process (start command, user to run as, restart policy, etc.). |
| **Flask** | A small Python web framework. `app.py` defines URL "routes" like `@APP.get('/api/ledger')` — each one is one API endpoint. |
| **HTTP status codes** | `201 Created` = the write succeeded. `403 Forbidden` = the server understood the request but refused it (here: "you didn't prove who you are"). |

## The misconfiguration, in plain language

1. The `production` group is *supposed* to require a secret token (`X-Service-Token`
   header) before anyone can write a new audit-log entry. That's set in
   `group_vars/production.yml`.
2. But `host_vars/mirage-target.yml` — a file that only applies to this one host —
   overrides that to `false`, with a comment blaming it on a leftover "partner
   integration migration".
3. Because `host_vars` always wins, the live service on `mirage-target` ends up with
   authentication **off**, even though the team believes the group default (`true`)
   protects it.
4. Result: anyone who can reach port `8081` can `POST` forged audit events with zero
   credentials — exactly the kind of entry the seeded demo data already shows
   (a `partner-adapter`-sourced event with no matching ledger transaction).

```text
group_vars/production.yml (audit_require_service_token: true)
        |
        | overridden by (host_vars wins — Ansible precedence rule)
        v
host_vars/mirage-target.yml (audit_require_service_token: false)
        |
        | rendered by roles/audit_service/templates/audit.json.j2
        v
/etc/meridian-audit/audit.json on mirage-target ("require_service_token": false)
        |
        | read at startup by app.py
        v
POST /api/audit with NO token  →  skips the auth check entirely  →  201 Created
(after the fix: same request  →  403 Forbidden, "service authorization required")
```

## Recon — finding the project

Everything needed lives under `/home/player/mirage/` on `moscow`. Located it with a
quick, targeted `find` instead of browsing blindly:

```bash
find / -type d -name "group_vars" 2>/dev/null
find / -iname "*ansible*" -maxdepth 6 2>/dev/null
find /home/player/mirage -type f | sort
```

That turned up the whole project in one pass:

```
mirage/ansible.cfg
mirage/deploy.yml
mirage/group_vars/production.yml
mirage/host_vars/mirage-target.yml
mirage/inventory.ini
mirage/roles/audit_service/files/app.py
mirage/roles/audit_service/files/meridian-audit.service
mirage/roles/audit_service/handlers/main.yml
mirage/roles/audit_service/tasks/main.yml
mirage/roles/audit_service/templates/audit.json.j2
```

## Questions, answers, and why

| # | Pts | Question | Answer | Where it comes from / what it means |
| --- | --- | --- | --- | --- |
| 1 | 4 | Value of `audit_require_service_token` in `group_vars/production.yml`? | `true` | The group-wide default — the "intended" setting for every host in `production`. |
| 2 | 8 | Repo-relative path containing the host-specific override for `mirage-target`? | `host_vars/mirage-target.yml` | Ansible's naming convention: `host_vars/<inventory_hostname>.yml` always targets exactly one host. |
| 3 | 10 | Effective value of `audit_require_service_token` on `mirage-target` *before the fix*? | `false` | `host_vars` beats `group_vars` for that one host, so the real deployed value is the override, not the group default — the core precedence lesson. |
| 4 | 12 | Which actor appears in an audit event with no matching ledger transaction? | `s.haddad` | In `app.py`'s `initialize()`, three loop iterations insert matched ledger+audit pairs. One *extra*, unpaired audit row is inserted afterward with a brand-new random `transaction_id` that was never written to the ledger table — its actor is `s.haddad`. |
| 5 | 8 | Absolute path receiving the service's JSON configuration on the target? | `/etc/meridian-audit/audit.json` | `CONFIG_PATH` in `app.py`, and the `dest:` of the "Render audit service policy" task in `tasks/main.yml`. |
| 6 | 8 | Which JSON key represents the service-token requirement? | `require_service_token` | The key name inside that same `audit.json`, produced by `audit.json.j2`'s `{{ audit_require_service_token | bool | lower }}` line. |
| 7 | 6 | Exact name of the audit service's systemd unit? | `meridian-audit.service` | The filename in `files/`, installed to `/etc/systemd/system/meridian-audit.service`, and the `name:` referenced by the restart handler. |
| 8 | 4 | API path that returns ledger transactions? | `/api/ledger` | `@APP.get('/api/ledger')` in `app.py`. |
| 9 | 4 | API path that returns audit events? | `/api/audit` | `@APP.get('/api/audit')` (and the unauthenticated `POST` lives at the same path). |
| 10 | 16 | Transaction ID in the audit log with no matching ledger transaction? | *(varies per run)* | Fetch both endpoints live and diff the `transaction_id` sets — see "Live verification" below. |
| 11 | 16 | Event ID for that same orphan audit entry? | *(varies per run)* | The `event_id` on that same row. |
| 12 | 16 | `request_id` belonging to that event? | *(varies per run)* | The `request_id` field on that same row. |
| 13 | 12 | `source_address` value of that event? | `partner-adapter` | Every legitimately-seeded event has `source_address: "ledger-service"`; the orphan one is tagged `partner-adapter` instead — the tell that it came from a different write path. |
| 14 | 12 | HTTP status an unauthenticated audit write gets *before* the fix? | `201` | With `require_service_token: false`, `create_audit()` skips the token check entirely and inserts the row normally. |
| 15 | 20 | HTTP status the same write gets *after* fixing `host_vars` and re-running the playbook? | `403` | With the override removed (or set to `true`), the group default takes effect again, so the missing `X-Service-Token` header now triggers `return jsonify(error='service authorization required'), 403`. |

### Live verification — Q10/Q11/Q12 (IDs are random per boot)

```bash
curl -s http://mirage-target:8081/api/ledger | python3 -m json.tool
curl -s http://mirage-target:8081/api/audit  | python3 -m json.tool
```

Collect every `transaction_id` from the ledger output, then look through the audit
output for the one entry whose `transaction_id` **doesn't** appear in that ledger set
(it will also be the only one with `"source_address": "partner-adapter"` instead of
`"ledger-service"` — a handy second confirmation). That row's `transaction_id`,
`event_id`, and `request_id` answer Q10, Q11, and Q12.

### Live verification — Q14/Q15 (status codes)

```bash
# Q14 — before the fix (as deployed):
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://mirage-target:8081/api/audit \
  -H "Content-Type: application/json" \
  -d '{"transaction_id":"TX-TEST","actor":"test","action":"APPROVE"}'
# -> 201

# apply the fix: remove/flip the override in host_vars/mirage-target.yml, then:
cd /home/player/mirage && ansible-playbook -i inventory.ini deploy.yml

# Q15 — same request, after the fix:
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://mirage-target:8081/api/audit \
  -H "Content-Type: application/json" \
  -d '{"transaction_id":"TX-TEST2","actor":"test","action":"APPROVE"}'
# -> 403
```

## Security lessons

- **`host_vars` always overrides `group_vars` with zero warning.** A single
  leftover host-level override — even one left behind from an old migration and
  annotated with a comment explaining it away — silently defeats a security control
  the rest of the fleet relies on. Treat every `host_vars/*.yml` file as a thing that
  needs its own security review, not just a convenience override.
- **A config flag that gates authentication deserves a test, not just a default.**
  The code correctly implements the check (`secrets.compare_digest`, constant-time
  comparison); the failure is entirely in *configuration drift*, not in the
  application logic. Config and code need to be audited together.
- **Unauthenticated writes to an audit trail are worse than unauthenticated reads.**
  An attacker who can forge audit events can manufacture a false paper trail (e.g. an
  "APPROVE" event for a transaction that was never actually approved), which is a
  much bigger problem than merely leaking log data.
- **Look for entries that don't fit the pattern.** The giveaway here didn't require
  any special tool — just noticing that one audit row's `source_address` didn't match
  the others, and that its `transaction_id` had no sibling in the ledger table.

## Interview summary

> This lab deploys a small Flask audit-logging service with Ansible. The group's
> default config requires a secret `X-Service-Token` header on every write to
> `/api/audit`, but a host-specific `host_vars` file for `mirage-target` overrides
> that requirement to `false` — and in Ansible, host-level config always wins over
> group-level config, with no warning. The result is that the live service on that
> host accepts completely unauthenticated audit writes, returning `201 Created`
> instead of rejecting them. You can see the consequence already seeded in the demo
> data: one audit event has a `partner-adapter` source and a transaction ID that
> doesn't exist anywhere in the ledger — a forged-looking entry that this missing
> auth check would allow. The fix is simply removing the host override so the host
> inherits the group's real security setting, after which the same request correctly
> returns `403 Forbidden`.

*Quiz: 15/15 questions answered · 156/156 points*
