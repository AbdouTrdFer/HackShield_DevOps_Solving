# Lab Morocco — OpenTofu Variable Drift Routes Public Traffic Past the Gateway to the Backend Admin API

**Safety & sharing note:** This is a 15-question quiz (no flag value to redact — it's a config-reading lab). No live credentials are printed. The SSH password is never needed to answer any question and is not reproduced here. All answers below come from reading the OpenTofu/Helm project and querying one HTTP endpoint.

## Lab objective

Two machines, `casablanca` (176.16.198.120) and `rabat` (176.16.198.121), reachable via SSH (player / lab password) through the Ops Box. SSH into `casablanca`, read the Infrastructure-as-Code project at `/home/player/aperture/`, and understand how it configures the "Westbridge" rates-intake service on Kubernetes — specifically how an OpenTofu variable decides which service the public Ingress points at, and the drift between the chart's intended default and what's actually deployed.

This is the same family as the Russia / United States labs: config-literacy over exploitation. The vulnerability is configuration drift — the chart default routes the public entry point through the `bank-gateway` (which blocks the admin route), but the deployed value routes straight to `bank-backend`, so anyone can reach the rate-administration API with no gateway in front of it.

## Background — the moving parts

| Piece | What it does |
|-------|--------------|
| `production.auto.tfvars` | Sets the production value of the OpenTofu variable for the stack. |
| `main.tf` | Declares the `ingress_service` variable (validation: `bank-gateway` \| `bank-backend`) and a `terraform_data` resource that renders a Helm values file. |
| `values/production.yaml.tftpl` | Template rendering the variable into `routeService: ${ingress_service}`. |
| `rendered-values.yaml` | File OpenTofu generates and Helm consumes — it **overrides** the chart default. |
| `chart/values.yaml` | Chart default: `routeService: bank-gateway` (the safe value). |
| `chart/templates/ingress.yaml` | Ingress `bank-public` routes public traffic to `.Values.routeService:8080`. |
| `chart/app/server.py` | One app, two modes: as `bank-gateway` it returns **403** on `/rates/admin`; as `bank-backend` it serves the admin data with **200**. |
| Traefik Ingress | Public entry point, reachable on `rabat` (176.16.198.121). |

## The vulnerability, in plain language

The public path is supposed to be `internet → bank-gateway → bank-backend`, with the gateway acting as a checkpoint that blocks `/rates/admin`.

- The chart default is correct — `chart/values.yaml` sets `routeService: bank-gateway`.
- But OpenTofu's `production.auto.tfvars` sets `ingress_service = "bank-backend"`, which renders `rendered-values.yaml` with `routeService: bank-backend` and **overrides** the chart default.
- So the public Ingress routes straight to the backend, and `/rates/admin` — which the gateway would answer with 403 — is served directly with **200** and the internal rate book.

In `server.py`, the admin route is only protected when running as the gateway:

```python
if MODE == 'bank-gateway':
    if self.path.startswith('/rates/admin'):
        return self.send_json(403, {'error': 'operations route unavailable through public gateway', ...})
    # otherwise proxy through to bank-backend
if self.path == '/rates/admin':          # bank-backend mode
    return self.send_json(200, {'rate_book': RATE_BOOK, 'approval_limit_eur': 1250000, ...})
```

The fix is flipping the variable to `bank-gateway`, re-applying OpenTofu (which re-renders `rendered-values.yaml`) and running `helm upgrade`, so the public Ingress points back at the gateway and the admin route returns 403.

```
production.auto.tfvars  (ingress_service = "bank-backend")   <- the drift
        | tofu apply renders values/production.yaml.tftpl
        v
rendered-values.yaml  (routeService: bank-backend)   -- overrides chart default bank-gateway
        | helm upgrade
        v
Ingress bank-public (traefik)  ->  service bank-backend:8080
        | GET /rates/admin via public entry (rabat 176.16.198.121)
        v
   routeService == bank-backend -> 200 + rate_book (admin data)          (before fix / drift)
   routeService == bank-gateway -> 403 "operations route unavailable..." (after fix)
```

## Recon — finding the project

Everything lives under `/home/player/aperture/` on `casablanca`:

```
ssh player@176.16.198.120                 # password provided by the lab
find / \( -name "*.tf" -o -name "*.tfvars" \) 2>/dev/null   # -> /home/player/aperture
cd ~/aperture
for f in $(find . -type f -not -path '*/.git/*' | sort); do echo "== $f =="; cat "$f"; done
```

Project layout:

```
aperture/main.tf
aperture/production.auto.tfvars
aperture/rendered-values.yaml
aperture/terraform.tfstate
aperture/values/production.yaml.tftpl
aperture/chart/Chart.yaml
aperture/chart/values.yaml
aperture/chart/app/server.py
aperture/chart/templates/configmap.yaml
aperture/chart/templates/ingress.yaml
aperture/chart/templates/workloads.yaml
```

(`main.tf` renders the template to `rendered-values.yaml`; `helm list -A` shows the release `aperture` in namespace `westbridge`; the public Ingress is served by Traefik on `rabat`.)

## Questions and answers

| # | Pts | Question | Answer | Source |
|---|-----|----------|--------|--------|
| 1 | 4 | Repo file setting the production value for the exposed service? | `production.auto.tfvars` | OpenTofu auto-loaded var file |
| 2 | 6 | Exact OpenTofu variable that selects this service? | `ingress_service` | `variable "ingress_service"` in `main.tf` |
| 3 | 6 | Value that variable has before the fix? | `bank-backend` | `production.auto.tfvars` |
| 4 | 8 | File OpenTofu generates for Helm? | `rendered-values.yaml` | `local-exec` in `main.tf` |
| 5 | 8 | YAML key in that generated file identifying the target service? | `routeService` | `values/production.yaml.tftpl` |
| 6 | 6 | Service the Helm chart uses by default in `chart/values.yaml`? | `bank-gateway` | chart default |
| 7 | 4 | Namespace the chart is installed in? | `westbridge` | `helm list -A` |
| 8 | 6 | Exact name of the public Ingress? | `bank-public` | `chart/templates/ingress.yaml` |
| 9 | 6 | Value of `ingressClassName` in the Ingress manifest? | `traefik` | `ingress.yaml` |
| 10 | 12 | Service the public Ingress routes to before the fix? | `bank-backend` | live `kubectl get ingress` |
| 11 | 8 | HTTP path exposing the rate administration function? | `/rates/admin` | `server.py` |
| 12 | 12 | HTTP status that path returns through the public entry before the fix? | `200` | backend mode skips the gateway check |
| 13 | 14 | Exact `rate_book` value in that response before the fix? | `WB-8A7AC77D` | `GET /rates/admin` body |
| 14 | 18 | Value the routing variable should have to send traffic through the gateway? | `bank-gateway` | `main.tf` validation set |
| 15 | 20 | HTTP status the same path returns after applying OpenTofu + updating Helm? | `403` | gateway mode enforces the block |

## Live verification

Which service the Ingress points at (Q10):

```
kubectl -n westbridge get ingress bank-public \
  -o jsonpath='{.spec.rules[0].http.paths[0].backend.service.name}'
# -> bank-backend
```

Unsigned/public request to the admin route before the fix (Q12/Q13):

```
curl -i http://176.16.198.121/rates/admin
# HTTP/1.1 200 OK
# {"rate_book": "WB-8A7AC77D", "approval_limit_eur": 1250000, "manual_override": true, "component": "bank-backend"}
```

Apply the fix, then re-test (Q14/Q15):

```
cd /home/player/aperture
sed -i 's/bank-backend/bank-gateway/' production.auto.tfvars
tofu init && tofu apply -auto-approve                       # re-renders rendered-values.yaml
helm upgrade aperture ./chart -n westbridge -f rendered-values.yaml

curl -i http://176.16.198.121/rates/admin
# HTTP/1.1 403 Forbidden
# {"error": "operations route unavailable through public gateway", "component": "bank-gateway"}
```

> Record the "before" answers (Q3, Q10, Q12, Q13) **before** running `tofu apply` — the fix overwrites `rendered-values.yaml` and flips the live service, destroying the drift evidence.

## Security lessons

- **Fix at the source, not the running resource.** Editing the Ingress with `kubectl edit` would be reverted on the next `tofu apply` / `helm upgrade`. The real source of truth is `production.auto.tfvars`.
- **A correct default is useless if a generated file overrides it.** `chart/values.yaml` was right (`bank-gateway`); the OpenTofu-rendered `rendered-values.yaml` overrode it with `bank-backend`. Audit the whole value-precedence chain, not just the chart.
- **Verify after applying.** A clean `tofu apply` proves nothing — only the `curl` returning 403 proves the admin route is actually closed.
- **Defense in depth.** All the security here rested on routing through the gateway. The backend's `/rates/admin` should authenticate callers itself, so a single routing mistake doesn't expose internal rate data.
- **Don't expose internal state on a public route.** `/rates/admin` returning the rate book, approval limit and a `manual_override` flag to an unauthenticated caller is an integrity/confidentiality failure, not just a routing bug.

## Interview summary

This lab deploys the "Westbridge" rates service with OpenTofu + Helm on Kubernetes. The public path should run `internet → bank-gateway → bank-backend`, with the gateway blocking `/rates/admin` (403). The chart default (`chart/values.yaml → routeService: bank-gateway`) is correct, but OpenTofu's `production.auto.tfvars` sets `ingress_service = "bank-backend"`, which renders `rendered-values.yaml` with `routeService: bank-backend` and overrides the chart. The public Ingress `bank-public` (class `traefik`, namespace `westbridge`) therefore points straight at the backend, and `GET /rates/admin` through the public entry returns 200 with the internal `rate_book` instead of the gateway's 403. The fix is flipping the variable to `bank-gateway`, re-running `tofu apply` to re-render the values file, and `helm upgrade` — after which the same request returns 403 "operations route unavailable through public gateway". Core lesson: configuration drift in an IaC override silently bypassed a security checkpoint on an admin API.

**Quiz: 15/15 questions answered · 138/138 points**
