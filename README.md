# HackShield DevOps Lab Notes

Interview-focused notes from the SecDojo Kubernetes/RBAC lab. The repository contains the lab manifests and this explanation of what they demonstrate.

> **Safety and sharing note:** This write-up intentionally excludes passwords, bearer tokens, private URLs, and the final challenge flag. Treat any lab token or access link as a secret and revoke or rotate it after the session.

## Lab objective

The scenario models a compromised public-facing frontend in a Kubernetes cluster. The application has command injection, and several narrowly scoped RBAC permissions can be chained across namespaces. The exercise is designed to teach least privilege, service-account identity, token issuance, impersonation, and secret protection.

## Manifest map

| File | What it defines |
| --- | --- |
| [`manifests/services.yaml`](manifests/services.yaml) | Exposes `frontend-service` as a `NodePort` on port `30084`, forwarding to port `5000`. |
| [`manifests/deployments.yaml`](manifests/deployments.yaml) | Runs `frontend-app` in `ecommerce-prod`, `backend-api` in `staging-tools`, and the payment workload in `payments-prod`. |
| [`manifests/service-accounts.yaml`](manifests/service-accounts.yaml) | Defines the frontend, CI runner, payment API, and deployment service accounts. |
| [`manifests/roles.yaml`](manifests/roles.yaml) | Namespace-scoped pod monitoring, pod execution, and secret-audit permissions. |
| [`manifests/role-bindings.yaml`](manifests/role-bindings.yaml) | Connects service accounts to namespace-scoped Roles, including the cross-namespace frontend bindings. |
| [`manifests/cluster-roles.yaml`](manifests/cluster-roles.yaml) | Defines cluster-wide namespace viewing, token creation, impersonation, and secret-audit capabilities. |
| [`manifests/cluster-role-bindings.yaml`](manifests/cluster-role-bindings.yaml) | Grants selected ClusterRoles to service accounts. |
| [`manifests/namespaces.yaml`](manifests/namespaces.yaml) | Declares `ecommerce-prod`, `staging-tools`, `payments-prod`, and shared CI namespaces. |

## Answers and reasoning

| Question | Answer | Evidence |
| --- | --- | --- |
| Q1 | `frontend-service` | `manifests/services.yaml` sets `metadata.name: frontend-service` and `type: NodePort`. |
| Q2 | `system:serviceaccount:ecommerce-prod:frontend-service-account` | Kubernetes subject format is `system:serviceaccount:<namespace>:<name>`. |
| Q3 | `ClusterRole` | A ClusterRole can define permissions usable across the cluster when bound with a ClusterRoleBinding. |
| Q4 | Breaks namespace isolation and enables lateral movement | Cross-namespace `pods/exec` allows an identity to enter workloads outside its home namespace. |
| Q5 | `pods/exec.create` | The frontend account is bound to `pod-troubleshooting`, which grants `create` on `pods/exec`. |
| Q6 | `staging-tools` | `frontend-troubleshooting-access` is a RoleBinding in `staging-tools`. |
| Q7 | `ci-pipeline-runner` | The `backend-api` Deployment in `manifests/deployments.yaml` specifies this `serviceAccountName`. |
| Q8 | `deployment-service` | `secure-token-manager` allows `create` on `serviceaccounts/token` with that resource name. |
| Q9 | `shared-ci` | `manifests/service-accounts.yaml` places `deployment-service` in `shared-ci`. |
| Q10 | `impersonate` | `deployment-impersonator` grants this verb on users, groups, and serviceaccounts. |
| Q11 | `payment-api-service` | Its RoleBinding grants `get` and `list` on Secrets in `payments-prod`. |
| Q12 | Live lab secret value | The supplied manifests do not include the Secret object or its value; the value must be obtained from the authorized lab instance and kept out of public notes. |

## Identity chain

The important relationship is:

```text
frontend-app (ecommerce-prod)
  -> frontend-service-account
  -> cross-namespace pods/exec in staging-tools
  -> backend-api
  -> ci-pipeline-runner
  -> TokenRequest permission for deployment-service
  -> deployment-service in shared-ci
  -> cluster-wide impersonation
  -> payment-api-service in payments-prod
  -> secret-read permission
```

This is a chain of authorization mistakes rather than one single “admin” permission. Each grant looks operationally plausible in isolation, but together they cross trust boundaries and reach payment secrets.

## How to analyze this safely

Use the manifests as the source of truth and trace one subject at a time:

```bash
kubectl auth can-i --list --as=system:serviceaccount:ecommerce-prod:frontend-service-account
kubectl auth can-i create pods/exec -n staging-tools \\
  --as=system:serviceaccount:ecommerce-prod:frontend-service-account
kubectl auth can-i create serviceaccounts/token -n shared-ci \\
  --as=system:serviceaccount:staging-tools:ci-pipeline-runner
kubectl auth can-i impersonate serviceaccounts \\
  --as=system:serviceaccount:shared-ci:deployment-service
```

Run these only against the event’s authorized lab cluster. Do not paste bearer tokens into chat, source control, screenshots, or shell history.

## Why Q12 is not in the ZIP

The ZIP contains RBAC, workload, namespace, and Service manifests. It contains no `kind: Secret`, `data`, or `stringData` section. Kubernetes Secret `data` values are Base64-encoded, but Base64 is not encryption. A lab-provided Secret export can be decoded locally with:

```bash
printf '%s' '<base64-value>' | base64 --decode
```

Do not commit the decoded value or the lab flag to a public repository.

## Security lessons

- Keep public-facing workloads on dedicated, low-privilege service accounts.
- Avoid granting `pods/exec` broadly; use a tightly controlled break-glass workflow instead.
- Do not let a general CI identity mint tokens for another service account without a narrowly enforced purpose and audit trail.
- Avoid cluster-wide impersonation for deployment automation. Prefer explicit, resource-scoped permissions.
- Separate monitoring, troubleshooting, deployment, and secret-audit identities.
- Use admission policies and periodic RBAC reviews to detect cross-namespace bindings.
- Treat Kubernetes bearer tokens as credentials and rotate them after a lab or incident.

## Interview summary

The strongest way to explain this lab is: “A command-injection flaw exposed a frontend service-account identity. That identity had cross-namespace exec access, which exposed a CI identity. The CI identity could create a token for a deployment account, and the deployment account could impersonate service accounts cluster-wide. The final impersonated identity had secret-read access in `payments-prod`. The fix is to break the chain at every boundary with least privilege, namespace isolation, restricted exec, scoped token issuance, and no broad impersonation.”

## Repository contents

The YAML manifests are retained as the evidence used for the analysis. This README is a study guide, not a production deployment guide.
