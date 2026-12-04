# Fairway Central — Kubernetes & OpenShift Deployment Guide

This directory contains Kustomize manifests for running **Fairway Central** as a stateless, high-availability (`replicas: 2`) Kubernetes-native control plane backed by **PostgreSQL** and **Redis**.

## Layout

```text
deploy/k8s/
├── base/                                  # Portable Kubernetes manifests (namespace: fairway)
│   ├── kustomization.yaml                 # Generates fairway-config & fairway-rules ConfigMaps
│   ├── serviceaccount.yaml                # fairway-central ServiceAccount (automount disabled)
│   ├── deployment.yaml                    # fairway-central (2 replicas, anti-affinity, restricted-v2)
│   ├── service.yaml                       # ClusterIP :5000
│   ├── pdb.yaml                           # PodDisruptionBudget (minAvailable: 1)
│   ├── redis-statefulset.yaml             # redis:8-alpine StatefulSet (1Gi PVC + AOF, volatile-lru)
│   ├── redis-service.yaml                 # ClusterIP :6379
│   ├── cronjobs.yaml                      # maintenance, feeds, prune, cloudflare, geoip CronJobs
│   ├── networkpolicy.yaml                 # default-deny-ingress + scoped Redis ingress
│   └── rules/                             # Canonical declarative YAML rules (ConfigMap source)
└── overlays/
    └── openshift/                         # OpenShift 5.0.1 production overlay (lhm-prod-fairway)
        ├── kustomization.yaml             # Namespace, ConfigMap env patch, Ceph RBD Redis PVC patch
        ├── namespace.yaml                 # lhm-prod-fairway (PSA restricted)
        ├── cnpg-cluster.yaml              # CloudNativePG Cluster/fairway-db (10Gi Ceph RBD, PodMonitor)
        ├── external-secret.yaml           # ExternalSecret/fairway-secrets (doppler-auth-api)
        ├── certificate.yaml               # cert-manager Certificate/fairway-tls (le-production)
        ├── route.yaml                     # OpenShift Route with tls.externalCertificate
        ├── router-rbac.yaml               # Scoped Role/RoleBinding for openshift-ingress:router
        ├── networkpolicy-openshift.yaml   # Ingress router -> central + CNPG PG/operator/monitoring
        └── patches/
            └── configmap-env.yaml         # Production URL, OIDC issuer & allowed groups
```

## Prerequisites (OpenShift Overlay)

The `overlays/openshift` overlay targets OpenShift 5.0.1 (`lhm-prod-fairway`) with:

- **CloudNativePG Operator** (`postgresql.cnpg.io/v1`)
- **External Secrets Operator** (`external-secrets.io/v1`) with `ClusterSecretStore/doppler-auth-api`
- **cert-manager** (`cert-manager.io/v1`) with `ClusterIssuer/le-production`
- **StorageClass** `ocs-storagecluster-ceph-rbd`

### Required Doppler Secrets

Populate the following 5 keys in Doppler (synced into `Secret/fairway-secrets` by `ExternalSecret/fairway-secrets`):

| Key | Description | How to Generate |
|---|---|---|
| `FAIRWAY_ENROLL_TOKEN` | Shared secret used by edge Caddy nodes to enroll | `openssl rand -base64 32` |
| `FAIRWAY_OIDC_CLIENT_ID` | OIDC client ID registered at `https://id.sigaint.au` | From OIDC provider |
| `FAIRWAY_OIDC_CLIENT_SECRET` | OIDC client secret registered at `https://id.sigaint.au` | From OIDC provider |
| `FAIRWAY_OIDC_COOKIE_SECRET` | 32-byte base64url cookie secret shared across all replicas | `python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'` |
| `FAIRWAY_REDIS_PASSWORD` | Redis `requirepass` (also interpolated into `FAIRWAY_REDIS_URL`) | `openssl rand -base64 32 \| tr -d '/+='` *(URL-safe characters recommended)* |

> **Note on `FAIRWAY_REDIS_PASSWORD`:** Because `FAIRWAY_REDIS_URL` is constructed via `redis://:$(FAIRWAY_REDIS_PASSWORD)@fairway-redis:6379/0`, avoid unencoded URL-reserved characters (`@`, `:`, `/`, `?`, `#`, `%`) in the password.

### Optional Secrets & Overrides

- **Authoritative settings overrides**: Any `FAIRWAY_SETTING_<UPPER_KEY>` or dedicated secret env var (`FAIRWAY_FLASK_SECRET_KEY`, `FAIRWAY_POW_SECRET`, `FAIRWAY_SMTP_PASSWORD`, `FAIRWAY_TELEGRAM_BOT_TOKEN`) added to `Secret/fairway-secrets` or `ConfigMap/fairway-config` automatically overrides the corresponding PostgreSQL setting and is marked read-only in the Settings UI.
- **Authenticated threat feeds**: Create an optional `Secret/fairway-rules-secret` containing `.yaml` keys (mounted read-only at `/etc/fairway/secret-rules`) and set `FAIRWAY_SEED_DIR: "/etc/fairway/rules:/etc/fairway/secret-rules"`.
- **Rule sync mode**: `FAIRWAY_CONFIG_SYNC_MODE` defaults to `seed` (seeds on empty DB and preserves Web Console edits). Set to `merge` or `reconcile` (or run `python3 -m fairway.jobs sync-config`) for declarative GitOps rule management.

## Validation & Dry-Run

Render manifests locally without touching any cluster:

```bash
oc kustomize deploy/k8s/base
oc kustomize deploy/k8s/overlays/openshift
```

Validate against the OpenShift API server without mutating live resources:

```bash
oc apply --dry-run=server -k deploy/k8s/overlays/openshift
```

> If `Namespace/lhm-prod-fairway` does not exist yet on the cluster, `--dry-run=server` will validate the `Namespace` object cleanly and report `namespaces "lhm-prod-fairway" not found` for namespaced objects (since server-side dry-run does not persist the namespace during the request).

## Deployment

### Direct Apply (`oc`)

```bash
oc apply -k deploy/k8s/overlays/openshift
```

> **Note on `Route/fairway-central`:** OpenShift validates `spec.tls.externalCertificate` on Route admission by checking that `Secret/fairway-tls` already exists and that `system:serviceaccount:openshift-ingress:router` has `get`/`list`/`watch` access via `RoleBinding/fairway-router-tls-reader`. On a brand-new namespace, wait for `Certificate/fairway-tls` to become `Ready` (`oc -n lhm-prod-fairway wait --for=condition=Ready certificate/fairway-tls --timeout=180s`), then re-run `oc apply -k deploy/k8s/overlays/openshift`. With ArgoCD, `route.yaml` carries `argocd.argoproj.io/sync-wave: "2"` so `Namespace`, RBAC, and `Certificate` sync first.

### ArgoCD

Point an ArgoCD `Application` at `deploy/k8s/overlays/openshift`:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: fairway-central
  namespace: openshift-gitops
spec:
  project: default
  source:
    repoURL: https://github.com/mhahl/fairway.git
    targetRevision: main
    path: deploy/k8s/overlays/openshift
  destination:
    server: https://kubernetes.default.svc
    namespace: lhm-prod-fairway
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - CreateNamespace=true
```

## Post-Deploy Verification

```bash
# Check pod rollout, CNPG database, Redis, and certificate status
oc -n lhm-prod-fairway get pods,cluster,externalsecret,certificate,route,pdb,cronjob

# Trigger an immediate one-shot GeoIP/feed bootstrap if desired (otherwise runs within 5 minutes)
oc -n lhm-prod-fairway create job --from=cronjob/fairway-geoip fairway-geoip-init
oc -n lhm-prod-fairway create job --from=cronjob/fairway-feeds fairway-feeds-init

# Verify health & readiness endpoints
curl -fsS https://fairway.lhm.prod.sigaint.au/healthz
curl -fsS https://fairway.lhm.prod.sigaint.au/readyz
```

## Security & NetworkPolicy Summary

- **OpenShift `restricted-v2` SCC**: All workloads set `runAsNonRoot: true`, `seccompProfile.type: RuntimeDefault`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`, and omit hardcoded `runAsUser`/`fsGroup` so OpenShift assigns namespace-scoped UID/GID ranges automatically.
- **Default-deny ingress**: `NetworkPolicy/default-deny-ingress` denies all unspecified ingress traffic in the namespace. Explicit allows permit only:
  - OpenShift Ingress Router (`policy-group.network.openshift.io/ingress: ""`) → `fairway-central:5000`
  - `fairway-central` & `fairway-jobs` → `fairway-redis:6379`
  - `fairway-central` & `fairway-jobs` → `fairway-db:5432`
  - CNPG cluster peers → `fairway-db:5432,8000`
  - CNPG operator (`openshift-operators`) → `fairway-db:8000`
  - OpenShift monitoring (`network.openshift.io/policy-group: monitoring`) → `fairway-db:9187`
- **Scoped Router RBAC**: `Role/fairway-router-tls-reader` grants `system:serviceaccount:openshift-ingress:router` `get`/`list`/`watch` exclusively on `Secret/fairway-tls`.
