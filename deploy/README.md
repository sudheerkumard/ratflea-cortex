# RAT Flea Cortex — Production deployment

Three supported models. All keep **all data inside the customer's environment**.

| Model | Use | How |
|---|---|---|
| **Docker (TLS)** | Single-host / plant server / PoC→prod | `docker-compose.prod.yml` + Caddy |
| **Kubernetes** | HA, multi-site, MSSP | `kubernetes/nerve-cortex.yaml` |
| **Air-gapped** | No-internet OT sites | wheelhouse build + internal CA |

## 1. Docker with TLS + auth
```bash
cd deploy
cp ../.env.example .env            # set NERVE_DOMAIN and NERVE_KEY_* (openssl rand -hex 24)
docker compose -f docker-compose.prod.yml up -d
```
Caddy auto-provisions a Let's Encrypt cert for `NERVE_DOMAIN` and proxies to the
API (auth ON). The API container runs non-root, read-only FS, config mounted
read-only, with CPU/memory limits and a readiness healthcheck.

## 2. Kubernetes
```bash
kubectl apply -f kubernetes/nerve-cortex.yaml          # creates the nerve namespace
kubectl -n nerve create configmap nerve-config --from-file=../config/ -o yaml \
  --dry-run=client | kubectl apply -f -                # real config
kubectl -n nerve create secret generic nerve-apikeys \
  --from-literal=viewer=$(openssl rand -hex 24) \
  --from-literal=analyst=$(openssl rand -hex 24) \
  --from-literal=responder=$(openssl rand -hex 24) \
  --from-literal=admin=$(openssl rand -hex 24)         # real keys (replaces stub)
kubectl -n nerve rollout status deploy/nerve-cortex
```
Includes Deployment (2 replicas, probes, non-root, read-only FS), Service,
TLS Ingress (cert-manager), a default-deny egress NetworkPolicy (nothing leaves
the plant), and an HPA (2→6 on CPU).

## 3. Air-gapped
1. `scripts/build_wheelhouse.sh` on a connected host (no PyPI at build time).
2. Load the image into the site registry.
3. In `Caddyfile`, use the internal-CA `tls` block instead of ACME.
4. The default-deny egress policy already prevents any outbound traffic.

## Security posture (all models)
- Auth **on** (API key / bearer), 4 RBAC roles; secrets via env/K8s Secret, never in config.
- TLS 1.2+ at the edge; security headers; request IDs for traceability.
- Read-only container, non-root (uid 10001), dropped capabilities, no privilege escalation.
- Config mounted read-only; the protected safety invariants cannot be weakened by any update.
- See `docs/DATA_SECURITY.md` for data classes, storage, retention, residency and AI isolation.
