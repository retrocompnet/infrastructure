# RCN Kubernetes Deployment (`k8s/`)

Production-hardened Kustomize manifests for running the Retrocomp Network (RCN)
control plane and blind encrypted WireGuard relay on Vultr Kubernetes Engine
(VKE):

- **`coord` (`StatefulSet`, 3 replicas)**: runs `coord` with embedded
  `go.etcd.io/raft/v3` consensus across 3 pods (`coord-0`, `coord-1`, `coord-2`),
  each backed by its own `10Gi` `ReadWriteOnce` PVC (`/var/lib/rcn/coord.db` and
  `/var/lib/rcn/raft.db`). Pod anti-affinity spreads replicas across distinct
  worker nodes, and `coord-pdb` (`minAvailable: 2`) protects the 2/3 Raft quorum
  during voluntary disruptions.
- **`coord-headless` (`Service`, `clusterIP: None`)**: provides stable per-pod
  DNS names (`coord-{0,1,2}.coord-headless.rcn.svc.cluster.local:9444`) with
  `publishNotReadyAddresses: true` for Raft peer TLS replication.
- **`coord-internal` (`Service`, `type: ClusterIP`)**: exposes internal RCN DNS
  (`53/udp` -> `5353/udp`) and internal Prometheus metrics (`9090/tcp` ->
  `9090/tcp`) strictly inside the cluster.
- **`coord-public` (`Service`, `type: LoadBalancer`)**: exposes gRPC mTLS
  (`9443/tcp`) and embedded STUN (`3478/udp`). Internal DNS is intentionally not
  exposed publicly.
- **`cert-manager.yaml` (`Issuer`, `Certificate`)**: provisions the in-cluster
  ECDSA P-384 Raft & coordinator server CA (`rcn-raft-selfsigned` ->
  `Certificate/rcn-raft-ca` -> `Issuer/rcn-raft-ca`). Each `coord` pod mounts an
  ephemeral `csi.cert-manager.io` volume at `/etc/rcn/tls` that generates a
  unique per-pod keypair in node memory with
  `URI:spiffe://retrocomp.network/coord/${POD_NAME}` (zero pod TLS private keys
  stored in Kubernetes Secrets).
- **`networkpolicy.yaml` (`NetworkPolicy`)**: isolates Raft peer mTLS
  (`9444/tcp`) strictly to `app.kubernetes.io/component: coord` pods, restricts
  internal Prometheus `/metrics` (`9090/tcp`) ingress on `coord` and `relay`
  strictly to namespace `monitoring` and in-namespace pods, and restricts
  `relay` egress to `coord:9443/tcp`, cluster DNS, and UDP relay/STUN traffic.
- **`relay-us-west` (`Deployment`, stateless)**: runs the blind encrypted
  WireGuard UDP relay (`51820/udp`) and STUN (`3478/udp`) behind a `LoadBalancer`
  Service (`Service/relay-us-west`), with internal Prometheus metrics exposed
  separately on `Service/relay-metrics` (`ClusterIP`, `9090/tcp`). Mounts
  **only** the public `rcn-coord-pub` (`coord-v1.pub.json`) and
  `rcn-coord-tls-ca` (`ca.crt`) ConfigMaps and holds zero private keys.
- **`monitoring.yaml` (`ConfigMap/rcn-prometheus-config`)**: standard
  `v1/ConfigMap` (zero CRD dependency) bundling Prometheus `scrape_configs.yml`
  (pod discovery targeting `coord` and `relay` on internal `9090/tcp`, plus a
  commented overlay `rcn-endpoints` scrape config for `10.253.0.0/16:80/metrics`)
  and `alerts.yml` (quorum, Raft leader, lease refresh/expiry, PQ PSK coverage,
  and 30-day neglect alerts).

## 1. Prerequisites

1. Provision the 3-node VKE cluster using `../terraform/` and export the
   kubeconfig:

   ```sh
   terraform -chdir=../terraform output -raw kubeconfig | base64 -d > ~/.kube/rcn-vke.yaml
   export KUBECONFIG=~/.kube/rcn-vke.yaml
   kubectl get nodes
   ```

2. Publish or build the multi-arch container images defined in `../containers/`
   using semver release tags (e.g. `v0.1.0` — never `:latest` and never raw
   commit SHAs):
   - `ghcr.io/retrocompnet/coord:v0.1.0` (`Containerfile.coord`, bundles
     `/usr/local/bin/coord`, `/usr/local/bin/rcn-noc`, and
     `/usr/local/bin/coord-entrypoint.sh`)
   - `ghcr.io/retrocompnet/relay:v0.1.0` (`Containerfile.relay`, bundles
     `/usr/local/bin/relay`)

   On annotated semver tags (`v*.*.*`), `.github/workflows/release-images.yml`
   runs `.github/workflows/ci.yml` first, then cross-compiles stamped static
   `linux/amd64` and `linux/arm64` binaries (`--@rules_go//go/config:pure`) into
   the `dist/{amd64,arm64}/...` layout, pushes multi-arch manifest lists to
   GHCR (`latest=false`), and signs each published digest with Cosign. To build
   locally instead:

   ```sh
   # Multi-arch Buildx build (staged context contains dist/{amd64,arm64}/{coord,rcn-noc},
   # dist/{amd64,arm64}/relay, and infrastructure/containers/coord-entrypoint.sh):
   docker buildx build --platform linux/amd64,linux/arm64 \
     -f ../containers/Containerfile.coord \
     -t ghcr.io/retrocompnet/coord:v0.1.0 --push <staged-context-dir>

   docker buildx build --platform linux/amd64,linux/arm64 \
     -f ../containers/Containerfile.relay \
     -t ghcr.io/retrocompnet/relay:v0.1.0 --push <staged-context-dir>

   # Single-arch local override (explicit binary paths override BIN_DIR/TARGETARCH):
   podman build -f ../containers/Containerfile.coord \
     --build-arg COORD_BIN=coord --build-arg NOC_BIN=rcn-noc \
     -t ghcr.io/retrocompnet/coord:v0.1.0 <staged-context-dir>

   podman build -f ../containers/Containerfile.relay \
     --build-arg RELAY_BIN=relay \
     -t ghcr.io/retrocompnet/relay:v0.1.0 <staged-context-dir>
   ```

   Update the pinned semver tags directly or via a Kustomize overlay
   (`kustomize edit set image`) before deploying to production.

3. Install `cert-manager` and `cert-manager-csi-driver` on the VKE cluster so
   `coord` pods can mount ephemeral per-pod TLS certificates via
   `csi.cert-manager.io`:

   ```sh
   helm repo add jetstack https://charts.jetstack.io --force-update

   helm upgrade --install cert-manager jetstack/cert-manager \
     --namespace cert-manager --create-namespace \
     --set crds.enabled=true

   helm upgrade --install cert-manager-csi-driver jetstack/cert-manager-csi-driver \
     --namespace cert-manager --wait
   ```

## 2. Create Namespace, CA Bootstrap, Signing Key, and Public ConfigMaps

The `*.example.yaml` files are placeholder templates and are intentionally
excluded from `kustomization.yaml`.

First, bootstrap the namespace and the automatic in-cluster Raft & coordinator
server CA (`cert-manager.yaml`), then copy its public `ca.crt` into
`ConfigMap/rcn-coord-tls-ca` (for blind relays and subscriber endpoints):

```sh
kubectl apply -f namespace.yaml
kubectl apply -f cert-manager.yaml

# Wait for cert-manager to mint the ECDSA P-384 Raft & coordinator server CA:
kubectl -n rcn wait --for=condition=Ready certificate/rcn-raft-ca --timeout=120s

# Export ONLY the public CA certificate from Secret/rcn-raft-ca-keypair for
# blind relays (ConfigMap/rcn-coord-tls-ca) and subscriber endpoints:
kubectl -n rcn get secret rcn-raft-ca-keypair -o jsonpath='{.data.ca\.crt}' \
  | base64 -d > raft-ca.crt

kubectl -n rcn create configmap rcn-coord-tls-ca \
  --from-file=ca.crt=raft-ca.crt
```

Next, bootstrap the offline authority signing key and isolated endpoint mTLS
client CA on an offline NOC workstation with `rcn-noc`:

```sh
# 1. Generate the CRYPTO_SUITE_VERSION_V1 hybrid authority signing key:
rcn-noc gen-key \
  --key-file /secure/path/coord-v1.key \
  --pub-out /secure/path/coord-v1.pub.json \
  --key-id coord-v1

# 2. Generate the isolated offline endpoint mTLS client CA (mounted read-only on
#    coord as ConfigMap/rcn-coord-client-ca at /etc/rcn/client-ca/ca.crt;
#    strictly separate from the in-cluster cert-manager Raft CA):
rcn-noc gen-ca \
  --common-name "Retrocomp Network Endpoint Client CA" \
  --valid-days 3650 \
  --cert-out /secure/path/client-ca.crt \
  --key-out /secure/path/client-ca.key

# 3. Issue per-subscriber endpoint mTLS client certs during onboarding (--auth-mode mtls;
#    embeds URI:spiffe://retrocomp.network/node/<node_id>):
rcn-noc issue-cert \
  --ca-cert /secure/path/client-ca.crt \
  --ca-key /secure/path/client-ca.key \
  --role node \
  --id 42 \
  --valid-days 365 \
  --cert-out /secure/path/node-42.crt \
  --key-out /secure/path/node-42.key
```

Then load the signing key Secret and public ConfigMaps into namespace `rcn`:

```sh
# Hybrid ECDSA P-384 + ML-DSA-65 authority signing key (only Secret mounted by coord)
kubectl -n rcn create secret generic rcn-coord-signing-key \
  --from-file=coord-v1.key=/secure/path/coord-v1.key

# Isolated offline endpoint mTLS client CA bundle (public cert only, mounted at /etc/rcn/client-ca)
kubectl -n rcn create configmap rcn-coord-client-ca \
  --from-file=ca.crt=/secure/path/client-ca.crt

# Public-only pinned authority bundle mounted by relay-us-west (zero private keys)
kubectl -n rcn create configmap rcn-coord-pub \
  --from-file=coord-v1.pub.json=/secure/path/coord-v1.pub.json
```

> **Per-pod Raft & TLS private-key isolation (`csi.cert-manager.io`):** Each
> `coord` replica receives a unique, short-lived (`168h`) ECDSA P-384 keypair
> generated in node memory by `cert-manager-csi-driver` with
> `URI:spiffe://retrocomp.network/coord/${POD_NAME}` and mounted read-only at
> `/etc/rcn/tls`. No coordinator TLS private key is persisted to Kubernetes
> `Secret` objects in etcd, no replica can read another replica's TLS private
> key, and `coord` mounts only a single `Secret` (`rcn-coord-signing-key`).
> Endpoint mTLS client authentication uses the separate offline CA in
> `ConfigMap/rcn-coord-client-ca`, while blind relays mount zero `Secret` and
> zero CSI volumes.

## 3. Validate & Apply Manifests

Before applying, run the CUE schema and security/Raft-quorum/zero-key policy
validation suite (`cue/rcn_k8s.cue`), which checks every raw manifest, the
rendered `kubectl kustomize` output, and all negative policy fixtures in
`cue/testdata/`:

```sh
./cue/validate.sh
# or via Make:
make -C cue validate
```

You can also invoke `cue vet` directly:

```sh
cue vet -c -d '#Resource' cue/rcn_k8s.cue namespace.yaml networkpolicy.yaml cert-manager.yaml monitoring.yaml coord-*.yaml relay-*.yaml
kubectl kustomize . | cue vet -c -d '#Resource' cue/rcn_k8s.cue yaml: -
```

Preview the rendered manifests, then apply:

```sh
kubectl kustomize .
kubectl apply -k .
```

## 4. Verify Deployment

```sh
# Confirm all 3 coord pods are Running/Ready on distinct nodes and relay is Ready
kubectl -n rcn get pods -o wide

# Confirm per-replica SQLite/Raft PVCs are Bound
kubectl -n rcn get pvc

# Confirm PodDisruptionBudget is active (minAvailable=2)
kubectl -n rcn get pdb

# Inspect LoadBalancer external endpoints for coord-public and relay-us-west
kubectl -n rcn get svc

# Check Raft election & startup logs on each coord replica
kubectl -n rcn logs statefulset/coord --all-containers --tail=50
```

## 5. Operator CLI (`rcn-noc`) & Read-Only-Rootfs Backups

`Containerfile.coord` bundles `/usr/local/bin/rcn-noc` alongside `coord` for
authenticated control-plane operations and online SQLite backups via
`kubectl exec`:

```sh
kubectl -n rcn exec -it coord-0 -- /usr/local/bin/rcn-noc --help
```

Because `coord` pods enforce `readOnlyRootFilesystem: true` with no `sqlite3`
CLI and no `/tmp` mount, always use native `rcn-noc verify-db` and
`rcn-noc backup` for integrity checks and online WAL snapshots (`backup` uses
SQLite `VACUUM INTO` in an owner-only `0700` staging directory beside
`--db-path` with `PRAGMA temp_store = MEMORY;`, verifies
`PRAGMA integrity_check;`, and streams to stdout with `--out -`):

```sh
# Check live database integrity and current coord head epoch:
kubectl -n rcn exec coord-0 -- rcn-noc verify-db --db-path /var/lib/rcn/coord.db
kubectl -n rcn exec coord-0 -- rcn-noc verify-db --db-path /var/lib/rcn/raft.db

# Stream consistent online backups directly to the workstation (encrypt with age before archiving):
kubectl -n rcn exec coord-0 -- rcn-noc backup --db-path /var/lib/rcn/coord.db --out - > coord-backup.db
kubectl -n rcn exec coord-0 -- rcn-noc backup --db-path /var/lib/rcn/raft.db  --out - > raft-backup.db
```

## 6. WireGuard Overlay Gateway Prerequisite (`--enable-reaper` & Internal DNS `:5353`)

VKE pods do not participate directly in the subscriber WireGuard overlay
(`coord-public` exposes only `9443/tcp` gRPC mTLS and `3478/udp` STUN — never
`51820/udp` or internal DNS). Before enabling either of the following overlay-facing
features, deploy and verify a WireGuard overlay gateway that routes
`10.253.0.0/16` (and subscriber overlay traffic as needed) between the VKE pod
network and the RCN WireGuard mesh:

- **Enabling `--enable-reaper` in `coord-statefulset.yaml`:** `--enable-reaper`
  is **intentionally omitted by default**. `coord/reaper` probes each enrolled
  Endpoint's management address (`http://10.253.x.y/metrics`) over the WireGuard
  overlay; without a working `10.253.0.0/16` route from VKE pods, every scrape
  fails and will trigger mass 30-day neglect revocations.
- **Exposing internal RCN DNS (`:5353`) to overlay subscribers:**
  `Service/coord-internal` (`53/udp` -> `5353/udp`, `ClusterIP`) is strictly
  in-cluster and intentionally not attached to `coord-public`. Forwarding
  overlay subscriber DNS queries (e.g. `10.254.254.253:53`) to `coord-internal`
  requires the same WireGuard overlay gateway bridging the RCN overlay into the
  cluster network.
