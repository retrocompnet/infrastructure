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
  (`53/udp` -> `5353/udp`) strictly inside the cluster.
- **`coord-public` (`Service`, `type: LoadBalancer`)**: exposes gRPC mTLS
  (`9443/tcp`) and embedded STUN (`3478/udp`). Internal DNS is intentionally not
  exposed publicly.
- **`networkpolicy.yaml` (`NetworkPolicy`)**: isolates Raft peer mTLS
  (`9444/tcp`) strictly to `app.kubernetes.io/component: coord` pods and
  restricts `relay` egress to `coord:9443/tcp`, cluster DNS, and UDP relay/STUN
  traffic.
- **`relay-us-west` (`Deployment`, stateless)**: runs the blind encrypted
  WireGuard UDP relay (`51820/udp`) and STUN (`3478/udp`) behind a `LoadBalancer`
  Service. Mounts **only** the public `rcn-coord-pub` (`coord-v1.pub.json`) and
  `rcn-coord-tls-ca` (`ca.crt`) ConfigMaps and holds zero private keys.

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

## 2. Create Namespace, Secrets, and Public Key ConfigMap

The `*.example.yaml` files are placeholder templates and are intentionally
excluded from `kustomization.yaml`. Bootstrap real cryptographic material out of
band on an offline NOC workstation with `rcn-noc` before applying the workloads:

```sh
# 1. Generate the CRYPTO_SUITE_VERSION_V1 hybrid authority signing key:
rcn-noc gen-key \
  --key-file /secure/path/coord-v1.key \
  --pub-out /secure/path/coord-v1.pub.json \
  --key-id coord-v1

# 2. Generate two separate ECDSA P-384 CAs:
#    - raft-ca: signs coordinator server + Raft peer leaf certs (loaded into
#      Secret/rcn-coord-raft-tls, ConfigMap/rcn-coord-tls-ca, and endpoint /etc/rcn/tls/ca.crt)
#    - client-ca: signs subscriber endpoint mTLS client certs (loaded into
#      Secret/rcn-coord-tls as ca.crt; isolated from Raft peer auth)
rcn-noc gen-ca \
  --common-name "Retrocomp Network Coord Raft CA" \
  --valid-days 3650 \
  --cert-out /secure/path/raft-ca.crt \
  --key-out /secure/path/raft-ca.key

rcn-noc gen-ca \
  --common-name "Retrocomp Network Endpoint Client CA" \
  --valid-days 3650 \
  --cert-out /secure/path/client-ca.crt \
  --key-out /secure/path/client-ca.key

# 3. Issue per-ordinal coordinator certificates (id = ordinal + 1; each cert embeds
#    URI:spiffe://retrocomp.network/coord/<id>):
for ordinal in 0 1 2; do
  id=$((ordinal + 1))
  rcn-noc issue-cert \
    --ca-cert /secure/path/raft-ca.crt \
    --ca-key /secure/path/raft-ca.key \
    --role coord \
    --id "$id" \
    --dns-names "coord.retrocomp.network,coord-${ordinal}.coord-headless.rcn.svc.cluster.local,coord-public.rcn.svc.cluster.local" \
    --ip-addrs 10.254.254.254 \
    --valid-days 365 \
    --cert-out "/secure/path/coord-${ordinal}.crt" \
    --key-out "/secure/path/coord-${ordinal}.key"
done

# 4. Issue per-subscriber endpoint mTLS client certs during onboarding (--auth-mode mtls;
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

Then load the Secrets and public ConfigMaps into namespace `rcn`:

```sh
kubectl apply -f namespace.yaml

# Hybrid ECDSA P-384 + ML-DSA-65 authority signing key (shared across Raft replicas)
kubectl -n rcn create secret generic rcn-coord-signing-key \
  --from-file=coord-v1.key=/secure/path/coord-v1.key

# Per-ordinal coordinator gRPC + Raft peer TLS certificates, private keys, and
# endpoint mTLS client CA bundle. Each replica certificate MUST carry:
#   - DNS:coord.retrocomp.network
#   - DNS:coord-<ordinal>.coord-headless.rcn.svc.cluster.local
#   - URI:spiffe://retrocomp.network/coord/<ordinal+1>
# (coord-0 -> ID 1, coord-1 -> ID 2, coord-2 -> ID 3).
kubectl -n rcn create secret generic rcn-coord-tls \
  --from-file=coord-0.crt=/secure/path/coord-0.crt \
  --from-file=coord-0.key=/secure/path/coord-0.key \
  --from-file=coord-1.crt=/secure/path/coord-1.crt \
  --from-file=coord-1.key=/secure/path/coord-1.key \
  --from-file=coord-2.crt=/secure/path/coord-2.crt \
  --from-file=coord-2.key=/secure/path/coord-2.key \
  --from-file=ca.crt=/secure/path/client-ca.crt

# Dedicated Raft peer mTLS CA bundle (separate from endpoint client CA)
kubectl -n rcn create secret generic rcn-coord-raft-tls \
  --from-file=ca.crt=/secure/path/raft-ca.crt

# Public-only pinned authority bundle and coordinator server TLS CA mounted by
# relay-us-west (zero private keys)
kubectl -n rcn create configmap rcn-coord-pub \
  --from-file=coord-v1.pub.json=/secure/path/coord-v1.pub.json

kubectl -n rcn create configmap rcn-coord-tls-ca \
  --from-file=ca.crt=/secure/path/raft-ca.crt
```

> **Production Raft private-key isolation:** Because Kubernetes `StatefulSet`
> volume definitions cannot template per-ordinal `Secret` names, the single
> `rcn-coord-tls` Secret template above is a minimal bootstrap layout where every
> replica mounts the shared Secret containing all ordinals' keypairs. In
> production clusters, isolate per-pod Raft and gRPC TLS private keys using the
> `cert-manager` CSI driver (`csi.cert-manager.io`) or per-replica projected
> volumes (for example via an external secrets CSI driver or per-pod
> provisioning) so no single coordinator replica can read another replica's
> Raft private key.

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
cue vet -c -d '#Resource' cue/rcn_k8s.cue namespace.yaml networkpolicy.yaml coord-*.yaml relay-*.yaml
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
