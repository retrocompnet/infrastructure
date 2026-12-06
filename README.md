# RCN Infrastructure

This repository manages the cloud control-plane and blind encrypted WireGuard
relay infrastructure for the Retrocomp Network (`retrocomp.network`) Distributed
Public-Key Mesh on **Vultr Kubernetes Engine (VKE)** using Terraform and
Kubernetes Kustomize manifests.

> The legacy Debian/systemd single-VM deployment (`coord-sjc` / `relay-sjc`) and
> earlier IPv6-only BIRD router VMs have been retired in favor of a 3-node
> Kubernetes `StatefulSet` running embedded `go.etcd.io/raft/v3` consensus with
> per-replica SQLite PVCs.

## Repository Layout

| Path | Purpose |
| --- | --- |
| `terraform/` | Provisions the 3-node Vultr VKE cluster (`vultr_kubernetes`) |
| `containers/` | Minimal Alpine `Containerfile.coord` (+ `coord-entrypoint.sh` & `rcn-noc`) and `Containerfile.relay` |
| `k8s/` | Hardened Kustomize manifests for `coord` (`StatefulSet` + `PodDisruptionBudget` + `Services`) and `relay-us-west` (`Deployment` + `Service`) |

## Architecture

| Workload | Kind | Replicas | Persistence / Secrets | Exposed Ports |
| --- | --- | --- | --- | --- |
| `coord` | `StatefulSet` | `3` (pod anti-affinity across 3 worker nodes; PDB `minAvailable: 2`) | `10Gi` `ReadWriteOnce` PVC per pod (`/var/lib/rcn/coord.db`, `/var/lib/rcn/raft.db`); read-only Secrets `rcn-coord-signing-key` & `rcn-coord-tls` | Public LB (`coord-public`): `9443/tcp` (gRPC TLS), `3478/udp` (STUN), `53/udp` -> `5353/udp` (DNS); Headless (`coord-headless`): `9444/tcp` (Raft peer TLS) |
| `relay-us-west` | `Deployment` | `1` (stateless) | Public-only ConfigMap `rcn-coord-pub` (`/etc/rcn/coord-v1.pub.json`); zero private keys | Public LB (`relay-us-west`): `51820/udp` (blind encrypted WireGuard relay), `3478/udp` (STUN) |

## Quickstart

### 1. Provision Vultr VKE Cluster (`terraform/`)

```sh
cd terraform
export TF_VAR_VULTR_API_KEY="your-vultr-api-key"

terraform init
terraform fmt -check -diff
terraform validate
terraform plan
terraform apply

terraform output -raw kubeconfig | base64 -d > ~/.kube/rcn-vke.yaml
export KUBECONFIG=~/.kube/rcn-vke.yaml
kubectl get nodes
```

### 2. Deploy Kubernetes Workloads (`k8s/`)

See [`k8s/README.md`](k8s/README.md) for out-of-band Secret/ConfigMap creation,
image pinning, `kubectl apply -k k8s`, and Raft quorum verification.
