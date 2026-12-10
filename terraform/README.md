# RCN Terraform Configuration (`terraform/`)

Provisions the Vultr Kubernetes Engine (VKE) cluster (`vultr_kubernetes.rcn`)
hosting the Retrocomp Network (`retrocomp.network`) 3-node `coord` Raft
control plane and blind encrypted WireGuard relay.

## 1. Check Available VKE Versions and Review Variables

Before running `terraform apply`, verify that `k8s_version` in
[`terraform.tfvars`](terraform.tfvars) is still offered by Vultr:

```sh
vultr-cli kubernetes versions
```

Review [`terraform.tfvars`](terraform.tfvars):

- **`k8s_node_quantity`**: defaults to `3` and is validated to be an integer
  `>= 3` to satisfy the `coord` `StatefulSet` 3-node Raft pod anti-affinity
  floor and `PodDisruptionBudget` (`minAvailable: 2`).
- **`k8s_ha_controlplanes`**: defaults to `false` for lower-cost dev/staging;
  set to `true` for production clusters to enable HA managed control planes.
- **`k8s_enable_firewall`**: defaults to `true` to manage VKE worker node
  firewall rules through Vultr.

## 2. Initialize Terraform (Remote State Recommended)

By default, Terraform uses local state so `terraform validate` and local runs
work out of the box. For shared or production environments, store state
remotely in encrypted S3-compatible storage (such as Vultr Object Storage)
using Terraform 1.10+ native S3 lockfiles (`use_lockfile = true`):

1. Uncomment `backend "s3" {}` in [`terraform.tf`](terraform.tf).
2. Copy [`backend.hcl.example`](backend.hcl.example) to `backend.hcl`
   (gitignored) and set your bucket name, state key, and endpoint.
3. Supply object-storage credentials via environment variables (never commit
   `backend.hcl`, `*.tfstate*`, or `*.auto.tfvars`):

```sh
export AWS_ACCESS_KEY_ID="your-vultr-object-storage-access-key"
export AWS_SECRET_ACCESS_KEY="your-vultr-object-storage-secret-key"

terraform init -backend-config=backend.hcl
```

For local-only state, run `terraform init` without `-backend-config`.

## 3. Format, Validate, Plan, and Apply

Supply the Vultr API key through `TF_VAR_VULTR_API_KEY`:

```sh
export TF_VAR_VULTR_API_KEY="your-vultr-api-key"

terraform fmt -check -diff
terraform validate
terraform plan
terraform apply
```

## 4. Extract `kubeconfig` Safely

The `kubeconfig` output is marked sensitive and grants cluster-admin access.
Write it outside the repository with owner-only permissions (`0600`):

```sh
mkdir -p ~/.kube
umask 077
terraform output -raw kubeconfig | base64 -d > ~/.kube/rcn-vke.yaml
chmod 0600 ~/.kube/rcn-vke.yaml

export KUBECONFIG=~/.kube/rcn-vke.yaml
kubectl get nodes
```

Confirm all worker nodes (`>= 3`) report `Ready`.

## 5. Deploy Kubernetes Workloads

Continue to [`../k8s/README.md`](../k8s/README.md) to install `cert-manager`
and `cert-manager-csi-driver`, bootstrap the Raft/coordinator CA and signing
key, run CUE manifest validation, and deploy with `kubectl apply -k`.
