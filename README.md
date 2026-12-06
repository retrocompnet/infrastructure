# RCN Infrastructure

This repository manages the cloud control-plane and optional fallback relay
infrastructure for the Retrocomp Network (`retrocomp.network`) Distributed
Public-Key Mesh using Terraform (OpenTofu) on Vultr.

> The legacy IPv6-only BIRD `core-*` and `ingress-*` router VMs have been
> retired in favor of direct peer-to-peer WireGuard tunnels coordinated by a
> lightweight signed-KeyTable control plane.

## Architecture

| Host | Role | Connectivity | Exposed Ports |
| --- | --- | --- | --- |
| `coord-sjc` | Central Coordination Server (`coord`): hybrid-signed KeyTable distribution (gRPC TLS), overlay IPAllocation, embedded STUN, split DNS / internal metrics | Dual-stack reserved IPv4 + IPv6 | `9443/tcp` (gRPC TLS), `3478/udp` (STUN), `51820/udp` (WG mgmt), `53/tcp+udp` (DNS), `22/tcp` (SSH, `var.admin_cidr` only) |
| `relay-sjc` | Optional blind encrypted WireGuard relay fallback for symmetric NAT / CGNAT peers. Never holds node private keys and never terminates WireGuard encryption. | Dual-stack reserved IPv4 + IPv6 | `51820/udp` (blind encrypted relay), `3478/udp` (STUN), `22/tcp` (SSH, `var.admin_cidr` only) |

### Host Provisioning (`cloud-config/`)

- `cloud-config/coord.yaml`: installs `wireguard-tools`, `ufw`, and `nftables`
  (no BIRD), creates the dedicated `rcn` system user, prepares `/var/lib/rcn`
  and `/etc/rcn`, configures UFW, and installs `rcn-coord.service` pointing to
  `/usr/local/bin/coord --db-path /var/lib/rcn/coord.db --key-file /etc/rcn/coord-v1.key --listen :9443 --stun-listen :3478`.
- `cloud-config/relay.yaml`: installs `wireguard-tools`, `ufw`, and `nftables`
  (no BIRD), creates the `rcn` system user, tunes UDP socket buffers, configures
  UFW for UDP `51820`/`3478`, and installs `rcn-relay.service`.

## Terraform Usage

Provide your Vultr API key and operator SSH CIDR via environment variables or
`-var` flags:

```sh
cd terraform
export TF_VAR_VULTR_API_KEY="your-vultr-api-key"
export TF_VAR_admin_cidr="203.0.113.10/32"

terraform init
terraform fmt -check
terraform validate
terraform plan
terraform apply
```
