region        = "sjc"
cluster_label = "rcn-prod"

# Verify available VKE versions before `terraform apply`:
#   vultr-cli kubernetes versions
k8s_version = "v1.32.2+1"

k8s_node_plan = "vc2-2c-4gb"

# Minimum 3 worker nodes is enforced to satisfy coord 3-replica Raft pod anti-affinity.
k8s_node_quantity = 3

# Recommended: set to `true` for production clusters to enable HA managed control planes.
k8s_ha_controlplanes = false

k8s_enable_firewall = true

# Supply your Vultr API key via environment variable or -var flag:
#   export TF_VAR_VULTR_API_KEY="..."
