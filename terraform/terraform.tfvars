region               = "sjc"
cluster_label        = "rcn-prod"
k8s_version          = "v1.32.2+1"
k8s_node_plan        = "vc2-2c-4gb"
k8s_ha_controlplanes = false
k8s_enable_firewall  = true

# Supply your Vultr API key via environment variable or -var flag:
#   export TF_VAR_VULTR_API_KEY="..."
