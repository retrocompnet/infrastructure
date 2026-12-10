resource "vultr_kubernetes" "rcn" {
  region           = var.region
  label            = var.cluster_label
  version          = var.k8s_version
  ha_controlplanes = var.k8s_ha_controlplanes
  enable_firewall  = var.k8s_enable_firewall

  node_pools {
    label         = "${var.cluster_label}-workers"
    node_quantity = var.k8s_node_quantity
    plan          = var.k8s_node_plan
    auto_scaler   = false
  }
}
