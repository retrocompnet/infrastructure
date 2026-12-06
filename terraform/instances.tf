resource "vultr_instance" "coord_sjc" {
  plan              = var.DEFAULT_PLAN
  os_id             = var.DEFAULT_OS_ID
  region            = var.coord_region
  enable_ipv6       = true
  hostname          = "coord-sjc"
  label             = "coord-sjc"
  firewall_group_id = vultr_firewall_group.coord.id

  tags      = ["coord", "control-plane"]
  user_data = file("${path.module}/cloud-config/coord.yaml")
}

resource "vultr_instance" "relay_sjc" {
  plan              = var.DEFAULT_PLAN
  os_id             = var.DEFAULT_OS_ID
  region            = var.relay_region
  enable_ipv6       = true
  hostname          = "relay-sjc"
  label             = "relay-sjc"
  firewall_group_id = vultr_firewall_group.relay.id

  tags      = ["relay", "blind-relay"]
  user_data = file("${path.module}/cloud-config/relay.yaml")
}
