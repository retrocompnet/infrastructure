resource "vultr_reserved_ip" "coord_sjc_v4" {
  region      = var.coord_region
  ip_type     = "v4"
  label       = "coord-sjc-v4"
  instance_id = vultr_instance.coord_sjc.id
}

resource "vultr_reserved_ip" "coord_sjc_v6" {
  region      = var.coord_region
  ip_type     = "v6"
  label       = "coord-sjc-v6"
  instance_id = vultr_instance.coord_sjc.id
}

resource "vultr_reserved_ip" "relay_sjc_v4" {
  region      = var.relay_region
  ip_type     = "v4"
  label       = "relay-sjc-v4"
  instance_id = vultr_instance.relay_sjc.id
}

resource "vultr_reserved_ip" "relay_sjc_v6" {
  region      = var.relay_region
  ip_type     = "v6"
  label       = "relay-sjc-v6"
  instance_id = vultr_instance.relay_sjc.id
}

output "coord_sjc_ipv4" {
  description = "Reserved IPv4 address for coord-sjc."
  value       = vultr_reserved_ip.coord_sjc_v4.subnet
}

output "coord_sjc_ipv6" {
  description = "Reserved IPv6 subnet for coord-sjc."
  value       = "${vultr_reserved_ip.coord_sjc_v6.subnet}/${vultr_reserved_ip.coord_sjc_v6.subnet_size}"
}

output "relay_sjc_ipv4" {
  description = "Reserved IPv4 address for relay-sjc."
  value       = vultr_reserved_ip.relay_sjc_v4.subnet
}

output "relay_sjc_ipv6" {
  description = "Reserved IPv6 subnet for relay-sjc."
  value       = "${vultr_reserved_ip.relay_sjc_v6.subnet}/${vultr_reserved_ip.relay_sjc_v6.subnet_size}"
}
