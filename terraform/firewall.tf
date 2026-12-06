locals {
  admin_subnet      = split("/", var.admin_cidr)[0]
  admin_subnet_size = tonumber(split("/", var.admin_cidr)[1])
}

# -----------------------------------------------------------------------------
# Coordination Server Firewall (coord-sjc)
# -----------------------------------------------------------------------------

resource "vultr_firewall_group" "coord" {
  description = "RCN Coordination Server (gRPC TLS, STUN, WG mgmt, DNS)"
}

resource "vultr_firewall_rule" "coord_grpc_v4" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "tcp"
  ip_type           = "v4"
  subnet            = "0.0.0.0"
  subnet_size       = 0
  port              = "9443"
  notes             = "Coordination gRPC TLS (IPv4)"
}

resource "vultr_firewall_rule" "coord_grpc_v6" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "tcp"
  ip_type           = "v6"
  subnet            = "::"
  subnet_size       = 0
  port              = "9443"
  notes             = "Coordination gRPC TLS (IPv6)"
}

resource "vultr_firewall_rule" "coord_stun_v4" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "udp"
  ip_type           = "v4"
  subnet            = "0.0.0.0"
  subnet_size       = 0
  port              = "3478"
  notes             = "Embedded STUN NAT discovery (IPv4)"
}

resource "vultr_firewall_rule" "coord_stun_v6" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "udp"
  ip_type           = "v6"
  subnet            = "::"
  subnet_size       = 0
  port              = "3478"
  notes             = "Embedded STUN NAT discovery (IPv6)"
}

resource "vultr_firewall_rule" "coord_wg_v4" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "udp"
  ip_type           = "v4"
  subnet            = "0.0.0.0"
  subnet_size       = 0
  port              = "51820"
  notes             = "WireGuard management tunnel (IPv4)"
}

resource "vultr_firewall_rule" "coord_wg_v6" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "udp"
  ip_type           = "v6"
  subnet            = "::"
  subnet_size       = 0
  port              = "51820"
  notes             = "WireGuard management tunnel (IPv6)"
}

resource "vultr_firewall_rule" "coord_dns_udp_v4" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "udp"
  ip_type           = "v4"
  subnet            = "0.0.0.0"
  subnet_size       = 0
  port              = "53"
  notes             = "Public coord.retrocomp.network / split DNS UDP (IPv4)"
}

resource "vultr_firewall_rule" "coord_dns_udp_v6" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "udp"
  ip_type           = "v6"
  subnet            = "::"
  subnet_size       = 0
  port              = "53"
  notes             = "Public coord.retrocomp.network / split DNS UDP (IPv6)"
}

resource "vultr_firewall_rule" "coord_dns_tcp_v4" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "tcp"
  ip_type           = "v4"
  subnet            = "0.0.0.0"
  subnet_size       = 0
  port              = "53"
  notes             = "Public coord.retrocomp.network / split DNS TCP (IPv4)"
}

resource "vultr_firewall_rule" "coord_dns_tcp_v6" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "tcp"
  ip_type           = "v6"
  subnet            = "::"
  subnet_size       = 0
  port              = "53"
  notes             = "Public coord.retrocomp.network / split DNS TCP (IPv6)"
}

# Restrict SSH strictly to the operator CIDR configured in var.admin_cidr.
resource "vultr_firewall_rule" "coord_ssh_admin" {
  firewall_group_id = vultr_firewall_group.coord.id
  protocol          = "tcp"
  ip_type           = "v4"
  subnet            = local.admin_subnet
  subnet_size       = local.admin_subnet_size
  port              = "22"
  notes             = "SSH restricted to operator var.admin_cidr"
}

# -----------------------------------------------------------------------------
# Blind Encrypted WireGuard Relay Firewall (relay-sjc)
# -----------------------------------------------------------------------------

resource "vultr_firewall_group" "relay" {
  description = "RCN Blind Encrypted WireGuard Relay (UDP 51820, STUN 3478)"
}

resource "vultr_firewall_rule" "relay_wg_v4" {
  firewall_group_id = vultr_firewall_group.relay.id
  protocol          = "udp"
  ip_type           = "v4"
  subnet            = "0.0.0.0"
  subnet_size       = 0
  port              = "51820"
  notes             = "Blind encrypted WireGuard relay (IPv4)"
}

resource "vultr_firewall_rule" "relay_wg_v6" {
  firewall_group_id = vultr_firewall_group.relay.id
  protocol          = "udp"
  ip_type           = "v6"
  subnet            = "::"
  subnet_size       = 0
  port              = "51820"
  notes             = "Blind encrypted WireGuard relay (IPv6)"
}

resource "vultr_firewall_rule" "relay_stun_v4" {
  firewall_group_id = vultr_firewall_group.relay.id
  protocol          = "udp"
  ip_type           = "v4"
  subnet            = "0.0.0.0"
  subnet_size       = 0
  port              = "3478"
  notes             = "STUN NAT discovery for relay fallback (IPv4)"
}

resource "vultr_firewall_rule" "relay_stun_v6" {
  firewall_group_id = vultr_firewall_group.relay.id
  protocol          = "udp"
  ip_type           = "v6"
  subnet            = "::"
  subnet_size       = 0
  port              = "3478"
  notes             = "STUN NAT discovery for relay fallback (IPv6)"
}

# Restrict SSH strictly to the operator CIDR configured in var.admin_cidr.
resource "vultr_firewall_rule" "relay_ssh_admin" {
  firewall_group_id = vultr_firewall_group.relay.id
  protocol          = "tcp"
  ip_type           = "v4"
  subnet            = local.admin_subnet
  subnet_size       = local.admin_subnet_size
  port              = "22"
  notes             = "SSH restricted to operator var.admin_cidr"
}
