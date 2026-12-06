variable "VULTR_API_KEY" {
  description = "Vultr API key for managing RCN control-plane and relay infrastructure."
  type        = string
  sensitive   = true
}

variable "DEFAULT_PLAN" {
  description = "Default Vultr instance plan."
  type        = string
  default     = "vc2-1c-1gb"
}

variable "DEFAULT_OS_ID" {
  description = "Default Vultr OS image ID (2625 = Debian 13 trixie)."
  type        = string
  default     = "2625"
}

variable "coord_region" {
  description = "Vultr region for the Central Coordination Server VM."
  type        = string
  default     = "sjc"
}

variable "relay_region" {
  description = "Vultr region for the blind encrypted WireGuard relay VM."
  type        = string
  default     = "sjc"
}

variable "admin_cidr" {
  description = "Operator IPv4 CIDR block permitted to reach SSH (TCP 22), e.g. \"203.0.113.0/24\"."
  type        = string

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && !strcontains(var.admin_cidr, ":")
    error_message = "admin_cidr must be a valid IPv4 CIDR block (for example, \"203.0.113.0/24\")."
  }
}
