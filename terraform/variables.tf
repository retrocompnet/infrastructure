variable "VULTR_API_KEY" {
  description = "Vultr API key for managing RCN Kubernetes infrastructure."
  type        = string
  sensitive   = true

  validation {
    condition     = length(trimspace(var.VULTR_API_KEY)) > 0
    error_message = "VULTR_API_KEY must be a non-empty string."
  }
}

variable "region" {
  description = "Vultr region slug for the VKE cluster (for example, \"sjc\")."
  type        = string
  default     = "sjc"

  validation {
    condition     = can(regex("^[a-z]{3}$", var.region))
    error_message = "region must be a 3-letter lowercase Vultr region slug (for example, \"sjc\")."
  }
}

variable "cluster_label" {
  description = "Label for the Vultr Kubernetes Engine (VKE) cluster."
  type        = string
  default     = "rcn-prod"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", var.cluster_label))
    error_message = "cluster_label must be 2 to 63 lowercase alphanumeric characters or hyphens, starting and ending with an alphanumeric character."
  }
}

variable "k8s_version" {
  description = "Vultr VKE Kubernetes version string (verify available versions via `vultr-cli kubernetes versions`)."
  type        = string
  default     = "v1.32.2+1"

  validation {
    condition     = can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+\\+[0-9]+$", var.k8s_version))
    error_message = "k8s_version must match the Vultr VKE version format vX.Y.Z+N (for example, \"v1.32.2+1\")."
  }
}

variable "k8s_node_plan" {
  description = "Vultr compute plan for each VKE worker node."
  type        = string
  default     = "vc2-2c-4gb"

  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.k8s_node_plan))
    error_message = "k8s_node_plan must contain only lowercase alphanumeric characters and hyphens (for example, \"vc2-2c-4gb\")."
  }
}

variable "k8s_node_quantity" {
  description = "Number of worker nodes in the VKE node pool (minimum 3 to enforce coord 3-node Raft pod anti-affinity)."
  type        = number
  default     = 3

  validation {
    condition     = var.k8s_node_quantity >= 3 && floor(var.k8s_node_quantity) == var.k8s_node_quantity
    error_message = "k8s_node_quantity must be an integer >= 3 to satisfy coord 3-node Raft pod anti-affinity and quorum."
  }
}

variable "k8s_ha_controlplanes" {
  description = "Enable high-availability managed control planes for the VKE cluster."
  type        = bool
  default     = false
}

variable "k8s_enable_firewall" {
  description = "Enable Vultr-managed firewall rules on the VKE cluster worker nodes."
  type        = bool
  default     = true
}
