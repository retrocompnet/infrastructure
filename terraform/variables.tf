variable "VULTR_API_KEY" {
  description = "Vultr API key for managing RCN Kubernetes infrastructure."
  type        = string
  sensitive   = true
}

variable "region" {
  description = "Vultr region slug for the VKE cluster (for example, \"sjc\")."
  type        = string
  default     = "sjc"
}

variable "cluster_label" {
  description = "Label for the Vultr Kubernetes Engine (VKE) cluster."
  type        = string
  default     = "rcn-prod"
}

variable "k8s_version" {
  description = "Vultr VKE Kubernetes version string (verify available versions via `vultr-cli kubernetes versions`)."
  type        = string
  default     = "v1.32.2+1"
}

variable "k8s_node_plan" {
  description = "Vultr compute plan for each VKE worker node."
  type        = string
  default     = "vc2-2c-4gb"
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
