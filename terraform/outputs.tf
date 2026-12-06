output "cluster_id" {
  description = "Vultr Kubernetes Engine (VKE) cluster ID."
  value       = vultr_kubernetes.rcn.id
}

output "cluster_endpoint" {
  description = "Kubernetes API server endpoint URL for the VKE cluster."
  value       = vultr_kubernetes.rcn.endpoint
}

output "cluster_ip" {
  description = "Public IP address of the VKE cluster API endpoint."
  value       = vultr_kubernetes.rcn.ip
}

output "cluster_status" {
  description = "Current provisioning status of the VKE cluster."
  value       = vultr_kubernetes.rcn.status
}

output "cluster_subnet" {
  description = "Pod CIDR allocated to the VKE cluster."
  value       = vultr_kubernetes.rcn.cluster_subnet
}

output "service_subnet" {
  description = "Service CIDR allocated to the VKE cluster."
  value       = vultr_kubernetes.rcn.service_subnet
}

output "kubeconfig" {
  description = "Base64-encoded kubeconfig for the VKE cluster."
  value       = vultr_kubernetes.rcn.kube_config
  sensitive   = true
}
