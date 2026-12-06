DEFAULT_PLAN  = "vc2-1c-1gb"
DEFAULT_OS_ID = "2625" # Debian 13 (trixie)

coord_region = "sjc"
relay_region = "sjc"

# Supply operator SSH CIDR and Vultr API key via environment or -var flags:
#   export TF_VAR_VULTR_API_KEY="..."
#   export TF_VAR_admin_cidr="203.0.113.10/32"
