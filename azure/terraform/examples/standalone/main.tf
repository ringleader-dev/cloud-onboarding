# Ready-to-apply root: onboard ONE resource group with your own providers.
#
#   cp terraform.tfvars.example terraform.tfvars   # then edit
#   az login
#   terraform init && terraform apply
#   terraform output handoff                        # hand these back to Ringleader

terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 3.80, < 5.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0, < 4.0"
    }
  }
}

# --- Serving a second organization from this resource group -------------------------------
#
# Each of these defaults to the same constant the module has always used, so leaving them unset
# changes nothing. A SECOND Ringleader organization onboarding into this same resource group sets them,
# because the names below are unique within it. See ../../../README.md#serving-a-second-organization.

variable "app_display_name" {
  type        = string
  default     = "ringleader-workstations"
  description = "Entra does not make display names unique, so a second one here is a trap rather than an error."
}

variable "role_name" {
  type        = string
  default     = "Ringleader Workstation Operator"
  description = "A custom role's display name is unique per Entra directory, whatever scope it is assignable at."
}

variable "deployment_name" {
  type        = string
  default     = "ringleader-onboarding"
  description = "An ARM deployment is a named object in the resource group."
}

variable "name_prefix" {
  type        = string
  default     = "ringleader"
  description = "Names the VNet, its subnets and the NSGs."
}

variable "artifact_storage_account_name" {
  type        = string
  default     = ""
  description = "A storage account YOU created, to take the named width. It narrows what Ringleader may do, dropping the account and container management actions, and NOT which account it may reach: the blob data actions are granted at the resource group either way."
}

variable "enable_artifact_storage" {
  type        = bool
  default     = true
  description = "Let Ringleader hold artifact payloads in a storage account in THIS resource group. On by default. Setting it false is one of the two ways two organizations sharing a resource group keep their payloads apart; the other is giving each its own resource group."
}

provider "azurerm" {
  subscription_id = var.subscription_id
  features {}
}
provider "azuread" {}

variable "subscription_id" { type = string }
variable "resource_group_name" { type = string }
variable "ringleader_issuer_url" { type = string }
variable "org_uid" { type = string }
variable "create_network" {
  type    = bool
  default = true
}

# Who may reach the workstations, and on what. Both are forwarded to the module below, so a value
# set in terraform.tfvars actually takes effect -- a variable this root did not declare would be
# accepted with a warning and then IGNORED, leaving you with a plan that opens nothing.
variable "ssh_source_ranges" {
  type    = list(string)
  default = []
}

# Unset mirrors ssh_source_ranges; [] creates no rule for the second SSH port.
variable "secondary_ssh_source_ranges" {
  type    = list(string)
  default = null
}

# Unset mirrors ssh_source_ranges; [] closes the gateway subnet's management rule. Ringleader's own
# rule in that NSG stays, so this does not keep steered workstations off the internet.
variable "gateway_management_source_ranges" {
  type    = list(string)
  default = null
}

# Per-workstation managed identities, and the list of VM sizes Ringleader shows. Both on by default.
# enable_machine_type_list is the one grant that needs rights on the SUBSCRIPTION to apply.
variable "enable_workstation_identities" {
  type    = bool
  default = true
}

variable "enable_machine_type_list" {
  type    = bool
  default = true
}

# Egress control, and the subnet the proxy VM runs in. Both on by default; set either false in
# terraform.tfvars to opt out. Hand `gateway_subnet_id` from the handoff back as
# Edge.spec.subnet -- no gateway VM is built until you do.
variable "enable_egress_control" {
  type    = bool
  default = true
}

variable "create_gateway_subnet" {
  type    = bool
  default = true
}

variable "create_governed_subnet" {
  type    = bool
  default = true
}

# More governed subnets, one per namespace that runs its own proxy. Forwarded below, like the rest.
variable "additional_governed_subnets" {
  type    = map(string)
  default = {}
}

# Where the landing pad goes, and which /16 it takes. Both are forwarded below for the reason
# above -- a variable this root did not declare would be accepted with a warning and then
# IGNORED, leaving the second region on the first one's range.
variable "location" {
  type    = string
  default = "eastus"
}

variable "region_indexes" {
  type    = map(number)
  default = {}
}

# Bring your own range instead; unset derives it from region_indexes.
variable "vnet_address_space" {
  type    = string
  default = null
}

# Off by default: VNet flow logs bill per GB and grant Ringleader nothing. Forwarded below, like the
# rest, with the retention and the watcher's name and group.
variable "create_flow_logs" {
  type    = bool
  default = false
}

variable "flow_log_retention_days" {
  type    = number
  default = 365
}

variable "network_watcher_name" {
  type    = string
  default = null
}

variable "network_watcher_resource_group_name" {
  type    = string
  default = "NetworkWatcherRG"
}

# ONE identity serves every region. The first region creates it; set create_identity = false in
# every region after that and pass the first one's two ids, or you get a second app registration
# with its own client id that cannot act in the first region's resource group.
variable "create_identity" {
  type    = bool
  default = true
}

variable "existing_client_id" {
  type    = string
  default = null
}

variable "existing_principal_object_id" {
  type    = string
  default = null
}

module "ringleader" {
  source = "../.."

  subscription_id       = var.subscription_id
  resource_group_name   = var.resource_group_name
  ringleader_issuer_url = var.ringleader_issuer_url
  org_uid               = var.org_uid
  create_network        = var.create_network

  ssh_source_ranges                = var.ssh_source_ranges
  secondary_ssh_source_ranges      = var.secondary_ssh_source_ranges
  gateway_management_source_ranges = var.gateway_management_source_ranges

  enable_workstation_identities = var.enable_workstation_identities
  enable_machine_type_list      = var.enable_machine_type_list

  enable_egress_control       = var.enable_egress_control
  create_gateway_subnet       = var.create_gateway_subnet
  create_governed_subnet      = var.create_governed_subnet
  additional_governed_subnets = var.additional_governed_subnets

  # The landing pad's location and its range. region_indexes keys off location, so the same map
  # in a second region's tfvars gives that region a different /16 by construction.
  location           = var.location
  region_indexes     = var.region_indexes
  vnet_address_space = var.vnet_address_space

  create_flow_logs                    = var.create_flow_logs
  flow_log_retention_days             = var.flow_log_retention_days
  network_watcher_name                = var.network_watcher_name
  network_watcher_resource_group_name = var.network_watcher_resource_group_name

  # The identity half of a second region: reuse the first one's rather than minting another.
  create_identity              = var.create_identity
  existing_client_id           = var.existing_client_id
  existing_principal_object_id = var.existing_principal_object_id

  # The names a second organization in this resource group must change; see above.
  enable_artifact_storage       = var.enable_artifact_storage
  artifact_storage_account_name = var.artifact_storage_account_name
  app_display_name              = var.app_display_name
  role_name                     = var.role_name
  deployment_name               = var.deployment_name
  name_prefix                   = var.name_prefix
}

output "handoff" {
  value = module.ringleader.handoff
}
