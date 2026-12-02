# EsySecure Watch: read-only access to your Azure subscriptions.
#
# Creates an app registration in YOUR Microsoft Entra directory and gives it three read-only roles on the subscriptions you
# list. Nothing here can change a resource. Apply it with an account that may create app registrations and role
# assignments, then paste the printed values into the Cloud page (Azure tab).
#
# NOT verified against a live tenant: attribute names differ between azuread/azurerm provider versions (for example
# client_id / application_id on the password resource). Adjust to the version you use and run `terraform plan` first.
terraform {
  required_providers {
    azuread = { source = "hashicorp/azuread" }
    azurerm = { source = "hashicorp/azurerm" }
  }
}

variable "subscription_ids" {
  type        = list(string)
  description = "Up to five subscription ids EsySecure Watch may read."
  validation {
    condition     = length(var.subscription_ids) >= 1 && length(var.subscription_ids) <= 5
    error_message = "Give between one and five subscription ids."
  }
}

data "azuread_client_config" "current" {}

resource "azuread_application" "watch" {
  display_name = "EsySecure Watch (read-only)"
  owners       = [data.azuread_client_config.current.object_id]
}

resource "azuread_service_principal" "watch" {
  client_id = azuread_application.watch.client_id
  owners    = [data.azuread_client_config.current.object_id]
}

# One year; renew it before it expires (the Cloud page shows "Could not check the access" when it does).
resource "azuread_application_password" "watch" {
  application_id    = azuread_application.watch.id
  end_date_relative = "8760h"
}

locals {
  read_only_roles = ["Reader", "Security Reader", "Cost Management Reader"]
  assignments = {
    for pair in setproduct(var.subscription_ids, local.read_only_roles) : "${pair[0]}/${pair[1]}" => { subscription = pair[0], role = pair[1] }
  }
}

resource "azurerm_role_assignment" "watch" {
  for_each             = local.assignments
  scope                = "/subscriptions/${each.value.subscription}"
  role_definition_name = each.value.role
  principal_id         = azuread_service_principal.watch.object_id
}

output "directory_id" {
  value = data.azuread_client_config.current.tenant_id
}

output "client_id" {
  value = azuread_application.watch.client_id
}

output "client_secret" {
  value     = azuread_application_password.watch.value
  sensitive = true # `terraform output -raw client_secret`; paste it into the form once, then keep it nowhere
}
