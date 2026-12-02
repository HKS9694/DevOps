"""Plain-language cards for the Azure checks: what it is, why it matters, how to fix it. Advisory wording only.
Azure check ids are kept apart from the AWS catalogue so an Azure id can never be sent to the AWS scanner, and the
other way round. Unknown Azure check ids get the generic Azure card."""
GENERIC = {"title": "An Azure configuration check failed",
           "why": "A security or hygiene check reported a problem on this resource.",
           "fix": "Open the resource in the Azure portal, review its settings against your policy, and ask your IT provider if unsure."}


def _c(title, why, fix):
    return {"title": title, "why": why, "fix": fix}


# Security checks run by Prowler for Azure. The ids were written from Prowler's documentation and are NOT verified against a
# live run; an id Prowler does not know simply produces no result. Microsoft Entra (directory) checks are left out on purpose:
# they need directory permissions that the read-only Azure roles do not give.
SECURITY_CARDS: dict[str, dict] = {}


def _s(check_id, title, why, fix):
    SECURITY_CARDS[check_id] = _c(title, why, fix)


_s("storage_blob_public_access_level_is_disabled", "Storage account allows public access to blobs",
   "Anyone on the internet could read files in a container that is set to public.",
   "Azure portal > Storage accounts > the account > Configuration: turn off 'Allow Blob anonymous access'.")
_s("storage_secure_transfer_required_is_enabled", "Storage account allows unencrypted connections",
   "Data could be read or changed in transit over plain HTTP.", "Storage account > Configuration: turn on 'Secure transfer required'.")
_s("storage_ensure_minimum_tls_version_12", "Storage account accepts old TLS versions",
   "Old protocol versions can be broken by someone on the network.", "Storage account > Configuration: set the minimum TLS version to 1.2.")
_s("storage_default_network_access_rule_is_denied", "Storage account is open to all networks",
   "Without a network rule, anyone who has a key can reach the account from anywhere.",
   "Storage account > Networking: choose 'Enabled from selected virtual networks and IP addresses' and list only what is needed.")
_s("storage_ensure_soft_delete_is_enabled", "Deleted blobs cannot be recovered",
   "A deleted or overwritten file is gone for good, including after a mistake or an attack.", "Storage account > Data protection: turn on soft delete for blobs.")
_s("storage_infrastructure_encryption_is_enabled", "Storage account has no second layer of encryption",
   "Infrastructure encryption adds a second layer for data at rest.", "This can only be chosen when the account is created: plan a new account with infrastructure encryption and move the data.")
_s("storage_ensure_encryption_with_customer_managed_keys", "Storage account does not use your own encryption key",
   "Microsoft-managed keys are fine for most; your own key lets you control and revoke access to the data.",
   "Storage account > Encryption: choose customer-managed keys with a key from your Key Vault, if your policy asks for it.")
_s("network_ssh_internet_access_restricted", "Remote login (SSH) open to the internet",
   "Attackers constantly scan for open SSH and try stolen or guessed credentials.",
   "Network security groups: remove the rule that allows port 22 from any source; allow only your office or VPN addresses, or use Azure Bastion.")
_s("network_rdp_internet_access_restricted", "Remote desktop (RDP) open to the internet",
   "Open RDP is a common ransomware entry point.", "Network security groups: remove the rule that allows port 3389 from any source; use your VPN or Azure Bastion.")
_s("network_http_internet_access_restricted", "Plain web traffic (HTTP) open to the internet from a network group",
   "A machine reachable over HTTP from anywhere is exposed to constant scanning.", "Network security groups: restrict the rule, or put the service behind a gateway that redirects to HTTPS.")
_s("network_udp_internet_access_restricted", "UDP open to the internet",
   "Open UDP services can be abused for attacks and scanning.", "Network security groups: remove rules that allow UDP from any source unless a service really needs it.")
_s("network_flow_log_captured_sent_to_log_analytics", "Network traffic is not logged",
   "You cannot investigate suspicious network connections.", "Network Watcher > NSG flow logs: create a flow log and send it to a Log Analytics workspace.")
_s("network_watcher_enabled", "Network Watcher is off in a region",
   "Without it you lose network diagnostics and flow logs there.", "Network Watcher > Overview: enable it for every region you use.")
_s("keyvault_recoverable", "Key Vault cannot be recovered after deletion",
   "If a vault or a key is deleted by mistake or on purpose, it is gone for good.", "Key Vault > Properties: turn on soft delete and purge protection.")
_s("keyvault_rbac_enabled", "Key Vault uses the older access policy model",
   "Role-based access is easier to review and to limit than per-vault access policies.", "Key Vault > Access configuration: switch to Azure role-based access control.")
_s("keyvault_logging_enabled", "Key Vault activity is not logged",
   "You cannot tell who used or changed a secret or key.", "Key Vault > Diagnostic settings: send audit events to a Log Analytics workspace or storage account.")
_s("sqlserver_auditing_enabled", "SQL server auditing is off",
   "Without audit logs you cannot tell who accessed or changed data.", "SQL server > Auditing: turn it on and choose a Log Analytics workspace or storage account.")
_s("sqlserver_tde_encryption_enabled", "SQL database is not encrypted at rest",
   "Database files and backups would be readable if accessed improperly.", "SQL database > Transparent data encryption: turn it on.")
_s("sqlserver_unrestricted_inbound_access", "SQL server accepts connections from any address",
   "A database open to the internet is attacked continuously.", "SQL server > Networking: remove the rule that allows 0.0.0.0-255.255.255.255 and allow only the addresses you need.")
_s("sqlserver_azuread_administrator_enabled", "SQL server has no Microsoft Entra administrator",
   "Without it people sign in with shared SQL passwords that are harder to control.", "SQL server > Microsoft Entra ID: set an administrator and move users to Entra sign-in.")
_s("sqlserver_microsoft_defender_enabled", "Defender for SQL is off",
   "Suspicious database activity would go unnoticed.", "Microsoft Defender for Cloud > Environment settings: turn on Defender for SQL.")
_s("postgresql_flexible_server_enforce_ssl_enabled", "PostgreSQL server allows unencrypted connections",
   "Data could be read in transit.", "PostgreSQL flexible server > Server parameters: set require_secure_transport to ON.")
_s("mysql_flexible_server_ssl_connection_enabled", "MySQL server allows unencrypted connections",
   "Data could be read in transit.", "MySQL flexible server > Server parameters: set require_secure_transport to ON.")
_s("cosmosdb_account_firewall_use_selected_networks", "Cosmos DB account is open to all networks",
   "Anyone who has a key can reach the account from anywhere.", "Cosmos DB account > Networking: allow only selected networks and addresses.")
_s("vm_ensure_using_managed_disks", "Virtual machine uses an unmanaged disk",
   "Unmanaged disks lack built-in resilience and are harder to protect and monitor.", "Migrate the machine's disks to managed disks.")
_s("vm_ensure_attached_disks_encrypted_with_cmk", "Attached disk is not encrypted with your own key",
   "Disks are encrypted with Microsoft-managed keys; your own key gives you control if your policy asks for it.", "Disk > Encryption: choose a customer-managed key.")
_s("vm_trusted_launch_enabled", "Virtual machine does not use Trusted Launch",
   "Trusted Launch protects against boot-level malware.", "Use a Trusted Launch capable image when you create or rebuild the machine.")
_s("defender_ensure_defender_for_server_is_on", "Defender for Servers is off",
   "Threats on your virtual machines would go unnoticed.", "Microsoft Defender for Cloud > Environment settings: turn on Defender for Servers.")
_s("defender_ensure_defender_for_storage_is_on", "Defender for Storage is off",
   "Malware uploads and suspicious access to storage would go unnoticed.", "Microsoft Defender for Cloud > Environment settings: turn on Defender for Storage.")
_s("defender_ensure_defender_for_keyvault_is_on", "Defender for Key Vault is off",
   "Unusual access to secrets and keys would go unnoticed.", "Microsoft Defender for Cloud > Environment settings: turn on Defender for Key Vault.")
_s("monitor_diagnostic_setting_with_appropriate_categories", "Activity log is not exported",
   "Subscription activity is kept for a short time only, so an incident could leave no trail.", "Monitor > Activity log > Export activity logs: send Administrative, Security and Policy categories to Log Analytics or storage.")
_s("app_ensure_http_is_redirected_to_https", "Web app serves traffic over plain HTTP",
   "Visitors' data and sessions can be intercepted.", "App Service > TLS/SSL settings: turn on 'HTTPS only'.")
_s("app_minimum_tls_version_12", "Web app accepts old TLS versions",
   "Old protocol versions can be broken by someone on the network.", "App Service > TLS/SSL settings: set the minimum TLS version to 1.2.")
_s("app_ensure_auth_is_set_up", "Web app has no sign-in set up",
   "Anyone who finds the address can use the app.", "App Service > Authentication: add an identity provider and require sign-in.")
_s("aks_clusters_created_with_private_nodes", "Kubernetes cluster nodes are reachable from the internet",
   "Public nodes are exposed to constant scanning.", "Create the cluster as a private cluster, or restrict the API server to known address ranges.")
_s("aks_cluster_rbac_enabled", "Kubernetes cluster has role-based access off",
   "Without RBAC everyone with access can do anything in the cluster.", "Rebuild the cluster with Kubernetes RBAC (and Entra integration) enabled.")
_s("containerregistry_admin_user_disabled", "Container registry admin account is on",
   "A shared admin password gives full access and cannot be traced to a person.", "Container registry > Access keys: turn off the admin user and use Entra roles instead.")

SECURITY_CHECKS = sorted(SECURITY_CARDS)

# Cost checks are ours (not Prowler's). Savings come from Azure Advisor's own figure where it gives one; otherwise no estimate.
COST_CHECKS = ["azure_cost_unattached_disk", "azure_cost_unassociated_public_ip", "azure_cost_underused_vm", "azure_cost_bill_jump"]

CATALOGUE: dict[str, dict] = {
    **SECURITY_CARDS,
    "azure_cost_unattached_disk": _c("Disk is not attached to any virtual machine",
                                     "You pay for a managed disk every month even when nothing uses it. No saving is estimated because the price depends on the disk type and region.",
                                     "Azure portal > Disks: check it is not needed, make a snapshot if unsure, then delete it."),
    "azure_cost_unassociated_public_ip": _c("Static public IP address is not in use",
                                            "Azure charges for a static public IP address whether or not anything is using it. No saving is estimated.",
                                            "Azure portal > Public IP addresses: dissociate and delete it if nothing depends on it."),
    "azure_cost_underused_vm": _c("Azure Advisor says this virtual machine is under-used",
                                  "Advisor saw low use on this machine and suggests resizing or shutting it down. The saving shown is Advisor's own estimate, not ours.",
                                  "Azure portal > Advisor > Cost: open the recommendation, confirm with the owner, then resize, deallocate or delete the machine."),
    "azure_cost_bill_jump": _c("A service's monthly cost jumped",
                               "The cost of this Azure service rose sharply versus the previous month. The amount shown is the rise in your billing currency, based on billed usage.",
                               "Azure portal > Cost Management > Cost analysis: group by resource for that service to find what changed; look for new or forgotten resources."),
}
