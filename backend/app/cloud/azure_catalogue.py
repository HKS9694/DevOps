"""Plain-language cards for the Azure checks: what it is, why it matters, how to fix it. Advisory wording only.
Azure check ids are kept apart from the AWS catalogue so an Azure id can never be sent to the AWS scanner, and the
other way round. Unknown Azure check ids get the generic Azure card."""
GENERIC = {"title": "An Azure configuration check failed",
           "why": "A security or hygiene check reported a problem on this resource.",
           "fix": "Open the resource in the Azure portal, review its settings against your policy, and ask your IT provider if unsure."}


def _c(title, why, fix):
    return {"title": title, "why": why, "fix": fix}


# Cost checks are ours (not Prowler's). Savings come from Azure Advisor's own figure where it gives one; otherwise no estimate.
COST_CHECKS = ["azure_cost_unattached_disk", "azure_cost_unassociated_public_ip", "azure_cost_underused_vm", "azure_cost_bill_jump"]

CATALOGUE: dict[str, dict] = {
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
