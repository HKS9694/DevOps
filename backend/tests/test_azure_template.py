import re
from pathlib import Path

from app.cloud.azure import COST_MANAGEMENT_READER, KNOWN_READ_ONLY, READER, SECURITY_READER

DOCS = Path(__file__).resolve().parents[2] / "docs"
TF = (DOCS / "azure-readonly-role.tf").read_text()


def test_the_azure_template_grants_exactly_the_three_read_only_roles_and_nothing_else():
    roles = re.search(r"read_only_roles\s*=\s*\[(.*?)\]", TF, re.S).group(1)
    assert sorted(re.findall(r'"([^"]+)"', roles)) == ["Cost Management Reader", "Reader", "Security Reader"]
    code = re.sub(r"#.*", "", TF)                                           # comments may explain what is NOT granted
    for word in ("Contributor", "Owner", "Administrator"):
        assert word not in code, word
    assert TF.count("azurerm_role_assignment") == 1 and "role_definition_name = each.value.role" in TF
    assert "sensitive = true" in TF                                         # the secret is printed only on request


def test_the_template_never_scopes_a_role_above_the_listed_subscriptions():
    assert 'scope                = "/subscriptions/${each.value.subscription}"' in TF
    assert "managementGroups" not in TF and 'scope = "/"' not in TF


def test_the_documented_role_names_match_the_ids_the_check_accepts():
    assert {READER, SECURITY_READER, COST_MANAGEMENT_READER} == KNOWN_READ_ONLY
    guide = (DOCS / "connect-azure.md").read_text()
    for name in ("Reader", "Security Reader", "Cost Management Reader"):
        assert name in guide
    assert "never a real subscription" in guide                            # the guide says plainly that it was not run for real
    assert "not a guarantee" in guide and not re.search(r"100\s?%|certified", guide, re.I)
