"""Backend for the browser (Playwright) tests: the real app with a FAKE identity provider, so
approvals can complete without Microsoft/Google. Test code only: production never uses this."""
import os

import uvicorn

from app import main
from app.integrations import FakeIdentityProvider

provider = FakeIdentityProvider(sspr_url="https://sspr.e2e.test/")
provider.groups["cccccccc-0000-0000-0000-000000000001"] = "Finance"
main.app.dependency_overrides[main.get_provider_factory] = lambda: (lambda db, tenant_id: provider)

if __name__ == "__main__":
    uvicorn.run(main.app, host="127.0.0.1", port=int(os.environ.get("PORT", "8100")), log_level="warning")
