class WorkspaceNotRegistered(Exception):
    """The chat workspace/tenant is not mapped to a company (or its credentials are unusable)."""


class GatewayError(Exception):
    """A call to the chat platform failed. Carries a short reason only, never a response body."""


class BackendError(Exception):
    def __init__(self, status: int, detail: str = ""):
        super().__init__(f"backend returned {status}")
        self.status = status
        self.detail = detail


class BackendUnavailable(Exception):
    pass
