"""Connector-neutral, safe-to-report failures at the shared tool boundary."""


class ToolError(Exception):
    pass


class RpcError(Exception):
    """A caller-safe JSON-RPC failure with an explicit protocol code."""

    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)
