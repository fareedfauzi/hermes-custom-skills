class NormalizationError(Exception):
    """Expected CLI-safe error with a stable code and exit status."""

    def __init__(self, code: str, message: str, exit_code: int = 2, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details or {}
