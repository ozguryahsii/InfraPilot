"""İşleme hataları. Mesajlar sabit metindir; ham içerik taşımaz."""


class ProcessingError(Exception):
    state = "failed"

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


class RetryableError(ProcessingError):
    state = "retry_wait"

    def __init__(self, code: str, message: str = "", retry_after: float | None = None) -> None:
        super().__init__(code, message)
        self.retry_after = retry_after


class RejectedError(ProcessingError):
    state = "rejected"


class QuarantinedError(ProcessingError):
    state = "quarantined"


class PermissionRequiredError(ProcessingError):
    """401/403 ya da eksik consent/grant. Kendiliğinden yetki yükseltme yapılmaz."""
