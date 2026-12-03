import time

from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    ConnectionClosedError,
    ConnectTimeoutError,
    ReadTimeoutError,
)


MAX_ATTEMPTS = 5
BACKOFF_DELAYS = (1, 2, 4, 8)

TRANSIENT_ERROR_CODES = {
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "ServiceUnavailable",
    "InternalError",
    "InternalFailure",
    "RequestTimeout",
    "RequestTimeoutException",
    "PriorRequestNotComplete",
}


class RetryExhaustedError(Exception):
    def __init__(self, operation, attempts, delays, original_error):
        self.operation = operation
        self.attempts = attempts
        self.delays = delays
        self.original_error = original_error
        self.retry_metadata = {
            "operation": operation,
            "attempts": attempts,
            "retries": attempts - 1,
            "delays_seconds": list(delays),
            "status": "EXHAUSTED",
            "error": str(original_error),
            "error_type": type(original_error).__name__,
        }

        super().__init__(
            f"{operation} failed after {attempts} attempts: "
            f"{original_error}"
        )


def is_retryable(error):
    if isinstance(error, ClientError):
        code = error.response.get(
            "Error", {}
        ).get("Code", "")

        return code in TRANSIENT_ERROR_CODES

    return isinstance(
        error,
        (
            EndpointConnectionError,
            ConnectionClosedError,
            ConnectTimeoutError,
            ReadTimeoutError,
        ),
    )


def retry_call(
    operation,
    *,
    operation_name="AWS operation",
    max_attempts=MAX_ATTEMPTS,
    sleep=time.sleep,
):
    if max_attempts < 1:
        raise ValueError("max_attempts must be at least 1")

    delays_used = []

    for attempt in range(1, max_attempts + 1):
        try:
            result = operation()

            return result, {
                "operation": operation_name,
                "attempts": attempt,
                "retries": attempt - 1,
                "delays_seconds": delays_used,
                "status": "SUCCESS",
            }

        except Exception as exc:
            if not is_retryable(exc):
                raise

            if attempt == max_attempts:
                raise RetryExhaustedError(
                    operation_name,
                    attempt,
                    delays_used,
                    exc,
                ) from exc

            # Keep exponential backoff defined for any positive attempt
            # limit, with a cap to avoid unbounded sleeps.
            delay = min(2 ** (attempt - 1), 60)

            delays_used.append(delay)
            sleep(delay)

    raise RuntimeError("Unexpected retry engine termination")
