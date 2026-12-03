import pytest

from botocore.exceptions import ClientError

from src.retry import (
    retry_call,
    RetryExhaustedError,
)


def aws_error(code):
    return ClientError(
        {
            "Error": {
                "Code": code,
                "Message": "Simulated AWS failure",
            }
        },
        "TestOperation",
    )


def test_transient_failure_then_success():
    calls = []
    delays = []

    def operation():
        calls.append(1)

        if len(calls) < 3:
            raise aws_error("Throttling")

        return {"success": True}

    result, metadata = retry_call(
        operation,
        operation_name="TestIAMOperation",
        sleep=delays.append,
    )

    assert result == {"success": True}
    assert len(calls) == 3
    assert delays == [1, 2]
    assert metadata["attempts"] == 3
    assert metadata["retries"] == 2
    assert metadata["status"] == "SUCCESS"


def test_permanent_error_is_not_retried():
    calls = []

    def operation():
        calls.append(1)
        raise aws_error("AccessDenied")

    with pytest.raises(ClientError):
        retry_call(
            operation,
            sleep=lambda delay: None,
        )

    assert len(calls) == 1


def test_retry_exhaustion():
    calls = []
    delays = []

    def operation():
        calls.append(1)
        raise aws_error("Throttling")

    with pytest.raises(RetryExhaustedError) as exc:
        retry_call(
            operation,
            operation_name="TestNetworkOperation",
            sleep=delays.append,
        )

    assert len(calls) == 5
    assert delays == [1, 2, 4, 8]
    assert exc.value.attempts == 5
    assert exc.value.delays == [1, 2, 4, 8]


def test_success_without_retry():
    result, metadata = retry_call(
        lambda: "OK",
        sleep=lambda delay: None,
    )

    assert result == "OK"
    assert metadata["attempts"] == 1
    assert metadata["retries"] == 0
    assert metadata["delays_seconds"] == []


def test_invalid_attempt_limit():
    with pytest.raises(ValueError):
        retry_call(
            lambda: "OK",
            max_attempts=0,
        )


def test_attempt_limit_above_five_uses_capped_exponential_backoff():
    calls = []
    delays = []

    def operation():
        calls.append(1)
        raise aws_error("Throttling")

    with pytest.raises(RetryExhaustedError) as exc:
        retry_call(operation, max_attempts=7, sleep=delays.append)

    assert len(calls) == 7
    assert delays == [1, 2, 4, 8, 16, 32]
    assert exc.value.retry_metadata["attempts"] == 7
    assert exc.value.retry_metadata["retries"] == 6
    assert exc.value.retry_metadata["delays_seconds"] == delays
    assert exc.value.retry_metadata["status"] == "EXHAUSTED"
