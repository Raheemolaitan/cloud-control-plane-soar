"""Compatibility entry point for guarded LocalStack test-resource bootstrap."""

from bootstrap_localstack_resources import main


if __name__ == "__main__":
    raise SystemExit(main())
