import boto3
import os

LOCALSTACK_ENDPOINT = os.getenv(
    "LOCALSTACK_ENDPOINT",
    "http://localhost:4567"
)

AWS_REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")


def get_client(service):
    """
    Create a boto3 client connected to LocalStack.
    These credentials are dummy credentials for local testing.
    """

    return boto3.client(
        service,
        endpoint_url=LOCALSTACK_ENDPOINT,
        region_name=AWS_REGION,
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )


def get_iam_client():
    return get_client("iam")


def get_ec2_client():
    return get_client("ec2")


def get_s3_client():
    return get_client("s3")


def get_sts_client():
    return get_client("sts")
