import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import json
from pathlib import Path

from src.aws_clients import get_iam_client, get_ec2_client, get_s3_client

iam = get_iam_client()
ec2 = get_ec2_client()
s3 = get_s3_client()

VPC_ID = "vpc-50434159f8329e083"
IAM_USER = "soar-test-compromised-user"
SG_NAME = "SOAR-Test-Exposed-SG"
BUCKET = "cloud-control-plane-soar-audit-000000000000"

# Create dedicated IAM user
users = iam.list_users()["Users"]

if any(u["UserName"] == IAM_USER for u in users):
    print("IAM test user already exists.")
else:
    iam.create_user(UserName=IAM_USER)
    print("Created IAM test user.")

# Create dedicated security group
groups = ec2.describe_security_groups(
    Filters=[{"Name": "vpc-id", "Values": [VPC_ID]}]
)["SecurityGroups"]

sg = next((g for g in groups if g["GroupName"] == SG_NAME), None)

if sg is None:
    result = ec2.create_security_group(
        GroupName=SG_NAME,
        Description="SOAR isolated remediation test group",
        VpcId=VPC_ID
    )
    sg = ec2.describe_security_groups(
        GroupIds=[result["GroupId"]]
    )["SecurityGroups"][0]
    print("Created security group.")
else:
    print("Security group already exists.")

# Intentionally expose SSH for remediation testing
ssh_open = any(
    p.get("IpProtocol") == "tcp"
    and p.get("FromPort") == 22
    and p.get("ToPort") == 22
    and any(
        r.get("CidrIp") == "0.0.0.0/0"
        for r in p.get("IpRanges", [])
    )
    for p in sg.get("IpPermissions", [])
)

if not ssh_open:
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
        }]
    )
    print("Added exposed SSH rule.")
else:
    print("Exposed SSH rule already exists.")

# Create dedicated audit bucket
try:
    s3.head_bucket(Bucket=BUCKET)
    print("Audit bucket already exists.")
except s3.exceptions.ClientError as error:
    if error.response["Error"]["Code"] not in ("404", "NoSuchBucket"):
        raise
    s3.create_bucket(Bucket=BUCKET)
    print("Created audit bucket.")

resources = {
    "iam_user": IAM_USER,
    "security_group_id": sg["GroupId"],
    "security_group_name": SG_NAME,
    "vpc_id": VPC_ID,
    "audit_bucket": BUCKET
}

Path("config/test_resources.json").write_text(
    json.dumps(resources, indent=2),
    encoding="utf-8"
)

print("\nTEST RESOURCES:")
print(json.dumps(resources, indent=2))
