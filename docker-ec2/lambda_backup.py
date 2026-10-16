import boto3

INSTANCE_ID = "<EC2_INSTANCE_ID>"
BUCKET = "<S3_BUCKET_NAME>"
REGION = "eu-south-1"


def lambda_handler(event, context):
    ssm = boto3.client('ssm', region_name=REGION)
    command = (
        "cd /home/ec2-user/qbank-pq && "
        "docker compose exec -T postgres pg_dump -U qbank qbank > backup.sql && "
        f"aws s3 cp backup.sql s3://{BUCKET}/backup-onstop-$(date +%Y%m%d-%H%M).sql --region {REGION}"
    )
    response = ssm.send_command(
        InstanceIds=[INSTANCE_ID],
        DocumentName="AWS-RunShellScript",
        Parameters={"commands": [command]},
    )
    return {"CommandId": response["Command"]["CommandId"]}
