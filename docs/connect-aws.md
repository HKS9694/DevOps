# Connect your AWS account (read-only)

Cloud Watchdog and the Backup Restore Verifier look at your AWS account through a **read-only role** that you create. They cannot change anything in your account.
Results are advisory, from automated checks; they are not a certification or a guarantee.

## Before you start
- You need permission to create an IAM role in the AWS account you want checked.
- The dashboard page **Cloud** shows two values you will need: **our AWS account id** and your company's **external ID**. The external ID is unique to your company and stops anyone else from pointing our service at your account.

## Steps
1. In **Cloud**, enter your 12-digit AWS account id (and up to six regions, if you want to limit the scan) and save.
2. Create the role with one of the templates (both give exactly the same permissions):
   - **CloudFormation:** download `aws-readonly-role.yaml` from the Cloud page (or `docs/aws-readonly-role.yaml`), create a stack, and enter our account id and your external ID.
   - **Terraform:** `docs/aws-readonly-role.tf`, with the same two values.
3. Copy the **role ARN** from the stack output into the Cloud page and choose **Check role now**.
4. When it says **Connected**, choose **Scan now**. Scans then also run daily.

## What the role can do
The AWS-managed `SecurityAudit` policy plus a small extra policy, all read-only: IAM `Get*/List*` and policy simulation, a few EC2 `Describe*` calls, CloudWatch metrics, cost data, and (for backups) AWS Backup, RDS, EBS snapshot, DynamoDB, EFS and S3 *settings* (versioning, Object Lock, replication, tags).
It cannot read the contents of your files, secrets, parameters or databases, and it has no write permission.

## How we keep it read-only
Before connecting **and before every scan** we assume the role and check that (1) every permission in the policies you added yourself is a read-style action and none reads your data (AWS's own managed `SecurityAudit` policy is recognised by its ARN and trusted as AWS maintains it; it can include a few actions that expose some configuration content, such as CloudFormation templates), and (2) a simulation of 28 dangerous actions shows none allowed. If we cannot verify, nothing runs ("fail closed"). If you later widen the role, the next check rejects it and tells you why.
This is a safety net, not a proof: it does not model every control (for example organisation-wide service control policies). You stay responsible for what you grant.

## Updating an older connection
If you connected before the Backup Restore Verifier existed, **redeploy the template once** so the role gets the new read permissions. Until then the Backups page shows "access denied" for those services and keeps earlier results.

## Test restores (optional, separate)
Test restores never use this role. They need a **separate sandbox AWS account** and its own role (see `docs/backup-verifier.md`). Without a sandbox, that feature does not exist for your company.

## Disconnecting
Choose **Disconnect** on the Cloud page, then delete the role or the stack in your account. Our access ends as soon as the role is gone.

## If it does not work
| What you see | What to do |
|---|---|
| "The role could not be assumed" | Check the account id, the role ARN, our account id in the trust policy, and that the external ID matches exactly. |
| "Role rejected" with a list | The role allows something that is not read-only. Remove those permissions (the list names them), then check again. |
| "Access denied" for one service | Redeploy the latest template so the role has the read permissions that service needs. |
| "Please wait a moment" | Checks are limited to one every 30 seconds. |
