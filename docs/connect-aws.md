# Connect your AWS account (read-only)

Cloud Watchdog and the Backup Restore Verifier look at your AWS account through a **read-only role** that you create. They cannot change anything in your account.
Results are advisory, from automated checks; they are not a certification or a guarantee.

## Where things are on the Cloud page
The **Cloud** page has two tabs. **Findings** is the dashboard: summary, last scan, every finding from every connected cloud, with filters. **Setup & configuration** is where you connect a cloud (pick the provider in the dropdown, choose regions from the list), and where you set the scan schedule and time zone with dropdowns.

## Connect in three steps
1. **Enter your AWS account id** on the **Cloud** page (12 digits) and save. Regions are optional; by default we look at the usual ones.
2. **Choose "Launch stack in AWS".** It opens the AWS console with our template and the two values it needs already filled in. Check that you are signed in to the right account, tick the box that says it creates an IAM role, and choose **Create stack**. You need permission to create an IAM role.
3. **Come back to the Cloud page.** It checks for the role on its own every half minute for ten minutes. When it says **Connected**, we switch on a daily security scan and a weekly cost scan (in your company's time zone) and start the first scan. You can change or pause the schedule at any time.

You do not copy a role ARN: the role is called `EsySecureWatch-ReadOnly` and we work out its ARN from your account id. Your company's **external ID** is the same every time, even if you disconnect and connect again, so the role keeps working.

### If there is no "Launch stack" button
The service operator has not published the template yet. Open **Other ways** on the page: download the CloudFormation template (or use the Terraform file `docs/aws-readonly-role.tf`) and enter the two values shown there (the account id we use, and your external ID). Then choose **Check role now**.

### If you named the role yourself
Open **Advanced** on the page and enter the role ARN. Then the ARN is used as you typed it.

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
