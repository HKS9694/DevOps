# Letting customers connect AWS in three clicks (operator steps)

For the customer's side see [`connect-aws.md`](connect-aws.md). This page is for **you, the operator**: what must be in place so the **Launch stack in AWS** button appears.

## What the button needs
| Setting | Where | Meaning |
|---|---|---|
| `WATCHDOG_AWS_ACCOUNT_ID` | api and worker | The AWS account that the platform itself runs as. Customers' roles trust this account. Without it there is no connection feature at all (the page says it is not available yet). |
| AWS credentials for that account | api and worker | On AWS (ECS) the task role from `infra/`: no keys. Anywhere else an IAM user that may only do `sts:AssumeRole`; keep its key in the secret store, never in chat or git. |
| `WATCHDOG_TEMPLATE_URL` | api | An **https** link to the CloudFormation template stored in an S3 bucket (see below). Without it customers see the download-and-copy version instead of the button. |
| `WATCHDOG_ROLE_NAME` | api (optional) | The name of the role the stack creates. Default `EsySecureWatch-ReadOnly`. Change it only before the first customer connects: the role ARN is worked out from it. |

## Publishing the template (once, and after any template change)
1. Take `docs/aws-readonly-role.yaml` (it contains no secrets; a test keeps it identical to the copy the dashboard serves).
2. Put it in an S3 bucket you own, for example `aws s3 cp docs/aws-readonly-role.yaml s3://YOUR-BUCKET/esysecure-watch/aws-readonly-role.yaml`.
3. Make that one object readable by the customers' AWS accounts (CloudFormation reads it from the customer's side). The simplest way is a bucket policy that allows `s3:GetObject` on that key for everyone; that is acceptable only because the file is public by design. Do not put anything else in that bucket.
4. Set `WATCHDOG_TEMPLATE_URL` to the object's `https://...s3....amazonaws.com/...` address and restart the api.

## What the link contains
`launch_url` is built per company when it opens the Cloud page: the template address, the account id customers should trust, that company's **external ID**, and the role name. It is shown only to that company's administrator and is not logged. The external ID is created once per company and stays the same if the connection is removed and added again.

## Not verified
The link format and the prefilled parameters follow the AWS console's documented quick-create behaviour; they were not opened against a real AWS account when this was written. Try it once in a test account before you rely on it, and tell us what differs.
