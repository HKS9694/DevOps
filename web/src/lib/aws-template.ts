/** The CloudFormation template the customer deploys to create the read-only role. It is the same
 *  text as docs/aws-readonly-role.yaml (a test keeps them identical). Contains no secrets: the two
 *  parameters are filled in by the customer in their own AWS console. */
export const AWS_TEMPLATE = `AWSTemplateFormatVersion: "2010-09-09"
Description: Read-only role for EsySecure Watch (Cloud Watchdog and Backup Restore Verifier). It can look at your configuration and costs; it cannot change anything.
Parameters:
  TrustedAccountId:
    Type: String
    AllowedPattern: "[0-9]{12}"
    Description: The AWS account id shown on the Cloud Watchdog page (the account allowed to assume this role).
  ExternalId:
    Type: String
    NoEcho: true
    MinLength: 20
    Description: The external id shown on the Cloud Watchdog page, unique to your company.
  RoleName:
    Type: String
    Default: EsySecureWatch-ReadOnly
    AllowedPattern: "[A-Za-z0-9+=,.@_-]{1,64}"
    Description: The name of the role. Leave it as it is unless the page tells you to change it.
Resources:
  WatchdogRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Ref RoleName
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub "arn:aws:iam::\${TrustedAccountId}:root"
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/SecurityAudit
      Policies:
        - PolicyName: watchdog-read-only-extras
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action:
                  - iam:Get*
                  - iam:List*
                  - iam:SimulatePrincipalPolicy
                  - ec2:DescribeVolumes
                  - ec2:DescribeAddresses
                  - ec2:DescribeInstances
                  - cloudwatch:GetMetricStatistics
                  - ce:GetCostAndUsage
                  - ce:GetCostForecast
                  - ec2:DescribeNatGateways
                  - elasticloadbalancing:DescribeLoadBalancers
                  - lambda:ListFunctions
                  # Backup Restore Verifier (read-only: which backups exist and how they are protected)
                  - backup:List*
                  - backup:Describe*
                  - rds:DescribeDBInstances
                  - rds:DescribeDBSnapshots
                  - ec2:DescribeSnapshots
                  - dynamodb:ListTables
                  - dynamodb:DescribeTable
                  - elasticfilesystem:DescribeFileSystems
                  - s3:ListAllMyBuckets
                  - s3:GetBucketLocation
                  - s3:GetBucketTagging
                  - s3:GetBucketVersioning
                  - s3:GetBucketObjectLockConfiguration
                  - s3:GetReplicationConfiguration
                Resource: "*"
Outputs:
  RoleArn:
    Description: Paste this into the Cloud Watchdog page.
    Value: !GetAtt WatchdogRole.Arn
`;
