"""What discovery hands back. ARNs identify resources and are not secrets; nothing here can hold backup contents."""
from dataclasses import dataclass, field
from datetime import datetime

TYPES = ("rds", "dynamodb", "efs", "ebs", "s3")


@dataclass(frozen=True)
class ResourceRec:
    type: str
    arn: str
    name: str
    region: str
    size_gb: float = 0.0
    tagged_critical: bool = False        # a tag the customer set (S3 buckets default to non-critical without it)
    in_use: bool = True                  # EBS: attached to a running instance
    # S3 only: the protections the bucket itself has
    versioning: bool = False
    object_lock: bool = False
    replicated: bool = False


@dataclass(frozen=True)
class BackupRec:
    resource_arn: str
    created: datetime
    ok: bool
    region: str                          # where this copy lives (a different region from the resource = cross-region copy)
    kind: str                            # aws_backup | native_snapshot
    vault_locked: bool = False
    ref: str = ""                         # the snapshot ARN (RDS), used to pick what a test restore starts from


@dataclass
class Inventory:
    resources: list[ResourceRec] = field(default_factory=list)
    backups: list[BackupRec] = field(default_factory=list)
    covered: set[str] = field(default_factory=set)         # ARNs an AWS Backup plan protects, even before the first backup ran
    errors: dict[str, str] = field(default_factory=dict)   # service -> reason code for services that could not be read
