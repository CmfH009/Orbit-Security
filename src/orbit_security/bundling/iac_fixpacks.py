# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Terraform, AWS CloudFormation, BIND zone, and .orbit.yml remediation template generators."""

from __future__ import annotations

import datetime
from typing import Any, Dict, List

import yaml

from orbit_security.bundling.helpers import _finding_get


class BundleIacFixpacksMixin:
    """Provides Terraform, CloudFormation, BIND zone, and .orbit.yml generators."""

    def generate_terraform_snippets(
        self,
        domains: List[str],
        findings: List[Dict[str, Any]],
        agency_slug: str = "agency",
    ) -> str:
        """Generates Terraform HCL blocks for DNS records (SPF, DMARC, CAA, dangling CNAMEs) and S3 bucket security."""
        primary_domain = domains[0] if domains else "example.com"

        dangling_cnames = [
            f
            for f in findings
            if "CNAME" in str(_finding_get(f, "title", "")).upper() or _finding_get(f, "cname_target")
        ]

        cname_blocks = []
        if dangling_cnames:
            for i, c in enumerate(dangling_cnames, 1):
                sub = _finding_get(c, "subdomain") or _finding_get(c, "domain") or _finding_get(c, "target") or f"sub{i}.{primary_domain}"
                if sub.lower().endswith(f".{primary_domain.lower()}"):
                    name_part = sub[: -len(f".{primary_domain.lower()}")].strip(".") or "@"
                elif sub.lower() == primary_domain.lower():
                    name_part = "@"
                else:
                    name_part = sub.split(".")[0] if "." in sub else sub
                cname_blocks.append(f"""# Dangling CNAME Remediation: {sub}
# Option A: Safely route to decommission placeholder or update Cloudflare record:
resource "cloudflare_record" "remediated_cname_{i}" {{
  zone_id = var.cloudflare_zone_id
  name    = "{name_part}"
  content = "decommissioned.invalid"
  type    = "CNAME"
  ttl     = 300
}}""")
        else:
            cname_blocks.append("""# Dangling CNAME Protection:
# (No active dangling CNAMEs detected; review existing DNS pointers periodically)""")

        return f"""# ==============================================================================
# Orbit Security — Automated Terraform Remediation Blueprint
# Agency: {agency_slug} | Primary Domain: {primary_domain}
# ==============================================================================

terraform {{
  required_providers {{
    cloudflare = {{
      source  = "cloudflare/cloudflare"
      version = "~> 4.0"
    }}
    aws = {{
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }}
  }}
}}

variable "cloudflare_zone_id" {{
  type        = string
  description = "Cloudflare Zone ID for {primary_domain}"
  default     = ""
}}

variable "route53_zone_id" {{
  type        = string
  description = "AWS Route 53 Hosted Zone ID for {primary_domain}"
  default     = ""
}}

variable "s3_bucket_name" {{
  type        = string
  description = "Name of the client S3 asset bucket to harden"
  default     = "{agency_slug}-hardened-assets"
}}

variable "agency_slug" {{
  type        = string
  description = "Unique slug of the agency managing this perimeter"
  default     = "{agency_slug}"
}}

# ------------------------------------------------------------------------------
# 1. Strict DMARC Reject Policy
# ------------------------------------------------------------------------------
resource "cloudflare_record" "dmarc_cloudflare" {{
  zone_id = var.cloudflare_zone_id
  name    = "_dmarc"
  content = "v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r;"
  type    = "TXT"
  ttl     = 300
}}

resource "aws_route53_record" "dmarc_route53" {{
  zone_id = var.route53_zone_id
  name    = "_dmarc.{primary_domain}"
  type    = "TXT"
  ttl     = 300
  records = ["v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r;"]
}}

# ------------------------------------------------------------------------------
# 2. Strict SPF Hard-Fail Enforcement (-all)
# ------------------------------------------------------------------------------
resource "cloudflare_record" "spf_cloudflare" {{
  zone_id = var.cloudflare_zone_id
  name    = "@"
  content = "v=spf1 include:_spf.google.com -all"
  type    = "TXT"
  ttl     = 300
}}

resource "aws_route53_record" "spf_route53" {{
  zone_id = var.route53_zone_id
  name    = "{primary_domain}"
  type    = "TXT"
  ttl     = 300
  records = ["v=spf1 include:_spf.google.com -all"]
}}

# ------------------------------------------------------------------------------
# 3. Certificate Authority Authorization (CAA) Records
# ------------------------------------------------------------------------------
resource "cloudflare_record" "caa_letsencrypt" {{
  zone_id = var.cloudflare_zone_id
  name    = "@"
  type    = "CAA"
  ttl     = 300
  data = {{
    flags = 0
    tag   = "issue"
    value = "letsencrypt.org"
  }}
}}

# ------------------------------------------------------------------------------
# 4. Dangling CNAME Remediation
# ------------------------------------------------------------------------------
{chr(10).join(cname_blocks)}

# ------------------------------------------------------------------------------
# 5. Cloud S3 Storage Hardening & Takeover Elimination
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "remediation_bucket" {{
  bucket = var.s3_bucket_name

  tags = {{
    ManagedBy = "OrbitSecurity"
    Agency    = var.agency_slug
  }}
}}

resource "aws_s3_bucket_public_access_block" "remediation_bucket_pab" {{
  bucket = aws_s3_bucket.remediation_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}}

resource "aws_s3_bucket_versioning" "remediation_bucket_versioning" {{
  bucket = aws_s3_bucket.remediation_bucket.id

  versioning_configuration {{
    status = "Enabled"
  }}
}}

resource "aws_s3_bucket_server_side_encryption_configuration" "remediation_bucket_encryption" {{
  bucket = aws_s3_bucket.remediation_bucket.id

  rule {{
    apply_server_side_encryption_by_default {{
      sse_algorithm = "AES256"
    }}
  }}
}}
"""

    def generate_cloudformation_snippets(
        self,
        domains: List[str],
        findings: List[Dict[str, Any]],
        agency_slug: str = "agency",
    ) -> str:
        """Generates AWS CloudFormation YAML template with Route53 and S3 Bucket hardening resources."""
        primary_domain = domains[0] if domains else "example.com"

        cfn_dict: Dict[str, Any] = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Description": f"Orbit Security Automated CloudFormation Remediation Template for {agency_slug} ({primary_domain})",
            "Parameters": {
                "HostedZoneId": {
                    "Type": "String",
                    "Description": "AWS Route 53 Hosted Zone ID for the client domain",
                    "Default": "Z0123456789ABCDEF",
                },
                "ClientDomain": {
                    "Type": "String",
                    "Description": "Target Apex Domain for DNS record sets",
                    "Default": primary_domain,
                },
                "S3BucketName": {
                    "Type": "String",
                    "Description": "Client S3 bucket name to harden and secure against dangling takeovers",
                    "Default": f"{agency_slug}-hardened-assets",
                },
            },
            "Resources": {
                "DmarcRecordSet": {
                    "Type": "AWS::Route53::RecordSet",
                    "Properties": {
                        "HostedZoneId": {"Ref": "HostedZoneId"},
                        "Name": {"Fn::Sub": "_dmarc.${ClientDomain}."},
                        "Type": "TXT",
                        "TTL": "300",
                        "ResourceRecords": ['"v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r;"'],
                    },
                },
                "SpfRecordSet": {
                    "Type": "AWS::Route53::RecordSet",
                    "Properties": {
                        "HostedZoneId": {"Ref": "HostedZoneId"},
                        "Name": {"Fn::Sub": "${ClientDomain}."},
                        "Type": "TXT",
                        "TTL": "300",
                        "ResourceRecords": ['"v=spf1 include:_spf.google.com -all"'],
                    },
                },
                "CaaRecordSet": {
                    "Type": "AWS::Route53::RecordSet",
                    "Properties": {
                        "HostedZoneId": {"Ref": "HostedZoneId"},
                        "Name": {"Fn::Sub": "${ClientDomain}."},
                        "Type": "CAA",
                        "TTL": "300",
                        "ResourceRecords": ['0 issue "letsencrypt.org"', '0 issue "digicert.com"'],
                    },
                },
                "HardenedS3Bucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": {"Ref": "S3BucketName"},
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "BlockPublicPolicy": True,
                            "IgnorePublicAcls": True,
                            "RestrictPublicBuckets": True,
                        },
                        "VersioningConfiguration": {
                            "Status": "Enabled",
                        },
                        "BucketEncryption": {
                            "ServerSideEncryptionConfiguration": [
                                {
                                    "ServerSideEncryptionByDefault": {
                                        "SSEAlgorithm": "AES256"
                                    }
                                }
                            ]
                        },
                        "Tags": [
                            {"Key": "ManagedBy", "Value": "OrbitSecurity"},
                            {"Key": "Agency", "Value": agency_slug},
                        ],
                    },
                },
            },
            "Outputs": {
                "DmarcRecord": {
                    "Description": "DMARC TXT record configured with strict reject enforcement",
                    "Value": {"Ref": "DmarcRecordSet"},
                },
                "HardenedBucketArn": {
                    "Description": "ARN of the hardened and secured S3 bucket",
                    "Value": {"Fn::GetAtt": ["HardenedS3Bucket", "Arn"]},
                },
            },
        }

        for i, f in enumerate(findings, 1):
            sub_val = _finding_get(f, "subdomain") or _finding_get(f, "domain") or _finding_get(f, "target")
            if "CNAME" in str(_finding_get(f, "title", "")).upper() and sub_val:
                sub = str(sub_val).rstrip(".")
                res_id = f"RemediatedCnameRecord{i}"
                cfn_dict["Resources"][res_id] = {
                    "Type": "AWS::Route53::RecordSet",
                    "Properties": {
                        "HostedZoneId": {"Ref": "HostedZoneId"},
                        "Name": f"{sub}.",
                        "Type": "TXT",
                        "TTL": "300",
                        "ResourceRecords": ['"remediated-decommissioned-by-orbit"'],
                    },
                }

        return yaml.dump(cfn_dict, sort_keys=False, default_flow_style=False)

    def generate_zone_file(
        self,
        domains: List[str],
        findings: List[Dict[str, Any]],
        agency_name: str = "Agency",
    ) -> str:
        """Generates an RFC 1035 BIND-compatible DNS zone file importable into DNS providers."""
        primary_domain = domains[0] if domains else "example.com"
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        lines = [
            "; Orbit Security RFC 1035 BIND Zone Remediation File",
            f"; Agency: {agency_name}",
            f"; Primary Target: {primary_domain}",
            f"; Generated At: {now_iso}",
            f"$ORIGIN {primary_domain}.",
            "$TTL 300",
            "",
            "; --- Email Security Enforcement ---",
            '_dmarc\tIN\tTXT\t"v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r;"',
            '@\tIN\tTXT\t"v=spf1 include:_spf.google.com -all"',
            '@\tIN\tCAA\t0 issue "letsencrypt.org"',
            '@\tIN\tCAA\t0 issue "digicert.com"',
            "",
            "; --- Subdomain Hardening ---",
        ]

        for f in findings:
            f_title = str(_finding_get(f, "title", "")).upper()
            f_sub = _finding_get(f, "subdomain") or _finding_get(f, "domain") or _finding_get(f, "target")
            if "CNAME" in f_title and f_sub:
                sub = str(f_sub)
                sub_label = sub.replace(f".{primary_domain}", "").replace(primary_domain, "@")
                lines.append(f"; Dangling CNAME Remediation for {sub}")
                lines.append(f'{sub_label}\tIN\tTXT\t"remediated-decommissioned-by-orbit"')

        lines.append("")
        return "\n".join(lines)

    def generate_orbit_sentinel_config(
        self,
        agency_slug: str,
        agency_name: str,
        domains: List[str],
        tier: str = "Scale",
        support_email: str = "ops@agency.example.com",
    ) -> str:
        """Generates a declarative .orbit.yml sentinel perimeter configuration using PyYAML."""
        targets = [
            {"domain": d, "monitored": True, "priority": "high" if i == 0 else "medium"}
            for i, d in enumerate(domains)
        ]

        config: Dict[str, Any] = {
            "version": "1.0",
            "agency": {
                "slug": agency_slug,
                "name": agency_name,
                "tier": tier,
                "support_email": support_email,
            },
            "targets": targets,
            "sentinels": {
                "cname_takeover": {
                    "enabled": True,
                    "interval": "15m",
                    "alert_on": [
                        "dangling_dns",
                        "nxdomain_cname",
                        "cloud_bucket_dangling",
                    ],
                },
                "cloud_buckets": {
                    "enabled": True,
                    "interval": "1h",
                    "alert_on": [
                        "open_s3_listing",
                        "nosuchbucket_takeover",
                        "public_acl_drift",
                    ],
                },
                "email_security": {
                    "enabled": True,
                    "interval": "6h",
                    "enforce": {
                        "spf_hardfail": True,
                        "dmarc_reject": True,
                    },
                },
                "agent_perimeter": {
                    "enabled": True,
                    "interval": "30m",
                    "features": [
                        "synthetic_heartbeat",
                        "dns_drift_detection",
                        "ssl_expiry_monitoring",
                    ],
                },
            },
            "reporting": {
                "format": ["html", "markdown", "json"],
                "retention_days": 90,
            },
        }

        return yaml.dump(config, sort_keys=False, default_flow_style=False)
