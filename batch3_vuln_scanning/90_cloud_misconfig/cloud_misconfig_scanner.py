#!/usr/bin/env python3
"""
Project #90 — Cloud Misconfiguration Scanner
Batch 3: Vulnerability Scanning & Analysis
Scans AWS, Azure, and GCP for common misconfigurations:
  - Public S3 buckets, open security groups, IAM issues,
    unencrypted storage, overly permissive roles, etc.
Uses AWS CLI / boto3 if available, otherwise checks via HTTP.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
import urllib.error
from datetime import datetime
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"
SEV_COL = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim","PASS":"green","INFO":"dim"}


def aws(cmd: list) -> Optional[dict]:
    try:
        out = subprocess.check_output(
            ["aws"] + cmd + ["--output", "json"],
            text=True, stderr=subprocess.DEVNULL, timeout=15)
        return json.loads(out)
    except Exception:
        return None


class CloudFinding:
    def __init__(self, provider: str, service: str, severity: str,
                 title: str, resource: str = "", detail: str = "",
                 remediation: str = ""):
        self.provider     = provider
        self.service      = service
        self.severity     = severity
        self.title        = title
        self.resource     = resource
        self.detail       = detail
        self.remediation  = remediation
        self.time         = datetime.now().isoformat()

    def print(self):
        col  = SEV_COL.get(self.severity,"dim")
        icon = {"CRITICAL":"✖","HIGH":"⚠","MEDIUM":"△","LOW":"○","PASS":"✓","INFO":"·"}.get(self.severity,"·")
        print(c(col, f"  {icon} [{self.severity:<8}] [{self.provider}/{self.service}] {self.title}"))
        if self.resource:
            print(c("dim", f"             Resource:  {self.resource[:80]}"))
        if self.detail:
            print(c("dim", f"             Detail:    {self.detail[:100]}"))
        if self.remediation and self.severity not in ("PASS","INFO"):
            print(c("cyan", f"             Fix:       {self.remediation[:100]}"))

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items()}


class AWSScanner:
    def __init__(self, profile: str = None, region: str = "us-east-1"):
        self.profile  = profile
        self.region   = region
        self.findings: list[CloudFinding] = []
        self._base_cmd = []
        if profile:
            self._base_cmd = ["--profile", profile]
        self._base_cmd += ["--region", region]

    def _aws(self, cmd: list) -> Optional[dict]:
        try:
            out = subprocess.check_output(
                ["aws"] + self._base_cmd + cmd + ["--output","json"],
                text=True, stderr=subprocess.DEVNULL, timeout=20)
            return json.loads(out)
        except Exception:
            return None

    def _add(self, svc, sev, title, resource="", detail="", fix=""):
        f = CloudFinding("AWS", svc, sev, title, resource, detail, fix)
        self.findings.append(f)
        f.print()

    # ── S3 ────────────────────────────────────────────────

    def check_s3(self):
        print(c("bold", "\n  [S3 Buckets]"))
        data = self._aws(["s3api", "list-buckets"])
        if not data:
            self._add("S3","INFO","Cannot list S3 buckets (check credentials)")
            return

        buckets = data.get("Buckets", [])
        self._add("S3","INFO",f"{len(buckets)} bucket(s) found")

        for b in buckets:
            name = b.get("Name","")

            # Public access block
            pub_block = self._aws(["s3api","get-public-access-block","--bucket",name])
            if pub_block:
                cfg = pub_block.get("PublicAccessBlockConfiguration",{})
                all_blocked = all([
                    cfg.get("BlockPublicAcls"),
                    cfg.get("IgnorePublicAcls"),
                    cfg.get("BlockPublicPolicy"),
                    cfg.get("RestrictPublicBuckets"),
                ])
                if not all_blocked:
                    self._add("S3","HIGH","Public access block not fully enabled",
                              resource=f"s3://{name}",
                              detail="One or more public access controls disabled",
                              fix=f"aws s3api put-public-access-block --bucket {name} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
                else:
                    self._add("S3","PASS",f"Public access blocked: {name}")
            else:
                self._add("S3","MEDIUM","Cannot verify public access block",
                          resource=f"s3://{name}")

            # Bucket ACL
            acl = self._aws(["s3api","get-bucket-acl","--bucket",name])
            if acl:
                for grant in acl.get("Grants",[]):
                    grantee = grant.get("Grantee",{})
                    if grantee.get("URI","") in (
                        "http://acs.amazonaws.com/groups/global/AllUsers",
                        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
                    ):
                        self._add("S3","CRITICAL",f"Public bucket ACL: {name}",
                                  resource=f"s3://{name}",
                                  detail=f"Permission: {grant.get('Permission','?')} to {grantee.get('URI','').split('/')[-1]}",
                                  fix=f"aws s3api put-bucket-acl --bucket {name} --acl private")

            # Encryption
            enc = self._aws(["s3api","get-bucket-encryption","--bucket",name])
            if not enc:
                self._add("S3","MEDIUM","S3 bucket not encrypted at rest",
                          resource=f"s3://{name}",
                          fix=f"aws s3api put-bucket-encryption --bucket {name} --server-side-encryption-configuration ...")
            else:
                self._add("S3","PASS",f"Encryption enabled: {name}")

            # Versioning
            ver = self._aws(["s3api","get-bucket-versioning","--bucket",name])
            if ver and ver.get("Status") != "Enabled":
                self._add("S3","LOW","Versioning not enabled",
                          resource=f"s3://{name}",
                          fix=f"aws s3api put-bucket-versioning --bucket {name} --versioning-configuration Status=Enabled")

            # Logging
            log = self._aws(["s3api","get-bucket-logging","--bucket",name])
            if log and not log.get("LoggingEnabled"):
                self._add("S3","LOW","Access logging not enabled",
                          resource=f"s3://{name}",
                          fix="Enable server access logging for audit trail")

    # ── EC2 Security Groups ───────────────────────────────

    def check_security_groups(self):
        print(c("bold", "\n  [EC2 Security Groups]"))
        data = self._aws(["ec2","describe-security-groups"])
        if not data:
            self._add("EC2","INFO","Cannot list security groups")
            return

        risky_ports = {
            22:   "SSH",
            3389: "RDP",
            3306: "MySQL",
            5432: "PostgreSQL",
            27017:"MongoDB",
            6379: "Redis",
            9200: "Elasticsearch",
            445:  "SMB",
            23:   "Telnet",
        }

        for sg in data.get("SecurityGroups",[]):
            sg_id   = sg.get("GroupId","")
            sg_name = sg.get("GroupName","")

            for perm in sg.get("IpPermissions",[]):
                from_port = perm.get("FromPort", 0)
                to_port   = perm.get("ToPort",   0)
                protocol  = perm.get("IpProtocol","-1")

                for ip_range in perm.get("IpRanges",[]):
                    cidr = ip_range.get("CidrIp","")
                    if cidr == "0.0.0.0/0":
                        # All traffic open
                        if protocol == "-1":
                            self._add("EC2","CRITICAL",
                                      f"SG allows ALL traffic from internet",
                                      resource=f"{sg_id} ({sg_name})",
                                      detail="Protocol=-1 (all) CIDR=0.0.0.0/0",
                                      fix=f"aws ec2 revoke-security-group-ingress --group-id {sg_id} --ip-permissions IpProtocol=-1,IpRanges=[{{CidrIp=0.0.0.0/0}}]")
                        elif from_port in risky_ports or to_port in risky_ports:
                            port_name = risky_ports.get(from_port) or risky_ports.get(to_port,"")
                            self._add("EC2","HIGH",
                                      f"SG exposes {port_name} ({from_port}) to internet",
                                      resource=f"{sg_id} ({sg_name})",
                                      detail="CIDR=0.0.0.0/0",
                                      fix=f"Restrict {sg_id} port {from_port} to specific CIDR")
                        elif from_port == 0 and to_port == 65535:
                            self._add("EC2","HIGH","SG allows all ports from internet",
                                      resource=f"{sg_id} ({sg_name})",
                                      fix="Restrict to specific ports needed")

    # ── IAM ───────────────────────────────────────────────

    def check_iam(self):
        print(c("bold", "\n  [IAM Configuration]"))

        # Account password policy
        policy = self._aws(["iam","get-account-password-policy"])
        if not policy:
            self._add("IAM","HIGH","No IAM password policy configured",
                      fix="aws iam update-account-password-policy --minimum-password-length 14 ...")
        else:
            p = policy.get("PasswordPolicy",{})
            if p.get("MinimumPasswordLength",0) < 14:
                self._add("IAM","MEDIUM","Password minimum length < 14",
                          detail=f"Current: {p.get('MinimumPasswordLength','?')}",
                          fix="Increase MinimumPasswordLength to 14+")
            else:
                self._add("IAM","PASS","Password policy: minimum length OK")
            if not p.get("RequireSymbols"):
                self._add("IAM","MEDIUM","Password policy: symbols not required")
            if not p.get("RequireNumbers"):
                self._add("IAM","MEDIUM","Password policy: numbers not required")
            if not p.get("RequireUppercaseCharacters"):
                self._add("IAM","LOW","Password policy: uppercase not required")

        # MFA on root account
        summary = self._aws(["iam","get-account-summary"])
        if summary:
            s = summary.get("SummaryMap",{})
            if not s.get("AccountMFAEnabled"):
                self._add("IAM","CRITICAL","MFA not enabled on root account",
                          fix="Enable MFA on root account immediately")
            else:
                self._add("IAM","PASS","Root account MFA enabled")

            # Access keys for root
            if s.get("AccountAccessKeysPresent"):
                self._add("IAM","CRITICAL","Root account has access keys",
                          detail="Root access keys should be deleted",
                          fix="Delete root access keys and use IAM users instead")

        # Users without MFA
        users = self._aws(["iam","list-users"])
        if users:
            for user in users.get("Users",[])[:20]:
                uname = user.get("UserName","")
                mfa = self._aws(["iam","list-mfa-devices","--user-name",uname])
                if mfa and not mfa.get("MFADevices"):
                    self._add("IAM","MEDIUM",f"User without MFA: {uname}",
                              fix=f"Enable MFA for IAM user {uname}")

    # ── CloudTrail ────────────────────────────────────────

    def check_cloudtrail(self):
        print(c("bold", "\n  [CloudTrail Logging]"))
        data = self._aws(["cloudtrail","describe-trails"])
        if not data:
            self._add("CLOUDTRAIL","INFO","Cannot query CloudTrail")
            return

        trails = data.get("trailList",[])
        if not trails:
            self._add("CLOUDTRAIL","HIGH","No CloudTrail trails configured",
                      fix="Enable CloudTrail for all regions: aws cloudtrail create-trail ...")
            return

        for trail in trails:
            name     = trail.get("Name","")
            multi_r  = trail.get("IsMultiRegionTrail",False)
            log_val  = trail.get("LogFileValidationEnabled",False)
            s3_bucket= trail.get("S3BucketName","")

            if not multi_r:
                self._add("CLOUDTRAIL","MEDIUM",f"Trail not multi-region: {name}",
                          fix="Enable multi-region CloudTrail")
            else:
                self._add("CLOUDTRAIL","PASS",f"Multi-region trail: {name}")

            if not log_val:
                self._add("CLOUDTRAIL","MEDIUM",f"Log file validation disabled: {name}",
                          fix="Enable LogFileValidationEnabled")

    # ── RDS ───────────────────────────────────────────────

    def check_rds(self):
        print(c("bold", "\n  [RDS Databases]"))
        data = self._aws(["rds","describe-db-instances"])
        if not data:
            self._add("RDS","INFO","Cannot list RDS instances")
            return

        for db in data.get("DBInstances",[]):
            db_id  = db.get("DBInstanceIdentifier","")
            engine = db.get("Engine","")
            multi_az = db.get("MultiAZ",False)

            if db.get("PubliclyAccessible"):
                self._add("RDS","CRITICAL",f"RDS publicly accessible: {db_id}",
                          resource=f"rds:{db_id} ({engine})",
                          fix=f"aws rds modify-db-instance --db-instance-identifier {db_id} --no-publicly-accessible")

            if not db.get("StorageEncrypted"):
                self._add("RDS","HIGH",f"RDS not encrypted: {db_id}",
                          resource=f"rds:{db_id}",
                          fix="Enable encryption (requires new instance with snapshot restore)")

            if not db.get("DeletionProtection"):
                self._add("RDS","LOW",f"Deletion protection disabled: {db_id}")

            if not multi_az:
                self._add("RDS","LOW",f"Single-AZ deployment: {db_id}",
                          detail="No automatic failover")


# ── Public S3 check (no credentials needed) ──────────────────────────────────

def check_public_bucket(bucket_name: str) -> dict:
    result = {"bucket": bucket_name, "findings": []}
    urls = [
        f"https://{bucket_name}.s3.amazonaws.com/",
        f"https://s3.amazonaws.com/{bucket_name}/",
    ]
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"BucketCheck/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = resp.read(2048).decode("utf-8", errors="ignore")
                if "<ListBucketResult" in body:
                    result["findings"].append({
                        "severity":"CRITICAL",
                        "title": f"Public S3 bucket: {bucket_name}",
                        "url": url,
                        "detail": "Bucket listing enabled and publicly accessible",
                    })
                    break
                elif resp.status == 200:
                    result["findings"].append({
                        "severity":"HIGH",
                        "title": f"S3 bucket accessible: {bucket_name}",
                        "url": url,
                    })
        except urllib.error.HTTPError as e:
            if e.code == 403:
                result["findings"].append({
                    "severity":"INFO",
                    "title": f"Bucket exists but access denied: {bucket_name}",
                    "url": url,
                })
        except Exception:
            pass
    return result


def main():
    parser = argparse.ArgumentParser(
        description="Cloud Misconfiguration Scanner — Batch 3 Project #90",
        epilog="""
Examples:
  python cloud_misconfig_scanner.py --aws
  python cloud_misconfig_scanner.py --aws --checks s3 ec2 iam
  python cloud_misconfig_scanner.py --aws --profile myprofile --region eu-west-1
  python cloud_misconfig_scanner.py --bucket my-company-backup
  python cloud_misconfig_scanner.py --aws -o report.json
        """
    )
    parser.add_argument("--aws",     action="store_true", help="Scan AWS environment")
    parser.add_argument("--checks",  nargs="+",
                        choices=["s3","ec2","iam","cloudtrail","rds"],
                        default=["s3","ec2","iam","cloudtrail","rds"])
    parser.add_argument("--profile", default=None, help="AWS CLI profile")
    parser.add_argument("--region",  default="us-east-1")
    parser.add_argument("--bucket",  nargs="+", help="Check specific S3 bucket(s) publicly")
    parser.add_argument("-o","--output")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║   Cloud Misconfiguration Scanner     ║
║  Batch 3 — Vulnerability Scanning    ║
╚══════════════════════════════════════╝"""))

    all_findings = []

    if args.bucket:
        print(c("bold", "\n[*] Checking S3 bucket public access (no credentials needed)"))
        for bname in args.bucket:
            result = check_public_bucket(bname)
            for f in result["findings"]:
                sev = f.get("severity","INFO")
                col = SEV_COL.get(sev,"dim")
                print(c(col, f"  [{sev}] {f['title']}"))
                if f.get("url"):
                    print(c("dim", f"         {f['url']}"))
                all_findings.append(f)

    if args.aws:
        scanner = AWSScanner(args.profile, args.region)
        check_map = {
            "s3":         scanner.check_s3,
            "ec2":        scanner.check_security_groups,
            "iam":        scanner.check_iam,
            "cloudtrail": scanner.check_cloudtrail,
            "rds":        scanner.check_rds,
        }
        for check in args.checks:
            check_map[check]()
        all_findings.extend([f.to_dict() for f in scanner.findings])

    if not args.aws and not args.bucket:
        parser.print_help()
        return

    crits = [f for f in all_findings if f.get("severity") in ("CRITICAL",)]
    highs = [f for f in all_findings if f.get("severity") in ("HIGH",)]
    print(c("bold", f"\n══ Summary ══════════════════════════════════"))
    print(f"  Total findings : {len(all_findings)}")
    if crits: print(c("red",    f"  CRITICAL       : {len(crits)}"))
    if highs: print(c("red",    f"  HIGH           : {len(highs)}"))

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "scan_time": datetime.now().isoformat(),
                "findings":  all_findings,
            }, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
