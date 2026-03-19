#!/usr/bin/env python3
"""
Project #28 — Container/Docker Security Scanner
Batch 3: Vulnerability Scanning & Analysis
CIS Docker Benchmark checks:
  - Daemon config, image security, container runtime,
    network config, user namespaces, logging, seccomp.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

PASS = c("green", "PASS")
FAIL = c("red",   "FAIL")
WARN = c("yellow","WARN")
INFO = c("dim",   "INFO")

SEV_COL = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim","INFO":"dim"}


def run(cmd: list) -> Optional[str]:
    try:
        return subprocess.check_output(cmd, text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except Exception:
        return None


def docker_inspect(resource: str, obj_id: str) -> Optional[dict]:
    out = run(["docker", "inspect", "--type", resource, obj_id])
    if out:
        try:
            return json.loads(out)[0]
        except Exception:
            pass
    return None


# ── Check result ─────────────────────────────────────────────────────────────

class CheckResult:
    def __init__(self, cid: str, name: str, severity: str,
                 status: str, detail: str = ""):
        self.id       = cid
        self.name     = name
        self.severity = severity
        self.status   = status   # PASS / FAIL / WARN / INFO
        self.detail   = detail

    def print(self):
        icons = {"PASS":PASS,"FAIL":FAIL,"WARN":WARN,"INFO":INFO}
        icon  = icons.get(self.status, INFO)
        sev   = f"[{self.severity}]" if self.status == "FAIL" else ""
        col   = SEV_COL.get(self.severity,"dim")
        print(f"  {icon}  {c('dim',self.id):<14} {self.name:<50} "
              f"{c(col,sev)}")
        if self.detail:
            print(c("dim", f"         ↳ {self.detail[:100]}"))

    def to_dict(self) -> dict:
        return {"id":self.id,"name":self.name,"severity":self.severity,
                "status":self.status,"detail":self.detail}


# ══════════════════════════════════════════════════════════
#  CIS CHECKS
# ══════════════════════════════════════════════════════════

class DockerSecurityScanner:
    def __init__(self):
        self.results: list[CheckResult] = []

    def _add(self, cid, name, sev, status, detail=""):
        r = CheckResult(cid, name, sev, status, detail)
        self.results.append(r)
        return r

    # ── Host OS ───────────────────────────────────────────

    def check_host(self):
        print(c("bold", "\n  [1] Host Configuration"))

        # 1.1 Docker user group members
        members = run(["getent", "group", "docker"])
        if members:
            users = members.split(":")[-1].strip()
            if users:
                self._add("1.1","Docker group members","MEDIUM","WARN",
                          f"Users with docker access: {users}").print()
            else:
                self._add("1.1","Docker group members","MEDIUM","PASS").print()

        # 1.2 Docker daemon not running as root via sudo
        ps = run(["ps", "aux"])
        if ps and "dockerd" in ps:
            self._add("1.2","Docker daemon running","INFO","INFO","dockerd process found").print()

        # 1.3 Docker directory permissions
        for path in ["/var/lib/docker", "/etc/docker"]:
            if os.path.exists(path):
                mode = oct(os.stat(path).st_mode & 0o777)
                ok   = mode in ("0o700", "0o750", "0o755")
                self._add("1.3",f"Permissions on {path}","LOW",
                          "PASS" if ok else "WARN",
                          f"mode={mode}").print()

    # ── Daemon configuration ──────────────────────────────

    def check_daemon(self):
        print(c("bold", "\n  [2] Docker Daemon Configuration"))
        cfg_path = "/etc/docker/daemon.json"
        cfg      = {}
        if os.path.exists(cfg_path):
            try:
                with open(cfg_path) as f:
                    cfg = json.load(f)
            except Exception:
                pass

        info_out = run(["docker", "info", "--format", "{{json .}}"])
        info     = {}
        if info_out:
            try:
                info = json.loads(info_out)
            except Exception:
                pass

        # 2.1 Network traffic restriction
        icc = cfg.get("icc", info.get("DriverStatus", []))
        self._add("2.1","Inter-container communication","MEDIUM",
                  "WARN" if cfg.get("icc", True) else "PASS",
                  "Set icc: false to restrict inter-container traffic").print()

        # 2.2 Logging driver
        log_driver = cfg.get("log-driver", info.get("LoggingDriver","json-file"))
        self._add("2.2","Logging driver configured","LOW",
                  "PASS" if log_driver != "none" else "FAIL",
                  f"driver={log_driver}").print()

        # 2.3 Live restore
        self._add("2.3","Live restore enabled","LOW",
                  "PASS" if cfg.get("live-restore") else "WARN",
                  "Add live-restore: true to daemon.json").print()

        # 2.4 Userland proxy
        self._add("2.4","Userland proxy disabled","LOW",
                  "PASS" if cfg.get("userland-proxy") is False else "WARN",
                  "userland-proxy: false reduces attack surface").print()

        # 2.5 Content trust
        env_ct = os.environ.get("DOCKER_CONTENT_TRUST","0")
        self._add("2.5","Docker Content Trust enabled","MEDIUM",
                  "PASS" if env_ct == "1" else "WARN",
                  "Set DOCKER_CONTENT_TRUST=1").print()

        # 2.6 No-new-privileges default
        no_new = cfg.get("no-new-privileges", False)
        self._add("2.6","no-new-privileges default","HIGH",
                  "PASS" if no_new else "FAIL",
                  "Add no-new-privileges: true to daemon.json").print()

        # 2.7 seccomp profile
        seccomp = cfg.get("seccomp-profile", "")
        self._add("2.7","Default seccomp profile","MEDIUM",
                  "PASS" if seccomp else "WARN",
                  "Custom seccomp profile hardens the default").print()

    # ── Images ────────────────────────────────────────────

    def check_images(self):
        print(c("bold", "\n  [3] Docker Image Security"))
        images = run(["docker", "images", "--format",
                      "{{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.CreatedAt}}"])
        if not images:
            self._add("3.0","Docker images","INFO","INFO","No images found or docker not accessible").print()
            return

        for line in images.splitlines()[:20]:
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            tag, img_id = parts[0], parts[1]

            data = docker_inspect("image", img_id)
            if not data:
                continue

            cfg = data.get("Config", {})

            # 3.1 Root user
            user = cfg.get("User","")
            self._add("3.1",f"{tag[:35]} — runs as root","HIGH",
                      "PASS" if user and user != "root" and user != "0" else "FAIL",
                      f"USER={user or 'root (default)'}").print()

            # 3.2 Health check
            has_hc = bool(data.get("Config",{}).get("Healthcheck"))
            self._add("3.2",f"{tag[:35]} — HEALTHCHECK","LOW",
                      "PASS" if has_hc else "WARN",
                      "No HEALTHCHECK instruction" if not has_hc else "").print()

            # 3.3 Exposed ports
            ports = cfg.get("ExposedPorts", {})
            risky = [p for p in ports if any(
                str(r) in p for r in [22, 23, 3389, 445])]
            if risky:
                self._add("3.3",f"{tag[:35]} — risky ports","MEDIUM","WARN",
                          f"Exposed: {', '.join(risky)}").print()
            else:
                self._add("3.3",f"{tag[:35]} — exposed ports","LOW","PASS").print()

    # ── Containers ────────────────────────────────────────

    def check_containers(self):
        print(c("bold", "\n  [4] Running Container Security"))
        containers = run(["docker", "ps", "--format", "{{.ID}}\t{{.Names}}"])
        if not containers:
            self._add("4.0","Running containers","INFO","INFO","No running containers").print()
            return

        for line in containers.splitlines()[:20]:
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            cid, name = parts[0], parts[1]

            data = docker_inspect("container", cid)
            if not data:
                continue

            host_cfg  = data.get("HostConfig", {})
            cfg       = data.get("Config", {})

            # 4.1 Privileged mode
            if host_cfg.get("Privileged"):
                self._add("4.1",f"{name} — privileged","CRITICAL","FAIL",
                          "Container running with --privileged").print()
            else:
                self._add("4.1",f"{name} — privileged","CRITICAL","PASS").print()

            # 4.2 Read-only root filesystem
            ro_rootfs = host_cfg.get("ReadonlyRootfs", False)
            self._add("4.2",f"{name} — read-only rootfs","MEDIUM",
                      "PASS" if ro_rootfs else "WARN",
                      "--read-only reduces write attack surface").print()

            # 4.3 No new privileges
            sec_opts = host_cfg.get("SecurityOpt", [])
            no_priv  = any("no-new-privileges" in str(o) for o in sec_opts)
            self._add("4.3",f"{name} — no-new-privileges","HIGH",
                      "PASS" if no_priv else "FAIL",
                      "Add --security-opt no-new-privileges:true").print()

            # 4.4 Memory limit
            mem_limit = host_cfg.get("Memory", 0)
            self._add("4.4",f"{name} — memory limit","LOW",
                      "PASS" if mem_limit > 0 else "WARN",
                      f"mem={mem_limit//1024//1024}MB" if mem_limit else "No memory limit").print()

            # 4.5 CPU quota
            cpu_quota = host_cfg.get("CpuQuota", 0)
            self._add("4.5",f"{name} — CPU quota","LOW",
                      "PASS" if cpu_quota > 0 else "WARN",
                      "No CPU quota — DoS risk").print()

            # 4.6 Network mode
            net_mode = host_cfg.get("NetworkMode","")
            self._add("4.6",f"{name} — network mode","HIGH",
                      "FAIL" if net_mode == "host" else "PASS",
                      f"mode={net_mode}" if net_mode == "host" else "").print()

            # 4.7 PID namespace
            pid_mode = host_cfg.get("PidMode","")
            self._add("4.7",f"{name} — PID namespace","HIGH",
                      "FAIL" if pid_mode == "host" else "PASS",
                      "--pid=host is dangerous" if pid_mode == "host" else "").print()

            # 4.8 Volume mounts
            mounts = data.get("Mounts", [])
            for m in mounts:
                src = m.get("Source","")
                if src in ("/", "/etc", "/var/run/docker.sock", "/proc", "/sys"):
                    self._add("4.8",f"{name} — sensitive mount","CRITICAL","FAIL",
                              f"Mount: {src}").print()

    # ── Network ───────────────────────────────────────────

    def check_network(self):
        print(c("bold", "\n  [5] Docker Network Security"))
        nets = run(["docker", "network", "ls", "--format",
                    "{{.ID}}\t{{.Name}}\t{{.Driver}}"])
        if not nets:
            return

        for line in nets.splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            nid, name, driver = parts
            if name in ("bridge", "host", "none"):
                if name == "host":
                    self._add("5.1",f"Network: host mode","HIGH","WARN",
                              "host network bypasses isolation").print()
                continue
            # Custom network check — good practice
            self._add("5.1",f"Custom network: {name}","LOW","PASS",
                      f"driver={driver}").print()

    def summary(self) -> dict:
        total   = len(self.results)
        fails   = [r for r in self.results if r.status == "FAIL"]
        warns   = [r for r in self.results if r.status == "WARN"]
        passes  = [r for r in self.results if r.status == "PASS"]
        score   = int(len(passes) / max(total, 1) * 100)
        return {
            "total": total, "pass": len(passes),
            "fail":  len(fails), "warn": len(warns),
            "score": score, "results": [r.to_dict() for r in self.results],
        }


def main():
    parser = argparse.ArgumentParser(
        description="Docker Security Scanner — Batch 3 Project #28",
        epilog="""
Examples:
  python docker_security.py
  python docker_security.py --checks host daemon images
  python docker_security.py --container my_container
  python docker_security.py -o docker_audit.json
        """
    )
    parser.add_argument("--checks", nargs="+",
                        choices=["host","daemon","images","containers","network"],
                        default=["host","daemon","images","containers","network"])
    parser.add_argument("--container", help="Audit specific container by name/ID")
    parser.add_argument("-o","--output", help="Save report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║  Container/Docker Security Scanner   ║
║  Batch 3 — Vulnerability Scanning    ║
╚══════════════════════════════════════╝"""))

    # Verify Docker is available
    v = run(["docker", "--version"])
    if not v:
        print(c("red", "[!] Docker not found or not running."))
        print(c("dim", "    Install: https://docs.docker.com/get-docker/"))
        sys.exit(1)
    print(c("dim", f"[*] {v}"))

    scanner = DockerSecurityScanner()

    check_map = {
        "host":       scanner.check_host,
        "daemon":     scanner.check_daemon,
        "images":     scanner.check_images,
        "containers": scanner.check_containers,
        "network":    scanner.check_network,
    }
    for check in args.checks:
        check_map[check]()

    summary = scanner.summary()
    print(c("bold", f"\n══ CIS Docker Benchmark Results ══════════════"))
    print(f"  Checks run  : {summary['total']}")
    print(f"  Passed      : {c('green', str(summary['pass']))}")
    print(f"  Failed      : {c('red',   str(summary['fail']))}")
    print(f"  Warnings    : {c('yellow',str(summary['warn']))}")
    score_col = "green" if summary['score'] >= 80 else "yellow" if summary['score'] >= 60 else "red"
    print(f"  Score       : {c(score_col, str(summary['score'])+'%')}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "scan_time": datetime.now().isoformat(),
                **summary
            }, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
