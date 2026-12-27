#!/usr/bin/env python3
"""openvps-fstab-check: check /etc/fstab before the next reboot finds it.

Reads an fstab and reports what makes a machine come up degraded or not at
all: a line with the wrong number of fields, a mount point that is not
absolute, the same mount point twice, a malformed UUID, an unknown filesystem
type, ro and rw together, a network mount without nofail, nofail on the root
filesystem, and dump or pass fields that are not 0, 1 or 2.

Pure Python 3, no dependencies.
"""

import argparse
import json
import os
import re
import sys

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

IGNORE_RE = re.compile(r"^#\s*openvps-ignore:?\s*(.+)$", re.I)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
ESCAPE_RE = re.compile(r"\\040|\\011|\\134|\\012")

LOCAL_TYPES = {
    "ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "msdos", "fat", "exfat",
    "ntfs", "ntfs3", "swap", "tmpfs", "devtmpfs", "proc", "sysfs", "overlay",
    "squashfs", "iso9660", "udf", "zfs", "f2fs", "jfs", "reiserfs", "nilfs2",
    "devpts", "hugetlbfs", "mqueue", "ramfs", "autofs", "debugfs", "tracefs",
    "securityfs", "pstore", "configfs", "cgroup", "cgroup2", "efivarfs",
    "binfmt_misc", "fusectl", "rpc_pipefs", "nfsd", "selinuxfs", "bpf",
    "virtiofs", "9p", "fuse", "fuse.sshfs", "fuse.davfs2", "none", "auto",
}

NETWORK_TYPES = {
    "nfs", "nfs4", "cifs", "smbfs", "smb3", "sshfs", "davfs", "glusterfs",
    "ceph", "beegfs", "lustre", "afs", "fuse.sshfs", "fuse.davfs2", "9p",
}

PSEUDO_DEVICES = {
    "none", "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "overlay", "udev",
    "cgroup", "cgroup2", "debugfs", "tracefs", "securityfs", "pstore",
    "configfs", "bpf", "mqueue", "hugetlbfs", "ramfs", "autofs", "fusectl",
    "rpc_pipefs", "binfmt_misc", "selinuxfs", "efivarfs", "shm",
}


def unescape(path):
    return ESCAPE_RE.sub(" ", path)


def is_network(fstype):
    return fstype in NETWORK_TYPES or fstype.startswith("fuse.")


def check_line(number, raw):
    """Return the findings for one fstab line."""
    findings = []

    def add(severity, rule, message):
        findings.append(
            {"line": number, "severity": severity, "rule": rule, "message": message}
        )

    text = raw.split("#", 1)[0].strip()
    if not text:
        return findings

    fields = text.split()
    if len(fields) != 6:
        add(
            "high",
            "field-count",
            "expected 6 fields (device, mount point, type, options, dump, pass), found %d" % len(fields),
        )
        return findings

    device, mountpoint, fstype, options, dump, pas = fields
    mountpoint = unescape(mountpoint)
    network = is_network(fstype)

    # device
    if device.upper().startswith("UUID="):
        value = device.split("=", 1)[1]
        if not UUID_RE.match(value):
            add("high", "bad-uuid", "UUID '%s' is not a valid filesystem UUID" % value)
    elif device.upper().startswith("LABEL=") or device.upper().startswith("PARTUUID=") or device.upper().startswith("PARTLABEL="):
        if not device.split("=", 1)[1]:
            add("high", "empty-label", "%s has no value" % device.split("=", 1)[0])
    elif device.startswith("/"):
        pass
    elif ":/" in device or device.startswith("//"):
        pass
    elif device.lower() in PSEUDO_DEVICES:
        pass
    elif device == "swap":
        add("medium", "relative-device", "'swap' is not a device, use the swap partition or none")
    else:
        add("medium", "relative-device", "device '%s' is not an absolute path, a UUID or a label" % device)

    # mount point
    if fstype == "swap":
        if mountpoint != "none":
            add("low", "swap-mountpoint", "swap is usually mounted on none, not '%s'" % mountpoint)
    elif not mountpoint.startswith("/"):
        add("high", "bad-mountpoint", "mount point '%s' is not an absolute path" % mountpoint)

    # type
    if fstype and fstype != "auto" and fstype not in LOCAL_TYPES and not fstype.startswith("fuse."):
        if fstype not in NETWORK_TYPES:
            add("low", "unknown-fstype", "filesystem type '%s' is not one this check knows" % fstype)

    # options
    opts = [option.strip().strip("\"'") for option in options.split(",") if option.strip().strip("\"'")]
    if not opts:
        add("medium", "no-options", "options field is empty, use defaults")
    if "ro" in opts and "rw" in opts:
        add("high", "conflicting-options", "both ro and rw are set, so which one wins depends on order")
    if network and "nofail" not in opts:
        add("medium", "network-no-nofail", "a network mount without nofail can hang the boot when the server is away")
    if network and "_netdev" not in opts:
        add("medium", "network-no-netdev", "a network mount without _netdev can be mounted before the network is up")
    if mountpoint == "/" and "nofail" in opts:
        add("high", "root-nofail", "nofail on the root filesystem can leave the machine running without its root")
    if "bind" in opts and not device.startswith("/"):
        add("medium", "bind-source", "a bind mount needs a directory as its device")

    # dump and pass
    if dump not in ("0", "1"):
        add("high", "bad-dump-field", "dump field '%s' must be 0 or 1" % dump)
    if pas not in ("0", "1", "2"):
        add("high", "bad-pass-field", "pass field '%s' must be 0, 1 or 2" % pas)
    if network and pas not in ("0", ""):
        add("low", "pass-on-network", "network mounts are not fsck'd, so pass should be 0")
    if fstype == "swap" and pas not in ("0", ""):
        add("low", "pass-on-swap", "swap is not fsck'd, so pass should be 0")

    return findings


def check_text(text, root=None):
    findings = []
    silenced = set()
    seen = {}
    entries = 0
    for number, raw in enumerate(text.splitlines(), 1):
        match = IGNORE_RE.match(raw.strip())
        if match:
            silenced |= {part.strip().lower() for part in re.split(r"[,\s]+", match.group(1)) if part.strip()}
            continue
        for finding in check_line(number, raw):
            if "all" in silenced or finding["rule"] in silenced:
                continue
            findings.append(finding)
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        entries += 1
        fields = stripped.split()
        if len(fields) < 2:
            continue
        mountpoint = unescape(fields[1])
        if mountpoint in seen and fields[2:3] != ["swap"]:
            findings.append(
                {
                    "line": number,
                    "severity": "high",
                    "rule": "duplicate-mountpoint",
                    "message": "mount point '%s' is already used on line %d" % (mountpoint, seen[mountpoint]),
                }
            )
        else:
            seen.setdefault(mountpoint, number)
        if root and mountpoint.startswith("/") and fields[2:3] != ["swap"]:
            target = os.path.join(root, mountpoint.lstrip("/"))
            if not os.path.isdir(target):
                findings.append(
                    {
                        "line": number,
                        "severity": "medium",
                        "rule": "missing-mountpoint",
                        "message": "mount point '%s' is not a directory under %s" % (mountpoint, root),
                    }
                )

    if entries == 0 and "all" not in silenced and "empty-fstab" not in silenced:
        findings.append(
            {
                "line": 1,
                "severity": "low",
                "rule": "empty-fstab",
                "message": "the file has no mount entries, so nothing would be mounted at boot",
            }
        )

    findings.sort(key=lambda item: (SEVERITY_ORDER[item["severity"]], item["line"]))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check an fstab before the next reboot finds it.")
    parser.add_argument("path", help="fstab to check, or - for stdin")
    parser.add_argument("--root", help="also check that each mount point exists under this directory")
    parser.add_argument(
        "--fail-on",
        choices=["high", "any", "none"],
        default="high",
        help="when to exit 1: on high findings (default), any finding, or never",
    )
    parser.add_argument("--json", action="store_true", help="machine readable output")
    args = parser.parse_args(argv)

    if args.path == "-":
        text = sys.stdin.read()
        name = "<stdin>"
    else:
        name = args.path
        try:
            with open(args.path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as error:
            sys.stderr.write("cannot read %s: %s\n" % (args.path, error.strerror or error))
            return 2

    findings = check_text(text, args.root)
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding["severity"]] += 1

    if args.fail_on == "none":
        failed = False
    elif args.fail_on == "any":
        failed = bool(findings)
    else:
        failed = counts["high"] > 0

    if args.json:
        print(
            json.dumps(
                {
                    "file": name,
                    "findings": findings,
                    "summary": counts,
                    "failed": failed,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(name)
        for finding in findings:
            print(
                "  line %-4d %-6s %-22s %s"
                % (finding["line"], finding["severity"].upper(), finding["rule"], finding["message"])
            )
        print("")
        print("summary: %d high, %d medium, %d low" % (counts["high"], counts["medium"], counts["low"]))
        if failed:
            print("FAILED: findings at the %s level" % args.fail_on)
        else:
            print("OK: nothing at the %s level" % args.fail_on)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
