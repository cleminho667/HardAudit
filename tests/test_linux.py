"""Tests des contrôles Linux sur une arborescence factice."""

import os
from pathlib import Path

import sys

import pytest

from hardaudit import linux
from hardaudit.core import FAIL, PASS, SKIP, WARN, run_checks


def make_root(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return tmp_path


HARDENED = {
    "etc/ssh/sshd_config": "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n",
    "etc/login.defs": "PASS_MAX_DAYS 90\nUMASK 027\n",
    "etc/passwd": "root:x:0:0::/root:/bin/bash\nclem:x:1000:1000::/home/clem:/bin/bash\n",
    "etc/shadow": "root:!:19000::::::\nclem:$y$hash:19000::::::\n",
    "etc/sudoers": "# commentaire NOPASSWD ignoré\n%sudo ALL=(ALL:ALL) ALL\n",
    "etc/audit/auditd.conf": "log_file = /var/log/audit/audit.log\n",
    "etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
    "proc/mounts": "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n",
    "proc/sys/kernel/randomize_va_space": "2\n",
    "proc/sys/kernel/dmesg_restrict": "1\n",
    "proc/sys/fs/suid_dumpable": "0\n",
    "proc/sys/net/ipv4/ip_forward": "0\n",
    "proc/sys/net/ipv4/conf/all/accept_redirects": "0\n",
    "proc/sys/net/ipv4/tcp_syncookies": "1\n",
}

WEAK = {
    "etc/ssh/sshd_config": "PermitRootLogin yes\nPasswordAuthentication yes\n",
    "etc/login.defs": "PASS_MAX_DAYS 99999\nUMASK 022\n",
    "etc/passwd": "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n",
    "etc/shadow": "root:!:19000::::::\ninvite::19000::::::\n",
    "etc/sudoers": "clem ALL=(ALL) NOPASSWD: ALL\n",
    "proc/mounts": "/dev/sda1 / ext4 rw 0 0\n",
    "proc/sys/kernel/randomize_va_space": "0\n",
    "proc/sys/kernel/dmesg_restrict": "0\n",
    "proc/sys/fs/suid_dumpable": "2\n",
    "proc/sys/net/ipv4/ip_forward": "1\n",
    "proc/sys/net/ipv4/conf/all/accept_redirects": "1\n",
    "proc/sys/net/ipv4/tcp_syncookies": "0\n",
}

EXPECTED_WEAK = {
    "SSH-01": FAIL, "SSH-02": FAIL, "SSH-03": WARN,
    "AUTH-01": WARN, "AUTH-02": FAIL, "AUTH-03": FAIL, "AUTH-04": WARN, "AUTH-05": WARN,
    "FILE-01": FAIL, "FILE-02": FAIL, "FILE-03": WARN,
    "PATCH-01": FAIL, "LOG-01": WARN,
    "KERN-01": FAIL, "KERN-02": WARN, "KERN-03": WARN,
    "NET-01": WARN, "NET-03": FAIL, "NET-04": FAIL,
}


def audit(root):
    report = run_checks(linux.checks(root), "Linux test", "vm")
    return report, {r.id: r.status for r in report.results}


@pytest.mark.skipif(sys.platform == "win32", reason="permissions Unix (chmod) absentes sous Windows")
def test_hardened_system_scores_100(tmp_path):
    root = make_root(tmp_path, HARDENED)
    os.chmod(root / "etc/shadow", 0o640)
    report, status = audit(root)
    assert {k: v for k, v in status.items() if v != PASS} == {}
    assert report.score == 100


@pytest.mark.skipif(sys.platform == "win32", reason="permissions Unix (chmod) absentes sous Windows")
def test_weak_system_every_check_flags(tmp_path):
    root = make_root(tmp_path, WEAK)
    os.chmod(root / "etc/shadow", 0o644)
    os.chmod(root / "etc/login.defs", 0o666)
    report, status = audit(root)
    assert status == EXPECTED_WEAK
    assert report.score < 20


def test_missing_files_are_skipped_not_failed(tmp_path):
    _, status = audit(tmp_path)
    for ref in ("SSH-01", "SSH-02", "AUTH-02", "AUTH-03", "FILE-01", "KERN-01", "NET-04"):
        assert status[ref] == SKIP


def test_every_file_check_is_covered_by_the_weak_fixture():
    ids = {spec.id for spec in linux.catalog()} - {"NET-02"}  # le pare-feu dépend du système réel
    assert ids == set(EXPECTED_WEAK)


def test_ssh_dropin_wins_over_main_config(tmp_path):
    root = make_root(tmp_path, {
        "etc/ssh/sshd_config": "PermitRootLogin yes\n",
        "etc/ssh/sshd_config.d/10-hardening.conf": "PermitRootLogin no\n",
    })
    assert linux.ssh_root_login(root)[0] == PASS


def test_ssh_commented_directive_falls_back_to_default(tmp_path):
    root = make_root(tmp_path, {"etc/ssh/sshd_config": "#PermitRootLogin yes\n"})
    assert linux.ssh_root_login(root)[0] == WARN


@pytest.mark.parametrize("umask,expected", [("077", PASS), ("027", PASS), ("022", WARN), ("002", WARN)])
def test_umask(tmp_path, umask, expected):
    root = make_root(tmp_path, {"etc/login.defs": f"UMASK {umask}\n"})
    assert linux.default_umask(root)[0] == expected


def test_tmp_missing_one_option(tmp_path):
    root = make_root(tmp_path, {"proc/mounts": "tmpfs /tmp tmpfs rw,nosuid 0 0\n"})
    status, evidence = linux.tmp_mount_options(root)
    assert status == WARN and "nodev" in evidence


def test_catalog_ids_are_unique_and_documented():
    specs = linux.catalog()
    assert len({s.id for s in specs}) == len(specs)
    for s in specs:
        assert len(s.why) > 40 and s.fix and s.reference
