"""Tests du script de correction (--corrections) : il est généré, jamais exécuté par HardAudit."""

import shutil
import subprocess
import sys

import pytest

from hardaudit import cli, linux, remediation, windows
from hardaudit.core import FAIL, PASS, WARN, Check, run_checks


def _report(system, items):
    """items : (spec, statut, preuve)"""
    checks = [Check(s, lambda st=st, ev=ev: (st, ev)) for s, st, ev in items]
    return run_checks(checks, system, "machine-test", date="2026-12-04", profile="perso")


def _spec(catalog, ref):
    return next(s for s in catalog if s.id == ref)


def windows_report():
    cat = windows.catalog()
    return _report("Windows 11", [
        (_spec(cat, "WIN-NET-01"), FAIL, "Profils désactivés : Public"),
        (_spec(cat, "WIN-NET-04"), WARN, "LLMNR actif"),
        (_spec(cat, "WIN-DATA-01"), FAIL, "ProtectionStatus = Off"),
        (_spec(cat, "WIN-AUTH-01"), PASS, "EnableLUA = 1"),
    ])


def linux_report():
    cat = linux.catalog()
    return _report("Linux 6.8", [
        (_spec(cat, "SSH-01"), FAIL, "PermitRootLogin yes"),
        (_spec(cat, "SSH-02"), WARN, "PasswordAuthentication yes"),
        (_spec(cat, "KERN-02"), WARN, "kernel.dmesg_restrict = 0 ; l'accès d'autres comptes"),
        (_spec(cat, "FILE-01"), PASS, "Mode 640"),
    ])


def test_every_check_has_a_fix_for_its_system():
    assert {s.id for s in windows.catalog()} == set(remediation.WINDOWS)
    assert {s.id for s in linux.catalog()} == set(remediation.LINUX)


def test_risky_fixes_stay_commented():
    # Ce qui peut couper un accès ou faire perdre des données n'est jamais prêt à lancer.
    for ref in ("SSH-02", "AUTH-04", "NET-01", "WIN-AUTH-05", "WIN-DATA-01", "WIN-NET-07"):
        assert not remediation.fix_for(ref).auto, ref


def test_powershell_script_structure():
    text = remediation.to_powershell(windows_report())
    assert text.lstrip("﻿").startswith("# Script de correction HardAudit pour machine-test")
    # param() doit être la première instruction du script (seuls des commentaires avant).
    code = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    assert code[0] == "param([switch]$Simulation)"
    assert "Appliquer 'WIN-NET-01' 'Pare-feu Windows actif sur les trois profils' {" in text
    assert "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True" in text
    # Mesure risquée : seulement en commentaire.
    assert "#     Enable-BitLocker" in text
    assert not any(line.lstrip().startswith("Enable-BitLocker") for line in text.splitlines())
    # Un contrôle conforme n'apparaît pas.
    assert "WIN-AUTH-01" not in text
    # L'ordre suit le plan d'action : les échecs d'abord.
    assert text.index("WIN-NET-01 :") < text.index("WIN-NET-04 :")
    # Clé de registre : jamais New-Item -Force sans Test-Path (il effacerait les autres valeurs).
    assert "if (-not (Test-Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient'))" in text
    assert "2 mesure(s) prête(s), 1 à faire à la main" in text


def test_quotes_are_escaped():
    assert remediation._ps_quote("Nombre d'essais") == "'Nombre d''essais'"
    assert remediation._sh_quote("Nombre d'essais") == "'Nombre d'\\''essais'"
    assert remediation._ps_quote("a\nb") == "'a b'"


def test_shell_script_structure():
    text = remediation.to_shell(linux_report())
    assert text.startswith("#!/bin/sh\n")
    assert "appliquer 'SSH-01' 'Connexion SSH directe en root désactivée' <<'FIN'\nregler_sshd PermitRootLogin no\nFIN" in text
    assert "#     regler_sshd PasswordAuthentication no" in text
    assert "\nregler_sshd PasswordAuthentication no" not in text
    assert "FILE-01" not in text


def test_empty_report_gives_a_harmless_script():
    rep = _report("Linux", [(_spec(linux.catalog(), "SSH-01"), PASS, "ok")])
    assert "Aucun écart relevé : rien à corriger." in remediation.to_shell(rep)
    assert "0 mesure(s) prête(s), 0 à faire à la main" in remediation.to_shell(rep)


def test_explain_mentions_script():
    from hardaudit.report import explain
    assert "appliquée après confirmation" in explain(_spec(linux.catalog(), "SSH-01"))
    assert "à la main" in explain(_spec(linux.catalog(), "SSH-02"))


@pytest.mark.skipif(not shutil.which("sh") or sys.platform == "win32", reason="shell POSIX absent")
def test_shell_script_runs_in_simulation_without_changes(tmp_path):
    script = tmp_path / "corrections.sh"
    script.write_text(remediation.to_shell(linux_report()), encoding="utf-8")
    assert subprocess.run(["sh", "-n", str(script)]).returncode == 0
    out = subprocess.run(["sh", str(script), "--simulation"], capture_output=True, text=True, cwd=tmp_path)
    assert out.returncode == 0, out.stderr
    assert "Mode simulation" in out.stdout and "regler_sshd PermitRootLogin no" in out.stdout
    assert "SSH-02 : Authentification SSH par clé plutôt que par mot de passe. À faire à la main" in out.stdout
    assert sorted(p.name for p in tmp_path.iterdir()) == ["corrections.sh"]


@pytest.mark.skipif(not shutil.which("sh") or sys.platform == "win32", reason="shell POSIX absent")
def test_shell_helpers_edit_config_files(tmp_path):
    script = tmp_path / "c.sh"
    script.write_text(remediation.to_shell(linux_report()), encoding="utf-8")
    conf = tmp_path / "login.defs"
    conf.write_text("#PASS_MAX_DAYS\t99999\nUMASK 022\n")
    cmd = (f"set -- --simulation; . '{script}' >/dev/null; "
           f"regler_fichier '{conf}' PASS_MAX_DAYS 365; regler_fichier '{conf}' UMASK 027; regler_fichier '{conf}' UMASK 027")
    assert subprocess.run(["sh", "-c", cmd]).returncode == 0
    assert conf.read_text() == "PASS_MAX_DAYS 365\nUMASK 027\n"
    # La sauvegarde garde la version d'origine, même après plusieurs modifications.
    assert (tmp_path / "login.defs.avant-hardaudit").read_text() == "#PASS_MAX_DAYS\t99999\nUMASK 022\n"


def _powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


@pytest.mark.skipif(not _powershell(), reason="PowerShell absent")
def test_powershell_script_parses_and_runs_in_simulation(tmp_path):
    script = tmp_path / "corrections.ps1"
    script.write_text(remediation.to_powershell(windows_report()), encoding="utf-8-sig")
    parse = ("$e = $null; [System.Management.Automation.Language.Parser]::ParseFile("
             f"'{script}', [ref]$null, [ref]$e) | Out-Null; $e.Count")
    out = subprocess.run([_powershell(), "-NoProfile", "-NonInteractive", "-Command", parse],
                         capture_output=True, text=True)
    assert out.stdout.strip() == "0", out.stdout + out.stderr
    out = subprocess.run([_powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                          "-File", str(script), "-Simulation"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert out.returncode == 0, out.stdout + out.stderr
    # La console Windows n'écrit pas forcément en UTF-8 : on ne compare que de l'ASCII.
    assert "Set-NetFirewallProfile" in out.stdout and "Simulation termin" in out.stdout


# ---------------------------------------------------------------- CLI

@pytest.mark.skipif(sys.platform == "win32", reason="permissions Unix (chmod) absentes sous Windows")
def test_cli_corrections(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\n")
    script = tmp_path / "corrections.sh"
    page = tmp_path / "rapport.html"
    assert cli.main(["--root", str(root), "-o", str(page), "--corrections", str(script)]) == 1
    assert "AUTH-02" in script.read_text(encoding="utf-8") and page.exists()
    assert "rien n'a été modifié" in capsys.readouterr().out
    # -o avec l'extension .sh : le script seul
    only = tmp_path / "seul.sh"
    assert cli.main(["--root", str(root), "-o", str(only)]) == 1
    assert only.read_text(encoding="utf-8").startswith("#!/bin/sh")
    # Un script PowerShell n'a pas de sens pour corriger Linux.
    assert cli.main(["--root", str(root), "--corrections", str(tmp_path / "x.ps1")]) == 2
    assert not (tmp_path / "x.ps1").exists()


def test_cli_powershell_script_has_bom(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows, "_ps", lambda command: None)   # tout « non vérifiable »
    out = tmp_path / "corrections.ps1"
    cli.main(["-o", str(out), "--min-score", "0"])
    assert out.read_bytes().startswith(b"\xef\xbb\xbf")
    assert "Aucun écart relevé" in out.read_text(encoding="utf-8-sig")
