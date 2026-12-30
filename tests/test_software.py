"""Tests des logiciels pas à jour : sorties simulées, aucun accès réseau."""

import io
import json
import os
import shutil
from datetime import date

import pytest

from hardaudit import cli, linux, software, windows
from hardaudit.core import FAIL, PASS, SKIP, WARN, run_checks
from hardaudit.software import Update

WINGET_EN = (
    "\r   - \r   \\ \r                    \r"
    "Name                      Id                  Version    Available  \r\n"
    "--------------------------------------------------------------------\r\n"
    "7-Zip 23.01 (x64)         7zip.7zip           23.01      26.00      \r\n"
    "Mozilla Firefox (x64 fr)  Mozilla.Firefox     140.0      146.0      \r\n"
    "Outil démo                Demo.Outil          < 1.2.0    1.3.0      \r\n"
    "3 upgrades available.\r\n"
    "\r\n"
    "The following packages have an upgrade available, but require explicit targeting for upgrade:\r\n"
    "Name     Id               Version Available\r\n"
    "-------------------------------------------\r\n"
    "Discord  Discord.Discord  1.0.9   1.0.12\r\n")
WINGET_FR = (
    "Nom                Identifiant  Version  Disponible  Source\n"
    "-----------------------------------------------------------\n"
    "7-Zip 23.01 (x64)  7zip.7zip    23.01    26.00       winget\n"
    "1 mises à niveau disponibles.\n")

KEV = [
    {"cveID": "CVE-2025-0411", "vendorProject": "7-Zip", "product": "7-Zip", "dateAdded": "2025-02-06"},
    {"cveID": "CVE-2024-0001", "vendorProject": "Mozilla", "product": "Firefox and Thunderbird", "dateAdded": "2024-01-01"},
    {"cveID": "CVE-2025-0002", "vendorProject": "Mozilla", "product": "Firefox", "dateAdded": "2025-01-01"},
    {"cveID": "CVE-2025-0003", "vendorProject": "Google", "product": "Chromium V8", "dateAdded": "2025-01-01"},
    {"cveID": "CVE-2025-0004", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2025-01-01"},
    {"cveID": "CVE-2025-0006", "vendorProject": "Microsoft", "product": "SQL Server", "dateAdded": "2025-01-01"},
    {"cveID": "CVE-2025-0005", "vendorProject": "Autre", "product": "Agent", "dateAdded": "2025-01-01"},
]


def test_winget_tables_in_english_and_french():
    updates = software.parse_winget(WINGET_EN)
    assert [u.package for u in updates] == ["7zip.7zip", "Mozilla.Firefox", "Demo.Outil", "Discord.Discord"]
    assert updates[0] == Update("7-Zip 23.01 (x64)", "7zip.7zip", "23.01", "26.00")
    assert updates[2].current == "< 1.2.0"
    assert software.parse_winget(WINGET_FR) == [Update("7-Zip 23.01 (x64)", "7zip.7zip", "23.01", "26.00")]


def test_winget_without_table_or_unreadable():
    assert software.parse_winget("Aucun package installé correspondant.\n") == []
    assert software.parse_winget("A  B  C  D\n--------------\nn'importe quoi\n") is None


@pytest.mark.parametrize("ran,expected", [
    (None, str), ((0x8A150014, ""), list), ((-1978335212, ""), list), ((0x8A15000F, "erreur"), str),
    ((0, WINGET_FR), list), ((0, "A  B  C  D\n--------------\n?\n"), str)])
def test_windows_updates_outcomes(monkeypatch, ran, expected):
    monkeypatch.setattr(software, "_run", lambda command: ran)
    assert isinstance(software.windows_updates(), expected)


def test_apt_simulation():
    out = ("Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.20 Ubuntu:22.04/jammy-updates, "
           "Ubuntu:22.04/jammy-security [amd64])\n"
           "Inst nouvelle-dependance (1.0 Ubuntu:22.04/jammy [amd64])\n"
           "Inst nano [6.2-1] (6.2-2 Ubuntu:22.04/jammy-updates [amd64])\nConf libssl3 (x)\n")
    assert [(u.name, u.security) for u in software.parse_apt(out)] == [("libssl3", True), ("nano", False)]


def test_apt_says_nothing_from_a_stale_index(tmp_path, monkeypatch):
    monkeypatch.setattr(software.shutil, "which", lambda name: name if name == "apt-get" else None)
    monkeypatch.setattr(software, "_run", lambda command: (0, ""))
    assert software.apt_index_age(tmp_path) is None
    index = tmp_path / "archive.ubuntu.com_dists_jammy_InRelease"
    index.write_text("x")
    assert software.apt_index_age(tmp_path) == 0
    for age, expected in ((None, str), (30, str), (1, list)):
        monkeypatch.setattr(software, "apt_index_age", lambda: age)
        assert isinstance(software.linux_updates(), expected)


def test_dnf_check_update():
    out = "\nopenssl-libs.x86_64   1:3.2.2-6.el9   baseos\nnano.x86_64  5.6.1-6.el9  baseos\nObsoleting Packages\nold.noarch 1 x\n"
    updates = software.parse_dnf(out, {"openssl-libs"})
    assert [(u.name, u.security) for u in updates] == [("openssl-libs", True), ("nano", False)]


@pytest.mark.parametrize("name,package,expected", [
    ("7-Zip 23.01 (x64)", "7zip.7zip", ["CVE-2025-0411"]),
    ("Mozilla Firefox (x64 fr)", "Mozilla.Firefox", ["CVE-2025-0002", "CVE-2024-0001"]),   # la plus récente d'abord
    ("Google Chrome", "Google.Chrome", ["CVE-2025-0003"]),
    ("Brave", "Brave.Brave", ["CVE-2025-0003"]),
    ("Microsoft Edge WebView2 Runtime", "Microsoft.EdgeWebView2Runtime", None),
    ("Microsoft Windows Desktop Runtime", "Microsoft.DotNet.DesktopRuntime.8", None),      # pas Windows lui-même
    ("Microsoft ODBC Driver 17 for SQL Server", "Microsoft.msodbcsql.17", None),           # composant, pas le serveur
    ("Razer Agent", "Razer.Agent", None),                                                  # autre éditeur
])
def test_kev_matching(name, package, expected):
    u = Update(name, package, "1", "2")
    assert software.exploited([u], KEV, date(2026, 12, 30)).get(u) == expected


def test_old_flaws_do_not_flag_a_recent_version():
    openssl = Update("OpenSSL 3.6.5 (64-bit)", "ShiningLight.OpenSSL", "3.6.5", "4.1.1")
    heartbleed = {"cveID": "CVE-2014-0160", "vendorProject": "OpenSSL", "product": "OpenSSL", "dateAdded": "2022-05-04"}
    assert software.exploited([openssl], [heartbleed], date(2026, 12, 30)) == {}


@pytest.fixture
def in_2026(monkeypatch):
    monkeypatch.setattr(software, "_recent", lambda entry, today: True)


def test_verdicts(in_2026):
    seven, other = Update("7-Zip", "7zip.7zip", "23", "26"), Update("Outil", "Demo.Outil", "1", "2")
    assert software.judge([], KEV)[0] == PASS
    assert software.judge("winget absent", None) == (SKIP, "winget absent")
    status, evidence = software.judge([other, seven], KEV)
    assert status == FAIL and evidence.index("7-Zip (23 -> 26), CVE-2025-0411") < evidence.index("Outil (1 -> 2)")
    assert software.judge([other], KEV)[0] == WARN
    status, evidence = software.judge([seven], None)
    assert status == WARN and "Catalogue CISA injoignable" in evidence
    assert software.judge([Update("libssl3", "libssl3", "1", "2", security=True)], KEV)[0] == FAIL


def test_kev_download(monkeypatch):
    seen = []

    def answer(body):
        def urlopen(request, timeout):
            seen.append(request)
            return io.BytesIO(body)
        monkeypatch.setattr(software.urllib.request, "urlopen", urlopen)
    answer(json.dumps({"vulnerabilities": KEV}).encode())
    assert software.fetch_kev() == KEV
    assert seen[0].data is None and "?" not in seen[0].full_url      # rien n'est envoyé
    answer(b"<html>")
    assert software.fetch_kev() is None

    def down(request, timeout):
        raise OSError("réseau coupé")
    monkeypatch.setattr(software.urllib.request, "urlopen", down)
    assert software.fetch_kev() is None


def test_network_is_never_used_without_the_option(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("accès réseau sans --logiciels")
    monkeypatch.setattr(software, "_run", forbidden)
    monkeypatch.setattr(software, "fetch_kev", forbidden)
    for check in (linux.checks("/")[-1], windows.checks()[-1]):
        result = run_checks([check], "OS", "pc").results[0]
        assert result.status == SKIP and "--logiciels" in result.evidence


def test_cli_option_reaches_the_check(monkeypatch, capsys, in_2026):
    monkeypatch.setattr(cli.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows, "_ps", lambda command: None)
    monkeypatch.setattr(software, "windows_updates", lambda: [Update("7-Zip", "7zip.7zip", "23", "26")])
    monkeypatch.setattr(software, "fetch_kev", lambda: KEV)
    assert cli.main(["--logiciels", "--sans-historique"]) == 1
    assert "CVE-2025-0411" in capsys.readouterr().out


@pytest.mark.skipif(not os.environ.get("CI") or not (shutil.which("winget") or shutil.which("apt-get")),
                    reason="vraie machine de CI seulement")
def test_real_package_manager_answers():
    updates = software.windows_updates() if os.name == "nt" else software.linux_updates()
    if isinstance(updates, str) and "apt update" in updates:
        pytest.skip(updates)
    assert isinstance(updates, list), updates
    assert all(u.package and u.available for u in updates)


@pytest.mark.skipif(not os.environ.get("CI"), reason="vraie machine de CI seulement (accès réseau)")
def test_real_kev_catalogue_has_the_expected_shape():
    kev = software.fetch_kev()
    if kev is None:
        pytest.skip("catalogue CISA injoignable depuis la CI")
    assert len(kev) > 1000 and all(e.get("cveID") and e.get("vendorProject") and e.get("product") for e in kev)
    assert software.exploited([Update("7-Zip 23.01 (x64)", "7zip.7zip", "23.01", "26.00")], kev, date(2026, 12, 30))
