"""Tests des contrôles Windows avec des réponses PowerShell simulées.

Aucun PowerShell n'est lancé : on remplace `_ps` par un dictionnaire de réponses.
Ça permet de tester sous Linux, et surtout de vérifier les cas d'échec qu'on
ne peut pas provoquer sur un PC correctement configuré.
"""

import pytest

from hardaudit import windows
from hardaudit.core import FAIL, PASS, SKIP, WARN, run_checks

# `net accounts` sur un Windows en français. Seul l'ordre des lignes compte.
NET_ACCOUNTS_FR = """Durée après laquelle forcer la fermeture de session :  Jamais
Durée de vie minimale du mot de passe (jours) :         0
Durée de vie maximale du mot de passe (jours) :         42
Longueur minimale du mot de passe :                     {length}
Nombre de mots de passe antérieurs à conserver :        Aucun
Seuil de verrouillage :                                 {lockout}
Durée du verrouillage (min) :                           10
Fenêtre d'observation du verrouillage (min) :           10
Rôle de l'ordinateur :                                  STATION
La commande s'est terminée correctement."""

NET_ACCOUNTS_EN = """Force user logoff how long after time expires?:       Never
Minimum password age (days):                          0
Maximum password age (days):                          42
Minimum password length:                              14
Length of password history maintained:                None
Lockout threshold:                                    5
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
Computer role:                                        WORKSTATION
The command completed successfully."""

RUN = "HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
STARTUP_DIR = "C:\\Users\\clem\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
PY = "C:\\Users\\clem\\AppData\\Local\\Programs\\Python\\Python312\\pythonw.exe"


def rows(marker, *lines):
    return "\n".join([marker] + ["\t".join(line) for line in lines])


# PC de joueur ordinaire : lanceurs et utilitaires signés, certains installés dans AppData.
STARTUP_GOOD = rows(
    "#demarrage",
    (RUN, "Discord", '"C:\\Users\\clem\\AppData\\Local\\Discord\\Update.exe" --processStart Discord.exe',
     "C:\\Users\\clem\\AppData\\Local\\Discord\\Update.exe", "Valid", "Discord Inc.", ""),
    (RUN, "RiotClient", '"C:\\Riot Games\\Riot Client\\RiotClientServices.exe" --launch-background-mode',
     "C:\\Riot Games\\Riot Client\\RiotClientServices.exe", "Valid", "Riot Games, Inc.", ""),
    (RUN, "Medal", '"C:\\Users\\clem\\AppData\\Local\\Medal\\update.exe" --processStart Medal.exe',
     "C:\\Users\\clem\\AppData\\Local\\Medal\\update.exe", "NotSigned", "", "off"),
    (RUN, "SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe",
     "C:\\WINDOWS\\system32\\SecurityHealthSystray.exe", "Systeme", "", ""),
    (STARTUP_DIR, "serveur.lnk", f'"{PY}" C:\\Users\\clem\\Documents\\dojo\\serveur.py', PY, "Valid",
     "Python Software Foundation", ""),
    ("winlogon", "Shell", "explorer.exe"),
    ("winlogon", "Userinit", "C:\\Windows\\system32\\userinit.exe,"),
)
TASKS_GOOD = rows(
    "#taches",
    ("\\Microsoft\\Windows\\Defrag\\", "ScheduledDefrag", '"%windir%\\system32\\defrag.exe" -c -h -o',
     "C:\\WINDOWS\\system32\\defrag.exe", "Systeme", "", ""),
    ("\\", "OverwolfUpdaterTask", '"C:\\Program Files (x86)\\Overwolf\\OverwolfUpdater.exe" --task',
     "C:\\Program Files (x86)\\Overwolf\\OverwolfUpdater.exe", "Valid", "Overwolf Ltd", ""),
    ("\\Razer\\", "Razer Synapse Updater", '"C:\\Program Files (x86)\\Razer\\RazerUpdater.exe" ',
     "C:\\Program Files (x86)\\Razer\\RazerUpdater.exe", "Valid", "Razer USA Ltd.", ""),
)
SERVICES_GOOD = rows(
    "#services",
    ("service", "Dnscache", "C:\\Windows\\system32\\svchost.exe -k NetworkService -p",
     "C:\\Windows\\system32\\svchost.exe", "Systeme", "", ""),
    ("service", "vgc", '"C:\\Program Files\\Riot Vanguard\\vgc.exe"', "C:\\Program Files\\Riot Vanguard\\vgc.exe",
     "Valid", "Riot Games, Inc.", ""),
)

GOOD = {
    "WIN-NET-01": "", "WIN-NET-02": "False", "WIN-NET-03": "1;1", "WIN-NET-04": "0", "WIN-NET-05": "",
    "WIN-NET-06": "#ports\ntcp;135\ntcp;445\ntcp;7680\nudp;5353\nudp;137",
    "WIN-NET-07": "#partages\nEquipe;Change;S-1-5-21-111-222-333-1001",
    "WIN-AUTH-07": "#comptes\nAdministrateur;12;300",
    "WIN-AV-01": "True", "WIN-AV-02": "#exclusions", "WIN-AV-03": "0", "WIN-AV-04": "True", "WIN-AV-05": "RequireAdmin",
    "WIN-AUTH-01": "1", "WIN-AUTH-02": "False",
    "WIN-AUTH-03": NET_ACCOUNTS_FR.format(length=12, lockout=10),
    "WIN-AUTH-04": NET_ACCOUNTS_FR.format(length=12, lockout=10),
    "WIN-AUTH-05": "1", "WIN-AUTH-06": "600",
    "WIN-PATCH-01": "12", "WIN-PATCH-02": "Manual",
    "WIN-SYS-01": "True", "WIN-SYS-02": "1", "WIN-SYS-03": "Disabled", "WIN-SYS-04": "255",
    "WIN-DATA-01": "On", "WIN-LOG-01": "1",
    "WIN-PERS-01": STARTUP_GOOD, "WIN-PERS-02": TASKS_GOOD, "WIN-PERS-03": SERVICES_GOOD,
}

BAD = {
    "WIN-NET-01": ("Public", FAIL), "WIN-NET-02": ("True", FAIL), "WIN-NET-03": ("0;0", FAIL),
    "WIN-NET-04": ("", WARN), "WIN-NET-05": ("Private,Public", FAIL),
    "WIN-NET-06": ("#ports\ntcp;135\ntcp;23", FAIL),
    "WIN-NET-07": ("#partages\nPublic;Full;S-1-1-0", FAIL),
    "WIN-AUTH-07": ("#comptes\ntest;;400", WARN),
    "WIN-AV-01": ("False", FAIL), "WIN-AV-02": ("#exclusions\ndossier\tC:\\Jeux\\Anticheat", WARN), "WIN-AV-03": ("30", FAIL),
    "WIN-AV-04": ("False", FAIL), "WIN-AV-05": ("Off", FAIL),
    "WIN-AUTH-01": ("0", FAIL), "WIN-AUTH-02": ("True", FAIL),
    "WIN-AUTH-03": (NET_ACCOUNTS_FR.format(length=0, lockout="Jamais"), FAIL),
    "WIN-AUTH-04": (NET_ACCOUNTS_FR.format(length=0, lockout="Jamais"), FAIL),
    "WIN-AUTH-05": ("4", WARN), "WIN-AUTH-06": ("", WARN),
    "WIN-PATCH-01": ("200", FAIL), "WIN-PATCH-02": ("Disabled", FAIL),
    "WIN-SYS-01": ("False", FAIL), "WIN-SYS-02": ("", WARN), "WIN-SYS-03": ("Enabled", FAIL),
    "WIN-SYS-04": ("", WARN), "WIN-DATA-01": ("Off", FAIL), "WIN-LOG-01": ("", WARN),
    "WIN-PERS-01": (STARTUP_GOOD + "\n" + "\t".join((RUN, "Updater", "powershell -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0A",
                                                    "C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                                    "Systeme", "", "")), FAIL),
    "WIN-PERS-02": (TASKS_GOOD + "\n" + "\t".join(("\\Microsoft\\Windows\\Update\\", "WinUpdateCheck",
                                                  '"C:\\Users\\clem\\AppData\\Local\\Temp\\svch0st.exe"',
                                                  "C:\\Users\\clem\\AppData\\Local\\Temp\\svch0st.exe",
                                                  "NotSigned", "", "")), FAIL),
    "WIN-PERS-03": (SERVICES_GOOD + "\n" + "\t".join(("service", "MonAgent", "C:\\Program Files\\Mon Outil\\agent.exe -service",
                                                     "C:\\Program Files\\Mon Outil\\agent.exe", "Valid", "Éditeur", "")), WARN),
}


def fake_ps(answers: dict):
    """Fabrique un faux `_ps` qui répond selon la commande posée."""
    by_command = {command: answers[spec.id] for spec, command, _ in windows._CHECKS
                  if spec.id in answers and command != "net accounts"}
    net = next((v for k, v in answers.items() if k in ("WIN-AUTH-03", "WIN-AUTH-04")), None)

    def _ps(command):
        if command == "net accounts":
            return net
        return by_command.get(command)
    return _ps


def audit(monkeypatch, answers):
    monkeypatch.setattr(windows, "_ps", fake_ps(answers))
    report = run_checks(windows.checks(), "Windows test", "pc", workers=4)
    return report, {r.id: r.status for r in report.results}


def test_fixtures_cover_every_check():
    ids = {s.id for s in windows.catalog()} - {"WIN-PATCH-03"}   # logiciels : voir test_software.py
    assert ids == set(GOOD) == set(BAD)


def test_well_configured_pc_scores_100(monkeypatch):
    report, status = audit(monkeypatch, GOOD)
    assert {k: v for k, v in status.items() if v != PASS} == {"WIN-PATCH-03": SKIP}   # pas demandé, donc pas compté
    assert report.score == 100


@pytest.mark.parametrize("ref", sorted(BAD))
def test_each_check_detects_its_problem(monkeypatch, ref):
    answer, expected = BAD[ref]
    _, status = audit(monkeypatch, {**GOOD, ref: answer} if not ref.startswith("WIN-AUTH-0")
                      or ref not in ("WIN-AUTH-03", "WIN-AUTH-04")
                      else {**GOOD, "WIN-AUTH-03": answer, "WIN-AUTH-04": answer})
    assert status[ref] == expected


def test_failed_powershell_is_skipped_not_failed(monkeypatch):
    monkeypatch.setattr(windows, "_ps", lambda command: None)
    report = run_checks(windows.checks(), "Windows test", "pc")
    assert {r.status for r in report.results} == {SKIP}
    assert report.score == 0 and report.counts[FAIL] == 0


def test_net_accounts_is_language_independent():
    assert windows.judge_min_password_length(NET_ACCOUNTS_EN)[0] == PASS
    assert windows.judge_lockout(NET_ACCOUNTS_EN)[0] == PASS
    assert windows.judge_min_password_length(NET_ACCOUNTS_FR.format(length=8, lockout=5))[0] == WARN
    assert windows.judge_min_password_length("n'importe quoi")[0] == SKIP


def test_rdp_cases():
    assert windows.judge_rdp("1;0")[0] == PASS      # désactivé
    assert windows.judge_rdp("0;1")[0] == PASS      # activé avec NLA
    assert windows.judge_rdp("0;0")[0] == FAIL      # activé sans NLA
    assert windows.judge_rdp(";")[0] == SKIP


def test_age_thresholds():
    judge = windows.max_days("Âge", 3, 7)
    assert [judge(v)[0] for v in ("0", "3", "5", "8", "")] == [PASS, PASS, WARN, FAIL, SKIP]


def test_catalog_ids_are_unique_and_documented():
    specs = windows.catalog()
    assert len({s.id for s in specs}) == len(specs)
    for s in specs:
        assert s.id.startswith("WIN-") and len(s.why) > 40 and s.fix and s.reference


def test_powershell_v2_feature_states():
    judge = windows.judge_feature_disabled
    assert judge("Absent")[0] == PASS       # retirée des Windows récents
    assert judge("Disabled")[0] == PASS
    assert judge("Enabled")[0] == FAIL
    assert judge("NoAdmin")[0] == SKIP and judge("")[0] == SKIP


def test_listeners_windows_base_ports_are_not_reported():
    assert windows.judge_listeners_win("#ports\ntcp;135\ntcp;139\ntcp;445\nudp;137")[0] == PASS
    status, evidence = windows.judge_listeners_win("#ports\ntcp;445\ntcp;3389\ntcp;5900")
    assert status == WARN and "3389/tcp (Bureau à distance)" in evidence and "445" not in evidence.split(".")[0]
    assert windows.judge_listeners_win("")[0] == SKIP          # liste impossible à obtenir


# Réponse proche du premier audit réel : 41 ports, dont un site local en Python.
REAL_PC_PORTS = "\n".join(
    ["#ports",
     r'tcp;8080;4242;pythonw.exe;;"C:\Users\c\AppData\Local\Python\pythonw.exe" "C:\Users\c\site\serveur.py"',
     r'tcp;8443;4242;pythonw.exe;;"C:\Users\c\AppData\Local\Python\pythonw.exe" "C:\Users\c\site\serveur.py"',
     "tcp;135;1100;svchost.exe;RpcEptMapper,RpcSs;", "tcp;445;4;System;;",
     "tcp;5040;6000;svchost.exe;CDPSvc;", "tcp;7680;7000;svchost.exe;DoSvc;",
     "tcp;49664;900;lsass.exe;;", "tcp;49665;800;wininit.exe;;", "tcp;49666;1500;svchost.exe;EventLog;",
     "tcp;49667;1600;svchost.exe;Schedule;", "tcp;49668;2900;spoolsv.exe;Spooler;", "tcp;49669;880;services.exe;;",
     "udp;5353;2000;svchost.exe;Dnscache;", "udp;5355;2000;svchost.exe;Dnscache;", "udp;1900;3000;svchost.exe;SSDPSRV;",
     "udp;3702;3100;svchost.exe;FDResPub;", "udp;123;3200;svchost.exe;W32Time;", "udp;137;4;System;;",
     "udp;500;3300;svchost.exe;IKEEXT;", "udp;4500;3300;svchost.exe;IKEEXT;"]
    + [f"udp;{50000 + i};5000;chrome.exe;;C:\\chrome.exe --type=utility" for i in range(21)])


def test_real_pc_ports_point_at_the_python_site():
    listeners = windows.parse_listeners_win(REAL_PC_PORTS)
    assert listeners[("tcp", 8080)] == "pythonw.exe (serveur.py)"
    assert listeners[("tcp", 7680)] == "svchost.exe (DoSvc)"
    status, evidence = windows.judge_listeners_win(REAL_PC_PORTS)
    assert status == PASS
    assert evidence.startswith("Aucun service à risque connu. À examiner : pythonw.exe (serveur.py) sur 8080/tcp, 8443/tcp.")
    assert "38 port(s) ouvert(s)" in evidence and "dont 36 habituel(s)" in evidence
    assert "chrome" not in evidence and "49664" not in evidence and "administrateur" not in evidence


def test_listener_program_details():
    # IPv4 et IPv6 sur le même port : la ligne qui nomme le programme l'emporte
    out = "#ports\ntcp;3389;0;;;\ntcp;3389;1234;svchost.exe;TermService;"
    status, evidence = windows.judge_listeners_win(out)
    assert status == WARN and "svchost.exe (TermService) sur 3389/tcp (Bureau à distance)" in evidence
    # port RPC dynamique ouvert par un programme qui n'est pas du système : à examiner
    status, evidence = windows.judge_listeners_win("#ports\ntcp;50123;77;agent.exe;;C:\\agent.exe")
    assert "À examiner : agent.exe sur 50123/tcp" in evidence
    # sans droits, le nom manque : on le dit, avec le conseil
    evidence = windows.judge_listeners_win("#ports\ntcp;9000;66;;;")[1]
    assert "programme non identifié" in evidence and "administrateur" in evidence


def test_listeners_command_avoids_double_quotes():
    # powershell.exe -Command reçoit la commande comme un argument : des guillemets doubles
    # imbriqués y sont mal transmis par Windows. La commande n'en contient donc aucun.
    command = next(c for s, c, _ in windows._CHECKS if s.id == "WIN-NET-06")
    assert '"' not in command and "OwningProcess" in command and "CommandLine" in command


@pytest.mark.parametrize("out,expected", [
    ("#partages", PASS),                                          # aucun partage
    ("#partages\nDocs;Read;S-1-1-0", WARN),                       # Tout le monde en lecture
    ("#partages\nDocs;Change;S-1-5-32-546", FAIL),                # Invités en modification
    ("#partages\nDocs;Read;S-1-5-7\nDocs;Full;S-1-1-0", FAIL),
    ("#partages\nDocs;Full;S-1-5-32-544", PASS),                  # Administrateurs
    ("Accès refusé", SKIP),
])
def test_share_permissions(out, expected):
    assert windows.judge_shares(out)[0] == expected


@pytest.mark.parametrize("out,expected", [
    ("#comptes", PASS),                          # seul l'utilisateur courant est actif
    ("#comptes\nclem2;5;40", PASS),
    ("#comptes\nancien;120;400", WARN),          # plus de 90 jours sans connexion
    ("#comptes\nnouveau;;10", PASS),             # jamais connecté mais créé il y a 10 jours
    ("#comptes\ntest;;", PASS),                  # âge inconnu : dans le doute, on ne signale pas
    ("", SKIP),
])
def test_inactive_local_accounts(out, expected):
    assert windows.judge_inactive_win(out)[0] == expected


# --- http.sys : ports tenus par System (PID 4) -------------------------------

NETSH_EN = r"""
Snapshot of HTTP service state (Request Queue View):
-----------------------------------------------------

Request queue name: Request queue is unnamed.
    Version: 2.0
    State: Active
    Request queue 503 verbosity level: Basic
    Max requests: 1000
    Number of active processes attached: 1
    Processes:
        ID: 4560, image: C:\Users\demo\AppData\Local\Medal\app-4.2\MedalEncoder.exe
    Registered URLs:
        HTTP://LOCALHOST:12665/

Request queue name: Request queue is unnamed.
    Version: 2.0
    State: Active
    Number of active processes attached: 1
    Processes:
        ID: 7012, image: C:\Program Files\Agent\agent.exe
    Registered URLs:
        HTTP://+:8095/API/
        HTTP://LOCALHOST:8095/

Request queue name: Request queue is unnamed.
    Version: 2.0
    State: Active
    Number of active processes attached: 0
    Registered URLs:
        HTTP://*:5357/0E9B1D02-0000-0000-0000-000000000000/
"""

# Même chose sur un Windows en français : seuls les libellés changent.
NETSH_FR = r"""
Instantané de l'état du service HTTP (vue de la file d'attente de demandes) :
------------------------------------------------------------------------------

Nom de la file d'attente de demandes : La file d'attente de demandes n'a pas de nom.
    Version : 2.0
    État : Actif
    Nombre de processus actifs attachés : 1
    Processus :
        ID : 4560, image : C:\Users\démo\AppData\Local\Medal\app-4.2\MedalEncoder.exe
    URL inscrites :
        HTTP://LOCALHOST:12665/
"""


def ports_with_netsh(netsh: str) -> str:
    return "\n".join(["#ports", "tcp;12665;4;System;;", "tcp;8095;4;System;;", "tcp;5357;4;System;;",
                      "tcp;2869;4;System;;", "tcp;9999;4;System;;", "#httpsys", netsh, "#fin"])


def test_parse_httpsys_is_language_independent():
    en = windows.parse_httpsys(NETSH_EN.splitlines())
    assert en[12665] == (["MedalEncoder.exe"], True)
    assert en[8095] == (["agent.exe"], False)          # aussi inscrit sur + : pas seulement local
    assert en[5357] == ([], False)                      # file sans processus : pas d'attribution au voisin
    assert windows.parse_httpsys(NETSH_FR.splitlines()) == {12665: (["MedalEncoder.exe"], True)}


@pytest.mark.parametrize("netsh", [NETSH_EN, NETSH_FR])
def test_system_ports_show_the_real_program(netsh):
    listeners = windows.parse_listeners_win(ports_with_netsh(netsh))
    assert listeners[("tcp", 12665)] == "MedalEncoder.exe (via http.sys)"
    assert listeners[("tcp", 9999)] == "System"         # aucune inscription http.sys : inchangé
    status, evidence = windows.judge_listeners_win(ports_with_netsh(netsh))
    assert status == PASS
    low = evidence.split("faible priorité")[1]
    assert "MedalEncoder.exe (via http.sys) sur 12665/tcp" in low and "limitée à localhost" in low
    main = evidence.split("faible priorité")[0]
    assert "9999/tcp" in main and "12665" not in main


def test_system_port_exposed_through_httpsys_is_not_low_priority():
    evidence = windows.judge_listeners_win(ports_with_netsh(NETSH_EN))[1]
    main = evidence.split("faible priorité")[0]
    assert "agent.exe (via http.sys) sur 8095/tcp" in main


def test_netsh_failure_changes_nothing():
    out = "#ports\ntcp;12665;4;System;;\n#httpsys\nAccès refusé.\n#fin"
    assert windows.parse_listeners_win(out) == {("tcp", 12665): "System"}
    assert "faible priorité" not in windows.judge_listeners_win(out)[1]


def test_listeners_command_never_ends_on_netsh():
    command = next(c for s, c, _ in windows._CHECKS if s.id == "WIN-NET-06")
    assert "netsh http show servicestate view=requestq" in command
    assert command.rstrip().endswith("'#fin'")


# --- Exclusions de l'antivirus ------------------------------------------------

@pytest.mark.parametrize("lines,expected,shown", [
    ([], PASS, "Aucune exclusion"),
    (["dossier\tD:\\Projets\\build"], WARN, "dossier D:\\Projets\\build"),
    (["processus\tC:\\Outils\\compilateur.exe"], WARN, "processus C:\\Outils\\compilateur.exe"),
    (["ip\t192.168.1.10"], WARN, "adresse IP 192.168.1.10"),
    (["extension\t.log"], WARN, "extension .log"),
    (["extension\texe"], FAIL, "extension exe"),
    (["extension\t*.ps1"], FAIL, "extension *.ps1"),
    (["dossier\tC:\\"], FAIL, "dossier C:\\"),
    (["dossier\tC:\\Users\\clem"], FAIL, "clem"),
    (["dossier\tC:\\Users\\clem\\Downloads\\"], FAIL, "Downloads"),
    (["dossier\tC:\\Users\\clem\\AppData\\Local\\Temp\\*"], FAIL, "Temp"),
    (["dossier\tC:\\Users\\clem\\AppData\\Local\\Medal"], WARN, "Medal"),
    (["dossier\t%TEMP%"], FAIL, "%TEMP%"),
    (["processus\tpowershell.exe"], FAIL, "powershell.exe"),
])
def test_defender_exclusions(lines, expected, shown):
    status, evidence = windows.judge_exclusions("\n".join(["#exclusions", *lines]))
    assert status == expected and shown in evidence


def test_defender_exclusions_separate_dangerous_from_ordinary():
    status, evidence = windows.judge_exclusions("#exclusions\nextension\texe\ndossier\tD:\\build")
    assert status == FAIL
    assert evidence.index("extension exe") < evidence.index("Autres exclusions") < evidence.index("D:\\build")


def test_defender_exclusions_hidden_without_admin():
    # Defender rend cette phrase comme si c'était une exclusion : ne pas la compter.
    out = "#exclusions\ndossier\tN/A: Must be an administrator to view exclusions"
    assert windows.judge_exclusions(out)[0] == SKIP
    assert windows.judge_exclusions("")[0] == SKIP
