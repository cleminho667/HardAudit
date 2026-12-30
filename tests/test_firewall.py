"""Tests du croisement ports en écoute / pare-feu, sur règles simulées."""

import os
import subprocess

import pytest

from hardaudit import linux, windows
from hardaudit.core import FAIL, PASS, REVIEW_MARK, WARN
from hardaudit.firewall import UfwFirewall

PY = r"C:\Python312\pythonw.exe"
ON = ["1\tTrue\t0\tFalse", "2\tTrue\t0\tFalse", "4\tTrue\t0\tFalse"]


def answer(ports, rules, profiles=ON, paths=(f"42\t{PY}", "77\tC:\\agent.exe", "900\tC:\\Windows\\System32\\svchost.exe")):
    return "\n".join(["#ports", *ports, "#chemins", *paths, "#profils", *profiles, "#regles", *rules, "#httpsys", "#fin"])


def rule(ports="*", program="", action=1, proto=6, service="", profiles=0x7FFFFFFF):
    return "\t".join(map(str, (action, proto, ports, program, service, profiles)))


SITE = f'tcp;8080;42;pythonw.exe;;"{PY}" serveur.py'


@pytest.mark.parametrize("rules,reachable", [
    ([], False),                                                    # rien ne l'autorise : bloqué par défaut
    ([rule("8080")], True),
    ([rule("80,8000-8100")], True),
    ([rule("81")], False),
    ([rule(program=PY.upper())], True),                             # la casse ne compte pas
    ([rule(program="C:\\autre.exe")], False),
    ([rule(proto=17)], False),
    ([rule("*", proto=256)], True),
    ([rule("8080"), rule("8080", action=0)], False),                # le blocage l'emporte
    ([rule("RPC")], False),
    ([rule("8080", service="TermService")], False),                 # réservé à un autre service
])
def test_windows_rule_matching(rules, reachable):
    status, evidence = windows.judge_listeners_win(answer([SITE], rules))
    assert status == PASS
    assert (REVIEW_MARK in evidence) == reachable
    assert ("Bloqué par le pare-feu : pythonw.exe (serveur.py) sur 8080/tcp" in evidence) != reachable


def test_windows_profiles():
    evidence = windows.judge_listeners_win(answer([SITE], [rule("8080", profiles=2)]))[1]
    assert "joignable à travers le pare-feu (réseau privé) : pythonw.exe (serveur.py) sur 8080/tcp" in evidence
    off = [ON[0], ON[1], "4\tFalse\t0\tFalse"]                      # pare-feu coupé sur le réseau public
    assert "(réseau public)" in windows.judge_listeners_win(answer([SITE], [], off))[1]
    open_by_default = ["1\tTrue\t1\tFalse", *ON[1:]]
    assert "(réseau domaine)" in windows.judge_listeners_win(answer([SITE], [], open_by_default))[1]
    sealed = [line[:-5] + "True" for line in ON]                    # « bloquer toutes les connexions entrantes »
    assert "Bloqué" in windows.judge_listeners_win(answer([SITE], [rule("8080")], sealed))[1]


def test_windows_risky_ports():
    telnet, rdp = "tcp;23;77;agent.exe;;", "tcp;3389;900;svchost.exe;TermService;"
    allowed = [rule("3389", "C:\\Windows\\System32\\svchost.exe", service="termservice"), rule("23")]
    assert windows.judge_listeners_win(answer([telnet], allowed))[0] == FAIL
    assert windows.judge_listeners_win(answer([rdp], allowed))[0] == WARN
    status, evidence = windows.judge_listeners_win(answer([telnet], []))
    assert status == WARN and "protégé seulement par le pare-feu" in evidence and "23/tcp (Telnet)" in evidence
    status, evidence = windows.judge_listeners_win(answer([rdp], []))
    assert status == PASS and "Aucun service à risque exposé" in evidence and "3389/tcp" in evidence


def test_windows_unknown_stays_as_before():
    # Programme non identifié (sans droits administrateur) : une règle par programme ne permet pas de conclure.
    unknown = "tcp;9000;66;;;"
    evidence = windows.judge_listeners_win(answer([unknown], [rule(program=PY)]))[1]
    assert f"{REVIEW_MARK} : 9000/tcp" in evidence
    assert "Bloqué" in windows.judge_listeners_win(answer([unknown], []))[1]
    # Règles illisibles : le port Telnet reste un échec.
    assert windows.judge_listeners_win("#ports\ntcp;23;77;agent.exe;;\n#chemins\n#httpsys\n#fin")[0] == FAIL


def test_system_port_uses_system_rules():
    evidence = windows.judge_listeners_win(answer(["tcp;9999;4;System;;"], [rule("9999", "System")]))[1]
    assert "joignable" in evidence and "9999/tcp" in evidence


@pytest.mark.skipif(os.name != "nt", reason="vrai pare-feu Windows")
def test_real_windows_firewall_is_readable():
    command = next(c for s, c, _ in windows._CHECKS if s.id == "WIN-NET-06")
    out = windows._ps(command)
    assert out is not None
    fw = windows.WindowsFirewall.parse(windows._sections(out))
    assert fw is not None and len(fw.rules) > 10
    assert any(r.program for r in fw.rules) and any(r.ports not in ("", "*") for r in fw.rules)
    assert any(o.path for owners in windows._port_owners(windows._sections(out)).values() for o in owners)


# ---------------------------------------------------------------- ufw

def ufw_root(tmp_path, *tuples, enabled="yes", policy="DROP", ports=("1F90",)):
    files = {"etc/ufw/ufw.conf": f"ENABLED={enabled}\n", "etc/default/ufw": f'DEFAULT_INPUT_POLICY="{policy}"\n',
             "etc/ufw/user.rules": "*filter\n" + "".join(f"### tuple ### {t}\n-A ufw-user-input …\n" for t in tuples),
             "proc/net/tcp": "tête\n" + "".join(
                 f" {i}: 00000000:{p} 00000000:0000 0A 0:0 0:0 0 0 0 {i + 10} 1\n" for i, p in enumerate(ports))}
    for rel, content in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(content, encoding="utf-8")
    return tmp_path


ANY = "0.0.0.0/0 any 0.0.0.0/0 in"


@pytest.mark.parametrize("tuples,expected", [
    ([], ""),
    ([f"allow tcp 8080 {ANY}"], "règle ufw"),
    ([f"limit any 8000:8100 {ANY}"], "règle ufw"),
    ([f"allow tcp 80,8080 {ANY} comment=73697465"], "règle ufw"),
    ([f"allow udp 8080 {ANY}"], ""),
    (["allow tcp 8080 0.0.0.0/0 any 192.168.1.0/24 in"], "règle ufw, provenance restreinte"),
    ([f"deny tcp 8080 {ANY}", f"allow tcp 8080 {ANY}"], ""),               # la première gagne
    (["allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 out"], ""),
    ([f"route:allow tcp 8080 {ANY}"], ""),
])
def test_ufw_rules(tmp_path, tuples, expected):
    assert UfwFirewall.read(ufw_root(tmp_path, *tuples)).exposure(("tcp", 8080), "") == expected


def test_ufw_states(tmp_path):
    assert UfwFirewall.read(tmp_path) is None
    assert UfwFirewall.read(ufw_root(tmp_path, enabled="no")) is None
    ufw = UfwFirewall.read(ufw_root(tmp_path, policy="ACCEPT"))
    assert "par défaut" in ufw.exposure(("tcp", 8080), "")
    ufw = UfwFirewall.read(ufw_root(tmp_path))
    assert "Docker" in ufw.exposure(("tcp", 8080), "docker-proxy")


def test_ufw_changes_the_linux_verdict(tmp_path):
    root = ufw_root(tmp_path, ports=("0017",))      # Telnet, bloqué par ufw
    assert linux.listening_services(root)[0] == WARN
    root = ufw_root(tmp_path, f"allow tcp 23 {ANY}", ports=("0017",))
    assert linux.listening_services(root)[0] == FAIL
