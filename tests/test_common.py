"""Tests des règles partagées : programme derrière un port, tri des ports habituels."""

import pytest

from hardaudit.common import describe_program, judge_listeners, split_command_line
from hardaudit.core import FAIL, PASS, WARN


@pytest.mark.parametrize("name,args,services,expected", [
    # Le cas du premier rapport réel : un site local lancé avec pythonw
    ("pythonw.exe", split_command_line(r'"C:\Users\c\AppData\Local\Programs\Python\Python312\pythonw.exe" '
                                       r'"C:\Users\c\site\serveur.py" --port 8080'), [], "pythonw.exe (serveur.py)"),
    ("svchost.exe", ["svchost.exe", "-k", "termsvcs"], ["TermService"], "svchost.exe (TermService)"),
    ("svchost.exe", [], ["d", "c", "b", "a"], "svchost.exe (a, b, c +1)"),
    ("", ["/usr/bin/python3", "-m", "http.server", "8000"], [], "python3 (http.server)"),
    ("python3.11", ["/usr/bin/python3.11", "-u", "/srv/app/main.py"], [], "python3.11 (main.py)"),
    ("java", ["java", "-Xmx1g", "-cp", "lib", "-jar", "/opt/app.jar"], [], "java (app.jar)"),
    ("node", ["node", "--inspect", "server.js"], [], "node (server.js)"),
    ("python", ["python", "-c", "print(1)"], [], "python"),
    ("sshd", ["sshd: /usr/sbin/sshd -D"], [], "sshd"),
    ("", [], [], ""),
])
def test_describe_program(name, args, services, expected):
    assert describe_program(name, args, services) == expected


def test_split_command_line_keeps_quoted_paths():
    assert split_command_line(r'"C:\Program Files\App\app.exe" -p 80 "C:\a b\c.py"') == \
        [r"C:\Program Files\App\app.exe", "-p", "80", r"C:\a b\c.py"]


def test_unusual_ports_are_grouped_by_program_and_routine_ones_counted():
    listeners = {("tcp", 8080): "pythonw.exe (serveur.py)", ("tcp", 8443): "pythonw.exe (serveur.py)",
                 ("udp", 5353): "svchost.exe (Dnscache)"}
    listeners.update({("tcp", 49664 + i): "lsass.exe" for i in range(30)})
    status, evidence = judge_listeners(listeners, routine=lambda proto, port, prog: port >= 49152)
    assert status == PASS
    assert evidence.startswith("Aucun service à risque connu. À examiner : pythonw.exe (serveur.py) sur 8080/tcp, 8443/tcp.")
    assert "33 port(s) ouvert(s)" in evidence and "dont 31 habituel(s)" in evidence
    assert "49664" not in evidence and "lsass" not in evidence      # le bruit n'est plus détaillé


def test_risky_ports_name_their_program():
    status, evidence = judge_listeners({("tcp", 23): "inetd", ("tcp", 9000): ""}, hint="Lancer avec sudo.")
    assert status == FAIL
    assert "Telnet" in evidence and "inetd sur 23/tcp (Telnet)" in evidence
    assert "9000/tcp, programme non identifié" in evidence and evidence.endswith("Lancer avec sudo.")
    status, evidence = judge_listeners({("tcp", 3389): "svchost.exe (TermService)"}, hint="Lancer avec sudo.")
    assert status == WARN and "svchost.exe (TermService) sur 3389/tcp (Bureau à distance)" in evidence
    assert "sudo" not in evidence          # tout est identifié : pas de conseil inutile


def test_only_routine_ports():
    status, evidence = judge_listeners({("udp", 5353): "avahi-daemon"})
    assert status == PASS and "rien d'inhabituel" in evidence


def test_long_lists_are_cut():
    listeners = {("tcp", 10000 + i): f"prog{i}" for i in range(12)}
    evidence = judge_listeners(listeners)[1]
    assert "prog7 sur" in evidence and "prog8 sur" not in evidence and "et 4 autre(s)" in evidence
