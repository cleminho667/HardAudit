"""Un port en écoute est-il joignable à travers le pare-feu local ?

Un programme peut écouter sur le réseau sans que personne ne puisse le joindre : le
pare-feu refuse par défaut ce qui n'a pas de règle. Croiser les deux sépare les ports
vraiment exposés du bruit.

Une réponse est toujours l'une de ces trois valeurs :
- None : inconnu (règles illisibles, programme non identifié). Le port est alors jugé
  comme s'il était exposé, comme avant ;
- "" : bloqué ;
- un texte : joignable, avec la raison (« réseaux privé, public »).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

Port = tuple[str, int]

# --------------------------------------------------------------------------
# Windows : règles lues par l'interface COM HNetCfg.FwPolicy2
# --------------------------------------------------------------------------

_PROFILES = {1: "domaine", 2: "privé", 4: "public"}
_PROTOCOLS = {"6": "tcp", "17": "udp", "256": "*"}

# COM plutôt que Get-NetFirewallRule : une seconde au lieu de plusieurs dizaines. Tout est
# rassemblé avant d'être écrit : si la lecture échoue, aucune section n'apparaît.
# Les règles d'application du Store (LocalAppPackageId) ne valent que pour leur application.
WINDOWS_PS = (
    "try { $fw = New-Object -ComObject HNetCfg.FwPolicy2 -ErrorAction Stop; $t = [string][char]9; "
    "$fp = @(1, 2, 4 | ForEach-Object { [string]$_ + $t + $fw.FirewallEnabled($_) + $t "
    "+ $fw.DefaultInboundAction($_) + $t + $fw.BlockAllInboundTraffic($_) }); "
    "$fr = @($fw.Rules | Where-Object { $_.Enabled -and $_.Direction -eq 1 -and -not $_.LocalAppPackageId } "
    "| ForEach-Object { [string]$_.Action + $t + $_.Protocol + $t + $_.LocalPorts + $t "
    "+ [Environment]::ExpandEnvironmentVariables([string]$_.ApplicationName) + $t + $_.ServiceName + $t + $_.Profiles }); "
    "'#profils'; $fp; '#regles'; $fr } catch { }; "
)


@dataclass(frozen=True)
class Owner:
    """Processus qui tient un port : chemin complet ("" si inconnu) et services hébergés."""

    path: str
    services: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Rule:
    allow: bool
    protocol: str
    ports: str
    program: str
    service: str
    profiles: int

    def covers_port(self, port: Port) -> bool:
        if self.protocol not in ("*", port[0]):
            return False
        if self.ports in ("", "*"):
            return True
        for part in self.ports.split(","):
            low, _, high = part.strip().partition("-")
            # Les mots-clés (RPC, RPC-EPMap, IPHTTPS…) visent des ports du système, jugés à part.
            if low.isdigit() and (high or low).isdigit() and int(low) <= port[1] <= int(high or low):
                return True
        return False

    def covers_owner(self, owner: Owner) -> bool | None:
        """None : impossible à dire, le programme du port n'est pas identifié."""
        if self.service not in ("", "*"):
            if self.service.lower() not in (s.lower() for s in owner.services):
                return False if owner.path or owner.services else None
        if not self.program:
            return True
        return None if not owner.path else self.program.lower() == owner.path.lower()


class WindowsFirewall:
    """Règles d'entrée du pare-feu Windows. `None` à la place de l'objet si elles sont illisibles."""

    def __init__(self, profiles: dict[int, tuple[bool, bool, bool]], rules: list[_Rule]) -> None:
        self.profiles, self.rules = profiles, rules

    @classmethod
    def parse(cls, sections: dict[str, list[str]]) -> WindowsFirewall | None:
        if "profils" not in sections or "regles" not in sections:
            return None
        profiles = {}
        for line in sections["profils"]:
            f = line.strip().split("\t")
            if len(f) == 4 and f[0].isdigit():
                profiles[int(f[0])] = (f[1] == "True", f[2] == "1", f[3] == "True")
        if set(profiles) != set(_PROFILES):
            return None
        rules = []
        for line in sections["regles"]:
            f = [cell.strip() for cell in line.split("\t")]
            if len(f) == 6 and f[1] in _PROTOCOLS and f[5].lstrip("-").isdigit():
                rules.append(_Rule(f[0] == "1", _PROTOCOLS[f[1]], f[2], f[3], f[4], int(f[5])))
        return cls(profiles, rules)

    def _on_profile(self, bit: int, port: Port, owner: Owner) -> bool | None:
        enabled, allow_by_default, block_all = self.profiles[bit]
        if not enabled:
            return True
        if block_all:
            return False
        matches = [(r.allow, r.covers_owner(owner)) for r in self.rules if r.profiles & bit and r.covers_port(port)]
        if (False, True) in matches:            # une règle de blocage l'emporte toujours
            return False
        if any(sure is None for _, sure in matches):
            return None
        return allow_by_default or (True, True) in matches

    def exposure(self, port: Port, owners: list[Owner]) -> str | None:
        """Joignable sur au moins un type de réseau, quel que soit celui du moment : un
        portable passe du réseau privé de la maison au Wi-Fi public d'un train."""
        answers = {bit: [self._on_profile(bit, port, o) for o in owners or [Owner("")]] for bit in _PROFILES}
        names = [_PROFILES[bit] for bit, found in answers.items() if True in found]
        if names:
            return "réseau" + ("x " if len(names) > 1 else " ") + ", ".join(names)
        return None if any(None in found for found in answers.values()) else ""


# --------------------------------------------------------------------------
# Linux : ufw, seul pare-feu dont les règles se lisent simplement dans des fichiers
# --------------------------------------------------------------------------

class UfwFirewall:
    def __init__(self, default_allow: bool, rules: list[tuple[str, str, str, bool]]) -> None:
        self.default_allow, self.rules = default_allow, rules   # (action, protocole, ports, toute provenance)

    @classmethod
    def read(cls, root: Path) -> UfwFirewall | None:
        """None si ufw est absent ou inactif, ou si ses règles sont illisibles (sans sudo)."""
        try:
            if not re.search(r"(?mi)^\s*ENABLED\s*=\s*yes", (root / "etc/ufw/ufw.conf").read_text(errors="replace")):
                return None
            defaults = (root / "etc/default/ufw").read_text(errors="replace")
            text = (root / "etc/ufw/user.rules").read_text(errors="replace")
        except OSError:
            return None
        try:
            text += "\n" + (root / "etc/ufw/user6.rules").read_text(errors="replace")
        except OSError:
            pass
        policy = re.search(r"(?mi)^\s*DEFAULT_INPUT_POLICY\s*=\s*\"?(\w+)", defaults)
        rules = []
        for line in text.splitlines():
            # ### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
            f = [w for w in line.split() if not w.startswith("comment=")]
            if f[:3] != ["###", "tuple", "###"] or len(f) < 9:
                continue
            action, proto, dport, dst, _sport, src = f[3:9]
            if ":" in action or f[-1].startswith("out"):
                continue                          # règle de routage ou de sortie
            everywhere = {dst, src} <= {"0.0.0.0/0", "::/0"} and f[-1] in ("in", src)
            rules.append((action.split("_")[0], proto, dport, everywhere))
        return cls(bool(policy) and policy.group(1).upper() == "ACCEPT", rules)

    @staticmethod
    def _covers(proto: str, ports: str, port: Port) -> bool:
        if proto not in ("any", port[0]):
            return False
        if ports == "any":
            return True
        for part in ports.split(","):
            low, _, high = part.partition(":")
            if low.isdigit() and (high or low).isdigit() and int(low) <= port[1] <= int(high or low):
                return True
        return False

    def exposure(self, port: Port, program: str) -> str | None:
        if program.startswith("docker-proxy"):
            return "Docker contourne ufw"
        for action, proto, ports, everywhere in self.rules:      # la première règle qui convient décide
            if not self._covers(proto, ports, port):
                continue
            if action in ("allow", "limit"):
                return "règle ufw" if everywhere else "règle ufw, provenance restreinte"
            if everywhere:
                return ""
        return "ufw accepte tout par défaut" if self.default_allow else ""
