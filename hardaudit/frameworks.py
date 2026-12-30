"""Correspondance des contrôles avec CyberFundamentals 2025 (CCB) et l'article 21 de NIS2.

Les identifiants CyberFundamentals viennent du livret officiel du CCB ; les sujets sont
reformulés, pas recopiés. Le livret Essential n'indique pas à quel niveau d'assurance chaque
exigence apparaît : seul le niveau des mesures clés (annexes A à C) est donc affiché. Le rattachement des contrôles aux exigences est celui de HardAudit :
il n'a été validé ni par le CCB ni par un organisme d'évaluation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable

NAME = "CyberFundamentals 2025"
URL = "https://cyfun.eu/en/cyberfundamentals-framework-2025"
NIS2_URL = "https://eur-lex.europa.eu/eli/dir/2022/2555/oj"
SOURCE = ("CyberFundamentals 2025, livret Essential, version 2025-10-01, Centre pour la Cybersécurité Belgique (CCB) ; FAQ NIS2 du CCB, version 2.1.4, "
          "section 3.2 (mesures de l'article 30 de la loi belge, qui transpose l'article 21 de la directive)")
NOTICE = ("Correspondance établie par HardAudit, non validée par le CCB. Elle porte sur la configuration technique de "
          "cette machine : elle ne prouve pas la conformité d'une organisation à CyberFundamentals ni à NIS2.")

CHECKED, PARTIAL, NOT_CHECKED = "verifiee", "partielle", "non_verifiee"
COVERAGE = {CHECKED: "Vérifiée sur la machine", PARTIAL: "Vérifiée en partie", NOT_CHECKED: "Non vérifiée"}


@dataclass(frozen=True)
class Requirement:
    id: str
    title: str
    key: str = ""       # niveau d'assurance (Basic, Important, Essential) dont c'est une mesure clé, sinon vide
    coverage: str = NOT_CHECKED
    note: str = ""

    @property
    def label(self) -> str:
        return f"mesure clé {self.key}" if self.key else ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Nis2Point:
    letter: str
    title: str
    coverage: str
    note: str


# Libellés résumés de l'article 21, paragraphe 2, points a) à j).
NIS2 = (
    Nis2Point("a", "Politiques d'analyse des risques et de sécurité des systèmes d'information", NOT_CHECKED,
              "Demande des politiques écrites et une analyse de risques. Le registre des risques acceptés y contribue, sans la remplacer."),
    Nis2Point("b", "Gestion des incidents", PARTIAL,
              "Seule la présence de certains journaux est vérifiée. Ni leur surveillance, ni la réaction, ni la notification ne le sont."),
    Nis2Point("c", "Continuité des activités, sauvegardes et gestion des crises", NOT_CHECKED,
              "HardAudit ne vérifie ni les sauvegardes ni leur restauration."),
    Nis2Point("d", "Sécurité de la chaîne d'approvisionnement", NOT_CHECKED,
              "Les fournisseurs et leurs contrats sont hors de portée d'un audit de machine."),
    Nis2Point("e", "Sécurité de l'acquisition, du développement et de la maintenance, vulnérabilités comprises", PARTIAL,
              "Les correctifs et la configuration sont vérifiés, les logiciels en retard avec --logiciels. Le développement, "
              "les achats et la divulgation des vulnérabilités ne le sont pas."),
    Nis2Point("f", "Évaluation de l'efficacité des mesures", PARTIAL,
              "Aucun contrôle dédié : l'historique, la comparaison et la vue de parc donnent des éléments de suivi technique. "
              "La procédure d'évaluation reste à écrire."),
    Nis2Point("g", "Cyberhygiène de base et formation à la cybersécurité", PARTIAL,
              "L'hygiène technique de la machine est vérifiée. La formation du personnel ne l'est pas."),
    Nis2Point("h", "Cryptographie et chiffrement", PARTIAL,
              "Seul le chiffrement du disque système Windows (BitLocker) est vérifié."),
    Nis2Point("i", "Ressources humaines, contrôle d'accès et gestion des actifs", PARTIAL,
              "Les comptes, les droits et les accès locaux sont vérifiés. Les arrivées et départs, l'annuaire central et "
              "l'inventaire du matériel ne le sont pas."),
    Nis2Point("j", "Authentification à plusieurs facteurs et communications sécurisées", NOT_CHECKED,
              "HardAudit ne vérifie pas l'authentification à plusieurs facteurs. Une clé SSH seule n'en est pas une."),
)

# Contrôle -> points de l'article 21, paragraphe 2
_NIS2_CHECKS = {
    "SSH-01": "gi", "SSH-02": "gi", "SSH-03": "gi",
    "AUTH-01": "gi", "AUTH-02": "gi", "AUTH-03": "gi", "AUTH-04": "gi", "AUTH-05": "gi", "AUTH-06": "gi",
    "PATCH-01": "eg", "PATCH-02": "eg", "FILE-01": "gi", "FILE-02": "gi", "FILE-03": "eg", "LOG-01": "b",
    "KERN-01": "eg", "KERN-02": "eg", "KERN-03": "eg", "PERS-01": "g", "PERS-02": "g",
    "NET-01": "eg", "NET-02": "g", "NET-03": "eg", "NET-04": "eg", "NET-05": "eg", "NET-06": "gi",
    "WIN-AV-01": "g", "WIN-AV-02": "g", "WIN-AV-03": "g", "WIN-AV-04": "g", "WIN-AV-05": "g",
    "WIN-AUTH-01": "gi", "WIN-AUTH-02": "gi", "WIN-AUTH-03": "gi", "WIN-AUTH-04": "gi", "WIN-AUTH-05": "gi",
    "WIN-AUTH-06": "gi", "WIN-AUTH-07": "gi", "WIN-PATCH-01": "eg", "WIN-PATCH-02": "eg", "WIN-PATCH-03": "eg",
    "WIN-DATA-01": "h", "WIN-LOG-01": "b", "WIN-PERS-01": "g", "WIN-PERS-02": "g", "WIN-PERS-03": "eg",
    "WIN-SYS-01": "eg", "WIN-SYS-02": "eg", "WIN-SYS-03": "eg", "WIN-SYS-04": "eg",
    "WIN-NET-01": "g", "WIN-NET-02": "eg", "WIN-NET-03": "gi", "WIN-NET-04": "eg", "WIN-NET-05": "g",
    "WIN-NET-06": "eg", "WIN-NET-07": "gi",
}

# Contrôle -> exigences CyberFundamentals 2025. Rattachement au plus près du texte et des conseils du livret.
_ACCOUNTS, _LEAST, _REMOTE = "PR.AA-01.1", "PR.AA-05.3", "PR.AA-03.3"
_PATCHES, _ANTIMALWARE, _FUNCTIONS = "ID.AM-08.2", "DE.CM-01.2", "PR.PS-01.3"
_FIREWALL = ("PR.IR-01.1", "DE.CM-01.1")
_CYFUN_CHECKS: dict[str, tuple[str, ...]] = {
    "SSH-01": (_REMOTE, _LEAST), "SSH-02": (_ACCOUNTS, _REMOTE), "SSH-03": (_REMOTE, "PR.AA-01.5"),
    "AUTH-01": (_ACCOUNTS,), "AUTH-02": (_ACCOUNTS, _LEAST), "AUTH-03": (_ACCOUNTS,), "AUTH-04": (_LEAST,),
    "AUTH-05": (_LEAST,), "AUTH-06": (_ACCOUNTS, "PR.AA-01.3"),
    "PATCH-01": (_PATCHES,), "PATCH-02": (_PATCHES, "ID.RA-01.1", "PR.PS-02.1"),
    "FILE-01": (_ACCOUNTS, _LEAST), "FILE-02": (_LEAST,), "FILE-03": ("PR.PS-01.2",),
    "LOG-01": ("PR.PS-04.1", "DE.CM-09.1"),
    "KERN-01": ("PR.PS-01.1",), "KERN-02": ("PR.PS-01.1",), "KERN-03": ("PR.PS-01.1",),
    "PERS-01": ("PR.PS-05.2", "DE.CM-09.1"), "PERS-02": ("PR.PS-05.2", "DE.CM-09.1"),
    "NET-01": (_FUNCTIONS,), "NET-02": _FIREWALL, "NET-03": (_FUNCTIONS,), "NET-04": ("PR.DS-10.1",),
    "NET-05": (_FUNCTIONS,), "NET-06": ("PR.AA-05.1", _LEAST),
    "WIN-AV-01": (_ANTIMALWARE,), "WIN-AV-02": (_ANTIMALWARE,), "WIN-AV-03": (_ANTIMALWARE,),
    "WIN-AV-04": (_ANTIMALWARE,), "WIN-AV-05": ("PR.PS-05.1", "PR.PS-05.2"),
    "WIN-AUTH-01": ("PR.AA-05.4",), "WIN-AUTH-02": (_ACCOUNTS, "PR.AA-05.1"), "WIN-AUTH-03": (_ACCOUNTS,),
    "WIN-AUTH-04": (_ACCOUNTS, "PR.AA-01.5"), "WIN-AUTH-05": (_LEAST, "PR.AA-05.4"), "WIN-AUTH-06": ("PR.PS-01.1",),
    "WIN-AUTH-07": (_ACCOUNTS, "PR.AA-01.3"),
    "WIN-PATCH-01": (_PATCHES,), "WIN-PATCH-02": (_PATCHES,), "WIN-PATCH-03": (_PATCHES, "ID.RA-01.1", "PR.PS-02.1"),
    "WIN-DATA-01": ("PR.DS-01.6",), "WIN-LOG-01": ("PR.PS-04.1", "DE.CM-09.1"),
    "WIN-PERS-01": ("PR.PS-05.2", "DE.CM-09.1"), "WIN-PERS-02": ("PR.PS-05.2", "DE.CM-09.1"),
    "WIN-PERS-03": ("PR.PS-05.2", _LEAST),
    "WIN-SYS-01": ("PR.DS-01.1",), "WIN-SYS-02": ("PR.PS-01.1",), "WIN-SYS-03": (_FUNCTIONS, "PR.PS-02.1"),
    "WIN-SYS-04": ("PR.DS-01.5",),
    "WIN-NET-01": _FIREWALL, "WIN-NET-02": (_FUNCTIONS,), "WIN-NET-03": (_REMOTE, _FUNCTIONS),
    "WIN-NET-04": (_FUNCTIONS,), "WIN-NET-05": _FIREWALL, "WIN-NET-06": (_FUNCTIONS,),
    "WIN-NET-07": ("PR.AA-05.1", _LEAST),
}

# Annexes A, B et C du livret : niveau d'assurance à partir duquel l'exigence est une « mesure clé ».
_KEY = {
    "Basic": "ID.AM-08.2 PR.AA-01.1 PR.AA-03.2 PR.AA-05.1 PR.AA-05.2 PR.AA-05.3 PR.AA-05.4 PR.DS-11.1 PR.PS-04.1 "
             "PR.IR-01.1 PR.IR-01.2 DE.CM-01.2 DE.AE-03.1",
    "Important": "GV.RR-02.1 ID.RA-08.1 PR.AA-03.3 PR.PS-01.1 PR.IR-01.3 PR.IR-01.4 DE.CM-01.3 RS.CO-02.2 RS.MI-01.2",
    "Essential": "GV.SC-05.2 GV.SC-05.3 ID.AM-03.3 ID.AM-08.7 ID.AM-08.9 ID.AM-08.10 PR.DS-02.1",
}

# Exigences vérifiées directement sur la machine ; toute autre exigence rattachée à un contrôle l'est en partie.
_CHECKED = {_PATCHES, _ANTIMALWARE}

# Ce que HardAudit regarde, et ce qui lui échappe.
_NOTES = {
    "ID.AM-08.2": "Mises à jour du système ; logiciels en retard avec --logiciels. Les autres équipements ne sont pas vus.",
    "DE.CM-01.2": "Windows seulement (Microsoft Defender). Sous Linux ou avec un autre antivirus, rien n'est vérifié.",
    "ID.RA-01.1": "Seulement avec --logiciels : logiciels en retard, croisés avec le catalogue CISA. Ni les menaces ni l'architecture.",
    "PR.AA-01.1": "Comptes et mots de passe locaux. Ni l'annuaire central, ni les demandes d'accès, ni l'identité du matériel.",
    "PR.AA-01.3": "Comptes locaux sans connexion récente. Leur désactivation automatique n'est pas vérifiée.",
    "PR.AA-01.5": "Limite des essais de connexion. L'usage anormal des comptes n'est pas surveillé.",
    "PR.AA-03.2": "HardAudit ne sait pas si l'accès distant au réseau exige plusieurs facteurs. Une clé SSH seule ne suffit pas.",
    "PR.AA-03.3": "Réglages SSH et Bureau à distance de la machine. Ni le VPN, ni la procédure d'autorisation.",
    "PR.AA-05.1": "Partages ouverts à tous et compte Invité. La revue périodique des droits n'est pas vérifiée.",
    "PR.AA-05.3": "Droits excessifs visibles sur la machine. Savoir si un droit est justifié par le poste occupé reste humain.",
    "PR.AA-05.4": "UAC et nombre d'administrateurs, sous Windows. L'usage quotidien d'un compte administrateur n'est pas observé.",
    "PR.DS-01.1": "Secure Boot, sous Windows. Pas de surveillance d'intégrité des fichiers.",
    "PR.DS-01.5": "Exécution automatique, sous Windows. La politique d'usage des supports amovibles n'est pas vérifiée.",
    "PR.DS-01.6": "Chiffrement BitLocker du disque système, sous Windows. Ni les autres disques, ni les serveurs de fichiers, ni le cloud.",
    "PR.DS-10.1": "SYN cookies, sous Linux : une seule protection parmi celles attendues contre le déni de service.",
    "PR.PS-01.1": "Quelques réglages de durcissement sont comparés aux recommandations. La configuration de référence de "
                  "l'organisation reste à écrire.",
    "PR.PS-01.2": "Options de montage de /tmp, sous Linux. Un indice, pas une revue des fonctions utiles.",
    "PR.PS-01.3": "Services et protocoles à risque connus. Savoir s'ils sont nécessaires au métier reste humain.",
    "PR.PS-02.1": "Logiciels en retard (avec --logiciels) et PowerShell 2.0. Pas de liste de logiciels autorisés.",
    "PR.PS-04.1": "Un seul journal regardé par système (auditd, scripts PowerShell). Ni conservation ni relecture vérifiées.",
    "PR.PS-05.1": "SmartScreen, sous Windows. Le filtrage web du réseau et celui des e-mails ne sont pas vérifiés.",
    "PR.PS-05.2": "Programmes suspects au démarrage et dans les tâches planifiées, SmartScreen. Pas de blocage par liste d'autorisation.",
    "PR.IR-01.1": "Pare-feu de la machine. Ceux du réseau ne sont pas vus.",
    "DE.CM-01.1": "Pare-feu de la machine. Ceux placés aux frontières du réseau ne sont pas vus.",
    "DE.CM-09.1": "Une photo au moment de l'audit : journaux activés et persistance suspecte. Ce n'est pas une surveillance continue.",
    "ID.RA-06.1": "Le registre des risques acceptés (--exceptions) peut y contribuer. HardAudit ne vérifie pas la démarche.",
    "PR.DS-11.1": "Aucun contrôle ne regarde les sauvegardes.",
}

# Les 218 exigences du livret, niveau Essential (il reprend Basic et Important). Sujets résumés par HardAudit.
_SUBJECTS = """
GV.OC-01.1 Mission de l'organisation, base de la gestion des risques
GV.OC-02.1 Attentes des parties prenantes
GV.OC-03.1 Obligations légales et réglementaires identifiées et appliquées
GV.OC-03.2 Suivi continu des obligations légales et contractuelles
GV.OC-04.1 Objectifs et services critiques pour l'extérieur
GV.OC-04.2 Exigences de cybersécurité des opérations essentielles, testées et auditées
GV.OC-04.3 Redondance selon les besoins de disponibilité
GV.OC-04.4 Objectifs de délai et de point de reprise
GV.OC-05.1 Rôle et dépendances dans la chaîne d'approvisionnement
GV.RM-01.1 Objectifs de cybersécurité approuvés par la direction
GV.RM-02.1 Appétence et tolérance au risque
GV.RM-03.1 Stratégie globale de gestion des risques
GV.RM-03.2 Risques documentés et approuvés par la direction
GV.RM-04.1 Vision des réponses possibles aux risques
GV.RM-05.1 Circuits de communication sur les risques
GV.RR-01.1 Responsabilité de la direction
GV.RR-02.1 Rôles, responsabilités et autorités documentés
GV.RR-02.2 Désignation d'un responsable de la sécurité de l'information
GV.RR-03.1 Ressources suffisantes
GV.RR-03.2 Responsables de la mise à jour des plans de réponse et de reprise
GV.RR-04.1 Authentification du personnel ayant accès aux éléments les plus critiques
GV.RR-04.2 Cybersécurité dans les ressources humaines, de l'embauche au départ
GV.PO-01.1 Politiques et procédures de cybersécurité
GV.PO-01.2 Politiques couvrant la cryptographie, approuvées par la direction
GV.OV-02.1 Révision de la stratégie de gestion des risques
GV.OV-03.1 Évaluation des résultats de la gestion des risques
GV.SC-01.1 Programme de gestion des risques des fournisseurs
GV.SC-02.1 Signalement des mouvements de personnel chez les prestataires
GV.SC-03.1 Risques des fournisseurs intégrés à la gestion des risques
GV.SC-05.1 Exigences de cybersécurité dans les contrats
GV.SC-05.2 Correction des défauts imposée aux fournisseurs par contrat
GV.SC-05.3 Droit de regard sur la sécurité des fournisseurs
GV.SC-06.1 Vérifications avant de s'engager avec un fournisseur
GV.SC-07.1 Évaluation annuelle des risques des fournisseurs
GV.SC-07.2 Liste à jour des fournisseurs critiques
GV.SC-07.3 Audit des prestataires critiques
GV.SC-07.4 Contrôle du respect des obligations contractuelles
GV.SC-08.1 Fournisseurs associés à la gestion des incidents
GV.SC-09.1 Suivi des pratiques de sécurité de la chaîne d'approvisionnement
GV.SC-10.1 Risques après la fin d'un contrat
ID.AM-01.1 Inventaire du matériel et de l'infrastructure
ID.AM-01.2 Inventaire du matériel complet et tenu à jour
ID.AM-01.3 Traitement du matériel non autorisé
ID.AM-01.4 Détection du matériel non autorisé
ID.AM-02.1 Inventaire des logiciels et services
ID.AM-02.2 Inventaire des logiciels complet et tenu à jour
ID.AM-02.3 Responsables des logiciels désignés
ID.AM-02.4 Traitement des logiciels non autorisés
ID.AM-02.5 Détection des logiciels non autorisés
ID.AM-03.2 Cartographie des flux internes
ID.AM-03.3 Cartographie des flux externes
ID.AM-04.1 Liste des services externes utilisés
ID.AM-04.2 Flux avec les systèmes externes autorisés
ID.AM-05.1 Actifs classés par priorité
ID.AM-07.1 Identification des données
ID.AM-07.2 Inventaire des données et métadonnées
ID.AM-08.2 Correctifs et mises à jour de sécurité installés
ID.AM-08.3 Responsabilité des actifs critiques pendant leur cycle de vie
ID.AM-08.4 Perte, abus, dommage ou vol d'actifs
ID.AM-08.5 Mise au rebut approuvée et tracée
ID.AM-08.6 Maintenance préventive des composants critiques
ID.AM-08.7 Sortie non autorisée de matériel de maintenance
ID.AM-08.8 Outils de maintenance approuvés
ID.AM-08.9 Outils et supports amovibles inspectés avant usage
ID.AM-08.10 Vérification des protections après maintenance
ID.AM-08.11 Maintenance à distance approuvée et journalisée
ID.AM-08.12 Authentification forte pour la maintenance à distance
ID.AM-08.13 Sécurité des systèmes servant à la télémaintenance
ID.RA-01.1 Identification des menaces et vulnérabilités
ID.RA-01.2 Suivi continu des vulnérabilités des systèmes critiques
ID.RA-01.3 Processus d'analyse et de correction des vulnérabilités
ID.RA-01.4 Tests de charge et d'intrusion menés avec précaution
ID.RA-01.5 Scans de vulnérabilités sans effet sur les systèmes
ID.RA-01.6 Vulnérabilités gérées sur tous les actifs concernés
ID.RA-02.1 Partage d'informations sur les menaces et vulnérabilités
ID.RA-02.2 Diffusion automatisée des alertes de sécurité
ID.RA-03.1 Évaluation des menaces
ID.RA-05.1 Évaluation des risques
ID.RA-05.2 Évaluation des risques documentée, avec leur probabilité
ID.RA-05.3 Diffusion des résultats de l'évaluation
ID.RA-06.1 Réponses aux risques planifiées et suivies
ID.RA-08.1 Plan de gestion et de divulgation des vulnérabilités
ID.RA-08.2 Suivi automatisé des corrections de vulnérabilités
ID.IM-02.1 Améliorations tirées des tests et exercices
ID.IM-03.1 Bilan après incident
ID.IM-03.2 Leçons des incidents intégrées aux procédures
ID.IM-03.3 Amélioration continue
ID.IM-03.4 Partage d'informations sur les incidents avec les partenaires
ID.IM-03.5 Communication sur l'efficacité des protections
ID.IM-03.6 Partage d'informations automatisé
ID.IM-03.7 Évaluation par des équipes indépendantes
ID.IM-03.8 Plan de sécurité des systèmes critiques révisé et testé
ID.IM-03.9 Évaluations spécialisées des systèmes critiques
ID.IM-04.1 Plans de continuité établis et testés
ID.IM-04.2 Plans de réponse coordonnés avec les parties prenantes
PR.AA-01.1 Gestion des identités et des identifiants
PR.AA-01.2 Gestion automatisée des identités
PR.AA-01.3 Désactivation des identifiants inactifs
PR.AA-01.4 Authentification forte pour les opérations des systèmes critiques
PR.AA-01.5 Usage anormal des identifiants
PR.AA-02.1 Vérification de l'identité avant remise d'un accès
PR.AA-02.2 Identifiants uniques sur les systèmes critiques
PR.AA-03.1 Sécurité des points d'accès Wi-Fi
PR.AA-03.2 Authentification à plusieurs facteurs pour l'accès distant au réseau
PR.AA-03.3 Restrictions et autorisation de l'accès distant
PR.AA-03.4 Accès distant surveillé et chiffré
PR.AA-03.5 Connexions avec les systèmes externes vérifiées
PR.AA-04.1 Protection des assertions d'identité
PR.AA-05.1 Droits d'accès définis, appliqués et revus
PR.AA-05.2 Qui a besoin d'accéder aux informations critiques
PR.AA-05.3 Moindre privilège
PR.AA-05.4 Pas de droits d'administrateur au quotidien
PR.AA-05.5 Gestion automatisée des comptes des systèmes critiques
PR.AA-05.6 Séparation des tâches
PR.AA-05.7 Comptes à privilèges gérés et surveillés
PR.AA-05.8 Restrictions d'horaire et de lieu
PR.AA-05.9 Comptes à privilèges audités
PR.AA-06.1 Accès physiques
PR.AA-06.2 Accès physiques en situation d'urgence
PR.AA-06.3 Protection renforcée des zones critiques
PR.AA-06.4 Protection physique des actifs en zone critique
PR.AT-01.1 Programme de sensibilisation et de formation
PR.AT-01.2 Sensibilisation à la menace interne
PR.AT-01.3 Formation aux rôles en cas d'incident
PR.AT-01.4 Évaluation de l'efficacité des formations
PR.AT-02.1 Formation des dirigeants
PR.AT-02.2 Formation des rôles spécialisés
PR.AT-02.3 Qualification des utilisateurs à privilèges
PR.DS-01.1 Intégrité des logiciels, du micrologiciel et des informations
PR.DS-01.2 Alerte automatique en cas d'écart d'intégrité
PR.DS-01.3 Réponse automatique aux atteintes à l'intégrité
PR.DS-01.4 Politique d'usage des supports amovibles
PR.DS-01.5 Supports amovibles limités, sans exécution automatique
PR.DS-01.6 Confidentialité des données stockées
PR.DS-01.9 Mise au rebut sûre
PR.DS-02.1 Protection des supports portables en transport et en stockage
PR.DS-02.2 Protection des informations en transit
PR.DS-10.1 Protection contre le déni de service
PR.DS-11.1 Sauvegardes sur un autre système
PR.DS-11.2 Sauvegardes vérifiées et testées
PR.DS-11.3 Sauvegardes conservées dans un lieu séparé
PR.DS-11.4 Tests de restauration coordonnés avec les plans de continuité
PR.DS-11.5 Sauvegardes des systèmes et des données séparées
PR.PS-01.1 Configuration de référence des systèmes critiques
PR.PS-01.2 Systèmes limités aux fonctions essentielles
PR.PS-01.3 Fonctions, ports, protocoles et services inutiles désactivés
PR.PS-01.4 Seuls les programmes autorisés s'exécutent
PR.PS-01.5 Surveillance des changements de configuration
PR.PS-02.1 Usage des logiciels encadré, logiciels maintenus ou retirés
PR.PS-03.1 Matériel maintenu, remplacé ou retiré
PR.PS-04.1 Journaux tenus, documentés et surveillés
PR.PS-04.2 Horodatage synchronisé des journaux
PR.PS-04.3 Journaux copiés sur un autre système
PR.PS-04.4 Alerte en cas de panne de la journalisation
PR.PS-04.5 Journalisation extensible pour une enquête
PR.PS-05.1 Filtres web et e-mail
PR.PS-05.2 Installation et exécution de logiciels non autorisés empêchées
PR.PS-06.1 Sécurité dans le cycle de vie des applications
PR.PS-06.2 Changements testés avant mise en production
PR.PS-06.3 Développement sécurisé
PR.PS-06.4 Analyse d'impact des changements sur les systèmes critiques
PR.IR-01.1 Pare-feu installés, configurés et maintenus
PR.IR-01.2 Segmentation du réseau
PR.IR-01.3 Connexions entre composants critiques maîtrisées
PR.IR-01.4 Protection aux frontières des systèmes critiques
PR.IR-01.5 Proxys ou pare-feu à filtrage d'URL
PR.IR-01.6 Panne sûre des protections de frontière
PR.IR-01.7 Développement et test séparés de la production
PR.IR-01.8 Contrôle des flux entre systèmes critiques
PR.IR-01.9 Interfaces avec les télécommunications externes
PR.IR-02.1 Incendie, urgence et environnement des systèmes critiques
PR.IR-02.2 Détection automatique d'incendie
PR.IR-03.1 Résilience des systèmes critiques
PR.IR-04.1 Capacité suffisante des ressources
DE.CM-01.1 Pare-feu aux frontières du réseau et sur les postes
DE.CM-01.2 Protection contre les logiciels malveillants installée et à jour
DE.CM-01.3 Détection des connexions non autorisées
DE.CM-01.4 Surveillance continue du réseau
DE.CM-02.1 Surveillance de l'environnement physique
DE.CM-02.2 Alarmes et surveillance des accès physiques critiques
DE.CM-03.1 Outils de surveillance des comportements dangereux
DE.CM-03.2 Gestion de ces outils de surveillance
DE.CM-06.1 Surveillance des prestataires externes
DE.CM-06.2 Respect des exigences par le personnel des prestataires
DE.CM-09.1 Surveillance du matériel, des logiciels et de leurs données
DE.CM-09.2 Intégrité du matériel critique
DE.CM-09.3 Sabotage du matériel prévu dans le plan de réponse
DE.CM-09.4 Tri entre vraies alertes et faux positifs
DE.AE-02.1 Analyse des événements de sécurité
DE.AE-02.2 Analyse automatisée des événements
DE.AE-03.1 Journaux des outils de protection activés, conservés et relus
DE.AE-03.2 Corrélation de plusieurs sources
DE.AE-03.3 Événements croisés avec les scans et la surveillance
DE.AE-04.1 Impact des événements détectés
DE.AE-06.1 Transmission rapide des alertes
DE.AE-08.1 Déclaration d'incident selon des critères définis
RS.MA-01.1 Plan de réponse aux incidents
RS.MA-01.2 Réponse coordonnée avec les parties prenantes
RS.MA-02.1 Tri et validation des signalements
RS.MA-02.2 Outils automatisés d'enquête
RS.MA-03.1 Incidents classés, priorisés et remontés
RS.MA-05.1 Critères de lancement de la reprise
RS.AN-03.1 Analyse de la cause des incidents
RS.AN-06.1 Actions d'enquête tracées
RS.AN-07.1 Données d'incident collectées et protégées
RS.AN-08.1 Ampleur de l'incident
RS.CO-02.1 Information du personnel sur les incidents
RS.CO-02.2 Notification des incidents aux parties externes et aux autorités
RS.MI-01.1 Incidents contenus et éliminés
RS.MI-01.2 Détection des accès non autorisés et des fuites de données
RC.RP-01.1 Processus de reprise après incident
RC.RP-02.1 Continuité des fonctions essentielles
RC.RP-05.1 Intégrité vérifiée avant remise en service
RC.RP-06.1 Clôture formelle de la reprise
RC.CO-03.1 Communication sur l'avancement de la reprise
RC.CO-04.1 Communication publique approuvée
RC.CO-04.2 Responsable des relations publiques
RC.CO-04.3 Stratégie de communication de crise
"""


def _build() -> tuple[Requirement, ...]:
    used = {req for reqs in _CYFUN_CHECKS.values() for req in reqs}
    key = {req: level for level, ids in _KEY.items() for req in ids.split()}
    out = []
    for line in _SUBJECTS.strip().splitlines():
        rid, title = line.split(" ", 1)
        coverage = CHECKED if rid in _CHECKED else PARTIAL if rid in used else NOT_CHECKED
        out.append(Requirement(rid, title, key.get(rid, ""), coverage, _NOTES.get(rid, "")))
    return tuple(out)


REQUIREMENTS = _build()


def requirements_for(check_id: str) -> tuple[str, ...]:
    return _CYFUN_CHECKS.get(check_id, ())


def nis2_for(check_id: str) -> str:
    return _NIS2_CHECKS.get(check_id, "")


def checks_for(requirement_id: str) -> list[str]:
    return [check for check, reqs in _CYFUN_CHECKS.items() if requirement_id in reqs]


def nis2_label(check_ids: Iterable[str]) -> str:
    letters = sorted({letter for c in check_ids for letter in nis2_for(c)})
    return "NIS2 art. 21.2 " + ", ".join(f"{letter})" for letter in letters) if letters else "NIS2 : aucun point"


def label(check_id: str) -> str:
    reqs = requirements_for(check_id)
    return (f"CyFun {', '.join(reqs)} ; " if reqs else "") + nis2_label([check_id])


def coverage_counts() -> dict[str, int]:
    return {s: sum(r.coverage == s for r in REQUIREMENTS) for s in COVERAGE}
