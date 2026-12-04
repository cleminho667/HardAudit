# Journal des modifications

## 0.3.0

Trois nouveaux contrôles, sur Linux et sur Windows (50 contrôles au total) :

- **Services en écoute** (NET-05, WIN-NET-06) : liste les ports ouverts au réseau
  (hors boucle locale). Échec pour un protocole en clair ou sans authentification
  (Telnet, FTP, TFTP, r-services, API Docker sans TLS, Redis, Memcached), point à
  surveiller pour un service sensible (RDP, VNC, SMB, NFS, bases de données, WinRM).
  Linux lit /proc/net/{tcp,udp}[6], Windows Get-NetTCPConnection et Get-NetUDPEndpoint.
- **Partages ouverts à tous** (NET-06, WIN-NET-07) : partages Samba en invité,
  exports NFS vers « * » ou avec no_root_squash, partages Windows accordés à
  Tout le monde, Anonyme ou Invités (repérés par SID, donc indépendants de la langue).
- **Comptes inactifs** (AUTH-06, WIN-AUTH-07) : comptes actifs sans connexion
  depuis plus de 90 jours, ou jamais utilisés et créés depuis plus de 90 jours.
  Linux lit lastlog2 (SQLite, ouvert en lecture seule stricte) ou /var/log/lastlog.
- Règles d'interprétation communes aux deux systèmes dans `common.py`.
- Guide des contrôles et exemples de rapport régénérés.
- 105 tests (41 nouveaux).

## 0.2.2

- Tests : les trois tests qui dépendent des permissions de fichiers Unix sont
  ignorés sous Windows (chmod n'y a pas d'effet), pour que la CI passe aussi sur
  le runner Windows.

## 0.2.1

Corrections après un premier audit sur un Windows 11 réel :

- WIN-SYS-03 : sur les Windows récents où PowerShell 2.0 n'existe plus, le contrôle
  est conforme au lieu d'être marqué non vérifiable.
- WIN-AUTH-05 : les comptes administrateurs désactivés (dont l'Administrateur
  intégré) ne sont plus comptés.

## 0.2.0

- 44 contrôles au lieu de 18 : 24 Windows (pare-feu, antivirus, comptes, correctifs,
  Secure Boot, protection LSA, journalisation) et 20 Linux (SSH, comptes, sudo,
  noyau, réseau, /tmp, auditd).
- Chaque contrôle explique pourquoi il compte : `--verbose`, `--explain REF`,
  et section « Risque » dans les rapports.
- Rapport HTML autonome (clair/sombre, imprimable) avec jauge de score et plan d'action.
- `--compare audit.json` : écarts corrigés, régressions, évolution du score.
- `--list`, `--doc` (guide des contrôles généré depuis le code), `--min-score`.
- Format de sortie déduit de l'extension du fichier (`-o rapport.html`).
- Contrôles Windows exécutés en parallèle.
- Tests Windows avec réponses PowerShell simulées, cas d'échec compris (63 tests).
- Intégration continue GitHub Actions sur Ubuntu et Windows.
- Correction : la sortie de commandes Windows contenant des accents ne peut plus
  faire planter la lecture.

## 0.1.0

- Première version : 10 contrôles Linux, 8 contrôles Windows, rapports texte,
  Markdown et JSON.
