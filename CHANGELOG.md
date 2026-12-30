# Journal des modifications

## 0.12.0

- **CyberFundamentals et NIS2** : chaque contrôle est relié aux exigences de
  CyberFundamentals 2025 (CCB, Belgique) et aux points de l'article 21 de NIS2, dans tous les
  rapports. En SARIF, ce sont des taxonomies standard.
- `--referentiel cyberfundamentals` range le rapport par exigence (terminal, HTML, Markdown, JSON).
- `--couverture` montre les 218 exigences du référentiel : celles que HardAudit vérifie, celles
  qu'il couvre en partie, et celles qu'il ne vérifie pas. Aucune conformité n'est revendiquée.

## 0.11.1

- Correction : le score s'arrête à 99 tant qu'il reste un écart. L'arrondi pouvait donner
  100 avec un point faible encore à surveiller.

## 0.11.0

- **Vue de parc** : `--parc DOSSIER -o parc.html` réunit les rapports JSON de plusieurs
  machines. Les moins bien notées sont en haut, avec leur évolution, puis viennent les
  échecs les plus répandus et le détail de chaque machine. Aussi dans le terminal sans `-o`.

- `hardaudit.exe` : programme Windows autonome, sans Python, construit et essayé par la CI
  puis joint à chaque version publiée avec son empreinte SHA-256.
- Correction : un rapport JSON écrit avec `-o` contient maintenant l'heure, et un ancien
  rapport qui n'a que la date est accepté partout.

## 0.10.0

- **Risques acceptés** : un fichier d'exceptions (`--exceptions`, ou `exceptions.json`
  dans le dossier de données) documente les écarts voulus, avec un motif et une date de
  fin obligatoires. Ils restent dans le rapport, dans leur section, mais sortent du plan
  d'action et du code de sortie. Le score ne change pas.
- Une exception vise un constat exact, ou des ports et leur programme : si autre chose
  apparaît, l'écart revient. Une exception expirée est signalée.
- `--modele-exceptions` écrit un fichier prérempli depuis l'audit. En SARIF, un risque
  accepté devient une « suppression » justifiée.
- Logiciels : seules les failles des deux dernières années du catalogue CISA font
  remonter un produit, et les composants (pilotes, runtimes) ne sont plus confondus avec
  le produit dont ils portent le nom. Constaté sur la machine Windows de la CI.

## 0.9.0

- **Ports croisés avec le pare-feu** (WIN-NET-06, NET-05) : chaque port inhabituel est
  annoncé « joignable à travers le pare-feu » (avec les types de réseau concernés) ou
  « bloqué par le pare-feu ». Sous Windows, les règles d'entrée sont lues en entier
  (programme, service, port, profil, blocages) ; sous Linux, celles d'ufw.
- Un service à risque que le pare-feu bloque baisse d'un cran : Telnet ou FTP passe
  d'échec à « à surveiller », un Bureau à distance bloqué n'est plus un écart.
- Règles illisibles, programme non identifié ou autre pare-feu Linux : le port est jugé
  comme avant, comme s'il était exposé.

## 0.8.0

- **Logiciels pas à jour** (WIN-PATCH-03, PATCH-02), seulement avec `--logiciels` car
  c'est le seul contrôle qui utilise le réseau. Il lit `winget upgrade` sous Windows,
  une simulation `apt-get` ou `dnf check-update` sous Linux, puis fait remonter les
  produits présents au catalogue CISA KEV des failles réellement exploitées. Le
  catalogue est téléchargé en entier et comparé sur place. Sans l'option, le contrôle
  est « non vérifiable » et ne compte pas dans le score.
- **Exclusions Defender** (WIN-AV-02) : les processus, extensions et adresses IP exclus
  sont lus aussi, et chaque exclusion est nommée. Une exclusion très large (disque
  entier, profil utilisateur, Temp, Téléchargements, `.exe`, `powershell.exe`…) devient
  un échec.
- Correction : sans droits administrateur, Defender masque la liste, ce qui comptait
  à tort comme une exclusion. Le contrôle est maintenant « non vérifiable ».

## 0.7.0

- **Historique des audits** : chaque audit de la machine est enregistré en JSON
  (`%LOCALAPPDATA%\hardaudit\historique` sous Windows,
  `~/.local/share/hardaudit/historique` sous Linux, ou `--historique-dossier`,
  variable `HARDAUDIT_HISTORIQUE`). Seuls les audits de la même machine et du même
  profil sont comparés.
- **Comparaison automatique** au dernier audit enregistré quand `--compare` n'est
  pas donné : score avant/après, contrôles corrigés, régressions (les points
  toujours ouverts sont seulement comptés). La date de l'audit précédent est
  affichée, aussi avec `--compare`.
- **Évolution du score** : tableau dans le terminal et le Markdown, courbe SVG avec
  tableau des audits dans le rapport HTML (survol : date, score, échecs).
- `--historique` affiche l'évolution sans lancer d'audit ; `--sans-historique`
  désactive tout ; un audit d'un autre disque (`--root`) n'est pas enregistré. Un
  dossier d'historique illisible ou impossible à créer n'empêche jamais l'audit.
- 224 tests ; les tests n'écrivent jamais dans le vrai dossier d'historique.

## 0.6.0

- **Contrôles de persistance** (5 nouveaux, catégorie « Persistance ») : ce qui se
  relance tout seul, là où un logiciel malveillant s'installe pour survivre au
  redémarrage. Lecture seule, références MITRE ATT&CK.
  - WIN-PERS-01 : clés Run et RunOnce (machine, utilisateur, 32 bits), dossiers
    Démarrage, Winlogon (Shell, Userinit). Les entrées désactivées dans le
    Gestionnaire des tâches sont comptées à part et pas jugées.
  - WIN-PERS-02 : toutes les tâches planifiées actives, y compris sous `\Microsoft\`.
  - WIN-PERS-03 : services en démarrage automatique (programme non signé dans un
    dossier modifiable sans droits admin, chemin sans guillemets avec un espace).
  - PERS-01 (Linux) : unités systemd de `/etc` et des utilisateurs, rc.local,
    lancements de session, `/etc/ld.so.preload`.
  - PERS-02 (Linux) : /etc/crontab, /etc/cron.d, crontabs des utilisateurs,
    scripts cron.hourly/daily/weekly/monthly, tâches at.
- Peu de faux positifs sur un PC ordinaire : une entrée est jugée sur sa signature
  (Get-AuthenticodeSignature), l'emplacement du programme et la forme de la
  commande, pas sur son nom. Échec : PowerShell encodé, téléchargement au lancement,
  mshta/regsvr32/certutil détournés, non signé dans Temp ou Téléchargements,
  signature invalide, Winlogon détourné, ld.so.preload, reverse shell, programme
  dans /tmp ou /dev/shm, script modifiable par tous lancé par root. À vérifier :
  non signé dans le profil (AppData) ou modifiable par tous selon ses droits NTFS,
  script lancé depuis le profil, programme
  d'un dossier personnel lancé en root, chemin de service sans guillemets.
  Programme introuvable : « à examiner », sans pénalité.
- Script de correction : commandes en commentaire pour examiner et désactiver
  (réversible) les entrées signalées.
- 214 tests, dont l'analyse syntaxique de toutes les questions PowerShell (CI) et
  leur exécution réelle sur le runner Windows.

## 0.5.0

- **Script de correction** (`--corrections corrections.ps1`, ou `.sh` sous Linux ;
  aussi `-o corrections.ps1`) : HardAudit reste en lecture seule mais écrit un
  script commenté qui reprend chaque écart dans l'ordre du plan d'action (constat,
  pourquoi, commande). L'utilisateur le relit et le lance lui-même.
  - Les mesures sûres sont prêtes, chacune après confirmation (o/N) ; les mesures
    qui peuvent couper un accès ou faire perdre des données (mot de passe SSH,
    administrateurs, BitLocker, sudoers, routage IP…) restent en commentaire.
  - Mode simulation (`-Simulation`, `--simulation`) qui affiche sans rien changer ;
    bilan appliquées / sautées / en échec à la fin.
  - Windows : fichier en UTF-8 avec BOM (lu correctement par PowerShell 5), clés de
    registre créées seulement si elles manquent. Linux : sauvegarde des fichiers
    modifiés en `.avant-hardaudit`, sshd vérifié (`sshd -t`) avant rechargement.
  - `--explain` et le guide indiquent si la correction de chaque contrôle est
    prête ou à faire à la main. Exemples dans `docs/`.
- 158 tests (12 nouveaux, dont l'analyse syntaxique et l'exécution en simulation
  du script PowerShell sur la CI).

## 0.4.2

- **Plan d'action : tout échec va en 0-6 mois**, quelle que soit sa gravité.
  Avant, un échec n'avançait que d'un cran : avec `--profil perso`, l'échec sur la
  longueur des mots de passe (abaissé en gravité faible) tombait en 6-12 mois et la
  colonne 0-6 mois affichait « Rien à planifier ». La gravité ne fixe plus que la
  période des points à surveiller. `--explain` et le guide indiquent « 0-6 mois en
  cas d'échec » pour chaque contrôle.
- 146 tests.

## 0.4.1

- **Ports tenus par System** (WIN-NET-06) : quand un port appartient au processus
  System (PID 4), c'est souvent qu'un programme a inscrit une adresse auprès de
  http.sys, le serveur HTTP de Windows. HardAudit lit ces inscriptions avec
  `netsh http show servicestate view=requestq` (lecture seule) et affiche le vrai
  programme, par exemple « MedalEncoder.exe (via http.sys) sur 12665/tcp » au lieu
  de « System ». La lecture ne dépend pas de la langue de Windows : seules les
  adresses et les chemins d'exécutables sont lus.
- Les inscriptions limitées à localhost sont classées **« À examiner, faible
  priorité »** plutôt qu'ignorées : http.sys filtre sur le nom demandé (en-tête
  Host), pas sur la provenance de la connexion, et un programme déjà présent sur
  le PC peut les joindre. Risque réduit, mais pas nul.
- Les autres ports tenus par System restent affichés comme avant. Si netsh échoue,
  rien ne change.
- 145 tests (6 nouveaux).

## 0.4.0

Améliorations tirées du premier rapport réel sur un PC Windows (93/100) :

- **Programme derrière chaque port** (NET-05, WIN-NET-06) : le constat nomme le
  programme qui écoute, par exemple « pythonw.exe (serveur.py) sur 8080/tcp,
  8443/tcp ». Pour un interpréteur (Python, Node, Java…), c'est le script qui est
  affiché ; pour svchost, les services hébergés. Windows lit Win32_Process et
  Win32_Service, Linux relie les sockets de /proc/net aux processus via /proc/<pid>/fd.
  Sans droits administrateur ou sudo, les programmes des autres comptes restent
  « non identifiés » et le constat le dit.
- **Liste des ports allégée** : les ports habituels du système (découverte réseau,
  ports RPC dynamiques de Windows, ports UDP dynamiques, Optimisation de la
  distribution…) sont comptés sans être détaillés ; les ports inhabituels sont
  regroupés par programme sous « À examiner ». Un contrôle conforme qui a quelque
  chose à examiner l'affiche dans le terminal (sans --verbose) et dans une section
  « Points à examiner » des rapports Markdown et HTML.
- **Plan priorisé : les échecs d'abord**. Un échec avance d'un cran dans le plan
  (un échec de gravité moyenne passe en 0-6 mois) et, dans chaque période, les
  échecs précèdent les points à surveiller. Le plan apparaît aussi dans le terminal.
- **Profils** (`--profil entreprise|perso|serveur`, entreprise par défaut) : un
  profil change la gravité de certains contrôles ou les déclare hors profil (ni
  exécutés ni comptés). En perso, LLMNR et la longueur de mot de passe locale
  pèsent moins, les stratégies purement d'entreprise (verrouillage par GPO,
  exécution automatique, journalisation PowerShell, auditd, expiration des mots de
  passe) sortent du score. En serveur, RDP, SSH, comptes inactifs et journaux
  pèsent plus. Le profil est enregistré dans le JSON et `--compare` prévient si
  les deux audits n'ont pas le même profil.
- **Sortie SARIF 2.1.0** (`--format sarif` ou `-o audit.sarif`) pour les outils de
  suivi (DefectDojo, visionneuse SARIF de VS Code…).
- `--explain` et le guide des contrôles indiquent l'horizon en cas d'échec et les
  ajustements de chaque profil.
- Exemples de rapport régénérés par `docs/generer_exemples.py`, avec un exemple
  Windows (profils entreprise et perso).
- 139 tests (34 nouveaux).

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
