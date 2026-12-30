# hardaudit

![tests](https://github.com/cleminho667/HardAudit/actions/workflows/tests.yml/badge.svg)

Audit de durcissement **en lecture seule** pour Linux et Windows : 57 contrôles,
un score sur 100, et un rapport d'audit avec plan d'action priorisé.

## C'est quoi, concrètement ?

Un système d'exploitation sort d'usine avec des réglages pensés pour que tout
marche, pas pour être le plus sûr possible. Le **durcissement** (hardening),
c'est resserrer ces réglages : couper ce qui ne sert pas, exiger des mots de
passe corrects, activer les protections disponibles.

`hardaudit` fait le tour de la machine comme un contrôle technique fait le tour
d'une voiture :

1. Il pose une série de questions au système (« le pare-feu est-il actif ? »,
   « qui est administrateur ? », « les mises à jour datent de quand ? »).
2. Il compare chaque réponse à ce qui est recommandé par les référentiels
   (CIS, baselines Microsoft, ISO 27001).
3. Il sort un score, la liste des écarts, **pourquoi** chacun est un risque et
   **comment** le corriger, classés par urgence.

Il ne modifie jamais rien : il regarde et il recommande. C'est la même logique
que Lynis sous Linux. Pour passer à l'action, il peut écrire un **script de
correction** que tu relis puis lances toi-même (voir plus bas).

## Démarrage rapide

**Sans Python, sous Windows** : télécharge `hardaudit.exe` dans la
[dernière version publiée](https://github.com/cleminho667/HardAudit/releases/latest), puis
lance-le depuis un terminal ouvert en administrateur (`.\hardaudit.exe --profil perso`). Il
prend les mêmes options que toutes les commandes ci-dessous. Il n'est pas signé, donc
SmartScreen prévient au premier lancement : compare son empreinte avec le fichier
`hardaudit.exe.sha256` publié à côté (`Get-FileHash .\hardaudit.exe`).

**Avec Python** :

Python 3.10 ou plus récent, aucune dépendance.

```bash
git clone <url-du-depot>
cd hardaudit
python -m hardaudit                 # Windows : py -m hardaudit
```

Lance le terminal **en administrateur** (Windows) ou avec **sudo** (Linux) :
sans ça, certains contrôles ne peuvent pas lire leur valeur et sont marqués
« non vérifiables ».

## Ce qu'on peut faire avec

| Besoin | Commande |
| --- | --- |
| Résumé dans le terminal | `python -m hardaudit` |
| Résumé avec l'explication de chaque écart | `python -m hardaudit --verbose` |
| Rapport HTML à ouvrir dans le navigateur | `python -m hardaudit -o rapport.html` |
| Rapport d'audit en Markdown | `python -m hardaudit -o rapport.md` |
| Enregistrer un audit pour plus tard | `python -m hardaudit -o avant.json` |
| Préparer un script de correction à relire | `python -m hardaudit --corrections corrections.ps1` (Linux : `corrections.sh`) |
| Mesurer les progrès après correction | automatique (historique), ou `python -m hardaudit --compare avant.json` |
| Chercher aussi les logiciels pas à jour (réseau) | `python -m hardaudit --logiciels` |
| Réunir plusieurs machines sur une page | `python -m hardaudit --parc rapports/ -o parc.html` |
| Ranger le rapport par exigence CyberFundamentals | `python -m hardaudit --referentiel cyberfundamentals -o cyfun.html` |
| Voir ce que l'outil couvre de CyberFundamentals et NIS2 | `python -m hardaudit --couverture -o couverture.html` |
| Documenter les risques acceptés | `python -m hardaudit --modele-exceptions exceptions.json` |
| Voir l'évolution du score | `python -m hardaudit --historique --profil perso` |
| Comprendre un contrôle | `python -m hardaudit --explain WIN-NET-02` |
| Adapter au type de machine | `python -m hardaudit --profil perso` (ou `serveur`) |
| Export SARIF pour un outil de suivi | `python -m hardaudit -o audit.sarif` |
| Lister les contrôles de ce système | `python -m hardaudit --list` |
| Auditer un disque Linux monté ailleurs | `python -m hardaudit --root /mnt/disque` |
| Échouer sous un seuil (script, CI) | `python -m hardaudit --min-score 80` |

Exemples de rapport, régénérés par `python docs/generer_exemples.py` :

- un PC Windows presque propre, avec un site local en Python qui écoute sur le
  réseau : [`docs/exemple-rapport-windows.html`](docs/exemple-rapport-windows.html)
  (profil entreprise) et [`docs/exemple-rapport-windows-perso.html`](docs/exemple-rapport-windows-perso.html) (profil perso) ;
- un serveur Linux volontairement mal configuré :
  [`docs/exemple-rapport.html`](docs/exemple-rapport.html) et
  [`docs/exemple-rapport.md`](docs/exemple-rapport.md).

## Lire le résultat

Chaque contrôle finit dans un des quatre états :

- **OK** : le réglage est conforme.
- **ECHEC** : le réglage est mauvais, à corriger.
- **ATTENTION** : pas idéal, ou dépend du contexte (compte pour moitié).
- **IGNORE** : impossible à vérifier ici (droits, commande absente). Ne compte pas.
- **HORS_PROFIL** : sans objet pour le profil choisi (voir plus bas). Ne compte pas.

Le **score** pondère chaque contrôle par sa gravité : critique 10, élevée 6,
moyenne 3, faible 1. Rater un contrôle critique pèse donc dix fois plus que
rater un contrôle faible. Un 100 veut dire qu'il ne reste aucun écart : tant qu'il y en a un,
même faible ou accepté, le score s'arrête à 99.

Le **plan d'action** range les écarts en trois périodes : 0-6 mois, 6-12 mois,
12+ mois. Tout **échec** va en 0-6 mois, quelle que soit sa gravité, même quand un
profil l'a abaissée : un réglage franchement mauvais se corrige vite. Pour les
points à surveiller, c'est la gravité qui fixe la période. Dans chaque période,
les échecs viennent en premier.

## Logiciels pas à jour

`--logiciels` ajoute un contrôle qui liste les programmes en retard (`winget` sous
Windows, `apt-get` ou `dnf` sous Linux) et met en tête ceux dont le produit figure au
[catalogue CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), la
liste publique des failles déjà utilisées dans de vraies attaques. Rien n'est installé.

C'est le seul contrôle qui utilise le réseau, d'où l'option. Le catalogue est téléchargé
en entier et comparé sur place : la liste de tes logiciels n'est pas envoyée à la CISA.
Compare entre eux des audits faits avec la même option, sinon le score change aussi
parce qu'un contrôle s'ajoute.

## Risques acceptés

Certains écarts sont voulus. Un fichier d'exceptions les documente, comme dans un vrai
audit : ce qui est accepté, pourquoi, et jusqu'à quand.

```bash
python -m hardaudit --modele-exceptions exceptions.json   # prérempli avec tes écarts
```

Garde les entrées que tu acceptes, remplis `motif` et `expire`, supprime le reste :

```json
{
  "exceptions": [
    {
      "controle": "WIN-NET-06",
      "ports": ["8080/tcp", "8443/tcp"],
      "programme": "serveur.py",
      "motif": "site Dojo Cyber, en local",
      "expire": "2027-06-30"
    }
  ]
}
```

Range-le dans `%LOCALAPPDATA%\hardaudit\exceptions.json` (Windows) ou
`~/.local/share/hardaudit/exceptions.json` (Linux), il sera lu à chaque audit. Sinon,
donne-le avec `--exceptions`.

- L'écart accepté reste dans le rapport, dans sa propre section. Il sort du plan d'action
  et du script de correction, mais **le score ne change pas** : accepter n'est pas corriger.
- Une exception ne couvre que ce qui a été accepté. Pour un port, un autre programme qui
  l'occupe est signalé. Pour les autres contrôles, l'écart revient si son constat change.
- Motif et date sont obligatoires. Passé la date, l'écart revient avec une note.

## Script de correction

`--corrections corrections.ps1` (Windows) ou `--corrections corrections.sh`
(Linux) écrit, en plus du rapport, un script qui reprend chaque écart dans l'ordre
du plan d'action, avec le constat, le pourquoi et la commande. **HardAudit ne
l'exécute jamais** : c'est toi qui le relis et le lances.

- Les mesures sûres et réversibles sont prêtes, mais chacune demande une
  confirmation (o/N) avant de s'appliquer.
- Les mesures qui peuvent couper un accès ou faire perdre des données (couper le
  mot de passe SSH, retirer un administrateur, chiffrer le disque, modifier
  sudoers…) restent **en commentaire**, avec ce qu'il faut vérifier avant.
- Le mode simulation affiche tout sans rien changer :

```powershell
# PowerShell ouvert en administrateur
powershell -ExecutionPolicy Bypass -File .\corrections.ps1 -Simulation
powershell -ExecutionPolicy Bypass -File .\corrections.ps1
```

```bash
sh corrections.sh --simulation
sudo sh corrections.sh      # les fichiers modifiés sont sauvegardés en .avant-hardaudit
```

Ensuite, un nouvel audit mesure la progression. `--explain <REF>` et le guide des
contrôles indiquent pour chaque contrôle si sa correction est prête ou à faire à la
main. Exemples : [`docs/exemple-corrections-windows.ps1`](docs/exemple-corrections-windows.ps1)
et [`docs/exemple-corrections.sh`](docs/exemple-corrections.sh).

## Historique et évolution du score

Chaque audit de la machine est gardé en JSON dans un dossier qui t'appartient
(`%LOCALAPPDATA%\hardaudit\historique` sous Windows,
`~/.local/share/hardaudit/historique` sous Linux). L'audit suivant s'y compare tout
seul :

```
Évolution depuis l'audit précédent (03/12/2026 19:05) : 97 -> 99 (+2)
Corrigés (1) :
  - WIN-NET-04 : Résolution de noms LLMNR désactivée
Historique du score (profil PC personnel, 4 audits, +11 points depuis le 01/12/2026) :
  01/12/2026 18:10   88/100  ██████████████████    2 échec(s), 4 à surveiller
  02/12/2026 20:45   93/100  ███████████████████   1 échec(s), 3 à surveiller
  03/12/2026 19:05   97/100  ███████████████████   1 échec(s), 2 à surveiller
  04/12/2026 21:30   99/100  ████████████████████  1 échec(s), 1 à surveiller  (cet audit)
```

Le rapport HTML trace la courbe du score, avec le tableau des audits (exemple :
[`docs/exemple-rapport-windows-perso.html`](docs/exemple-rapport-windows-perso.html),
historique simulé). Seuls les audits de la même machine et du même profil sont
comparés, puisque les scores de deux profils ne se lisent pas sur la même échelle.

- `--historique` affiche l'évolution sans lancer d'audit (avec le même `--profil`).
- `--sans-historique` n'enregistre rien et ne compare pas.
- `--historique-dossier DOSSIER` (ou la variable `HARDAUDIT_HISTORIQUE`) change le dossier.
- Un audit d'un autre disque (`--root`) n'entre pas dans l'historique.

Écrire dans ce dossier est la seule écriture de l'outil hors des fichiers que tu
demandes ; le système audité n'est jamais modifié.

## Vue de parc

Pour plusieurs machines : chacune enregistre son audit en JSON (`-o poste.json`), tu
rassembles les fichiers dans un dossier, et `--parc` en fait une page.

```bash
python -m hardaudit --parc rapports/ -o parc.html
```

La page classe les machines de la moins bien notée à la mieux notée, avec l'évolution de
chacune, puis les échecs les plus répandus, donc ceux qu'il faut corriger d'abord.
Plusieurs rapports d'une même machine donnent sa courbe. Un audit de plus de 30 jours est
signalé. HardAudit ne se connecte à aucune machine : la collecte des fichiers reste à ta
charge, et cette page liste les faiblesses du parc, donc elle ne se partage pas.
Exemple simulé : [`docs/exemple-parc.html`](docs/exemple-parc.html).

## CyberFundamentals et NIS2

Chaque contrôle est relié aux exigences de **CyberFundamentals 2025**, le référentiel du
Centre pour la Cybersécurité Belgique (CCB), et aux points de l'**article 21, paragraphe 2,
de la directive NIS2**. Ces références figurent dans les rapports HTML, Markdown, JSON et
SARIF, avec `--explain`, et dans le terminal avec `--verbose`.

- `--referentiel cyberfundamentals` range le rapport par exigence : « Pare-feu installés,
  configurés et maintenus : 2 contrôles, 1 OK, 1 en échec ».
- `--couverture` liste les 218 exigences du référentiel et dit franchement lesquelles
  HardAudit vérifie sur la machine (2), en partie (22) ou pas du tout (194). C'est normal :
  l'essentiel porte sur l'organisation (gouvernance, formation, fournisseurs, sauvegardes,
  incidents), qu'un audit de poste ne voit pas.

Exemples : [`docs/exemple-cyberfundamentals.html`](docs/exemple-cyberfundamentals.html) et
[`docs/couverture-cyberfundamentals.md`](docs/couverture-cyberfundamentals.md).

**Ce que ça ne dit pas.** Un rapport sans écart ne prouve pas qu'une organisation est
conforme à CyberFundamentals ou à NIS2. Le rattachement des contrôles aux exigences est fait
par HardAudit, pas validé par le CCB. Les identifiants viennent du livret officiel
« Essential » (version 2025-10-01) ; les sujets sont résumés en français, le texte de
référence reste [celui du CCB](https://cyfun.eu/en/cyberfundamentals-framework-2025). Ce
livret ne dit pas à quel niveau (Basic, Important, Essential) chaque exigence apparaît :
seul le niveau des mesures clés est donc affiché.

## Profils

Les référentiels pensent d'abord au poste d'entreprise. `--profil` adapte les
gravités au type de machine :

| Profil | Pour | Ce qui change |
| --- | --- | --- |
| `entreprise` (défaut) | poste d'un parc géré | rien : référentiel complet |
| `perso` | PC personnel hors domaine | LLMNR, longueur de mot de passe locale et comptes inactifs pèsent moins ; les stratégies de groupe d'entreprise (verrouillage par GPO, exécution automatique, journalisation PowerShell) et, sous Linux, auditd et l'expiration des mots de passe sortent du score |
| `serveur` | machine qui rend des services | Bureau à distance, SSH, comptes inactifs et journaux pèsent plus ; SmartScreen moins |

Chaque ajustement est justifié : `--explain WIN-NET-04` affiche ce que chaque
profil change et pourquoi, et le guide des contrôles les liste tous. Le profil est
enregistré dans le rapport JSON, et `--compare` prévient si deux audits n'ont pas
été faits avec le même profil.

Un score de 100 veut dire « les réglages vérifiés sont bons », pas « la machine
est invulnérable » : l'outil ne voit ni les mots de passe faibles, ni les
erreurs humaines, et ne regarde les logiciels en retard qu'avec `--logiciels`.

## Les contrôles

31 pour Windows, 26 pour Linux, répartis par thème : accès distant, comptes,
anti-malware, persistance, correctifs, réseau, protection du système, données au repos,
fichiers sensibles, noyau, journalisation.

Depuis la 0.3.0, trois contrôles regardent la machine telle qu'elle est vue du
réseau et dans la durée, sur les deux systèmes :

| Ce qui est vérifié | Linux | Windows |
| --- | --- | --- |
| Services en écoute sur le réseau : protocoles en clair (Telnet, FTP), bases sans authentification (Redis), services sensibles (RDP, VNC, bases de données) | NET-05 | WIN-NET-06 |
| Partages ouverts à tous : Samba en invité, exports NFS vers « * » ou avec `no_root_squash`, partages Windows accordés à Tout le monde, Anonyme ou Invités | NET-06 | WIN-NET-07 |
| Comptes inactifs : comptes encore actifs sans connexion depuis plus de 90 jours | AUTH-06 | WIN-AUTH-07 |

Depuis la 0.4.0, les contrôles de services en écoute **nomment le programme**
derrière chaque port, et ne détaillent que les ports inhabituels :

```
[ OK ] WIN-NET-06  Aucun service à risque en écoute sur le réseau
         constat  : Aucun service à risque connu. À examiner, joignable à travers le pare-feu (réseau privé) :
                    pythonw.exe (serveur.py) sur 8080/tcp, 8443/tcp.
                    35 port(s) ouvert(s) au réseau (hors socle Windows 135/139/445), dont 33 habituel(s) du système
```

Pour un interpréteur (Python, Node, Java), c'est le script lancé qui est affiché ;
pour `svchost.exe`, les services Windows qu'il héberge ; pour un port tenu par
`System`, le programme qui l'a inscrit auprès de http.sys (lu avec `netsh http show
servicestate`), une inscription limitée à localhost étant classée « faible
priorité ». Les ports habituels
(découverte réseau, ports RPC dynamiques de Windows, ports UDP dynamiques) sont
comptés sans être listés.

Depuis la 0.9.0, chaque port est **croisé avec le pare-feu** : un programme qui écoute
derrière un pare-feu fermé n'est plus « à examiner », il est listé comme bloqué. Un
service à risque bloqué baisse d'un cran au lieu de disparaître, parce qu'une seule règle
ajoutée par erreur suffit à l'exposer. Le constat dit aussi sur quels réseaux un port est
joignable (domaine, privé, public). Sous Linux, seul ufw est lu.

Depuis la 0.6.0, cinq contrôles cherchent ce qui **se relance tout seul**, là où
un logiciel malveillant s'installe pour survivre au redémarrage :

| Ce qui est vérifié | Linux | Windows |
| --- | --- | --- |
| Lancement au démarrage : clés Run, dossiers Démarrage, Winlogon (Windows) ; unités systemd, rc.local, lancement de session, `/etc/ld.so.preload` (Linux) | PERS-01 | WIN-PERS-01 |
| Tâches planifiées : toutes les tâches actives, y compris sous `\Microsoft\` (Windows) ; cron système et utilisateurs, cron.daily…, at (Linux) | PERS-02 | WIN-PERS-02 |
| Services automatiques : programme non signé que n'importe quel utilisateur peut remplacer (profil utilisateur ou droits NTFS trop larges), chemin sans guillemets | | WIN-PERS-03 |

Une entrée n'est **pas jugée sur son nom** mais sur des faits vérifiables : la
signature numérique de l'éditeur, l'emplacement du programme et la forme de la
commande. Un lanceur de jeu signé installé dans AppData (Discord, Riot, Medal…)
n'est donc pas signalé, alors qu'un programme non signé lancé depuis `Temp` ou
`Téléchargements`, une commande PowerShell encodée, un `curl … | sh` dans cron ou
un script lancé par root mais modifiable par tous le sont. Chaque règle renvoie à
la technique MITRE ATT&CK correspondante (T1547, T1053, T1543…).

Le détail de chacun (ce qui est vérifié, pourquoi, comment corriger, référence)
est dans [`docs/CONTROLES.md`](docs/CONTROLES.md). Ce guide est généré depuis le
code avec `python -m hardaudit --doc`, il ne peut donc pas être en retard.

## Comment c'est construit

```
hardaudit/
  core.py      modèle (fiche de contrôle, résultat, rapport), score, comparaison
  common.py    règles partagées Linux/Windows (ports à risque, programme derrière un port, comptes inactifs)
  profiles.py  profils de machine (entreprise, perso, serveur)
  linux.py     contrôles Linux : lecture de fichiers sous une racine donnée
  windows.py   contrôles Windows : une question PowerShell + une interprétation
  report.py    rendus terminal, Markdown, JSON, HTML, SARIF et guide des contrôles
  persistence.py  contrôles de persistance (démarrage, tâches planifiées, services, cron, systemd)
  firewall.py  un port est-il joignable à travers le pare-feu (Windows, ufw)
  software.py  logiciels pas à jour et catalogue CISA KEV (réseau, sur demande)
  fleet.py     vue de parc (plusieurs rapports JSON sur une page)
  exceptions.py  risques acceptés, avec motif et date de fin
  frameworks.py  exigences CyberFundamentals 2025 et article 21 de NIS2, rattachées aux contrôles
  framework_report.py  rapport par exigence et page de couverture
  history.py   historique des audits et évolution du score
  remediation.py  script de correction (PowerShell ou shell), jamais exécuté par l'outil
  cli.py       ligne de commande
tests/         331 tests
```

Trois choix de conception :

- **Un contrôle = une fiche + une fonction.** La fiche (`Spec`) porte le titre,
  la gravité, le pourquoi et la correction. Ajouter un contrôle, c'est ajouter
  une entrée au catalogue : il apparaît tout seul dans les rapports, `--list`,
  `--explain` et la documentation.
- **Tout est testable sans la vraie machine.** Les contrôles Linux lisent sous
  une racine paramétrable, donc on les teste sur de faux dossiers. Les contrôles
  Windows séparent la question PowerShell de son interprétation, donc on teste
  l'interprétation avec des réponses simulées, y compris les cas d'échec.
- **Dans le doute, on ignore.** Un contrôle qui ne peut pas lire sa valeur
  n'est jamais compté comme un échec, et une erreur dans un contrôle n'arrête
  pas l'audit.

## Tests

```bash
python -m pip install pytest
python -m pytest
```

La CI GitHub Actions lance les tests sur Ubuntu et Windows, en Python 3.10 et 3.13.

## État du projet

- Linux : contrôles testés sur arborescences factices et exécutés sur un système réel.
- Windows : les 24 contrôles de la 0.2 ont été exécutés sur un Windows 11 réel, et
  les cas d'échec de tous les contrôles sont couverts par des tests avec réponses
  PowerShell simulées. Les contrôles ajoutés en 0.3.0 ont été lancés sur un PC réel
  (premier rapport : 93/100) ; l'identification des programmes derrière les ports
  (0.4.0) est testée sur réponses simulées et exécutée par la CI sur le runner Windows.
- `net accounts` est lu par position de ligne pour ne pas dépendre de la langue
  de Windows (testé en français et en anglais).

## Limites connues

- Les réglages imposés par un domaine Active Directory ou Intune ne sont lus que
  s'ils se reflètent dans le registre local.
- Avec un antivirus tiers, les contrôles Defender sont marqués non vérifiables.
- Le contrôle de verrouillage de session ne voit que la stratégie, pas le
  réglage de l'écran de veille.
- Exceptions : avec `sudo`, le dossier lu est celui de root ; donner le fichier avec
  `--exceptions`.
- Pare-feu : seules les règles locales sont lues, pas celles d'une stratégie de groupe ni
  celles d'un pare-feu tiers. Sous Linux, firewalld et nftables ne sont pas interprétés :
  leurs ports sont jugés comme s'ils étaient exposés. Le pare-feu de la box n'est pas vu.
- Sous Windows, les ports du socle (135, 139, 445) ne sont pas signalés par
  WIN-NET-06 : ils sont présents sur tout PC et couverts par WIN-NET-02 et WIN-NET-07.
- Programme derrière un port : sans droits administrateur (Windows) ou sudo
  (Linux), seuls les programmes du compte courant sont identifiés ; les autres
  sont signalés « programme non identifié ».
- http.sys : les libellés de `netsh` changent avec la langue de Windows, donc seuls
  les adresses (`http://hôte:port/`) et les chemins `.exe` sont lus. Testé sur des
  sorties anglaise et française reconstituées, pas encore sur toutes les langues.
- SARIF : les résultats portent une localisation logique (le nom de la machine),
  pas un fichier. Les outils qui exigent un fichier source, comme l'onglet Code
  scanning de GitHub, ne les afficheront pas.
- Comptes inactifs : sous Linux, la dernière connexion vient de lastlog ou
  lastlog2 ; sous Windows, de la propriété LastLogon des comptes locaux. Le compte
  qui lance l'audit est exclu, et les comptes de domaine ne sont pas vus.

- Script de correction : les commandes sont vérifiées par les tests (syntaxe,
  mode simulation sous PowerShell et sh), pas appliquées pour de vrai en CI. Les
  mesures « à la main » contiennent des `<compte>` ou `<service>` à remplacer.

- Logiciels : le catalogue KEV cite des produits, pas des versions, et seules ses failles des
  deux dernières années sont retenues. Une correspondance dit
  que le produit a déjà servi à des attaques et que le tien n'est pas à jour, pas que ta
  version précise est vulnérable. Un logiciel que winget ne connaît pas n'est pas vu, et
  la source Microsoft Store n'est pas interrogée.

- Persistance : la signature est vérifiée sur le programme lancé, pas sur un
  script passé en argument (un `.vbs` lancé par wscript est seulement signalé « à
  vérifier » s'il est dans le profil utilisateur). Hors du profil, les droits NTFS
  du programme sont lus ; ceux de son dossier ne le sont pas. Les unités systemd et tâches
  cron fournies par les paquets (`/usr/lib/systemd`, `/lib`) ne sont pas relues.
  Les questions PowerShell sont vérifiées sur le runner Windows de la CI, pas
  encore sur un PC de joueur réel.

## Pistes

- Profil choisi automatiquement (machine membre d'un domaine ou non, édition Server).
- Lire aussi les règles de firewalld et nftables.

## Licence

MIT
