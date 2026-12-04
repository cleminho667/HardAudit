# hardaudit

![tests](https://github.com/cleminho667/HardAudit/actions/workflows/tests.yml/badge.svg)

Audit de durcissement **en lecture seule** pour Linux et Windows : 50 contrôles,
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
que Lynis sous Linux.

## Démarrage rapide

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
| Mesurer les progrès après correction | `python -m hardaudit --compare avant.json` |
| Comprendre un contrôle | `python -m hardaudit --explain WIN-NET-02` |
| Lister les contrôles de ce système | `python -m hardaudit --list` |
| Auditer un disque Linux monté ailleurs | `python -m hardaudit --root /mnt/disque` |
| Échouer sous un seuil (script, CI) | `python -m hardaudit --min-score 80` |

Un exemple de rapport sur une machine volontairement mal configurée se trouve
dans [`docs/exemple-rapport.html`](docs/exemple-rapport.html) et
[`docs/exemple-rapport.md`](docs/exemple-rapport.md).

## Lire le résultat

Chaque contrôle finit dans un des quatre états :

- **OK** : le réglage est conforme.
- **ECHEC** : le réglage est mauvais, à corriger.
- **ATTENTION** : pas idéal, ou dépend du contexte (compte pour moitié).
- **IGNORE** : impossible à vérifier ici (droits, commande absente). Ne compte pas.

Le **score** pondère chaque contrôle par sa gravité : critique 10, élevée 6,
moyenne 3, faible 1. Rater un contrôle critique pèse donc dix fois plus que
rater un contrôle faible. La gravité fixe aussi l'horizon du plan d'action :
0-6 mois, 6-12 mois ou 12+ mois.

Un score de 100 veut dire « les réglages vérifiés sont bons », pas « la machine
est invulnérable » : l'outil ne voit ni les mots de passe faibles, ni les
logiciels vulnérables installés, ni les erreurs humaines.

## Les contrôles

27 pour Windows, 23 pour Linux, répartis par thème : accès distant, comptes,
anti-malware, correctifs, réseau, protection du système, données au repos,
fichiers sensibles, noyau, journalisation.

Depuis la 0.3.0, trois contrôles regardent la machine telle qu'elle est vue du
réseau et dans la durée, sur les deux systèmes :

| Ce qui est vérifié | Linux | Windows |
| --- | --- | --- |
| Services en écoute sur le réseau : protocoles en clair (Telnet, FTP), bases sans authentification (Redis), services sensibles (RDP, VNC, bases de données) | NET-05 | WIN-NET-06 |
| Partages ouverts à tous : Samba en invité, exports NFS vers « * » ou avec `no_root_squash`, partages Windows accordés à Tout le monde, Anonyme ou Invités | NET-06 | WIN-NET-07 |
| Comptes inactifs : comptes encore actifs sans connexion depuis plus de 90 jours | AUTH-06 | WIN-AUTH-07 |

Le détail de chacun (ce qui est vérifié, pourquoi, comment corriger, référence)
est dans [`docs/CONTROLES.md`](docs/CONTROLES.md). Ce guide est généré depuis le
code avec `python -m hardaudit --doc`, il ne peut donc pas être en retard.

## Comment c'est construit

```
hardaudit/
  core.py      modèle (fiche de contrôle, résultat, rapport), score, comparaison
  common.py    règles partagées Linux/Windows (ports à risque, comptes inactifs)
  linux.py     contrôles Linux : lecture de fichiers sous une racine donnée
  windows.py   contrôles Windows : une question PowerShell + une interprétation
  report.py    rendus terminal, Markdown, JSON, HTML et guide des contrôles
  cli.py       ligne de commande
tests/         105 tests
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
  PowerShell simulées. Les trois contrôles ajoutés en 0.3.0 restent à confirmer sur
  une machine réelle.
- `net accounts` est lu par position de ligne pour ne pas dépendre de la langue
  de Windows (testé en français et en anglais).

## Limites connues

- Les réglages imposés par un domaine Active Directory ou Intune ne sont lus que
  s'ils se reflètent dans le registre local.
- Avec un antivirus tiers, les contrôles Defender sont marqués non vérifiables.
- Le contrôle de verrouillage de session ne voit que la stratégie, pas le
  réglage de l'écran de veille.
- Un port en écoute n'est pas forcément joignable : le pare-feu peut le bloquer.
  Les contrôles de services en écoute signalent ce qui est ouvert côté système,
  le pare-feu est vérifié à part.
- Sous Windows, les ports du socle (135, 139, 445) ne sont pas signalés par
  WIN-NET-06 : ils sont présents sur tout PC et couverts par WIN-NET-02 et WIN-NET-07.
- Comptes inactifs : sous Linux, la dernière connexion vient de lastlog ou
  lastlog2 ; sous Windows, de la propriété LastLogon des comptes locaux. Le compte
  qui lance l'audit est exclu, et les comptes de domaine ne sont pas vus.

## Pistes

- Profils de contrôles (poste perso, serveur, poste d'entreprise).
- Sortie SARIF pour l'intégration dans des outils de suivi.

## Licence

MIT
