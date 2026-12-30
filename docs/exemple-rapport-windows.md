# Rapport d'audit de durcissement : pc-demo

## 1. Introduction

- Système audité : Windows 11 (réponses simulées)
- Date : 2026-12-04
- Profil : poste d'entreprise (gravités adaptées à ce type de machine, option --profil)
- Méthode : contrôles automatiques en lecture seule (hardaudit), aucune modification du système.
- Résultat : **91/100 (niveau A)**, soit 25 contrôles conformes, 2 échecs, 4 points à surveiller, 0 contrôles non vérifiables.

## 2. Risques identifiés

### WIN-PATCH-03 : Logiciels installés à jour

- Gravité : Élevée (échec)
- Constat : Produits déjà visés par de vraies attaques (catalogue CISA KEV) : 7-Zip 23.01 (x64) (23.01 -> 26.00), CVE-2025-0411. Autres mises à jour : Notepad++ (64-bit x64) (8.6 -> 8.9)
- Risque : Windows Update ne s'occupe pas de la plupart des logiciels tiers : navigateur, lecteur PDF, archiveur ou VPN en retard gardent des failles publiques, parfois déjà exploitées. Ce contrôle liste ceux que winget sait mettre à jour et fait remonter les produits présents au catalogue CISA KEV des failles réellement exploitées. Il utilise le réseau, donc il ne tourne qu'avec --logiciels.

### WIN-AUTH-03 : Longueur minimale des mots de passe

- Gravité : Moyenne (échec)
- Constat : Longueur minimale exigée : 0 caractère(s)
- Risque : Si Windows accepte un mot de passe vide ou de 4 caractères, quelqu'un finira par en choisir un. Imposer une longueur minimale est la règle la plus efficace contre le devinage.

### WIN-NET-04 : Résolution de noms LLMNR désactivée

- Gravité : Moyenne (à surveiller)
- Constat : LLMNR actif (réglage par défaut de Windows)
- Risque : Quand le DNS ne connaît pas un nom, Windows demande à tout le réseau local « qui est ce nom ? » via LLMNR. N'importe quelle machine peut répondre « c'est moi » et recevoir ainsi des tentatives de connexion qui ne lui étaient pas destinées.

### WIN-AUTH-06 : Verrouillage automatique de la session

- Gravité : Faible (à surveiller)
- Constat : Aucun verrouillage automatique imposé par stratégie (vérifier l'écran de veille)
- Risque : Un PC laissé ouvert et sans surveillance donne accès à tout ce que la session peut faire. Le verrouillage automatique limite cette fenêtre à quelques minutes.

### WIN-LOG-01 : Journalisation des scripts PowerShell

- Gravité : Faible (à surveiller)
- Constat : Journalisation des scripts non activée
- Risque : Cette option enregistre dans le journal Windows le contenu des scripts PowerShell exécutés. Après un incident, c'est souvent la seule trace de ce qui a réellement été lancé.

### WIN-SYS-04 : Exécution automatique des supports amovibles désactivée

- Gravité : Faible (à surveiller)
- Constat : Exécution automatique non restreinte par stratégie
- Risque : Avec l'exécution automatique, brancher une clé USB peut suffire à lancer un programme. La désactiver oblige à ouvrir le contenu volontairement.

### Points à examiner (sans risque connu)

- WIN-NET-06 : Aucun service à risque connu. À examiner, joignable à travers le pare-feu (réseau privé) : pythonw.exe (serveur.py) sur 8080/tcp, 8443/tcp. Bloqué par le pare-feu : MedalEncoder.exe (via http.sys) sur 12665/tcp. 36 port(s) ouvert(s) au réseau (hors socle Windows 135/139/445), dont 33 habituel(s) du système (découverte réseau, RPC, ports dynamiques)

## 3. Mesures recommandées

| Réf. | Mesure | Référence | CyberFundamentals 2025 et NIS2 |
| --- | --- | --- | --- |
| WIN-PATCH-03 | Mettre à jour les logiciels nommés, en commençant par ceux du catalogue CISA (winget upgrade --id <identifiant>), et désinstaller ceux qui ne servent plus. | CISA KEV ; CIS Controls 7 ; ISO 27001 A.12.6 | CyFun ID.AM-08.2, ID.RA-01.1, PR.PS-02.1 ; NIS2 art. 21.2 e), g) |
| WIN-AUTH-03 | net accounts /minpwlen:12 | CIS Windows 1.1 ; ISO 27001 A.9.4 | CyFun PR.AA-01.1 ; NIS2 art. 21.2 g), i) |
| WIN-NET-04 | Stratégie : Configuration ordinateur > Modèles d'administration > Réseau > Client DNS > Désactiver la résolution de noms multidiffusion. | Protocole à risque (cours RIA) | CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g) |
| WIN-AUTH-06 | Stratégie « Ouverture de session interactive : limite d'inactivité de l'ordinateur » à 900 secondes ou moins. | CIS Windows 2.3.7 | CyFun PR.PS-01.1 ; NIS2 art. 21.2 g), i) |
| WIN-LOG-01 | Stratégie : Composants Windows > Windows PowerShell > Activer la journalisation de blocs de scripts. | ISO 27001 A.12.4 | CyFun PR.PS-04.1, DE.CM-09.1 ; NIS2 art. 21.2 b) |
| WIN-SYS-04 | Stratégie « Désactiver l'exécution automatique » sur tous les lecteurs (NoDriveTypeAutoRun = 255). | CIS Windows 18.9 | CyFun PR.DS-01.5 ; NIS2 art. 21.2 e), g) |

Correspondance établie par HardAudit, non validée par le CCB. Elle porte sur la configuration technique de cette machine : elle ne prouve pas la conformité d'une organisation à CyberFundamentals ni à NIS2.

## 4. Plan d'action priorisé

Tout échec est à traiter dans les six mois, quelle que soit sa gravité ; la gravité fixe la période des points à surveiller. Dans chaque période, les échecs viennent en premier.

### 0-6 mois
- [ ] WIN-PATCH-03 : Logiciels installés à jour (échec, gravité élevée)
- [ ] WIN-AUTH-03 : Longueur minimale des mots de passe (échec, gravité moyenne)

### 6-12 mois
- [ ] WIN-NET-04 : Résolution de noms LLMNR désactivée (à surveiller, gravité moyenne)

### 12+ mois
- [ ] WIN-AUTH-06 : Verrouillage automatique de la session (à surveiller, gravité faible)
- [ ] WIN-LOG-01 : Journalisation des scripts PowerShell (à surveiller, gravité faible)
- [ ] WIN-SYS-04 : Exécution automatique des supports amovibles désactivée (à surveiller, gravité faible)

## 5. Conclusion

2 échec(s) à corriger en priorité, en commençant par la période 0-6 mois du plan. L'option --corrections produit un script qui reprend ces mesures, à relire puis à lancer soi-même. Un nouvel audit après correction (option --compare) permet de mesurer la progression.

## 6. Annexes

### Contrôles non vérifiables

- Aucun.

### Contrôles conformes

- WIN-NET-01 : Pare-feu Windows actif sur les trois profils. Constat : Domain, Private et Public activés
- WIN-NET-02 : SMBv1 désactivé. Constat : EnableSMB1Protocol = False
- WIN-NET-03 : Bureau à distance désactivé ou protégé par NLA. Constat : Bureau à distance désactivé
- WIN-NET-05 : Pare-feu : connexions entrantes bloquées par défaut. Constat : Entrée bloquée par défaut sur tous les profils
- WIN-NET-06 : Aucun service à risque en écoute sur le réseau. Constat : Aucun service à risque connu. À examiner, joignable à travers le pare-feu (réseau privé) : pythonw.exe (serveur.py) sur 8080/tcp, 8443/tcp. Bloqué par le pare-feu : MedalEncoder.exe (via http.sys) sur 12665/tcp. 36 port(s) ouvert(s) au réseau (hors socle Windows 135/139/445), dont 33 habituel(s) du système (découverte réseau, RPC, ports dynamiques)
- WIN-NET-07 : Aucun dossier partagé ouvert à tous. Constat : Aucun partage de dossier (hors partages administratifs)
- WIN-AV-01 : Protection antivirus en temps réel active. Constat : RealTimeProtectionEnabled = True
- WIN-AV-02 : Aucune exclusion antivirus injustifiée. Constat : Aucune exclusion (dossiers, processus, extensions, adresses IP)
- WIN-AV-03 : Signatures antivirus récentes. Constat : Âge des signatures : 0 jour(s)
- WIN-AV-04 : Protection contre les falsifications active. Constat : IsTamperProtected = True
- WIN-AV-05 : Filtre SmartScreen actif. Constat : SmartScreenEnabled = RequireAdmin
- WIN-AUTH-01 : UAC activé. Constat : EnableLUA = 1
- WIN-AUTH-02 : Compte Invité désactivé. Constat : Compte Invité activé = False
- WIN-AUTH-04 : Verrouillage du compte après plusieurs échecs. Constat : Verrouillage après 10 échecs
- WIN-AUTH-05 : Peu de comptes administrateurs. Constat : 1 compte(s) actif(s) dans le groupe Administrateurs
- WIN-AUTH-07 : Aucun compte local inactif. Constat : Aucun compte utilisateur actif à vérifier
- WIN-PATCH-01 : Correctifs Windows récents. Constat : Dernier correctif installé il y a : 9 jour(s)
- WIN-PATCH-02 : Service Windows Update non désactivé. Constat : Démarrage du service : Manual
- WIN-SYS-01 : Démarrage sécurisé (Secure Boot) actif. Constat : Secure Boot = True
- WIN-SYS-02 : Protection du processus d'authentification (LSA). Constat : RunAsPPL = 2
- WIN-SYS-03 : PowerShell 2.0 désinstallé. Constat : Fonctionnalité absente de cette version de Windows
- WIN-PERS-01 : Rien de suspect lancé au démarrage. Constat : Rien de suspect. 3 programme(s) lancé(s) au démarrage (clés Run, dossiers Démarrage), plus 1 désactivé(s). Éditeurs : Discord Inc., Riot Games, Inc.
- WIN-PERS-02 : Aucune tâche planifiée suspecte. Constat : Rien de suspect. 2 tâche(s) planifiée(s) active(s), dont 1 hors Microsoft. Éditeurs : Overwolf Ltd.
- WIN-PERS-03 : Services automatiques sains. Constat : Rien de suspect. 2 service(s) en démarrage automatique, dont 1 hors du dossier Windows. Éditeurs : Razer USA Ltd.
- WIN-DATA-01 : Disque système chiffré (BitLocker). Constat : ProtectionStatus = On
