# Guide des contrôles

Ce guide est généré depuis le code (`python -m hardaudit --doc`) : il est donc toujours à jour.
Pour chaque contrôle : ce qui est vérifié, pourquoi ça compte, et comment corriger.

## Profils

L'option `--profil` adapte les gravités au type de machine. Un contrôle hors profil n'est pas exécuté et n'entre pas dans le score.

- **entreprise** (par défaut) : Référentiel complet (CIS, baselines Microsoft) : toutes les gravités telles que définies dans les fiches. 0 contrôle(s) ajusté(s).
- **perso** : PC personnel hors domaine : les stratégies de groupe d'entreprise ne comptent plus, les réglages qui protègent surtout un réseau d'entreprise pèsent moins. 9 contrôle(s) ajusté(s).
- **serveur** : Machine qui rend des services à d'autres : l'accès distant, les comptes et la journalisation pèsent plus, la navigation web moins. 9 contrôle(s) ajusté(s).

## Linux (26 contrôles)

### Accès distant

#### SSH-01 : Connexion SSH directe en root désactivée

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Root existe sur toutes les machines Linux : c'est le premier compte que les robots essaient de deviner. L'interdire oblige à passer par un compte nominatif puis sudo, ce qui laisse une trace de qui a fait quoi.
- **Correction** : Dans /etc/ssh/sshd_config : PermitRootLogin no, puis recharger sshd.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 5.2 ; ISO 27001 A.9
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-03.3, PR.AA-05.3 ; NIS2 art. 21.2 g), i)

#### SSH-02 : Authentification SSH par clé plutôt que par mot de passe

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un mot de passe peut être deviné par essais successifs, une clé SSH non. Couper l'authentification par mot de passe rend ces attaques par force brute inutiles.
- **Correction** : Déployer des clés SSH, vérifier qu'elles fonctionnent, puis PasswordAuthentication no.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 5.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1, PR.AA-03.3 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : serveur : gravité élevée (un serveur SSH joignable reçoit des milliers d'essais de mots de passe par jour)

#### SSH-03 : Nombre d'essais SSH limité

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Limiter les tentatives par connexion ralentit le devinage de mots de passe et rend les essais plus visibles dans les journaux.
- **Correction** : Dans /etc/ssh/sshd_config : MaxAuthTries 4.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 5.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-03.3, PR.AA-01.5 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : serveur : gravité moyenne (un serveur SSH joignable reçoit des milliers d'essais de mots de passe par jour)

### Comptes

#### AUTH-01 : Expiration des mots de passe définie

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un mot de passe qui n'expire jamais reste valable des années après une fuite. Une durée de vie maximale limite le temps pendant lequel un mot de passe volé est utilisable.
- **Correction** : Dans /etc/login.defs : PASS_MAX_DAYS 365 (ou moins selon la politique).
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.9.4
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : perso : hors profil (les recommandations actuelles (NIST SP 800-63B, ANSSI) déconseillent l'expiration forcée des mots de passe sans signe de compromission)

#### AUTH-02 : Un seul compte avec l'UID 0

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : L'UID 0 donne tous les droits, quel que soit le nom du compte. Un deuxième compte UID 0 est un administrateur caché : c'est un signe classique de compromission.
- **Correction** : Supprimer ou renuméroter tout compte UID 0 autre que root, et chercher d'où il vient.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 6.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1, PR.AA-05.3 ; NIS2 art. 21.2 g), i)

#### AUTH-03 : Aucun compte sans mot de passe

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : Un compte dont le champ mot de passe est vide permet de se connecter sans rien taper.
- **Correction** : Verrouiller le compte (passwd -l <compte>) ou lui définir un mot de passe.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 6.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1 ; NIS2 art. 21.2 g), i)

#### AUTH-04 : Pas de sudo sans mot de passe

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Avec NOPASSWD, quiconque prend la main sur la session de l'utilisateur devient administrateur sans obstacle. Redemander le mot de passe garde une barrière entre le compte et les droits root.
- **Correction** : Retirer NOPASSWD des règles sudoers qui n'en ont pas un besoin justifié.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : Principe du moindre privilège (LAA module 1)
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-05.3 ; NIS2 art. 21.2 g), i)

#### AUTH-05 : Masque de création de fichiers restrictif

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Le umask fixe les droits par défaut des nouveaux fichiers. Avec 022, tout ce qu'un utilisateur crée est lisible par les autres comptes de la machine.
- **Correction** : Dans /etc/login.defs : UMASK 027.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 5.4
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-05.3 ; NIS2 art. 21.2 g), i)

#### AUTH-06 : Aucun compte utilisateur inactif

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un compte qui ne sert plus (stagiaire parti, compte de test oublié) garde ses droits et son mot de passe. Personne ne remarquerait qu'il est utilisé par quelqu'un d'autre : c'est une porte d'entrée discrète.
- **Correction** : Verrouiller les comptes inutilisés (usermod -L <compte>) ou les supprimer, et fixer INACTIVE dans /etc/default/useradd.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 5.4.1 ; ISO 27001 A.9.2.6
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1, PR.AA-01.3 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : perso : gravité faible (peu de comptes sur un PC personnel, et pas de départs de salariés à suivre) ; serveur : gravité élevée (un compte oublié sur un serveur donne accès aux services et aux données de tous)

### Correctifs

#### PATCH-01 : Mises à jour de sécurité automatiques

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : La plupart des intrusions exploitent des failles déjà corrigées par l'éditeur. Installer les correctifs automatiquement réduit la fenêtre pendant laquelle la machine est vulnérable.
- **Correction** : Debian/Ubuntu : installer unattended-upgrades. RHEL/Fedora : dnf-automatic.
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.12.6
- **CyberFundamentals 2025 et NIS2** : CyFun ID.AM-08.2 ; NIS2 art. 21.2 e), g)

#### PATCH-02 : Logiciels installés à jour

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Une mise à jour de sécurité en attente est une faille publique que n'importe qui peut lire et utiliser. Ce contrôle liste les paquets en retard et fait remonter les produits présents au catalogue CISA KEV des failles réellement exploitées. Il utilise le réseau, donc il ne tourne qu'avec --logiciels. Avec apt, la fraîcheur de la liste dépend du dernier apt update.
- **Correction** : apt update puis apt upgrade, ou dnf upgrade --security, en commençant par les paquets de sécurité.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CISA KEV ; CIS Controls 7 ; ISO 27001 A.12.6
- **CyberFundamentals 2025 et NIS2** : CyFun ID.AM-08.2, ID.RA-01.1, PR.PS-02.1 ; NIS2 art. 21.2 e), g)

### Fichiers sensibles

#### FILE-01 : /etc/shadow non lisible par tous

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : /etc/shadow contient les empreintes des mots de passe. S'il est lisible par tous, n'importe quel compte peut les copier et tenter de les casser hors ligne.
- **Correction** : chmod 640 /etc/shadow, propriétaire root:shadow.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 6.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1, PR.AA-05.3 ; NIS2 art. 21.2 g), i)

#### FILE-02 : Aucun fichier de /etc modifiable par tous

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : /etc contient la configuration du système. Un fichier modifiable par tous permet à un simple utilisateur de changer le comportement de la machine.
- **Correction** : Retirer le droit d'écriture « autres » : chmod o-w <fichier>.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 6.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-05.3 ; NIS2 art. 21.2 g), i)

#### FILE-03 : /tmp isolé avec nosuid et nodev

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : /tmp est le dossier où tout le monde peut écrire. Les options nosuid et nodev empêchent d'y déposer un programme qui s'exécuterait avec des droits élevés.
- **Correction** : Monter /tmp sur une partition ou un tmpfs avec les options nosuid,nodev.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 1.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.2 ; NIS2 art. 21.2 e), g)

### Journalisation

#### LOG-01 : Journal d'audit système (auditd)

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Sans journal d'audit, impossible de reconstituer après coup qui a modifié quoi. C'est la base de la détection et de l'analyse d'incident.
- **Correction** : Installer et activer auditd.
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.12.4
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-04.1, DE.CM-09.1 ; NIS2 art. 21.2 b)
- **Selon le profil** : perso : hors profil (un journal d'audit sert à une équipe qui le surveille ; sur un PC personnel personne ne le lit) ; serveur : gravité moyenne (sur un serveur, les journaux sont la base de l'analyse d'incident)

### Noyau

#### KERN-01 : ASLR activé au niveau maximal

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : L'ASLR place les programmes à des adresses mémoire aléatoires, ce qui fait échouer une grande partie des exploitations de bugs mémoire.
- **Correction** : sysctl -w kernel.randomize_va_space=2 et le fixer dans /etc/sysctl.d/.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 1.5
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.1 ; NIS2 art. 21.2 e), g)

#### KERN-02 : Journal du noyau réservé aux administrateurs

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Le journal du noyau (dmesg) révèle des adresses mémoire et des détails matériels utiles pour préparer une attaque.
- **Correction** : sysctl -w kernel.dmesg_restrict=1.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 1.5
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.1 ; NIS2 art. 21.2 e), g)

#### KERN-03 : Pas de core dump pour les programmes privilégiés

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un core dump est une copie de la mémoire d'un programme planté. Celui d'un programme privilégié peut contenir des mots de passe ou des clés.
- **Correction** : sysctl -w fs.suid_dumpable=0.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 1.5
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.1 ; NIS2 art. 21.2 e), g)

### Persistance

#### PERS-01 : Rien de suspect lancé au démarrage

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Pour survivre au redémarrage, un logiciel malveillant s'inscrit au démarrage : unité systemd, /etc/rc.local, lancement automatique de session, ou /etc/ld.so.preload (bibliothèque injectée dans tous les programmes, technique de rootkit). HardAudit signale les commandes typiques d'une attaque (téléchargement exécuté directement, base64, reverse shell, programme dans /tmp ou /dev/shm) et les programmes modifiables par tous.
- **Correction** : Examiner l'unité signalée (systemctl cat <unité>), la désactiver si elle n'est pas reconnue (systemctl disable --now <unité>) et chercher comment elle est arrivée là. Vider /etc/ld.so.preload seulement après avoir identifié la bibliothèque.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : MITRE ATT&CK T1543.002, T1037.004, T1574.006
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-05.2, DE.CM-09.1 ; NIS2 art. 21.2 g)

#### PERS-02 : Aucune tâche planifiée suspecte

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : cron relance des commandes à heure fixe, souvent en root. Une tâche ajoutée par un attaquant, ou un script lancé par root mais modifiable par tous, donne un accès qui revient tout seul même après nettoyage.
- **Correction** : Examiner la tâche (crontab -l -u <compte>, /etc/cron.d), la retirer si elle n'est pas reconnue, et retirer le droit d'écriture « autres » sur les scripts lancés par root (chmod o-w <script>).
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : MITRE ATT&CK T1053.003 ; CIS Linux 5.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-05.2, DE.CM-09.1 ; NIS2 art. 21.2 g)

### Réseau

#### NET-01 : Routage IP désactivé

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un poste qui route les paquets peut servir de passerelle entre deux réseaux censés être séparés. Normal sur un routeur, un hôte Docker ou un VPN, pas ailleurs.
- **Correction** : sysctl -w net.ipv4.ip_forward=0 (sauf besoin justifié).
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 3.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g)

#### NET-02 : Pare-feu local actif

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Le pare-feu local bloque les connexions entrantes non prévues. Sans lui, chaque service qui écoute est directement joignable depuis le réseau.
- **Correction** : Activer ufw (ufw enable) ou firewalld, avec une politique d'entrée restrictive.
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.13.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.IR-01.1, DE.CM-01.1 ; NIS2 art. 21.2 g)

#### NET-03 : Redirections ICMP refusées

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Une redirection ICMP dit à la machine « passe plutôt par ce routeur ». Un attaquant sur le réseau local peut s'en servir pour détourner le trafic vers lui.
- **Correction** : sysctl -w net.ipv4.conf.all.accept_redirects=0.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 3.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g)

#### NET-04 : Protection SYN cookies active

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Les SYN cookies permettent de continuer à accepter des connexions pendant une inondation de demandes de connexion (SYN flood), une attaque par déni de service classique.
- **Correction** : sysctl -w net.ipv4.tcp_syncookies=1.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Linux 3.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.DS-10.1 ; NIS2 art. 21.2 e), g)

#### NET-05 : Aucun service à risque en écoute sur le réseau

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Chaque service qui écoute sur le réseau est une porte que d'autres machines peuvent frapper. Les protocoles en clair (Telnet, FTP) laissent passer les mots de passe lisibles, et certaines bases (Redis, Memcached) répondent à n'importe qui sans authentification.
- **Correction** : Le constat nomme le programme derrière chaque port inhabituel. Arrêter et désactiver les services inutiles (systemctl disable --now <service>), ou les faire écouter sur 127.0.0.1 seulement. Remplacer Telnet/FTP par SSH/SFTP.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 2.2 ; ISO 27001 A.13.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g)

#### NET-06 : Aucun partage réseau ouvert à tous

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Un partage Samba accessible en invité ou un export NFS ouvert à « * » laisse n'importe quelle machine du réseau lire, voire modifier, les fichiers partagés. Avec no_root_squash, le root d'un poste client devient root sur le partage.
- **Correction** : Samba : guest ok = no et valid users = <comptes>. NFS : limiter chaque export à des adresses précises, en lecture seule si possible, sans no_root_squash.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Linux 2.2 ; ISO 27001 A.13.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-05.1, PR.AA-05.3 ; NIS2 art. 21.2 g), i)

## Windows (31 contrôles)

### Accès distant

#### WIN-NET-03 : Bureau à distance désactivé ou protégé par NLA

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Le Bureau à distance (RDP) permet de piloter le PC par le réseau : c'est une cible très prisée. NLA oblige à s'authentifier avant même que l'écran de connexion s'affiche, ce qui bloque une partie des attaques.
- **Correction** : Désactiver le Bureau à distance s'il est inutile, sinon exiger l'authentification au niveau du réseau.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Windows 18.9
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-03.3, PR.PS-01.3 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : serveur : gravité élevée (sur un serveur, le Bureau à distance est la porte d'administration, donc la première visée)

### Anti-malware

#### WIN-AV-01 : Protection antivirus en temps réel active

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : La protection en temps réel analyse chaque fichier au moment où il est ouvert ou téléchargé. Sans elle, l'antivirus ne voit un fichier malveillant qu'au prochain scan manuel, donc trop tard.
- **Correction** : Réactiver la protection en temps réel dans Sécurité Windows (ou vérifier l'antivirus tiers).
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.12.2
- **CyberFundamentals 2025 et NIS2** : CyFun DE.CM-01.2 ; NIS2 art. 21.2 g)

#### WIN-AV-02 : Aucune exclusion antivirus injustifiée

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Ce qui est exclu n'est jamais analysé : c'est un angle mort. Les logiciels malveillants cherchent justement à s'y installer ou à en créer un. Un dossier n'est qu'un cas parmi d'autres : exclure un processus ignore tous les fichiers qu'il ouvre, et exclure une extension comme .exe aveugle l'antivirus sur tout le disque.
- **Correction** : Passer en revue chaque exclusion nommée dans le constat et supprimer celles qui ne sont pas justifiées.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : Baseline Microsoft ; MITRE ATT&CK T1562.001
- **CyberFundamentals 2025 et NIS2** : CyFun DE.CM-01.2 ; NIS2 art. 21.2 g)

#### WIN-AV-03 : Signatures antivirus récentes

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : L'antivirus reconnaît les menaces grâce à une base de signatures mise à jour plusieurs fois par jour. Une base vieille d'une semaine ne connaît pas les menaces sorties depuis.
- **Correction** : Lancer Windows Update ou Update-MpSignature, et vérifier que les mises à jour ne sont pas bloquées.
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.12.2
- **CyberFundamentals 2025 et NIS2** : CyFun DE.CM-01.2 ; NIS2 art. 21.2 g)

#### WIN-AV-04 : Protection contre les falsifications active

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Cette protection empêche un programme, même lancé en administrateur, de couper l'antivirus ou de modifier ses réglages en douce.
- **Correction** : Sécurité Windows > Protection contre les virus et menaces > Gérer les paramètres > Protection contre les falsifications.
- **Script de correction** : appliquée après confirmation
- **Référence** : Baseline Microsoft
- **CyberFundamentals 2025 et NIS2** : CyFun DE.CM-01.2 ; NIS2 art. 21.2 g)

#### WIN-AV-05 : Filtre SmartScreen actif

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : SmartScreen vérifie la réputation des programmes téléchargés et prévient avant de lancer un exécutable inconnu ou signalé.
- **Correction** : Sécurité Windows > Contrôle des applications et du navigateur > Protection fondée sur la réputation.
- **Script de correction** : appliquée après confirmation
- **Référence** : Baseline Microsoft
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-05.1, PR.PS-05.2 ; NIS2 art. 21.2 g)
- **Selon le profil** : serveur : gravité faible (on ne navigue pas et on ne télécharge pas de programmes depuis un serveur)

### Comptes

#### WIN-AUTH-01 : UAC activé

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : L'UAC est la fenêtre « Voulez-vous autoriser cette application à apporter des modifications ? ». Sans elle, tout programme lancé par un administrateur obtient les pleins pouvoirs sans rien demander.
- **Correction** : Remettre EnableLUA à 1 (Paramètres de contrôle de compte d'utilisateur).
- **Script de correction** : appliquée après confirmation
- **Référence** : Baseline Microsoft
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-05.4 ; NIS2 art. 21.2 g), i)

#### WIN-AUTH-02 : Compte Invité désactivé

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Le compte Invité permet d'ouvrir une session sans mot de passe. Désactivé par défaut, il ne doit pas être réactivé.
- **Correction** : Disable-LocalUser sur le compte invité.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Windows 2.3.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1, PR.AA-05.1 ; NIS2 art. 21.2 g), i)

#### WIN-AUTH-03 : Longueur minimale des mots de passe

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Si Windows accepte un mot de passe vide ou de 4 caractères, quelqu'un finira par en choisir un. Imposer une longueur minimale est la règle la plus efficace contre le devinage.
- **Correction** : net accounts /minpwlen:12
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Windows 1.1 ; ISO 27001 A.9.4
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : perso : gravité faible (avec un compte Microsoft ou Windows Hello, la stratégie locale de longueur de mot de passe ne s'applique pas à la connexion)

#### WIN-AUTH-04 : Verrouillage du compte après plusieurs échecs

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Sans verrouillage, on peut essayer des milliers de mots de passe à la suite sur un compte. Un blocage temporaire après quelques échecs rend ce devinage impraticable.
- **Correction** : net accounts /lockoutthreshold:10
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Windows 1.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1, PR.AA-01.5 ; NIS2 art. 21.2 g), i)

#### WIN-AUTH-05 : Peu de comptes administrateurs

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Chaque compte administrateur est une porte vers le contrôle total du PC. Moins il y en a, moins il y a de mots de passe critiques à protéger : c'est le principe du moindre privilège.
- **Correction** : Retirer du groupe Administrateurs les comptes qui n'en ont pas besoin au quotidien.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : Principe du moindre privilège (LAA module 1)
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-05.3, PR.AA-05.4 ; NIS2 art. 21.2 g), i)

#### WIN-AUTH-06 : Verrouillage automatique de la session

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un PC laissé ouvert et sans surveillance donne accès à tout ce que la session peut faire. Le verrouillage automatique limite cette fenêtre à quelques minutes.
- **Correction** : Stratégie « Ouverture de session interactive : limite d'inactivité de l'ordinateur » à 900 secondes ou moins.
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Windows 2.3.7
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.1 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : perso : hors profil (réglage de stratégie de groupe pensé pour un parc géré ; sur un PC personnel le verrouillage se règle dans Paramètres > Comptes > Options de connexion, que ce contrôle ne lit pas)

#### WIN-AUTH-07 : Aucun compte local inactif

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un compte qui ne sert plus (ancien utilisateur, compte de test, Administrateur intégré réactivé) garde ses droits et son mot de passe. Personne ne remarquerait qu'il est utilisé par quelqu'un d'autre : c'est une porte d'entrée discrète.
- **Correction** : Désactiver les comptes inutilisés (Disable-LocalUser -Name <compte>) ou les supprimer.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Windows 1.1 ; ISO 27001 A.9.2.6
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-01.1, PR.AA-01.3 ; NIS2 art. 21.2 g), i)
- **Selon le profil** : perso : gravité faible (peu de comptes sur un PC personnel, et pas de départs de salariés à suivre) ; serveur : gravité élevée (un compte oublié sur un serveur donne accès aux services et aux données de tous)

### Correctifs

#### WIN-PATCH-01 : Correctifs Windows récents

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Microsoft publie des correctifs de sécurité chaque mois. Un PC qui n'en a pas reçu depuis trois mois est vulnérable à des failles publiques et documentées.
- **Correction** : Paramètres > Windows Update > Rechercher des mises à jour.
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.12.6
- **CyberFundamentals 2025 et NIS2** : CyFun ID.AM-08.2 ; NIS2 art. 21.2 e), g)

#### WIN-PATCH-02 : Service Windows Update non désactivé

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Si le service Windows Update est désactivé, le PC ne recevra plus aucun correctif, même en cliquant sur « Rechercher des mises à jour ».
- **Correction** : Set-Service wuauserv -StartupType Manual
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.12.6
- **CyberFundamentals 2025 et NIS2** : CyFun ID.AM-08.2 ; NIS2 art. 21.2 e), g)

#### WIN-PATCH-03 : Logiciels installés à jour

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Windows Update ne s'occupe pas de la plupart des logiciels tiers : navigateur, lecteur PDF, archiveur ou VPN en retard gardent des failles publiques, parfois déjà exploitées. Ce contrôle liste ceux que winget sait mettre à jour et fait remonter les produits présents au catalogue CISA KEV des failles réellement exploitées. Il utilise le réseau, donc il ne tourne qu'avec --logiciels.
- **Correction** : Mettre à jour les logiciels nommés, en commençant par ceux du catalogue CISA (winget upgrade --id <identifiant>), et désinstaller ceux qui ne servent plus.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CISA KEV ; CIS Controls 7 ; ISO 27001 A.12.6
- **CyberFundamentals 2025 et NIS2** : CyFun ID.AM-08.2, ID.RA-01.1, PR.PS-02.1 ; NIS2 art. 21.2 e), g)

### Données au repos

#### WIN-DATA-01 : Disque système chiffré (BitLocker)

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Sans chiffrement, il suffit de démonter le disque ou de démarrer sur une clé USB pour lire tous les fichiers, mot de passe Windows ou pas. BitLocker rend le disque illisible hors du PC.
- **Correction** : Activer BitLocker (ou le chiffrement de l'appareil) sur le lecteur système.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : ISO 27001 A.10 ; donnée au repos (LAA module 2)
- **CyberFundamentals 2025 et NIS2** : CyFun PR.DS-01.6 ; NIS2 art. 21.2 h)

### Journalisation

#### WIN-LOG-01 : Journalisation des scripts PowerShell

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Cette option enregistre dans le journal Windows le contenu des scripts PowerShell exécutés. Après un incident, c'est souvent la seule trace de ce qui a réellement été lancé.
- **Correction** : Stratégie : Composants Windows > Windows PowerShell > Activer la journalisation de blocs de scripts.
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.12.4
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-04.1, DE.CM-09.1 ; NIS2 art. 21.2 b)
- **Selon le profil** : perso : hors profil (ces journaux servent à une équipe qui les surveille ; sur un PC personnel personne ne les lit) ; serveur : gravité moyenne (sur un serveur, les journaux sont la base de l'analyse d'incident)

### Persistance

#### WIN-PERS-01 : Rien de suspect lancé au démarrage

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Un logiciel malveillant qui veut survivre au redémarrage s'inscrit au démarrage : clés Run du registre, dossier Démarrage, ou détournement de Winlogon. HardAudit ne juge pas une entrée sur son nom mais sur des faits : signature de l'éditeur, emplacement du programme (un dossier temporaire ou Téléchargements n'est pas un lieu d'installation) et forme de la commande (PowerShell encodé, téléchargement au lancement). Les lanceurs de jeux et pilotes signés installés dans AppData ne sont donc pas signalés.
- **Correction** : Pour chaque entrée signalée : vérifier l'éditeur et l'emplacement du fichier, chercher son nom en ligne, puis la désactiver (Gestionnaire des tâches > Démarrage) et lancer une analyse antivirus complète.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : MITRE ATT&CK T1547.001, T1547.004 ; ISO 27001 A.12.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-05.2, DE.CM-09.1 ; NIS2 art. 21.2 g)

#### WIN-PERS-02 : Aucune tâche planifiée suspecte

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Une tâche planifiée peut relancer un programme à chaque connexion ou toutes les cinq minutes, discrètement : c'est l'un des moyens de persistance préférés des attaquants, car on ne regarde presque jamais la liste. Les mêmes règles qu'au démarrage s'appliquent, sur toutes les tâches actives, y compris celles rangées sous \Microsoft\ où l'on cherche à se fondre.
- **Correction** : Examiner la tâche signalée (Planificateur de tâches > son dossier), la désactiver si elle n'est pas reconnue (Disable-ScheduledTask, réversible) et lancer une analyse antivirus complète.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : MITRE ATT&CK T1053.005 ; ISO 27001 A.12.2
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-05.2, DE.CM-09.1 ; NIS2 art. 21.2 g)

#### WIN-PERS-03 : Services automatiques sains

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Un service démarre avec le système, souvent avec les pleins droits. Deux faiblesses classiques : un service dont le programme n'est pas signé et se trouve dans un dossier modifiable sans droits administrateur (n'importe quel programme peut le remplacer), et un chemin sans guillemets contenant un espace, qui permet à un programme déposé au bon endroit (C:\Program.exe) d'être lancé à sa place.
- **Correction** : Chemin sans guillemets : ajouter les guillemets dans la valeur ImagePath du service (registre, HKLM\SYSTEM\CurrentControlSet\Services\<service>). Service non signé inconnu : le désactiver et chercher d'où il vient.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : MITRE ATT&CK T1543.003, T1574.009 ; CIS Windows 5
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-05.2, PR.AA-05.3 ; NIS2 art. 21.2 e), g)

### Protection du système

#### WIN-SYS-01 : Démarrage sécurisé (Secure Boot) actif

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Le Secure Boot vérifie que ce qui démarre avant Windows est signé et n'a pas été modifié. Il bloque les logiciels malveillants qui s'installent sous le système pour être invisibles.
- **Correction** : Activer le Secure Boot dans le BIOS/UEFI de la carte mère.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : Baseline Microsoft
- **CyberFundamentals 2025 et NIS2** : CyFun PR.DS-01.1 ; NIS2 art. 21.2 e), g)

#### WIN-SYS-02 : Protection du processus d'authentification (LSA)

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Le processus LSASS garde en mémoire les secrets de connexion des sessions ouvertes. La protection LSA interdit aux autres programmes de lire sa mémoire.
- **Correction** : Sécurité Windows > Sécurité de l'appareil > Isolation du noyau > Protection de l'autorité de sécurité locale.
- **Script de correction** : appliquée après confirmation
- **Référence** : Baseline Microsoft
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.1 ; NIS2 art. 21.2 e), g)

#### WIN-SYS-03 : PowerShell 2.0 désinstallé

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : PowerShell 2.0 est une ancienne version sans les protections modernes (journalisation, analyse antivirus des scripts). Tant qu'elle est installée, un script peut la demander pour passer sous les radars.
- **Correction** : Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Windows 18.9
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.3, PR.PS-02.1 ; NIS2 art. 21.2 e), g)

#### WIN-SYS-04 : Exécution automatique des supports amovibles désactivée

- **Gravité** : Faible (poids 1, horizon 12+ mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Avec l'exécution automatique, brancher une clé USB peut suffire à lancer un programme. La désactiver oblige à ouvrir le contenu volontairement.
- **Correction** : Stratégie « Désactiver l'exécution automatique » sur tous les lecteurs (NoDriveTypeAutoRun = 255).
- **Script de correction** : appliquée après confirmation
- **Référence** : CIS Windows 18.9
- **CyberFundamentals 2025 et NIS2** : CyFun PR.DS-01.5 ; NIS2 art. 21.2 e), g)
- **Selon le profil** : perso : hors profil (réglage de stratégie de groupe pensé pour un parc géré ; depuis Windows 7, l'exécution automatique ne lance plus de programme depuis une clé USB) ; serveur : hors profil (on ne branche pas de clé USB sur un serveur au quotidien)

### Réseau

#### WIN-NET-01 : Pare-feu Windows actif sur les trois profils

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Le pare-feu bloque les connexions entrantes non sollicitées. Windows a trois profils (domaine, privé, public) : un seul désactivé suffit à exposer le PC sur le type de réseau correspondant, par exemple un Wi-Fi public.
- **Correction** : Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
- **Script de correction** : appliquée après confirmation
- **Référence** : ISO 27001 A.13.1 ; baseline Microsoft
- **CyberFundamentals 2025 et NIS2** : CyFun PR.IR-01.1, DE.CM-01.1 ; NIS2 art. 21.2 g)

#### WIN-NET-02 : SMBv1 désactivé

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : SMBv1 est la vieille version du partage de fichiers Windows. Elle contient des failles graves, dont celle utilisée par le rançongiciel WannaCry en 2017 pour se propager seul de PC en PC.
- **Correction** : Set-SmbServerConfiguration -EnableSMB1Protocol $false
- **Script de correction** : appliquée après confirmation
- **Référence** : Protocole obsolète (cours RIA)
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g)

#### WIN-NET-04 : Résolution de noms LLMNR désactivée

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois, 0-6 mois en cas d'échec)
- **Pourquoi** : Quand le DNS ne connaît pas un nom, Windows demande à tout le réseau local « qui est ce nom ? » via LLMNR. N'importe quelle machine peut répondre « c'est moi » et recevoir ainsi des tentatives de connexion qui ne lui étaient pas destinées.
- **Correction** : Stratégie : Configuration ordinateur > Modèles d'administration > Réseau > Client DNS > Désactiver la résolution de noms multidiffusion.
- **Script de correction** : appliquée après confirmation
- **Référence** : Protocole à risque (cours RIA)
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g)
- **Selon le profil** : perso : gravité faible (LLMNR sert surtout à un attaquant présent sur un réseau d'entreprise ; le risque demeure sur un Wi-Fi public, d'où une gravité faible plutôt que nulle)

#### WIN-NET-05 : Pare-feu : connexions entrantes bloquées par défaut

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Un pare-feu actif mais réglé sur « tout autoriser en entrée » ne filtre rien. Le bon réglage refuse tout ce qui n'a pas de règle explicite.
- **Correction** : Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block
- **Script de correction** : appliquée après confirmation
- **Référence** : Baseline Microsoft
- **CyberFundamentals 2025 et NIS2** : CyFun PR.IR-01.1, DE.CM-01.1 ; NIS2 art. 21.2 g)

#### WIN-NET-06 : Aucun service à risque en écoute sur le réseau

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Chaque service qui écoute sur le réseau est une porte que d'autres machines peuvent frapper. Un serveur Telnet, FTP, une base de données ou un accès VNC ouvert au réseau sur un poste de travail est rarement voulu : c'est souvent un logiciel installé pour un essai puis oublié.
- **Correction** : Le constat nomme le programme derrière chaque port inhabituel. S'il est inutile, le désinstaller ou arrêter son service ; s'il sert uniquement sur ce PC, le faire écouter sur 127.0.0.1.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Windows 5 ; ISO 27001 A.13.1
- **CyberFundamentals 2025 et NIS2** : CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g)

#### WIN-NET-07 : Aucun dossier partagé ouvert à tous

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Un dossier partagé avec « Tout le monde » en modification permet à n'importe quel utilisateur du réseau d'y déposer, modifier ou chiffrer des fichiers : c'est ainsi que les rançongiciels s'étendent d'un poste à tout un service.
- **Correction** : Retirer « Tout le monde », « Anonyme » et « Invités » des autorisations du partage (Revoke-SmbShareAccess) et n'accorder l'accès qu'aux comptes ou groupes qui en ont besoin.
- **Script de correction** : commande en commentaire, à adapter et lancer à la main
- **Référence** : CIS Windows 2.3.10 ; ISO 27001 A.9.4
- **CyberFundamentals 2025 et NIS2** : CyFun PR.AA-05.1, PR.AA-05.3 ; NIS2 art. 21.2 g), i)
