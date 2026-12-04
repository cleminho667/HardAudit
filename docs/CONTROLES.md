# Guide des contrôles

Ce guide est généré depuis le code (`python -m hardaudit --doc`) : il est donc toujours à jour.
Pour chaque contrôle : ce qui est vérifié, pourquoi ça compte, et comment corriger.

## Linux (20 contrôles)

### Accès distant

#### SSH-01 : Connexion SSH directe en root désactivée

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Root existe sur toutes les machines Linux : c'est le premier compte que les robots essaient de deviner. L'interdire oblige à passer par un compte nominatif puis sudo, ce qui laisse une trace de qui a fait quoi.
- **Correction** : Dans /etc/ssh/sshd_config : PermitRootLogin no, puis recharger sshd.
- **Référence** : CIS Linux 5.2 ; ISO 27001 A.9

#### SSH-02 : Authentification SSH par clé plutôt que par mot de passe

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Un mot de passe peut être deviné par essais successifs, une clé SSH non. Couper l'authentification par mot de passe rend ces attaques par force brute inutiles.
- **Correction** : Déployer des clés SSH, vérifier qu'elles fonctionnent, puis PasswordAuthentication no.
- **Référence** : CIS Linux 5.2

#### SSH-03 : Nombre d'essais SSH limité

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Limiter les tentatives par connexion ralentit le devinage de mots de passe et rend les essais plus visibles dans les journaux.
- **Correction** : Dans /etc/ssh/sshd_config : MaxAuthTries 4.
- **Référence** : CIS Linux 5.2

### Comptes

#### AUTH-01 : Expiration des mots de passe définie

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Un mot de passe qui n'expire jamais reste valable des années après une fuite. Une durée de vie maximale limite le temps pendant lequel un mot de passe volé est utilisable.
- **Correction** : Dans /etc/login.defs : PASS_MAX_DAYS 365 (ou moins selon la politique).
- **Référence** : ISO 27001 A.9.4

#### AUTH-02 : Un seul compte avec l'UID 0

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : L'UID 0 donne tous les droits, quel que soit le nom du compte. Un deuxième compte UID 0 est un administrateur caché : c'est un signe classique de compromission.
- **Correction** : Supprimer ou renuméroter tout compte UID 0 autre que root, et chercher d'où il vient.
- **Référence** : CIS Linux 6.2

#### AUTH-03 : Aucun compte sans mot de passe

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : Un compte dont le champ mot de passe est vide permet de se connecter sans rien taper.
- **Correction** : Verrouiller le compte (passwd -l <compte>) ou lui définir un mot de passe.
- **Référence** : CIS Linux 6.2

#### AUTH-04 : Pas de sudo sans mot de passe

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Avec NOPASSWD, quiconque prend la main sur la session de l'utilisateur devient administrateur sans obstacle. Redemander le mot de passe garde une barrière entre le compte et les droits root.
- **Correction** : Retirer NOPASSWD des règles sudoers qui n'en ont pas un besoin justifié.
- **Référence** : Principe du moindre privilège (LAA module 1)

#### AUTH-05 : Masque de création de fichiers restrictif

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Le umask fixe les droits par défaut des nouveaux fichiers. Avec 022, tout ce qu'un utilisateur crée est lisible par les autres comptes de la machine.
- **Correction** : Dans /etc/login.defs : UMASK 027.
- **Référence** : CIS Linux 5.4

### Correctifs

#### PATCH-01 : Mises à jour de sécurité automatiques

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : La plupart des intrusions exploitent des failles déjà corrigées par l'éditeur. Installer les correctifs automatiquement réduit la fenêtre pendant laquelle la machine est vulnérable.
- **Correction** : Debian/Ubuntu : installer unattended-upgrades. RHEL/Fedora : dnf-automatic.
- **Référence** : ISO 27001 A.12.6

### Fichiers sensibles

#### FILE-01 : /etc/shadow non lisible par tous

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : /etc/shadow contient les empreintes des mots de passe. S'il est lisible par tous, n'importe quel compte peut les copier et tenter de les casser hors ligne.
- **Correction** : chmod 640 /etc/shadow, propriétaire root:shadow.
- **Référence** : CIS Linux 6.1

#### FILE-02 : Aucun fichier de /etc modifiable par tous

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : /etc contient la configuration du système. Un fichier modifiable par tous permet à un simple utilisateur de changer le comportement de la machine.
- **Correction** : Retirer le droit d'écriture « autres » : chmod o-w <fichier>.
- **Référence** : CIS Linux 6.1

#### FILE-03 : /tmp isolé avec nosuid et nodev

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : /tmp est le dossier où tout le monde peut écrire. Les options nosuid et nodev empêchent d'y déposer un programme qui s'exécuterait avec des droits élevés.
- **Correction** : Monter /tmp sur une partition ou un tmpfs avec les options nosuid,nodev.
- **Référence** : CIS Linux 1.1

### Journalisation

#### LOG-01 : Journal d'audit système (auditd)

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Sans journal d'audit, impossible de reconstituer après coup qui a modifié quoi. C'est la base de la détection et de l'analyse d'incident.
- **Correction** : Installer et activer auditd.
- **Référence** : ISO 27001 A.12.4

### Noyau

#### KERN-01 : ASLR activé au niveau maximal

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : L'ASLR place les programmes à des adresses mémoire aléatoires, ce qui fait échouer une grande partie des exploitations de bugs mémoire.
- **Correction** : sysctl -w kernel.randomize_va_space=2 et le fixer dans /etc/sysctl.d/.
- **Référence** : CIS Linux 1.5

#### KERN-02 : Journal du noyau réservé aux administrateurs

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Le journal du noyau (dmesg) révèle des adresses mémoire et des détails matériels utiles pour préparer une attaque.
- **Correction** : sysctl -w kernel.dmesg_restrict=1.
- **Référence** : CIS Linux 1.5

#### KERN-03 : Pas de core dump pour les programmes privilégiés

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Un core dump est une copie de la mémoire d'un programme planté. Celui d'un programme privilégié peut contenir des mots de passe ou des clés.
- **Correction** : sysctl -w fs.suid_dumpable=0.
- **Référence** : CIS Linux 1.5

### Réseau

#### NET-01 : Routage IP désactivé

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Un poste qui route les paquets peut servir de passerelle entre deux réseaux censés être séparés. Normal sur un routeur, un hôte Docker ou un VPN, pas ailleurs.
- **Correction** : sysctl -w net.ipv4.ip_forward=0 (sauf besoin justifié).
- **Référence** : CIS Linux 3.1

#### NET-02 : Pare-feu local actif

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Le pare-feu local bloque les connexions entrantes non prévues. Sans lui, chaque service qui écoute est directement joignable depuis le réseau.
- **Correction** : Activer ufw (ufw enable) ou firewalld, avec une politique d'entrée restrictive.
- **Référence** : ISO 27001 A.13.1

#### NET-03 : Redirections ICMP refusées

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Une redirection ICMP dit à la machine « passe plutôt par ce routeur ». Un attaquant sur le réseau local peut s'en servir pour détourner le trafic vers lui.
- **Correction** : sysctl -w net.ipv4.conf.all.accept_redirects=0.
- **Référence** : CIS Linux 3.2

#### NET-04 : Protection SYN cookies active

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Les SYN cookies permettent de continuer à accepter des connexions pendant une inondation de demandes de connexion (SYN flood), une attaque par déni de service classique.
- **Correction** : sysctl -w net.ipv4.tcp_syncookies=1.
- **Référence** : CIS Linux 3.2

## Windows (24 contrôles)

### Accès distant

#### WIN-NET-03 : Bureau à distance désactivé ou protégé par NLA

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Le Bureau à distance (RDP) permet de piloter le PC par le réseau : c'est une cible très prisée. NLA oblige à s'authentifier avant même que l'écran de connexion s'affiche, ce qui bloque une partie des attaques.
- **Correction** : Désactiver le Bureau à distance s'il est inutile, sinon exiger l'authentification au niveau du réseau.
- **Référence** : CIS Windows 18.9

### Anti-malware

#### WIN-AV-01 : Protection antivirus en temps réel active

- **Gravité** : Critique (poids 10, horizon 0-6 mois)
- **Pourquoi** : La protection en temps réel analyse chaque fichier au moment où il est ouvert ou téléchargé. Sans elle, l'antivirus ne voit un fichier malveillant qu'au prochain scan manuel, donc trop tard.
- **Correction** : Réactiver la protection en temps réel dans Sécurité Windows (ou vérifier l'antivirus tiers).
- **Référence** : ISO 27001 A.12.2

#### WIN-AV-02 : Aucune exclusion antivirus sur un dossier

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Un dossier exclu n'est jamais analysé : c'est un angle mort. Les logiciels malveillants cherchent justement à s'y installer ou à en créer un.
- **Correction** : Passer en revue chaque exclusion et supprimer celles qui ne sont pas justifiées.
- **Référence** : Baseline Microsoft

#### WIN-AV-03 : Signatures antivirus récentes

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : L'antivirus reconnaît les menaces grâce à une base de signatures mise à jour plusieurs fois par jour. Une base vieille d'une semaine ne connaît pas les menaces sorties depuis.
- **Correction** : Lancer Windows Update ou Update-MpSignature, et vérifier que les mises à jour ne sont pas bloquées.
- **Référence** : ISO 27001 A.12.2

#### WIN-AV-04 : Protection contre les falsifications active

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Cette protection empêche un programme, même lancé en administrateur, de couper l'antivirus ou de modifier ses réglages en douce.
- **Correction** : Sécurité Windows > Protection contre les virus et menaces > Gérer les paramètres > Protection contre les falsifications.
- **Référence** : Baseline Microsoft

#### WIN-AV-05 : Filtre SmartScreen actif

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : SmartScreen vérifie la réputation des programmes téléchargés et prévient avant de lancer un exécutable inconnu ou signalé.
- **Correction** : Sécurité Windows > Contrôle des applications et du navigateur > Protection fondée sur la réputation.
- **Référence** : Baseline Microsoft

### Comptes

#### WIN-AUTH-01 : UAC activé

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : L'UAC est la fenêtre « Voulez-vous autoriser cette application à apporter des modifications ? ». Sans elle, tout programme lancé par un administrateur obtient les pleins pouvoirs sans rien demander.
- **Correction** : Remettre EnableLUA à 1 (Paramètres de contrôle de compte d'utilisateur).
- **Référence** : Baseline Microsoft

#### WIN-AUTH-02 : Compte Invité désactivé

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Le compte Invité permet d'ouvrir une session sans mot de passe. Désactivé par défaut, il ne doit pas être réactivé.
- **Correction** : Disable-LocalUser sur le compte invité.
- **Référence** : CIS Windows 2.3.1

#### WIN-AUTH-03 : Longueur minimale des mots de passe

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Si Windows accepte un mot de passe vide ou de 4 caractères, quelqu'un finira par en choisir un. Imposer une longueur minimale est la règle la plus efficace contre le devinage.
- **Correction** : net accounts /minpwlen:12
- **Référence** : CIS Windows 1.1 ; ISO 27001 A.9.4

#### WIN-AUTH-04 : Verrouillage du compte après plusieurs échecs

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Sans verrouillage, on peut essayer des milliers de mots de passe à la suite sur un compte. Un blocage temporaire après quelques échecs rend ce devinage impraticable.
- **Correction** : net accounts /lockoutthreshold:10
- **Référence** : CIS Windows 1.2

#### WIN-AUTH-05 : Peu de comptes administrateurs

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Chaque compte administrateur est une porte vers le contrôle total du PC. Moins il y en a, moins il y a de mots de passe critiques à protéger : c'est le principe du moindre privilège.
- **Correction** : Retirer du groupe Administrateurs les comptes qui n'en ont pas besoin au quotidien.
- **Référence** : Principe du moindre privilège (LAA module 1)

#### WIN-AUTH-06 : Verrouillage automatique de la session

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Un PC laissé ouvert et sans surveillance donne accès à tout ce que la session peut faire. Le verrouillage automatique limite cette fenêtre à quelques minutes.
- **Correction** : Stratégie « Ouverture de session interactive : limite d'inactivité de l'ordinateur » à 900 secondes ou moins.
- **Référence** : CIS Windows 2.3.7

### Correctifs

#### WIN-PATCH-01 : Correctifs Windows récents

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Microsoft publie des correctifs de sécurité chaque mois. Un PC qui n'en a pas reçu depuis trois mois est vulnérable à des failles publiques et documentées.
- **Correction** : Paramètres > Windows Update > Rechercher des mises à jour.
- **Référence** : ISO 27001 A.12.6

#### WIN-PATCH-02 : Service Windows Update non désactivé

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Si le service Windows Update est désactivé, le PC ne recevra plus aucun correctif, même en cliquant sur « Rechercher des mises à jour ».
- **Correction** : Set-Service wuauserv -StartupType Manual
- **Référence** : ISO 27001 A.12.6

### Données au repos

#### WIN-DATA-01 : Disque système chiffré (BitLocker)

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Sans chiffrement, il suffit de démonter le disque ou de démarrer sur une clé USB pour lire tous les fichiers, mot de passe Windows ou pas. BitLocker rend le disque illisible hors du PC.
- **Correction** : Activer BitLocker (ou le chiffrement de l'appareil) sur le lecteur système.
- **Référence** : ISO 27001 A.10 ; donnée au repos (LAA module 2)

### Journalisation

#### WIN-LOG-01 : Journalisation des scripts PowerShell

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Cette option enregistre dans le journal Windows le contenu des scripts PowerShell exécutés. Après un incident, c'est souvent la seule trace de ce qui a réellement été lancé.
- **Correction** : Stratégie : Composants Windows > Windows PowerShell > Activer la journalisation de blocs de scripts.
- **Référence** : ISO 27001 A.12.4

### Protection du système

#### WIN-SYS-01 : Démarrage sécurisé (Secure Boot) actif

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Le Secure Boot vérifie que ce qui démarre avant Windows est signé et n'a pas été modifié. Il bloque les logiciels malveillants qui s'installent sous le système pour être invisibles.
- **Correction** : Activer le Secure Boot dans le BIOS/UEFI de la carte mère.
- **Référence** : Baseline Microsoft

#### WIN-SYS-02 : Protection du processus d'authentification (LSA)

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Le processus LSASS garde en mémoire les secrets de connexion des sessions ouvertes. La protection LSA interdit aux autres programmes de lire sa mémoire.
- **Correction** : Sécurité Windows > Sécurité de l'appareil > Isolation du noyau > Protection de l'autorité de sécurité locale.
- **Référence** : Baseline Microsoft

#### WIN-SYS-03 : PowerShell 2.0 désinstallé

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : PowerShell 2.0 est une ancienne version sans les protections modernes (journalisation, analyse antivirus des scripts). Tant qu'elle est installée, un script peut la demander pour passer sous les radars.
- **Correction** : Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
- **Référence** : CIS Windows 18.9

#### WIN-SYS-04 : Exécution automatique des supports amovibles désactivée

- **Gravité** : Faible (poids 1, horizon 12+ mois)
- **Pourquoi** : Avec l'exécution automatique, brancher une clé USB peut suffire à lancer un programme. La désactiver oblige à ouvrir le contenu volontairement.
- **Correction** : Stratégie « Désactiver l'exécution automatique » sur tous les lecteurs (NoDriveTypeAutoRun = 255).
- **Référence** : CIS Windows 18.9

### Réseau

#### WIN-NET-01 : Pare-feu Windows actif sur les trois profils

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Le pare-feu bloque les connexions entrantes non sollicitées. Windows a trois profils (domaine, privé, public) : un seul désactivé suffit à exposer le PC sur le type de réseau correspondant, par exemple un Wi-Fi public.
- **Correction** : Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
- **Référence** : ISO 27001 A.13.1 ; baseline Microsoft

#### WIN-NET-02 : SMBv1 désactivé

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : SMBv1 est la vieille version du partage de fichiers Windows. Elle contient des failles graves, dont celle utilisée par le rançongiciel WannaCry en 2017 pour se propager seul de PC en PC.
- **Correction** : Set-SmbServerConfiguration -EnableSMB1Protocol $false
- **Référence** : Protocole obsolète (cours RIA)

#### WIN-NET-04 : Résolution de noms LLMNR désactivée

- **Gravité** : Moyenne (poids 3, horizon 6-12 mois)
- **Pourquoi** : Quand le DNS ne connaît pas un nom, Windows demande à tout le réseau local « qui est ce nom ? » via LLMNR. N'importe quelle machine peut répondre « c'est moi » et recevoir ainsi des tentatives de connexion qui ne lui étaient pas destinées.
- **Correction** : Stratégie : Configuration ordinateur > Modèles d'administration > Réseau > Client DNS > Désactiver la résolution de noms multidiffusion.
- **Référence** : Protocole à risque (cours RIA)

#### WIN-NET-05 : Pare-feu : connexions entrantes bloquées par défaut

- **Gravité** : Élevée (poids 6, horizon 0-6 mois)
- **Pourquoi** : Un pare-feu actif mais réglé sur « tout autoriser en entrée » ne filtre rien. Le bon réglage refuse tout ce qui n'a pas de règle explicite.
- **Correction** : Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block
- **Référence** : Baseline Microsoft
