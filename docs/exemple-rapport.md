# Rapport d'audit de durcissement : serveur-demo

## 1. Introduction

- Système audité : Linux (système de démonstration volontairement mal configuré)
- Date : 2026-12-04
- Profil : serveur (gravités adaptées à ce type de machine, option --profil)
- Méthode : contrôles automatiques en lecture seule (hardaudit), aucune modification du système.
- Résultat : **15/100 (niveau E)**, soit 1 contrôles conformes, 13 échecs, 10 points à surveiller, 0 contrôles non vérifiables.

## 2. Risques identifiés

### AUTH-02 : Un seul compte avec l'UID 0

- Gravité : Critique (échec)
- Constat : Comptes avec l'UID 0 : root, toor
- Risque : L'UID 0 donne tous les droits, quel que soit le nom du compte. Un deuxième compte UID 0 est un administrateur caché : c'est un signe classique de compromission.

### AUTH-03 : Aucun compte sans mot de passe

- Gravité : Critique (échec)
- Constat : Comptes sans mot de passe : invite
- Risque : Un compte dont le champ mot de passe est vide permet de se connecter sans rien taper.

### FILE-01 : /etc/shadow non lisible par tous

- Gravité : Critique (échec)
- Constat : Mode 644 : accessible aux autres utilisateurs
- Risque : /etc/shadow contient les empreintes des mots de passe. S'il est lisible par tous, n'importe quel compte peut les copier et tenter de les casser hors ligne.

### FILE-02 : Aucun fichier de /etc modifiable par tous

- Gravité : Élevée (échec)
- Constat : Exemples : /etc/cron.d/nettoyage
- Risque : /etc contient la configuration du système. Un fichier modifiable par tous permet à un simple utilisateur de changer le comportement de la machine.

### NET-05 : Aucun service à risque en écoute sur le réseau

- Gravité : Élevée (échec)
- Constat : Service en clair ou sans authentification : inetd sur 23/tcp (Telnet). À examiner : sshd sur 22/tcp ; node (server.js) sur 3000/tcp. 3 port(s) ouvert(s) au réseau
- Risque : Chaque service qui écoute sur le réseau est une porte que d'autres machines peuvent frapper. Les protocoles en clair (Telnet, FTP) laissent passer les mots de passe lisibles, et certaines bases (Redis, Memcached) répondent à n'importe qui sans authentification.

### NET-06 : Aucun partage réseau ouvert à tous

- Gravité : Élevée (échec)
- Constat : Partages ouverts à tous : Samba invité en écriture [public]
- Risque : Un partage Samba accessible en invité ou un export NFS ouvert à « * » laisse n'importe quelle machine du réseau lire, voire modifier, les fichiers partagés. Avec no_root_squash, le root d'un poste client devient root sur le partage.

### PATCH-01 : Mises à jour de sécurité automatiques

- Gravité : Élevée (échec)
- Constat : Aucun mécanisme de mise à jour automatique trouvé
- Risque : La plupart des intrusions exploitent des failles déjà corrigées par l'éditeur. Installer les correctifs automatiquement réduit la fenêtre pendant laquelle la machine est vulnérable.

### PERS-02 : Aucune tâche planifiée suspecte

- Gravité : Élevée (échec)
- Constat : Entrées suspectes : maj-systeme (root) (téléchargement exécuté directement). 1 tâche(s) cron, 0 script(s) cron.hourly/daily/weekly/monthly, 0 minuteur(s) systemd créé(s) par l'administrateur.
- Risque : cron relance des commandes à heure fixe, souvent en root. Une tâche ajoutée par un attaquant, ou un script lancé par root mais modifiable par tous, donne un accès qui revient tout seul même après nettoyage.

### SSH-01 : Connexion SSH directe en root désactivée

- Gravité : Élevée (échec)
- Constat : PermitRootLogin yes
- Risque : Root existe sur toutes les machines Linux : c'est le premier compte que les robots essaient de deviner. L'interdire oblige à passer par un compte nominatif puis sudo, ce qui laisse une trace de qui a fait quoi.

### SSH-02 : Authentification SSH par clé plutôt que par mot de passe

- Gravité : Élevée (échec)
- Constat : PasswordAuthentication yes
- Risque : Un mot de passe peut être deviné par essais successifs, une clé SSH non. Couper l'authentification par mot de passe rend ces attaques par force brute inutiles.

### KERN-01 : ASLR activé au niveau maximal

- Gravité : Moyenne (échec)
- Constat : kernel.randomize_va_space = 0
- Risque : L'ASLR place les programmes à des adresses mémoire aléatoires, ce qui fait échouer une grande partie des exploitations de bugs mémoire.

### NET-03 : Redirections ICMP refusées

- Gravité : Moyenne (échec)
- Constat : net.ipv4.conf.all.accept_redirects = 1
- Risque : Une redirection ICMP dit à la machine « passe plutôt par ce routeur ». Un attaquant sur le réseau local peut s'en servir pour détourner le trafic vers lui.

### NET-04 : Protection SYN cookies active

- Gravité : Moyenne (échec)
- Constat : net.ipv4.tcp_syncookies = 0
- Risque : Les SYN cookies permettent de continuer à accepter des connexions pendant une inondation de demandes de connexion (SYN flood), une attaque par déni de service classique.

### AUTH-06 : Aucun compte utilisateur inactif

- Gravité : Élevée (à surveiller)
- Constat : Comptes inutilisés depuis plus de 90 jours : clem (dernière connexion il y a 393 j), invite (jamais connecté, compte de 1817 j), stagiaire (jamais connecté, compte de 2017 j)
- Risque : Un compte qui ne sert plus (stagiaire parti, compte de test oublié) garde ses droits et son mot de passe. Personne ne remarquerait qu'il est utilisé par quelqu'un d'autre : c'est une porte d'entrée discrète.

### AUTH-04 : Pas de sudo sans mot de passe

- Gravité : Moyenne (à surveiller)
- Constat : Règles sans mot de passe : sudoers : clem ALL=(ALL) NOPASSWD: ALL
- Risque : Avec NOPASSWD, quiconque prend la main sur la session de l'utilisateur devient administrateur sans obstacle. Redemander le mot de passe garde une barrière entre le compte et les droits root.

### LOG-01 : Journal d'audit système (auditd)

- Gravité : Moyenne (à surveiller)
- Constat : auditd non installé : pas de journal d'audit système
- Risque : Sans journal d'audit, impossible de reconstituer après coup qui a modifié quoi. C'est la base de la détection et de l'analyse d'incident.

### SSH-03 : Nombre d'essais SSH limité

- Gravité : Moyenne (à surveiller)
- Constat : MaxAuthTries 6 (6 par défaut)
- Risque : Limiter les tentatives par connexion ralentit le devinage de mots de passe et rend les essais plus visibles dans les journaux.

### AUTH-01 : Expiration des mots de passe définie

- Gravité : Faible (à surveiller)
- Constat : PASS_MAX_DAYS 99999 : les mots de passe n'expirent jamais
- Risque : Un mot de passe qui n'expire jamais reste valable des années après une fuite. Une durée de vie maximale limite le temps pendant lequel un mot de passe volé est utilisable.

### AUTH-05 : Masque de création de fichiers restrictif

- Gravité : Faible (à surveiller)
- Constat : UMASK 022 : les nouveaux fichiers sont lisibles par tous les utilisateurs
- Risque : Le umask fixe les droits par défaut des nouveaux fichiers. Avec 022, tout ce qu'un utilisateur crée est lisible par les autres comptes de la machine.

### FILE-03 : /tmp isolé avec nosuid et nodev

- Gravité : Faible (à surveiller)
- Constat : /tmp n'est pas une partition séparée
- Risque : /tmp est le dossier où tout le monde peut écrire. Les options nosuid et nodev empêchent d'y déposer un programme qui s'exécuterait avec des droits élevés.

### KERN-02 : Journal du noyau réservé aux administrateurs

- Gravité : Faible (à surveiller)
- Constat : kernel.dmesg_restrict = 0
- Risque : Le journal du noyau (dmesg) révèle des adresses mémoire et des détails matériels utiles pour préparer une attaque.

### KERN-03 : Pas de core dump pour les programmes privilégiés

- Gravité : Faible (à surveiller)
- Constat : fs.suid_dumpable = 2
- Risque : Un core dump est une copie de la mémoire d'un programme planté. Celui d'un programme privilégié peut contenir des mots de passe ou des clés.

### NET-01 : Routage IP désactivé

- Gravité : Faible (à surveiller)
- Constat : net.ipv4.ip_forward = 1
- Risque : Un poste qui route les paquets peut servir de passerelle entre deux réseaux censés être séparés. Normal sur un routeur, un hôte Docker ou un VPN, pas ailleurs.

## 3. Mesures recommandées

| Réf. | Mesure | Référence | CyberFundamentals 2025 et NIS2 |
| --- | --- | --- | --- |
| AUTH-02 | Supprimer ou renuméroter tout compte UID 0 autre que root, et chercher d'où il vient. | CIS Linux 6.2 | CyFun PR.AA-01.1, PR.AA-05.3 ; NIS2 art. 21.2 g), i) |
| AUTH-03 | Verrouiller le compte (passwd -l <compte>) ou lui définir un mot de passe. | CIS Linux 6.2 | CyFun PR.AA-01.1 ; NIS2 art. 21.2 g), i) |
| FILE-01 | chmod 640 /etc/shadow, propriétaire root:shadow. | CIS Linux 6.1 | CyFun PR.AA-01.1, PR.AA-05.3 ; NIS2 art. 21.2 g), i) |
| FILE-02 | Retirer le droit d'écriture « autres » : chmod o-w <fichier>. | CIS Linux 6.1 | CyFun PR.AA-05.3 ; NIS2 art. 21.2 g), i) |
| NET-05 | Le constat nomme le programme derrière chaque port inhabituel. Arrêter et désactiver les services inutiles (systemctl disable --now <service>), ou les faire écouter sur 127.0.0.1 seulement. Remplacer Telnet/FTP par SSH/SFTP. | CIS Linux 2.2 ; ISO 27001 A.13.1 | CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g) |
| NET-06 | Samba : guest ok = no et valid users = <comptes>. NFS : limiter chaque export à des adresses précises, en lecture seule si possible, sans no_root_squash. | CIS Linux 2.2 ; ISO 27001 A.13.1 | CyFun PR.AA-05.1, PR.AA-05.3 ; NIS2 art. 21.2 g), i) |
| PATCH-01 | Debian/Ubuntu : installer unattended-upgrades. RHEL/Fedora : dnf-automatic. | ISO 27001 A.12.6 | CyFun ID.AM-08.2 ; NIS2 art. 21.2 e), g) |
| PERS-02 | Examiner la tâche (crontab -l -u <compte>, /etc/cron.d), la retirer si elle n'est pas reconnue, et retirer le droit d'écriture « autres » sur les scripts lancés par root (chmod o-w <script>). | MITRE ATT&CK T1053.003 ; CIS Linux 5.1 | CyFun PR.PS-05.2, DE.CM-09.1 ; NIS2 art. 21.2 g) |
| SSH-01 | Dans /etc/ssh/sshd_config : PermitRootLogin no, puis recharger sshd. | CIS Linux 5.2 ; ISO 27001 A.9 | CyFun PR.AA-03.3, PR.AA-05.3 ; NIS2 art. 21.2 g), i) |
| SSH-02 | Déployer des clés SSH, vérifier qu'elles fonctionnent, puis PasswordAuthentication no. | CIS Linux 5.2 | CyFun PR.AA-01.1, PR.AA-03.3 ; NIS2 art. 21.2 g), i) |
| KERN-01 | sysctl -w kernel.randomize_va_space=2 et le fixer dans /etc/sysctl.d/. | CIS Linux 1.5 | CyFun PR.PS-01.1 ; NIS2 art. 21.2 e), g) |
| NET-03 | sysctl -w net.ipv4.conf.all.accept_redirects=0. | CIS Linux 3.2 | CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g) |
| NET-04 | sysctl -w net.ipv4.tcp_syncookies=1. | CIS Linux 3.2 | CyFun PR.DS-10.1 ; NIS2 art. 21.2 e), g) |
| AUTH-06 | Verrouiller les comptes inutilisés (usermod -L <compte>) ou les supprimer, et fixer INACTIVE dans /etc/default/useradd. | CIS Linux 5.4.1 ; ISO 27001 A.9.2.6 | CyFun PR.AA-01.1, PR.AA-01.3 ; NIS2 art. 21.2 g), i) |
| AUTH-04 | Retirer NOPASSWD des règles sudoers qui n'en ont pas un besoin justifié. | Principe du moindre privilège (LAA module 1) | CyFun PR.AA-05.3 ; NIS2 art. 21.2 g), i) |
| LOG-01 | Installer et activer auditd. | ISO 27001 A.12.4 | CyFun PR.PS-04.1, DE.CM-09.1 ; NIS2 art. 21.2 b) |
| SSH-03 | Dans /etc/ssh/sshd_config : MaxAuthTries 4. | CIS Linux 5.2 | CyFun PR.AA-03.3, PR.AA-01.5 ; NIS2 art. 21.2 g), i) |
| AUTH-01 | Dans /etc/login.defs : PASS_MAX_DAYS 365 (ou moins selon la politique). | ISO 27001 A.9.4 | CyFun PR.AA-01.1 ; NIS2 art. 21.2 g), i) |
| AUTH-05 | Dans /etc/login.defs : UMASK 027. | CIS Linux 5.4 | CyFun PR.AA-05.3 ; NIS2 art. 21.2 g), i) |
| FILE-03 | Monter /tmp sur une partition ou un tmpfs avec les options nosuid,nodev. | CIS Linux 1.1 | CyFun PR.PS-01.2 ; NIS2 art. 21.2 e), g) |
| KERN-02 | sysctl -w kernel.dmesg_restrict=1. | CIS Linux 1.5 | CyFun PR.PS-01.1 ; NIS2 art. 21.2 e), g) |
| KERN-03 | sysctl -w fs.suid_dumpable=0. | CIS Linux 1.5 | CyFun PR.PS-01.1 ; NIS2 art. 21.2 e), g) |
| NET-01 | sysctl -w net.ipv4.ip_forward=0 (sauf besoin justifié). | CIS Linux 3.1 | CyFun PR.PS-01.3 ; NIS2 art. 21.2 e), g) |

Correspondance établie par HardAudit, non validée par le CCB. Elle porte sur la configuration technique de cette machine : elle ne prouve pas la conformité d'une organisation à CyberFundamentals ni à NIS2.

## 4. Plan d'action priorisé

Tout échec est à traiter dans les six mois, quelle que soit sa gravité ; la gravité fixe la période des points à surveiller. Dans chaque période, les échecs viennent en premier.

### 0-6 mois
- [ ] AUTH-02 : Un seul compte avec l'UID 0 (échec, gravité critique)
- [ ] AUTH-03 : Aucun compte sans mot de passe (échec, gravité critique)
- [ ] FILE-01 : /etc/shadow non lisible par tous (échec, gravité critique)
- [ ] FILE-02 : Aucun fichier de /etc modifiable par tous (échec, gravité élevée)
- [ ] NET-05 : Aucun service à risque en écoute sur le réseau (échec, gravité élevée)
- [ ] NET-06 : Aucun partage réseau ouvert à tous (échec, gravité élevée)
- [ ] PATCH-01 : Mises à jour de sécurité automatiques (échec, gravité élevée)
- [ ] PERS-02 : Aucune tâche planifiée suspecte (échec, gravité élevée)
- [ ] SSH-01 : Connexion SSH directe en root désactivée (échec, gravité élevée)
- [ ] SSH-02 : Authentification SSH par clé plutôt que par mot de passe (échec, gravité élevée)
- [ ] KERN-01 : ASLR activé au niveau maximal (échec, gravité moyenne)
- [ ] NET-03 : Redirections ICMP refusées (échec, gravité moyenne)
- [ ] NET-04 : Protection SYN cookies active (échec, gravité moyenne)
- [ ] AUTH-06 : Aucun compte utilisateur inactif (à surveiller, gravité élevée)

### 6-12 mois
- [ ] AUTH-04 : Pas de sudo sans mot de passe (à surveiller, gravité moyenne)
- [ ] LOG-01 : Journal d'audit système (auditd) (à surveiller, gravité moyenne)
- [ ] SSH-03 : Nombre d'essais SSH limité (à surveiller, gravité moyenne)

### 12+ mois
- [ ] AUTH-01 : Expiration des mots de passe définie (à surveiller, gravité faible)
- [ ] AUTH-05 : Masque de création de fichiers restrictif (à surveiller, gravité faible)
- [ ] FILE-03 : /tmp isolé avec nosuid et nodev (à surveiller, gravité faible)
- [ ] KERN-02 : Journal du noyau réservé aux administrateurs (à surveiller, gravité faible)
- [ ] KERN-03 : Pas de core dump pour les programmes privilégiés (à surveiller, gravité faible)
- [ ] NET-01 : Routage IP désactivé (à surveiller, gravité faible)

## 5. Conclusion

13 échec(s) à corriger en priorité, en commençant par la période 0-6 mois du plan. L'option --corrections produit un script qui reprend ces mesures, à relire puis à lancer soi-même. Un nouvel audit après correction (option --compare) permet de mesurer la progression.

## 6. Annexes

### Contrôles non vérifiables

- Aucun.

### Contrôles conformes

- PERS-01 : Rien de suspect lancé au démarrage. Constat : Rien de suspect. 0 unité(s) systemd créée(s) par l'administrateur ou les utilisateurs, 0 ligne(s) dans rc.local, 0 lancement(s) automatique(s) de session.
