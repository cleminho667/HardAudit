#!/bin/sh
# Script de correction HardAudit pour serveur-demo
# Généré le 2026-12-04 par hardaudit 0.10.0 (profil serveur, score 15/100).
#
# HardAudit n'a rien modifié sur cette machine : ce script ne fait rien tant qu'on ne le lance pas.
# Relire chaque mesure avant de lancer. Chaque mesure prête demande une confirmation (o/N) ;
# les mesures qui peuvent couper un accès ou faire perdre des données sont seulement en commentaire.
#
#   Lancement :
#     sh corrections.sh --simulation   (affiche, ne change rien)
#     sudo sh corrections.sh           (demande pour chaque mesure)
#
# Après correction, relancer hardaudit pour mesurer la progression.
# 13 mesure(s) prête(s), 10 à faire à la main.

set -u
SIMULATION=0
[ "${1:-}" = "--simulation" ] && SIMULATION=1
FAITES=0; SAUTEES=0; RATEES=""

if [ "$SIMULATION" = 0 ] && [ "$(id -u)" != 0 ]; then
    echo "Lancer avec sudo, ou ajouter --simulation." >&2
    exit 1
fi
[ "$SIMULATION" = 1 ] && echo "Mode simulation : rien ne sera modifié."

# Outils utilisés par les mesures ci-dessous.
regler_fichier() {   # regler_fichier FICHIER CLE VALEUR : remplace ou ajoute « CLE VALEUR »
    [ -e "$1.avant-hardaudit" ] || cp -p "$1" "$1.avant-hardaudit" 2>/dev/null || true
    if grep -Eq "^[#[:space:]]*$2[[:space:]]" "$1"; then
        sed -i -E "s|^[#[:space:]]*$2[[:space:]].*|$2 $3|" "$1"
    else
        echo "$2 $3" >> "$1"
    fi
}
regler_sshd() {      # regler_sshd CLE VALEUR, puis vérification et rechargement de sshd
    if [ -d /etc/ssh/sshd_config.d ] && grep -Eqi '^Include[[:space:]]+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config; then
        f=/etc/ssh/sshd_config.d/00-hardaudit.conf; touch "$f"; regler_fichier "$f" "$1" "$2"
    else
        regler_fichier /etc/ssh/sshd_config "$1" "$2"
    fi
    sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }
}
regler_sysctl() {    # regler_sysctl CLE VALEUR : immédiat et permanent
    sysctl -w "$1=$2" && { touch /etc/sysctl.d/60-hardaudit.conf; regler_fichier /etc/sysctl.d/60-hardaudit.conf "$1" "= $2"; }
}

appliquer() {        # appliquer REF TITRE, commandes sur l'entrée standard
    commandes=$(cat)
    echo
    echo "$1 : $2"
    if [ "$SIMULATION" = 1 ]; then
        printf '%s\n' "$commandes" | sed 's/^/    /'
        return
    fi
    printf 'Appliquer cette mesure ? (o/N) '
    { read -r reponse < /dev/tty; } 2>/dev/null || reponse=""
    case "$reponse" in
        o|O|oui|y|yes) ;;
        *) SAUTEES=$((SAUTEES + 1)); echo "Mesure sautée."; return ;;
    esac
    if ( set -e; eval "$commandes" ); then
        FAITES=$((FAITES + 1)); echo "Fait."
    else
        RATEES="$RATEES $1"; echo "Échec."
    fi
}

# ----------------------------------------------------------------------------------------------
# AUTH-02 : Un seul compte avec l'UID 0
# Échec, gravité critique, à traiter en 0-6 mois.
# Constat : Comptes avec l'UID 0 : root, toor
# Pourquoi : L'UID 0 donne tous les droits, quel que soit le nom du compte. Un deuxième compte UID 0 est un
#            administrateur caché : c'est un signe classique de compromission.
# À faire à la main, après vérification.
# Mesure : Supprimer ou renuméroter tout compte UID 0 autre que root, et chercher d'où il vient.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     awk -F: '$3 == 0' /etc/passwd
#     usermod -L <compte>
echo; echo 'AUTH-02 : Un seul compte avec l'\''UID 0. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# AUTH-03 : Aucun compte sans mot de passe
# Échec, gravité critique, à traiter en 0-6 mois.
# Constat : Comptes sans mot de passe : invite
# Pourquoi : Un compte dont le champ mot de passe est vide permet de se connecter sans rien taper.
# Note : Le constat liste les comptes concernés.
# À faire à la main, après vérification.
# Mesure : Verrouiller le compte (passwd -l <compte>) ou lui définir un mot de passe.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     passwd -l <compte>
echo; echo 'AUTH-03 : Aucun compte sans mot de passe. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# FILE-01 : /etc/shadow non lisible par tous
# Échec, gravité critique, à traiter en 0-6 mois.
# Constat : Mode 644 : accessible aux autres utilisateurs
# Pourquoi : /etc/shadow contient les empreintes des mots de passe. S'il est lisible par tous, n'importe quel
#            compte peut les copier et tenter de les casser hors ligne.
appliquer 'FILE-01' '/etc/shadow non lisible par tous' <<'FIN'
chmod o-rwx /etc/shadow
FIN

# ----------------------------------------------------------------------------------------------
# FILE-02 : Aucun fichier de /etc modifiable par tous
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : Exemples : /etc/cron.d/nettoyage
# Pourquoi : /etc contient la configuration du système. Un fichier modifiable par tous permet à un simple
#            utilisateur de changer le comportement de la machine.
appliquer 'FILE-02' 'Aucun fichier de /etc modifiable par tous' <<'FIN'
find /etc -xdev -type f -perm -0002 -exec chmod o-w {} +
FIN

# ----------------------------------------------------------------------------------------------
# NET-05 : Aucun service à risque en écoute sur le réseau
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : Service en clair ou sans authentification : inetd sur 23/tcp (Telnet). À examiner : sshd sur
#           22/tcp ; node (server.js) sur 3000/tcp. 3 port(s) ouvert(s) au réseau
# Pourquoi : Chaque service qui écoute sur le réseau est une porte que d'autres machines peuvent frapper. Les
#            protocoles en clair (Telnet, FTP) laissent passer les mots de passe lisibles, et certaines bases
#            (Redis, Memcached) répondent à n'importe qui sans authentification.
# À faire à la main, après vérification.
# Mesure : Le constat nomme le programme derrière chaque port inhabituel. Arrêter et désactiver les
#          services inutiles (systemctl disable --now <service>), ou les faire écouter sur 127.0.0.1
#          seulement. Remplacer Telnet/FTP par SSH/SFTP.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     ss -tulpn
#     systemctl disable --now <service>
echo; echo 'NET-05 : Aucun service à risque en écoute sur le réseau. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# NET-06 : Aucun partage réseau ouvert à tous
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : Partages ouverts à tous : Samba invité en écriture [public]
# Pourquoi : Un partage Samba accessible en invité ou un export NFS ouvert à « * » laisse n'importe quelle
#            machine du réseau lire, voire modifier, les fichiers partagés. Avec no_root_squash, le root d'un
#            poste client devient root sur le partage.
# Note : Prévenir les utilisateurs du partage avant de restreindre l'accès.
# À faire à la main, après vérification.
# Mesure : Samba : guest ok = no et valid users = <comptes>. NFS : limiter chaque export à des adresses
#          précises, en lecture seule si possible, sans no_root_squash.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     testparm -s 2>/dev/null | grep -i -B5 'guest ok'
#     exportfs -v
echo; echo 'NET-06 : Aucun partage réseau ouvert à tous. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# PATCH-01 : Mises à jour de sécurité automatiques
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : Aucun mécanisme de mise à jour automatique trouvé
# Pourquoi : La plupart des intrusions exploitent des failles déjà corrigées par l'éditeur. Installer les
#            correctifs automatiquement réduit la fenêtre pendant laquelle la machine est vulnérable.
appliquer 'PATCH-01' 'Mises à jour de sécurité automatiques' <<'FIN'
if command -v apt-get >/dev/null; then apt-get install -y unattended-upgrades && dpkg-reconfigure -f noninteractive unattended-upgrades; elif command -v dnf >/dev/null; then dnf install -y dnf-automatic && systemctl enable --now dnf-automatic-install.timer; else echo 'Gestionnaire de paquets non reconnu'; false; fi
FIN

# ----------------------------------------------------------------------------------------------
# PERS-02 : Aucune tâche planifiée suspecte
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : Entrées suspectes : maj-systeme (root) (téléchargement exécuté directement). 1 tâche(s) cron, 0
#           script(s) cron.hourly/daily/weekly/monthly, 0 minuteur(s) systemd créé(s) par l'administrateur.
# Pourquoi : cron relance des commandes à heure fixe, souvent en root. Une tâche ajoutée par un attaquant, ou
#            un script lancé par root mais modifiable par tous, donne un accès qui revient tout seul même
#            après nettoyage.
# Note : Le constat nomme la crontab ou le script concerné.
# À faire à la main, après vérification.
# Mesure : Examiner la tâche (crontab -l -u <compte>, /etc/cron.d), la retirer si elle n'est pas reconnue,
#          et retirer le droit d'écriture « autres » sur les scripts lancés par root (chmod o-w <script>).
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     crontab -l -u <compte>
#     crontab -e -u <compte>
#     chmod o-w <script>
echo; echo 'PERS-02 : Aucune tâche planifiée suspecte. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# SSH-01 : Connexion SSH directe en root désactivée
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : PermitRootLogin yes
# Pourquoi : Root existe sur toutes les machines Linux : c'est le premier compte que les robots essaient de
#            deviner. L'interdire oblige à passer par un compte nominatif puis sudo, ce qui laisse une trace
#            de qui a fait quoi.
# Note : Vérifier d'abord qu'un compte nominatif peut se connecter et utiliser sudo.
appliquer 'SSH-01' 'Connexion SSH directe en root désactivée' <<'FIN'
regler_sshd PermitRootLogin no
FIN

# ----------------------------------------------------------------------------------------------
# SSH-02 : Authentification SSH par clé plutôt que par mot de passe
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : PasswordAuthentication yes
# Pourquoi : Un mot de passe peut être deviné par essais successifs, une clé SSH non. Couper
#            l'authentification par mot de passe rend ces attaques par force brute inutiles.
# Note : Tester d'abord une connexion par clé dans un second terminal, sinon on se ferme la porte.
# À faire à la main, après vérification.
# Mesure : Déployer des clés SSH, vérifier qu'elles fonctionnent, puis PasswordAuthentication no.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     ssh-copy-id <compte>@<machine>
#     regler_sshd PasswordAuthentication no
echo; echo 'SSH-02 : Authentification SSH par clé plutôt que par mot de passe. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# KERN-01 : ASLR activé au niveau maximal
# Échec, gravité moyenne, à traiter en 0-6 mois.
# Constat : kernel.randomize_va_space = 0
# Pourquoi : L'ASLR place les programmes à des adresses mémoire aléatoires, ce qui fait échouer une grande
#            partie des exploitations de bugs mémoire.
appliquer 'KERN-01' 'ASLR activé au niveau maximal' <<'FIN'
regler_sysctl kernel.randomize_va_space 2
FIN

# ----------------------------------------------------------------------------------------------
# NET-03 : Redirections ICMP refusées
# Échec, gravité moyenne, à traiter en 0-6 mois.
# Constat : net.ipv4.conf.all.accept_redirects = 1
# Pourquoi : Une redirection ICMP dit à la machine « passe plutôt par ce routeur ». Un attaquant sur le
#            réseau local peut s'en servir pour détourner le trafic vers lui.
appliquer 'NET-03' 'Redirections ICMP refusées' <<'FIN'
regler_sysctl net.ipv4.conf.all.accept_redirects 0
regler_sysctl net.ipv4.conf.default.accept_redirects 0
FIN

# ----------------------------------------------------------------------------------------------
# NET-04 : Protection SYN cookies active
# Échec, gravité moyenne, à traiter en 0-6 mois.
# Constat : net.ipv4.tcp_syncookies = 0
# Pourquoi : Les SYN cookies permettent de continuer à accepter des connexions pendant une inondation de
#            demandes de connexion (SYN flood), une attaque par déni de service classique.
appliquer 'NET-04' 'Protection SYN cookies active' <<'FIN'
regler_sysctl net.ipv4.tcp_syncookies 1
FIN

# ----------------------------------------------------------------------------------------------
# AUTH-06 : Aucun compte utilisateur inactif
# À surveiller, gravité élevée, à traiter en 0-6 mois.
# Constat : Comptes inutilisés depuis plus de 90 jours : clem (dernière connexion il y a 393 j), invite
#           (jamais connecté, compte de 1817 j), stagiaire (jamais connecté, compte de 2017 j)
# Pourquoi : Un compte qui ne sert plus (stagiaire parti, compte de test oublié) garde ses droits et son mot
#            de passe. Personne ne remarquerait qu'il est utilisé par quelqu'un d'autre : c'est une porte
#            d'entrée discrète.
# Note : Le constat liste les comptes concernés. Verrouiller est réversible (usermod -U).
# À faire à la main, après vérification.
# Mesure : Verrouiller les comptes inutilisés (usermod -L <compte>) ou les supprimer, et fixer INACTIVE
#          dans /etc/default/useradd.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     usermod -L <compte>
echo; echo 'AUTH-06 : Aucun compte utilisateur inactif. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# AUTH-04 : Pas de sudo sans mot de passe
# À surveiller, gravité moyenne, à traiter en 6-12 mois.
# Constat : Règles sans mot de passe : sudoers : clem ALL=(ALL) NOPASSWD: ALL
# Pourquoi : Avec NOPASSWD, quiconque prend la main sur la session de l'utilisateur devient administrateur
#            sans obstacle. Redemander le mot de passe garde une barrière entre le compte et les droits root.
# Note : Toujours modifier sudoers avec visudo, qui refuse un fichier invalide.
# À faire à la main, après vérification.
# Mesure : Retirer NOPASSWD des règles sudoers qui n'en ont pas un besoin justifié.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d/
#     visudo -f <fichier>
echo; echo 'AUTH-04 : Pas de sudo sans mot de passe. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# LOG-01 : Journal d'audit système (auditd)
# À surveiller, gravité moyenne, à traiter en 6-12 mois.
# Constat : auditd non installé : pas de journal d'audit système
# Pourquoi : Sans journal d'audit, impossible de reconstituer après coup qui a modifié quoi. C'est la base de
#            la détection et de l'analyse d'incident.
appliquer 'LOG-01' 'Journal d'\''audit système (auditd)' <<'FIN'
if command -v apt-get >/dev/null; then apt-get install -y auditd; elif command -v dnf >/dev/null; then dnf install -y audit; fi
systemctl enable --now auditd
FIN

# ----------------------------------------------------------------------------------------------
# SSH-03 : Nombre d'essais SSH limité
# À surveiller, gravité moyenne, à traiter en 6-12 mois.
# Constat : MaxAuthTries 6 (6 par défaut)
# Pourquoi : Limiter les tentatives par connexion ralentit le devinage de mots de passe et rend les essais
#            plus visibles dans les journaux.
appliquer 'SSH-03' 'Nombre d'\''essais SSH limité' <<'FIN'
regler_sshd MaxAuthTries 4
FIN

# ----------------------------------------------------------------------------------------------
# AUTH-01 : Expiration des mots de passe définie
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : PASS_MAX_DAYS 99999 : les mots de passe n'expirent jamais
# Pourquoi : Un mot de passe qui n'expire jamais reste valable des années après une fuite. Une durée de vie
#            maximale limite le temps pendant lequel un mot de passe volé est utilisable.
# Note : Ne concerne que les comptes créés ensuite ; chage -M 365 <compte> pour les autres.
appliquer 'AUTH-01' 'Expiration des mots de passe définie' <<'FIN'
regler_fichier /etc/login.defs PASS_MAX_DAYS 365
FIN

# ----------------------------------------------------------------------------------------------
# AUTH-05 : Masque de création de fichiers restrictif
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : UMASK 022 : les nouveaux fichiers sont lisibles par tous les utilisateurs
# Pourquoi : Le umask fixe les droits par défaut des nouveaux fichiers. Avec 022, tout ce qu'un utilisateur
#            crée est lisible par les autres comptes de la machine.
appliquer 'AUTH-05' 'Masque de création de fichiers restrictif' <<'FIN'
regler_fichier /etc/login.defs UMASK 027
FIN

# ----------------------------------------------------------------------------------------------
# FILE-03 : /tmp isolé avec nosuid et nodev
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : /tmp n'est pas une partition séparée
# Pourquoi : /tmp est le dossier où tout le monde peut écrire. Les options nosuid et nodev empêchent d'y
#            déposer un programme qui s'exécuterait avec des droits élevés.
# Note : Monter /tmp en tmpfs utilise de la mémoire vive ; prévoir un redémarrage.
# À faire à la main, après vérification.
# Mesure : Monter /tmp sur une partition ou un tmpfs avec les options nosuid,nodev.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     systemctl enable tmp.mount
#     echo 'tmpfs /tmp tmpfs defaults,nosuid,nodev,noexec 0 0' >> /etc/fstab
echo; echo 'FILE-03 : /tmp isolé avec nosuid et nodev. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# KERN-02 : Journal du noyau réservé aux administrateurs
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : kernel.dmesg_restrict = 0
# Pourquoi : Le journal du noyau (dmesg) révèle des adresses mémoire et des détails matériels utiles pour
#            préparer une attaque.
appliquer 'KERN-02' 'Journal du noyau réservé aux administrateurs' <<'FIN'
regler_sysctl kernel.dmesg_restrict 1
FIN

# ----------------------------------------------------------------------------------------------
# KERN-03 : Pas de core dump pour les programmes privilégiés
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : fs.suid_dumpable = 2
# Pourquoi : Un core dump est une copie de la mémoire d'un programme planté. Celui d'un programme privilégié
#            peut contenir des mots de passe ou des clés.
appliquer 'KERN-03' 'Pas de core dump pour les programmes privilégiés' <<'FIN'
regler_sysctl fs.suid_dumpable 0
FIN

# ----------------------------------------------------------------------------------------------
# NET-01 : Routage IP désactivé
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : net.ipv4.ip_forward = 1
# Pourquoi : Un poste qui route les paquets peut servir de passerelle entre deux réseaux censés être séparés.
#            Normal sur un routeur, un hôte Docker ou un VPN, pas ailleurs.
# Note : Le routage est normal sur un hôte Docker, un VPN ou un routeur : ne le couper que s'il ne sert
#        pas.
# À faire à la main, après vérification.
# Mesure : sysctl -w net.ipv4.ip_forward=0 (sauf besoin justifié).
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     regler_sysctl net.ipv4.ip_forward 0
echo; echo 'NET-01 : Routage IP désactivé. À faire à la main, voir le commentaire dans le script.'

echo
if [ "$SIMULATION" = 1 ]; then
    echo "Simulation terminée : rien n'a été modifié."
else
    echo "Appliquées : $FAITES   Sautées : $SAUTEES   En échec :${RATEES:- aucune}"
    echo "Relancer hardaudit pour mesurer la progression. Les fichiers modifiés sont sauvegardés en .avant-hardaudit."
fi
