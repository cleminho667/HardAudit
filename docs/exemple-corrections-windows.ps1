# Script de correction HardAudit pour pc-demo
# Généré le 2026-12-04 par hardaudit 0.11.1 (profil entreprise, score 91/100).
#
# HardAudit n'a rien modifié sur cette machine : ce script ne fait rien tant qu'on ne le lance pas.
# Relire chaque mesure avant de lancer. Chaque mesure prête demande une confirmation (o/N) ;
# les mesures qui peuvent couper un accès ou faire perdre des données sont seulement en commentaire.
#
#   Lancement, dans PowerShell ouvert en administrateur :
#     powershell -ExecutionPolicy Bypass -File .\corrections.ps1 -Simulation   (affiche, ne change rien)
#     powershell -ExecutionPolicy Bypass -File .\corrections.ps1               (demande pour chaque mesure)
#
# Après correction, relancer hardaudit pour mesurer la progression.
# 5 mesure(s) prête(s), 1 à faire à la main.

param([switch]$Simulation)

$ErrorActionPreference = 'Stop'
$script:faites = @(); $script:sautees = @(); $script:ratees = @()

if ($Simulation) {
    Write-Host 'Mode simulation : rien ne sera modifié.' -ForegroundColor Cyan
} else {
    $identite = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identite.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host 'Lancer PowerShell en administrateur (clic droit > Exécuter en tant qu''administrateur), ou ajouter -Simulation.' -ForegroundColor Red
        exit 1
    }
}

function Appliquer([string]$Ref, [string]$Titre, [scriptblock]$Commandes) {
    Write-Host ''
    Write-Host "$Ref : $Titre" -ForegroundColor Yellow
    if ($Simulation) {
        Write-Host ('    ' + $Commandes.ToString().Trim())
        return
    }
    $reponse = Read-Host 'Appliquer cette mesure ? (o/N)'
    if ($reponse -notmatch '^(o|oui|y|yes)$') { $script:sautees += $Ref; Write-Host 'Mesure sautée.'; return }
    try {
        $global:LASTEXITCODE = 0
        & $Commandes
        if ($LASTEXITCODE) { throw "code de sortie $LASTEXITCODE" }
        $script:faites += $Ref
        Write-Host 'Fait.' -ForegroundColor Green
    } catch {
        $script:ratees += $Ref
        Write-Host "Échec : $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ----------------------------------------------------------------------------------------------
# WIN-PATCH-03 : Logiciels installés à jour
# Échec, gravité élevée, à traiter en 0-6 mois.
# Constat : Produits déjà visés par de vraies attaques (catalogue CISA KEV) : 7-Zip 23.01 (x64) (23.01 ->
#           26.00), CVE-2025-0411. Autres mises à jour : Notepad++ (64-bit x64) (8.6 -> 8.9)
# Pourquoi : Windows Update ne s'occupe pas de la plupart des logiciels tiers : navigateur, lecteur PDF,
#            archiveur ou VPN en retard gardent des failles publiques, parfois déjà exploitées. Ce contrôle
#            liste ceux que winget sait mettre à jour et fait remonter les produits présents au catalogue
#            CISA KEV des failles réellement exploitées. Il utilise le réseau, donc il ne tourne qu'avec
#            --logiciels.
# Note : Fermer le logiciel avant de le mettre à jour. Commencer par ceux du catalogue CISA.
# À faire à la main, après vérification.
# Mesure : Mettre à jour les logiciels nommés, en commençant par ceux du catalogue CISA (winget upgrade
#          --id <identifiant>), et désinstaller ceux qui ne servent plus.
# Commandes à adapter (remplacer <...>), puis lancer une par une :
#     winget upgrade --source winget
#     winget upgrade --id <identifiant> --exact
Write-Host ''; Write-Host 'WIN-PATCH-03 : Logiciels installés à jour. À faire à la main, voir le commentaire dans le script.'

# ----------------------------------------------------------------------------------------------
# WIN-AUTH-03 : Longueur minimale des mots de passe
# Échec, gravité moyenne, à traiter en 0-6 mois.
# Constat : Longueur minimale exigée : 0 caractère(s)
# Pourquoi : Si Windows accepte un mot de passe vide ou de 4 caractères, quelqu'un finira par en choisir un.
#            Imposer une longueur minimale est la règle la plus efficace contre le devinage.
# Note : S'applique au prochain changement de mot de passe d'un compte local (pas à un compte Microsoft
#        ni à Windows Hello).
Appliquer 'WIN-AUTH-03' 'Longueur minimale des mots de passe' {
    net accounts /minpwlen:12
}

# ----------------------------------------------------------------------------------------------
# WIN-NET-04 : Résolution de noms LLMNR désactivée
# À surveiller, gravité moyenne, à traiter en 6-12 mois.
# Constat : LLMNR actif (réglage par défaut de Windows)
# Pourquoi : Quand le DNS ne connaît pas un nom, Windows demande à tout le réseau local « qui est ce nom ? »
#            via LLMNR. N'importe quelle machine peut répondre « c'est moi » et recevoir ainsi des tentatives
#            de connexion qui ne lui étaient pas destinées.
Appliquer 'WIN-NET-04' 'Résolution de noms LLMNR désactivée' {
    if (-not (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient')) { New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Force | Out-Null }
    New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast' -Value 0 -PropertyType DWord -Force | Out-Null
}

# ----------------------------------------------------------------------------------------------
# WIN-AUTH-06 : Verrouillage automatique de la session
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : Aucun verrouillage automatique imposé par stratégie (vérifier l'écran de veille)
# Pourquoi : Un PC laissé ouvert et sans surveillance donne accès à tout ce que la session peut faire. Le
#            verrouillage automatique limite cette fenêtre à quelques minutes.
Appliquer 'WIN-AUTH-06' 'Verrouillage automatique de la session' {
    New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name InactivityTimeoutSecs -Value 900 -PropertyType DWord -Force | Out-Null
}

# ----------------------------------------------------------------------------------------------
# WIN-LOG-01 : Journalisation des scripts PowerShell
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : Journalisation des scripts non activée
# Pourquoi : Cette option enregistre dans le journal Windows le contenu des scripts PowerShell exécutés.
#            Après un incident, c'est souvent la seule trace de ce qui a réellement été lancé.
Appliquer 'WIN-LOG-01' 'Journalisation des scripts PowerShell' {
    if (-not (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging')) { New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null }
    New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -Value 1 -PropertyType DWord -Force | Out-Null
}

# ----------------------------------------------------------------------------------------------
# WIN-SYS-04 : Exécution automatique des supports amovibles désactivée
# À surveiller, gravité faible, à traiter en 12+ mois.
# Constat : Exécution automatique non restreinte par stratégie
# Pourquoi : Avec l'exécution automatique, brancher une clé USB peut suffire à lancer un programme. La
#            désactiver oblige à ouvrir le contenu volontairement.
Appliquer 'WIN-SYS-04' 'Exécution automatique des supports amovibles désactivée' {
    if (-not (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer')) { New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Force | Out-Null }
    New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -Value 255 -PropertyType DWord -Force | Out-Null
}

Write-Host ''
if ($Simulation) {
    Write-Host 'Simulation terminée : rien n''a été modifié.' -ForegroundColor Cyan
} else {
    Write-Host ("Appliquées : {0}   Sautées : {1}   En échec : {2}" -f $script:faites.Count, $script:sautees.Count, $script:ratees.Count)
    if ($script:ratees) { Write-Host ('En échec : ' + ($script:ratees -join ', ')) -ForegroundColor Red }
    Write-Host 'Relancer hardaudit pour mesurer la progression. Certaines mesures demandent un redémarrage.'
}
