import { CheatSheetSection, IncidentPlaybook } from '../types';

export const INCIDENT_PLAYBOOKS: IncidentPlaybook[] = [
  {
    id: 'phishing',
    title: 'Email suspect ou Phishing reçu',
    subtitle: 'Quoi vérifier et comment réagir si quelqu’un a reçu ou cliqué sur un faux email.',
    urgency: 'important',
    estimatedTime: '10 min',
    steps: [
      {
        id: 'phish_1',
        title: 'Ne pas cliquer ni ouvrir la pièce jointe',
        detail: 'Si l’utilisateur a déjà cliqué, demandez-lui s’il a saisi son mot de passe ou téléchargé un fichier.',
      },
      {
        id: 'phish_2',
        title: 'Vérifier l’adresse réelle de l’expéditeur et le lien',
        detail: 'Copiez l’adresse du lien ou du domaine dans l’outil "Extracteur IOC" ou "DNS / SPF-DMARC" de SecuPoche.',
      },
      {
        id: 'phish_3',
        title: 'Si le mot de passe a été saisi : le changer tout de suite',
        detail: 'Changez le mot de passe du compte, déconnectez toutes les sessions actives et vérifiez la double authentification (MFA).',
      },
      {
        id: 'phish_4',
        title: 'Bloquer l’expéditeur et supprimer l’email pour tout le monde',
        detail: 'Recherchez si d’autres collègues ont reçu le même email et supprimez-le depuis la console de messagerie.',
      },
      {
        id: 'phish_5',
        title: 'Vérifier les règles de transfert caché',
        detail: 'Les pirates créent souvent une règle qui transfère secrètement tous les futurs emails vers leur adresse.',
      },
    ],
  },
  {
    id: 'compromised_account',
    title: 'Compte compromis (Salesforce, M365, VPN)',
    subtitle: 'Plan d’action rapide quand une connexion inconnue ou suspecte est détectée.',
    urgency: 'urgent',
    estimatedTime: '15 min',
    steps: [
      {
        id: 'acc_1',
        title: 'Geler ou bloquer temporairement le compte',
        detail: 'Dans Salesforce : Setup > Users > Freeze (Geler). Sur M365/AD : désactiver la connexion.',
      },
      {
        id: 'acc_2',
        title: 'Révoquer toutes les sessions et jetons OAuth',
        detail: 'Dans Salesforce : Session Management > supprimer la session active + révoquer les Connected Apps suspectes.',
      },
      {
        id: 'acc_3',
        title: 'Réinitialiser le mot de passe et le MFA',
        detail: 'Vérifiez qu’aucun nouveau téléphone ou application d’authentification inconnu n’a été ajouté par le pirate.',
      },
      {
        id: 'acc_4',
        title: 'Regarder ce que le pirate a fait (Historique)',
        detail: 'Dans Salesforce : vérifiez Login History et Setup Audit Trail (exports de rapports, nouveaux admins, modifications de droits).',
      },
      {
        id: 'acc_5',
        title: 'Vérifier l’adresse IP du pirate',
        detail: 'Testez l’IP dans l’outil "Vérif Réputation (OSINT)" de SecuPoche et bloquez-la si nécessaire.',
      },
    ],
  },
  {
    id: 'ransomware',
    title: 'Suspicion de Virus ou Ransomware',
    subtitle: 'Les bons réflexes immédiats pour empêcher la propagation sur le réseau.',
    urgency: 'urgent',
    estimatedTime: '20 min',
    steps: [
      {
        id: 'rans_1',
        title: 'Débrancher l’appareil du réseau SANS l’éteindre',
        detail: 'Débranchez le câble Ethernet et coupez le Wi-Fi. Ne redémarrez pas l’ordinateur (la mémoire garde des preuves utiles).',
      },
      {
        id: 'rans_2',
        title: 'Protéger les sauvegardes (Backups)',
        detail: 'Vérifiez immédiatement que vos sauvegardes hors-ligne sont intactes et inaccessibles depuis le réseau infecté.',
      },
      {
        id: 'rans_3',
        title: 'Couper les accès VPN / comptes administrateurs suspects',
        detail: 'Changez les mots de passe des comptes admin si un mouvement latéral est suspecté.',
      },
      {
        id: 'rans_4',
        title: 'Prendre en photo l’écran et noter l’heure exacte',
        detail: 'Notez les extensions de fichiers chiffrés et l’heure du premier symptôme pour aider l’analyse.',
      },
      {
        id: 'rans_5',
        title: 'Contacter l’équipe sécurité / direction et ne pas payer',
        detail: 'Déclarez l’incident officiellement et reconstruisez la machine à partir d’une image propre.',
      },
    ],
  },
  {
    id: 'critical_cve',
    title: 'Faille critique publiée (Zero-Day / CISA KEV)',
    subtitle: 'Méthode simple en 4 étapes quand SecuPoche vous envoie une alerte urgente.',
    urgency: 'preventive',
    estimatedTime: '15 min',
    steps: [
      {
        id: 'cve_1',
        title: 'Vérifier si le logiciel est installé chez vous',
        detail: 'Vérifiez vos serveurs, pare-feux, postes, extensions Salesforce et équipements exposés sur Internet.',
      },
      {
        id: 'cve_2',
        title: 'Prioriser ce qui est visible depuis Internet',
        detail: 'Tout serveur ou VPN accessible depuis l’extérieur doit être mis à jour en tout premier.',
      },
      {
        id: 'cve_3',
        title: 'Appliquer le correctif officiel (ou le contournement)',
        detail: 'Si la mise à jour ne peut pas être faite aujourd’hui, bloquez l’accès externe (pare-feu / IP autorisées).',
      },
      {
        id: 'cve_4',
        title: 'Vérifier que personne n’a déjà profité de la faille',
        detail: 'Regardez les logs des 7 derniers jours pour repérer des erreurs ou connexions inhabituelles.',
      },
    ],
  },
];

export const CHEAT_SHEETS: CheatSheetSection[] = [
  {
    id: 'salesforce_audit',
    category: 'salesforce',
    title: 'Audit Sécurité Salesforce',
    subtitle: 'Les points essentiels à vérifier pour garder votre org Salesforce bien protégée.',
    items: [
      {
        command: 'Setup > Security > Health Check',
        plainExplanation: 'Donne une note de sécurité sur 100 à votre org Salesforce et montre quoi corriger en priorité.',
      },
      {
        command: 'Setup > Identity Verification / MFA',
        plainExplanation: 'Vérifie que la double authentification (MFA) est obligatoire pour 100% des utilisateurs.',
      },
      {
        command: 'Setup > Connected Apps OAuth Usage',
        plainExplanation: 'Liste toutes les applications externes connectées à Salesforce. Bloquez celles que vous ne reconnaissez pas.',
      },
      {
        command: 'Setup > Security > Login History',
        plainExplanation: 'Affiche qui s’est connecté, depuis quel pays, quelle IP et si la connexion a réussi ou échoué.',
      },
      {
        command: 'Setup > Security > View Setup Audit Trail',
        plainExplanation: 'Journal des 6 derniers mois de tous les changements faits par les administrateurs.',
      },
      {
        command: 'SELECT Id, Name FROM User WHERE Profile.Name = \'System Administrator\' AND IsActive = true',
        plainExplanation: 'Requête SOQL pour lister tous les comptes Administrateur Système actifs (gardez ce nombre très bas).',
      },
      {
        command: 'String.escapeSingleQuotes(userInput) / WITH USER_MODE',
        plainExplanation: 'En développement Apex, protège vos requêtes SOQL contre les injections et respecte les droits de l’utilisateur.',
      },
    ],
  },
  {
    id: 'linux_admin',
    category: 'linux',
    title: 'Commandes Linux SysAdmin',
    subtitle: 'Commandes pratiques pour diagnostiquer un serveur Linux rapidement.',
    items: [
      {
        command: 'ss -tulpn',
        plainExplanation: 'Affiche tous les ports ouverts sur le serveur et quel programme écoute dessus.',
      },
      {
        command: 'df -h && free -h',
        plainExplanation: 'Vérifie l’espace disque restant et la mémoire RAM utilisée en format lisible (Go/Mo).',
      },
      {
        command: 'systemctl status nginx --no-pager',
        plainExplanation: 'Vérifie si un service (ex: nginx, ssh, docker) tourne bien ou s’il a planté.',
      },
      {
        command: 'journalctl -xeu ssh -n 50',
        plainExplanation: 'Affiche les 50 dernières lignes de logs du service SSH (utile pour repérer des attaques par mot de passe).',
      },
      {
        command: 'last -n 20',
        plainExplanation: 'Montre les 20 dernières connexions réussies sur la machine et depuis quelle adresse IP.',
      },
      {
        command: 'ufw status verbose',
        plainExplanation: 'Affiche les règles actives du pare-feu Ubuntu/Debian.',
      },
      {
        command: 'find / -mtime -1 -type f 2>/dev/null | head -n 40',
        plainExplanation: 'Liste les fichiers modifiés dans les dernières 24 heures (utile en enquête d’incident).',
      },
    ],
  },
  {
    id: 'windows_ps',
    category: 'windows',
    title: 'Windows & PowerShell',
    subtitle: 'Diagnostics rapides réseau, sécurité et processus sur Windows.',
    items: [
      {
        command: 'Get-NetTCPConnection -State Listen | Select LocalAddress,LocalPort,OwningProcess',
        plainExplanation: 'Liste les ports réseau ouverts sur la machine Windows et le numéro du programme associé.',
      },
      {
        command: 'Get-WinEvent -LogName Security -MaxEvents 25 | Format-Table TimeCreated,Id,Message -Wrap',
        plainExplanation: 'Affiche les 25 derniers événements de sécurité Windows (4624 = connexion réussie, 4625 = échec).',
      },
      {
        command: 'Get-LocalGroupMember -Group "Administrators"',
        plainExplanation: 'Montre tous les comptes qui possèdent les droits administrateur sur ce PC ou serveur.',
      },
      {
        command: 'ipconfig /all && nslookup salesforce.com',
        plainExplanation: 'Affiche la configuration IP/DNS de la machine et teste la résolution d’un nom de domaine.',
      },
      {
        command: 'Get-MpComputerStatus | Select AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated',
        plainExplanation: 'Vérifie que Windows Defender est actif et que ses définitions antivirus sont à jour.',
      },
      {
        command: 'Get-ScheduledTask | Where-Object {$_.State -eq "Ready"} | Select TaskName,TaskPath',
        plainExplanation: 'Liste les tâches planifiées actives (les virus s’y cachent souvent pour redémarrer tout seuls).',
      },
    ],
  },
  {
    id: 'glossary_simple',
    category: 'glossary',
    title: 'Glossaire Cyber en Mots Simples',
    subtitle: 'Les termes techniques expliqués sans jargon compliqué.',
    items: [
      {
        command: 'CVE (ex : CVE-2026-1234)',
        plainExplanation: 'C’est simplement le numéro d’identité officiel d’une faille de sécurité, pour que tout le monde parle de la même faille.',
      },
      {
        command: 'Score CVSS (de 0 à 10)',
        plainExplanation: 'Une note de danger sur 10. Au-dessus de 7 c’est important ; au-dessus de 9 c’est urgent.',
      },
      {
        command: 'CISA KEV',
        plainExplanation: 'La liste officielle des failles que des pirates sont DÉJÀ en train d’attaquer dans la vraie vie. À corriger en premier !',
      },
      {
        command: 'Zero-Day (0-Day)',
        plainExplanation: 'Une faille toute neuve découverte par des pirates avant même que l’éditeur ait eu le temps de sortir une mise à jour.',
      },
      {
        command: 'RCE (Exécution de code à distance)',
        plainExplanation: 'Le type de faille le plus dangereux : un pirate peut lancer des commandes sur votre machine depuis Internet.',
      },
      {
        command: 'IOC (Indicateur de compromission)',
        plainExplanation: 'Un indice laissé par une attaque : une IP suspecte, un faux site web ou l’empreinte (hash) d’un virus.',
      },
      {
        command: 'Defang (ex : hxxp://site[.]com)',
        plainExplanation: 'Rendre un lien dangereux non cliquable avant de le partager à un collègue, pour éviter un clic accidentel.',
      },
      {
        command: 'SPF & DMARC',
        plainExplanation: 'Des réglages DNS qui prouvent que vos emails viennent vraiment de votre entreprise et bloquent les usurpateurs.',
      },
    ],
  },
];
