import { SeverityLevel } from '../types';

export interface PlainFrenchAnalysis {
  simpleSummary: string;
  whatToDo: string[];
  detectedRiskType: string;
}

interface PatternRule {
  regex: RegExp;
  riskType: string;
  summary: (product: string) => string;
  actions: string[];
}

const PATTERN_RULES: PatternRule[] = [
  {
    regex: /remote code execution|\brce\b|arbitrary code|command injection|os command|ex[eé]cution de code [aà] distance/i,
    riskType: 'Prise de contrôle à distance',
    summary: (p) =>
      `Un pirate peut lancer des commandes à distance sur ${p} sans autorisation, et potentiellement prendre le contrôle du système.`,
    actions: [
      'Installez la mise à jour officielle en priorité absolue.',
      'Vérifiez si ce service est exposé directement sur Internet et limitez son accès (pare-feu / VPN).',
      'Surveillez les connexions ou programmes inhabituels lancés sur la machine.',
    ],
  },
  {
    regex: /authentication bypass|bypass.*auth|unauthenticated|missing auth|contournement.*authentification/i,
    riskType: 'Contournement de connexion',
    summary: (p) =>
      `Un attaquant peut entrer dans ${p} sans connaître le mot de passe ni avoir le droit d'accès.`,
    actions: [
      'Appliquez le correctif immédiatement.',
      'Activez la double authentification (MFA) partout où c’est possible.',
      'Vérifiez l’historique des connexions récentes pour repérer un accès inconnu.',
    ],
  },
  {
    regex: /privilege escalation|elevation of privilege|local admin|root privileges|[eé]l[eé]vation de privil[eè]ges/i,
    riskType: 'Vol de droits administrateur',
    summary: (p) =>
      `Une personne déjà connectée avec un simple compte peut obtenir les droits administrateur complets sur ${p}.`,
    actions: [
      'Mettez à jour le logiciel dès que possible.',
      'Limitez les comptes qui ont accès à cet appareil ou à cette application.',
      'Contrôlez si de nouveaux comptes administrateurs ont été créés récemment.',
    ],
  },
  {
    regex: /sql injection|\bsqli\b|soql injection|injection sql/i,
    riskType: 'Accès non autorisé aux données',
    summary: (p) =>
      `Une faille permet d'envoyer des requêtes piégées à ${p} pour lire, modifier ou voler la base de données.`,
    actions: [
      'Appliquez la mise à jour de sécurité.',
      'Si c’est une application interne ou Salesforce (Apex/SOQL), vérifiez les paramètres d’entrée et les filtres WAF.',
      'Surveillez les exports massifs de données dans les journaux.',
    ],
  },
  {
    regex: /cross-site scripting|\bxss\b|html injection|script injection/i,
    riskType: 'Piège dans le navigateur (XSS)',
    summary: (p) =>
      `Un pirate peut injecter un faux script dans une page de ${p} pour voler la session d'un utilisateur connecté.`,
    actions: [
      'Installez la mise à jour du logiciel ou du composant web.',
      'Ne cliquez pas sur des liens suspects menant vers cette application.',
      'Vérifiez les en-têtes de sécurité web (CSP) si vous gérez le serveur.',
    ],
  },
  {
    regex: /salesforce|mulesoft|tableau|apex|lightning|lwc|oauth|connected app/i,
    riskType: 'Sécurité Salesforce',
    summary: (p) =>
      `Une faille ou alerte touche l'environnement ${p}. Elle peut affecter l'accès aux comptes, aux données clients ou aux intégrations.`,
    actions: [
      'Consultez la page Salesforce Trust et le Health Check dans Configuration (Setup).',
      'Vérifiez les autorisations des profils, Permission Sets et Connected Apps.',
      'Assurez-vous que le MFA est actif pour tous les utilisateurs Salesforce.',
    ],
  },
  {
    regex: /denial of service|\bdos\b|\bddos\b|crash|resource exhaustion|d[eé]ni de service/i,
    riskType: 'Blocage ou panne du service',
    summary: (p) =>
      `Un attaquant peut provoquer un blocage ou un ralentissement sévère de ${p}, empêchant les utilisateurs normaux de travailler.`,
    actions: [
      'Planifiez la mise à jour corrective.',
      'Vérifiez les limites de trafic et la surveillance (monitoring) du service.',
    ],
  },
  {
    regex: /information disclosure|data leak|sensitive data|exposure|fuite d'information|divulgation/i,
    riskType: 'Fuite de données',
    summary: (p) =>
      `Des informations confidentielles stockées ou traitées par ${p} pourraient être lues par quelqu'un qui n'y a pas droit.`,
    actions: [
      'Appliquez la mise à jour pour fermer la fuite.',
      'Changez les mots de passe ou clés API si des secrets ont pu être exposés.',
      'Contrôlez les droits d’accès aux fichiers ou dossiers concernés.',
    ],
  },
  {
    regex: /buffer overflow|use-after-free|heap|out-of-bounds|memory corruption|d[eé]bordement/i,
    riskType: 'Erreur mémoire critique',
    summary: (p) =>
      `Une erreur interne dans la façon dont ${p} gère sa mémoire peut être exploitée pour faire planter le programme ou exécuter du code pirate.`,
    actions: [
      'Mettez à jour le logiciel ou le système vers la dernière version.',
      'Redémarrez l’application ou l’appareil après la mise à jour.',
    ],
  },
  {
    regex: /path traversal|directory traversal|file inclusion|arbitrary file/i,
    riskType: 'Lecture de fichiers cachés',
    summary: (p) =>
      `Un pirate peut sortir du dossier normal de ${p} pour lire ou déposer des fichiers sensibles sur le serveur.`,
    actions: [
      'Installez la mise à jour officielle sans attendre.',
      'Vérifiez les permissions des dossiers sur le serveur (principe du moindre privilège).',
    ],
  },
];

export function severityFromCvss(score?: number): SeverityLevel {
  if (score === undefined || Number.isNaN(score)) return 'medium';
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

export function explainVulnerabilitySimply(params: {
  title: string;
  description: string;
  product?: string;
  activelyExploited?: boolean;
  isSalesforce?: boolean;
  severity?: SeverityLevel;
}): PlainFrenchAnalysis {
  const combined = `${params.title} ${params.description}`;
  const productLabel = params.product?.trim() || 'ce logiciel';

  for (const rule of PATTERN_RULES) {
    if (rule.regex.test(combined)) {
      const exploitPrefix = params.activelyExploited
        ? 'Attention : cette faille est déjà utilisée par des pirates en ce moment. '
        : '';
      return {
        simpleSummary: `${exploitPrefix}${rule.summary(productLabel)}`,
        whatToDo: rule.actions,
        detectedRiskType: rule.riskType,
      };
    }
  }

  const exploitNote = params.activelyExploited
    ? 'Cette faille est déjà attaquée activement sur Internet. '
    : '';

  if (params.isSalesforce) {
    return {
      simpleSummary: `${exploitNote}Un événement ou une faille concerne ${productLabel} dans l'écosystème Salesforce. Vérifiez l'impact sur vos utilisateurs et vos données CRM.`,
      whatToDo: [
        'Vérifiez votre instance sur status.salesforce.com.',
        'Contrôlez les alertes de sécurité et les journaux de connexion dans Salesforce Setup.',
        'Appliquez les recommandations officielles si une mise à jour ou un réglage est demandé.',
      ],
      detectedRiskType: 'Alerte Salesforce',
    };
  }

  return {
    simpleSummary: `${exploitNote}Une faille de sécurité a été découverte sur ${productLabel}. Si elle n'est pas corrigée, elle peut exposer vos appareils ou vos données.`,
    whatToDo: [
      `Vérifiez si ${productLabel} est utilisé dans votre entreprise ou sur vos appareils.`,
      'Installez la mise à jour officielle proposée par l’éditeur.',
      params.severity === 'critical' || params.severity === 'high'
        ? 'Faites-le en priorité et surveillez les journaux d’accès.'
        : 'Planifiez la mise à jour lors de votre prochaine maintenance.',
    ],
    detectedRiskType: 'Faille logicielle',
  };
}

export function formatRelativeFrenchDate(isoDate: string): string {
  const date = new Date(isoDate);
  if (Number.isNaN(date.getTime())) return 'Date inconnue';

  const diffMs = Date.now() - date.getTime();
  const diffMin = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMin / 60);
  const diffDays = Math.floor(diffHours / 24);

  if (diffMin < 1) return "À l'instant";
  if (diffMin < 60) return `Il y a ${diffMin} min`;
  if (diffHours < 24) return `Il y a ${diffHours} h`;
  if (diffDays === 1) return 'Hier';
  if (diffDays < 7) return `Il y a ${diffDays} jours`;

  return date.toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
}
