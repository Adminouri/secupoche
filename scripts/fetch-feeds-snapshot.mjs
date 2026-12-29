import fs from 'node:fs';
import path from 'node:path';

const SALESFORCE_REGEX = /salesforce|mulesoft|tableau|slack|apex|lightning|lwc|pardot|heroku/i;

const PATTERN_RULES = [
  {
    regex: /remote code execution|\brce\b|arbitrary code|command injection|os command|ex[eé]cution de code [aà] distance/i,
    riskType: 'Prise de contrôle à distance',
    summary: (p) => `Un pirate peut lancer des commandes à distance sur ${p} sans autorisation, et potentiellement prendre le contrôle du système.`,
    actions: [
      'Installez la mise à jour officielle en priorité absolue.',
      'Vérifiez si ce service est exposé directement sur Internet et limitez son accès (pare-feu / VPN).',
      'Surveillez les connexions ou programmes inhabituels lancés sur la machine.',
    ],
  },
  {
    regex: /authentication bypass|bypass.*auth|unauthenticated|missing auth|contournement.*authentification/i,
    riskType: 'Contournement de connexion',
    summary: (p) => `Un attaquant peut entrer dans ${p} sans connaître le mot de passe ni avoir le droit d'accès.`,
    actions: [
      'Appliquez le correctif immédiatement.',
      'Activez la double authentification (MFA) partout où c’est possible.',
      'Vérifiez l’historique des connexions récentes pour repérer un accès inconnu.',
    ],
  },
  {
    regex: /privilege escalation|elevation of privilege|local admin|root privileges|[eé]l[eé]vation de privil[eè]ges/i,
    riskType: 'Vol de droits administrateur',
    summary: (p) => `Une personne déjà connectée avec un simple compte peut obtenir les droits administrateur complets sur ${p}.`,
    actions: [
      'Mettez à jour le logiciel dès que possible.',
      'Limitez les comptes qui ont accès à cet appareil ou à cette application.',
      'Contrôlez si de nouveaux comptes administrateurs ont été créés récemment.',
    ],
  },
  {
    regex: /sql injection|\bsqli\b|soql injection|injection sql/i,
    riskType: 'Accès non autorisé aux données',
    summary: (p) => `Une faille permet d'envoyer des requêtes piégées à ${p} pour lire, modifier ou voler la base de données.`,
    actions: [
      'Appliquez la mise à jour de sécurité.',
      'Si c’est une application interne ou Salesforce (Apex/SOQL), vérifiez les paramètres d’entrée et les filtres WAF.',
    ],
  },
  {
    regex: /cross-site scripting|\bxss\b|html injection|script injection/i,
    riskType: 'Piège dans le navigateur (XSS)',
    summary: (p) => `Un pirate peut injecter un faux script dans une page de ${p} pour voler la session d'un utilisateur connecté.`,
    actions: [
      'Installez la mise à jour du logiciel ou du composant web.',
      'Ne cliquez pas sur des liens suspects menant vers cette application.',
    ],
  },
  {
    regex: /salesforce|mulesoft|tableau|apex|lightning|lwc|oauth|connected app/i,
    riskType: 'Sécurité Salesforce',
    summary: (p) => `Une faille ou alerte touche l'environnement ${p}. Elle peut affecter l'accès aux comptes, aux données clients ou aux intégrations.`,
    actions: [
      'Consultez la page Salesforce Trust et le Health Check dans Configuration (Setup).',
      'Vérifiez les autorisations des profils, Permission Sets et Connected Apps.',
      'Assurez-vous que le MFA est actif pour tous les utilisateurs Salesforce.',
    ],
  },
  {
    regex: /denial of service|\bdos\b|\bddos\b|crash|resource exhaustion|d[eé]ni de service/i,
    riskType: 'Blocage ou panne du service',
    summary: (p) => `Un attaquant peut provoquer un blocage ou un ralentissement sévère de ${p}, empêchant les utilisateurs normaux de travailler.`,
    actions: [
      'Planifiez la mise à jour corrective.',
      'Vérifiez les limites de trafic et la surveillance (monitoring) du service.',
    ],
  },
  {
    regex: /information disclosure|data leak|sensitive data|exposure|fuite d'information|divulgation/i,
    riskType: 'Fuite de données',
    summary: (p) => `Des informations confidentielles stockées ou traitées par ${p} pourraient être lues par quelqu'un qui n'y a pas droit.`,
    actions: [
      'Appliquez la mise à jour pour fermer la fuite.',
      'Changez les mots de passe ou clés API si des secrets ont pu être exposés.',
    ],
  },
  {
    regex: /buffer overflow|use-after-free|heap|out-of-bounds|memory corruption|d[eé]bordement/i,
    riskType: 'Erreur mémoire critique',
    summary: (p) => `Une erreur interne dans la façon dont ${p} gère sa mémoire peut être exploitée pour faire planter le programme ou exécuter du code pirate.`,
    actions: [
      'Mettez à jour le logiciel ou le système vers la dernière version.',
      'Redémarrez l’application ou l’appareil après la mise à jour.',
    ],
  },
];

function severityFromCvss(score) {
  if (score === undefined || Number.isNaN(score)) return 'medium';
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

function explainSimply({ title, description, product, activelyExploited, isSalesforce, severity }) {
  const combined = `${title} ${description}`;
  const productLabel = (product || '').trim() || 'ce logiciel';
  for (const rule of PATTERN_RULES) {
    if (rule.regex.test(combined)) {
      const prefix = activelyExploited
        ? 'Attention : cette faille est déjà utilisée par des pirates en ce moment. '
        : '';
      return {
        simpleSummary: `${prefix}${rule.summary(productLabel)}`,
        whatToDo: rule.actions,
        detectedRiskType: rule.riskType,
      };
    }
  }
  const exploitNote = activelyExploited
    ? 'Cette faille est déjà attaquée activement sur Internet. '
    : '';
  return {
    simpleSummary: isSalesforce
      ? `${exploitNote}Un événement ou une faille concerne ${productLabel} dans l'écosystème Salesforce.`
      : `${exploitNote}Une faille de sécurité a été découverte sur ${productLabel}. Si elle n'est pas corrigée, elle peut exposer vos appareils ou vos données.`,
    whatToDo: isSalesforce
      ? [
          'Vérifiez votre instance sur status.salesforce.com.',
          'Contrôlez les alertes de sécurité et les journaux de connexion dans Salesforce Setup.',
        ]
      : [
          `Vérifiez si ${productLabel} est utilisé sur vos appareils ou serveurs.`,
          'Installez la mise à jour officielle proposée par l’éditeur.',
          severity === 'critical' || severity === 'high'
            ? 'Faites-le en priorité et surveillez les journaux d’accès.'
            : 'Planifiez la mise à jour lors de votre prochaine maintenance.',
        ],
    detectedRiskType: isSalesforce ? 'Alerte Salesforce' : 'Faille logicielle',
  };
}

function decodeHtml(str) {
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractTag(block, tag) {
  const m = block.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'i'));
  return m ? decodeHtml(m[1]) : '';
}

function parseRss(xml, limit = 15) {
  const matches = xml.match(/<item(?:\s[^>]*)?>[\s\S]*?<\/item>/gi) ?? [];
  return matches.slice(0, limit).map((block) => {
    const title = extractTag(block, 'title');
    const description = extractTag(block, 'description') || title;
    const link = extractTag(block, 'link') || undefined;
    const guid = extractTag(block, 'guid') || link || title;
    const pubRaw = extractTag(block, 'pubDate') || extractTag(block, 'dc:date');
    const d = new Date(pubRaw);
    return {
      id: guid,
      title,
      description,
      link,
      publishedAt: Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString(),
    };
  }).filter((x) => x.title);
}

function parseAtom(xml, limit = 20) {
  const matches = xml.match(/<entry(?:\s[^>]*)?>[\s\S]*?<\/entry>/gi) ?? [];
  return matches.slice(0, limit).map((block) => {
    const title = extractTag(block, 'title');
    const description = extractTag(block, 'summary') || extractTag(block, 'content') || title;
    const hrefMatch = block.match(/<link[^>]+href=["']([^"']+)["'][^>]*>/i);
    const link = hrefMatch ? hrefMatch[1].trim() : extractTag(block, 'link') || undefined;
    const id = extractTag(block, 'id') || link || title;
    const pubRaw = extractTag(block, 'updated') || extractTag(block, 'published');
    const d = new Date(pubRaw);
    return {
      id,
      title,
      description,
      link,
      publishedAt: Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString(),
    };
  }).filter((x) => x.title);
}

async function fetchTimeout(url, ms = 12000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, {
      signal: ctrl.signal,
      headers: { 'User-Agent': 'SecuPoche-PWA/1.0' },
    });
  } finally {
    clearTimeout(t);
  }
}

async function fetchCisaKev() {
  const res = await fetchTimeout('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
  if (!res.ok) throw new Error(`CISA HTTP ${res.status}`);
  const data = await res.json();
  const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  vulns.sort((a, b) => String(b.dateAdded ?? '').localeCompare(String(a.dateAdded ?? '')));
  return vulns.slice(0, 25).map((v) => {
    const product = [v.vendorProject, v.product].filter(Boolean).join(' ') || 'Logiciel';
    const title = `${v.cveID} · ${v.vulnerabilityName || product}`;
    const desc = v.shortDescription || v.vulnerabilityName || '';
    const isSalesforce = SALESFORCE_REGEX.test(`${product} ${desc}`);
    const exp = explainSimply({ title, description: desc, product, activelyExploited: true, isSalesforce, severity: 'critical' });
    const whatToDo = [...exp.whatToDo];
    if (v.requiredAction) whatToDo.unshift(`Action officielle recommandée : ${v.requiredAction}`);
    return {
      id: `kev_${v.cveID}`,
      source: 'cisa_kev',
      sourceLabel: 'CISA KEV (Attaquée)',
      title,
      cveId: v.cveID,
      simpleSummary: exp.simpleSummary,
      whatToDo,
      technicalDetails: desc,
      severity: 'critical',
      activelyExploited: true,
      isSalesforce,
      product,
      publishedAt: v.dateAdded ? new Date(v.dateAdded).toISOString() : new Date().toISOString(),
      url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
    };
  });
}

function parseNvd(data, source, sourceLabel, forceSalesforce = false) {
  const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  return vulns.map((entry) => {
    const cve = entry?.cve ?? {};
    const cveId = cve.id || `CVE-${Math.random().toString(36).slice(2, 8)}`;
    const descs = Array.isArray(cve.descriptions) ? cve.descriptions : [];
    const rawDesc = descs.find((d) => d.lang === 'fr')?.value || descs.find((d) => d.lang === 'en')?.value || 'Faille de sécurité.';
    const m = cve.metrics ?? {};
    const score = m.cvssMetricV40?.[0]?.cvssData?.baseScore ?? m.cvssMetricV31?.[0]?.cvssData?.baseScore ?? m.cvssMetricV30?.[0]?.cvssData?.baseScore ?? m.cvssMetricV2?.[0]?.cvssData?.baseScore;
    const severity = severityFromCvss(score);
    const isSalesforce = forceSalesforce || SALESFORCE_REGEX.test(rawDesc);
    const product = forceSalesforce ? 'Salesforce' : (rawDesc.match(/^([A-Z][A-Za-z0-9._ -]{2,35})/)?.[1]?.trim() || 'Logiciel concerné');
    const exp = explainSimply({ title: cveId, description: rawDesc, product, isSalesforce, severity });
    return {
      id: `${source}_${cveId}`,
      source,
      sourceLabel,
      title: `${cveId} · ${exp.detectedRiskType}`,
      cveId,
      simpleSummary: exp.simpleSummary,
      whatToDo: exp.whatToDo,
      technicalDetails: rawDesc,
      severity,
      cvssScore: typeof score === 'number' ? Number(score.toFixed(1)) : undefined,
      isSalesforce,
      product,
      publishedAt: cve.published || new Date().toISOString(),
      url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
    };
  });
}

async function fetchNvdRecent() {
  const end = new Date();
  const start = new Date(end.getTime() - 10 * 24 * 60 * 60 * 1000);
  const res = await fetchTimeout(`https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(start.toISOString())}&pubEndDate=${encodeURIComponent(end.toISOString())}&resultsPerPage=20`, 15000);
  if (!res.ok) throw new Error(`NVD HTTP ${res.status}`);
  return parseNvd(await res.json(), 'nvd_cve', 'NVD / CVE');
}

async function fetchSalesforceCves() {
  const res = await fetchTimeout('https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Salesforce&resultsPerPage=15', 15000);
  if (!res.ok) throw new Error(`SF CVE HTTP ${res.status}`);
  return parseNvd(await res.json(), 'salesforce_cve', 'Salesforce Sécurité', true);
}

async function fetchSalesforceTrust() {
  const res = await fetchTimeout('https://api.status.salesforce.com/v1/incidents?limit=10&offset=0');
  if (!res.ok) throw new Error(`SF Trust HTTP ${res.status}`);
  const list = await res.json();
  if (!Array.isArray(list) || list.length === 0) return [];
  return list.slice(0, 10).map((inc) => {
    const isResolved = String(inc.status ?? '').toLowerCase() === 'resolved';
    const sevStr = String(inc.severity ?? '').toLowerCase();
    const severity = !isResolved && (sevStr.includes('major') || sevStr.includes('critical')) ? 'critical' : !isResolved ? 'high' : 'info';
    const services = Array.isArray(inc.serviceKeys) ? inc.serviceKeys.join(', ') : 'Salesforce';
    const instances = Array.isArray(inc.instanceKeys) ? inc.instanceKeys.slice(0, 5).join(', ') : '';
    return {
      id: `sf_trust_${inc.id}`,
      source: 'salesforce_trust',
      sourceLabel: 'Salesforce Trust',
      title: `Salesforce · ${isResolved ? 'Incident résolu' : 'Incident en cours'} (${services})`,
      simpleSummary: isResolved
        ? `Un problème technique sur ${services} a été résolu par Salesforce.${instances ? ` Instances : ${instances}.` : ''}`
        : `Un incident est actuellement en cours sur ${services}.${instances ? ` Instances : ${instances}.` : ''}`,
      whatToDo: isResolved
        ? ['Vérifiez que vos utilisateurs peuvent travailler normalement.']
        : ['Prévenez vos utilisateurs Salesforce.', 'Suivez les mises à jour sur status.salesforce.com.'],
      technicalDetails: inc.message?.rootCause || inc.message?.action || `Incident Salesforce #${inc.id}`,
      severity,
      isSalesforce: true,
      product: `Salesforce (${services})`,
      publishedAt: inc.createdAt || inc.updatedAt || new Date().toISOString(),
      url: inc.id ? `https://status.salesforce.com/incidents/${inc.id}` : 'https://status.salesforce.com/',
    };
  });
}

async function fetchCertFr() {
  const feeds = [
    { url: 'https://www.cert.ssi.gouv.fr/alerte/feed/', isAlert: true },
    { url: 'https://www.cert.ssi.gouv.fr/avis/feed/', isAlert: false },
  ];
  const out = [];
  for (const f of feeds) {
    try {
      const res = await fetchTimeout(f.url);
      if (!res.ok) continue;
      const items = parseRss(await res.text(), 12);
      for (const item of items) {
        const isSalesforce = SALESFORCE_REGEX.test(`${item.title} ${item.description}`);
        const severity = f.isAlert ? 'critical' : 'high';
        const exp = explainSimply({
          title: item.title,
          description: item.description,
          product: item.title,
          activelyExploited: f.isAlert,
          isSalesforce,
          severity,
        });
        out.push({
          id: `certfr_${item.id}`,
          source: 'cert_fr',
          sourceLabel: f.isAlert ? 'CERT-FR Alerte' : 'CERT-FR Avis',
          title: item.title,
          simpleSummary: exp.simpleSummary,
          whatToDo: exp.whatToDo,
          technicalDetails: item.description,
          severity,
          activelyExploited: f.isAlert,
          isSalesforce,
          product: item.title.replace(/^Multiples vulnérabilités dans /i, ''),
          publishedAt: item.publishedAt,
          url: item.link || 'https://www.cert.ssi.gouv.fr/',
        });
      }
    } catch {
      // Ignore individual CERT-FR feed failure
    }
  }
  if (out.length === 0) throw new Error('CERT-FR empty');
  return out;
}

async function fetchCyberCanada() {
  const res = await fetchTimeout('https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=fr', 15000);
  if (!res.ok) throw new Error(`Cyber Canada HTTP ${res.status}`);
  const items = parseAtom(await res.text(), 20);
  if (items.length === 0) throw new Error('Cyber Canada empty');

  return items.map((item) => {
    const combined = `${item.title} ${item.description}`;
    const isSalesforce = SALESFORCE_REGEX.test(combined);
    const isAlert = /\(AL\d{2}-/i.test(item.title) || /alerte/i.test(item.title);
    const severity = isAlert ? 'critical' : 'high';
    const cveMatch = combined.match(/CVE-\d{4}-\d{4,7}/i);
    const product = item.title
      .replace(/^\[[^\]]+\]\s*/g, '')
      .replace(/^Bulletin de sécurité\s+/i, '')
      .replace(/^Avis de sécurité\s+/i, '')
      .replace(/\s*\((?:AV|AL)\d{2}-\d+\).*$/i, '')
      .trim() || 'Logiciel visé';

    const exp = explainSimply({
      title: item.title,
      description: item.description,
      product,
      activelyExploited: isAlert,
      isSalesforce,
      severity,
    });

    return {
      id: `cccs_${item.id}`,
      source: 'cyber_canada',
      sourceLabel: isAlert ? 'Centre cyber Canada (Alerte)' : 'Centre cyber Canada',
      title: item.title,
      cveId: cveMatch?.[0]?.toUpperCase(),
      simpleSummary: exp.simpleSummary,
      whatToDo: exp.whatToDo,
      technicalDetails: item.description,
      severity,
      activelyExploited: isAlert,
      isSalesforce,
      product,
      publishedAt: item.publishedAt,
      url: item.link || 'https://www.cyber.gc.ca/fr/alertes-avis',
    };
  });
}

async function main() {
  const tasks = [
    ['Centre cyber Canada', fetchCyberCanada()],
    ['CISA KEV', fetchCisaKev()],
    ['Salesforce Trust', fetchSalesforceTrust()],
    ['Salesforce CVE', fetchSalesforceCves()],
    ['CERT-FR', fetchCertFr()],
    ['NVD / CVE', fetchNvdRecent()],
  ];

  const settled = await Promise.allSettled(tasks.map(([, p]) => p));
  const merged = new Map();
  const succeeded = [];
  const failed = [];

  settled.forEach((res, idx) => {
    const name = tasks[idx][0];
    if (res.status === 'fulfilled') {
      succeeded.push(name);
      for (const alert of res.value) {
        const key =
          alert.source === 'cyber_canada' || alert.source === 'cert_fr'
            ? alert.id
            : alert.cveId
              ? `cve_${alert.cveId}`
              : alert.id;
        if (!merged.has(key)) merged.set(key, alert);
      }
    } else {
      failed.push(name);
      console.warn(`[WARN] ${name}: ${res.reason?.message || res.reason}`);
    }
  });

  const alerts = Array.from(merged.values()).sort(
    (a, b) => new Date(b.publishedAt).getTime() - new Date(a.publishedAt).getTime()
  );

  const payload = {
    generatedAt: new Date().toISOString(),
    succeededSources: succeeded,
    failedSources: failed,
    alerts,
  };

  const outPaths = [
    path.resolve('public/feeds-snapshot.json'),
    ...(fs.existsSync('dist') ? [path.resolve('dist/feeds-snapshot.json')] : []),
  ];

  for (const p of outPaths) {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, JSON.stringify(payload, null, 2));
    console.log(`Wrote ${alerts.length} alerts to ${p} (sources: ${succeeded.join(', ')})`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
