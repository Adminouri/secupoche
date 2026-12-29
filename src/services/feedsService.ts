import { Platform } from 'react-native';
import { AppSettings, CustomRssFeed, SecurityAlert, SeverityLevel } from '../types';
import { explainVulnerabilitySimply, severityFromCvss } from '../utils/plainFrench';
import { parseRssOrAtomXml } from '../utils/rssParser';

export interface SyncReport {
  alerts: SecurityAlert[];
  succeededSources: string[];
  failedSources: string[];
  usedOfflineFallback: boolean;
}

const SALESFORCE_REGEX = /salesforce|mulesoft|tableau|slack|apex|lightning|lwc|pardot|heroku/i;

async function fetchWithTimeout(url: string, timeoutMs = 10000): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      signal: controller.signal,
      headers: {
        Accept: 'application/json, application/xml, text/xml, */*',
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchCisaKev(): Promise<SecurityAlert[]> {
  const res = await fetchWithTimeout(
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
  );
  if (!res.ok) throw new Error(`CISA KEV HTTP ${res.status}`);
  const data = await res.json();
  const vulns: any[] = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];

  const sorted = [...vulns].sort((a, b) =>
    String(b.dateAdded ?? '').localeCompare(String(a.dateAdded ?? ''))
  );

  return sorted.slice(0, 25).map((v) => {
    const product = [v.vendorProject, v.product].filter(Boolean).join(' ') || 'Logiciel';
    const title = `${v.cveID} · ${v.vulnerabilityName || product}`;
    const desc = v.shortDescription || v.vulnerabilityName || '';
    const isSalesforce = SALESFORCE_REGEX.test(`${product} ${desc}`);
    const explained = explainVulnerabilitySimply({
      title,
      description: desc,
      product,
      activelyExploited: true,
      isSalesforce,
      severity: 'critical',
    });

    const whatToDo = [...explained.whatToDo];
    if (v.requiredAction) {
      whatToDo.unshift(`Action officielle recommandée : ${v.requiredAction}`);
    }
    if (v.dueDate) {
      whatToDo.push(`Date limite conseillée par la CISA : ${v.dueDate}.`);
    }

    return {
      id: `kev_${v.cveID}`,
      source: 'cisa_kev',
      sourceLabel: 'CISA KEV (Attaquée)',
      title,
      cveId: v.cveID,
      simpleSummary: explained.simpleSummary,
      whatToDo,
      technicalDetails: `${desc}${v.knownRansomwareCampaignUse === 'Known' ? '\n\n⚠️ Utilisée dans des attaques par ransomware.' : ''}`,
      severity: 'critical',
      activelyExploited: true,
      isSalesforce,
      product,
      publishedAt: v.dateAdded ? new Date(v.dateAdded).toISOString() : new Date().toISOString(),
      url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
    };
  });
}

function parseNvdResponse(
  data: any,
  source: 'nvd_cve' | 'salesforce_cve',
  sourceLabel: string,
  forceSalesforce = false
): SecurityAlert[] {
  const vulns: any[] = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];

  return vulns.map((entry) => {
    const cve = entry?.cve ?? {};
    const cveId: string = cve.id || `CVE-${Math.random().toString(36).slice(2, 8)}`;
    const descriptions: any[] = Array.isArray(cve.descriptions) ? cve.descriptions : [];
    const frDesc = descriptions.find((d) => d.lang === 'fr')?.value;
    const enDesc = descriptions.find((d) => d.lang === 'en')?.value;
    const rawDesc = frDesc || enDesc || 'Faille de sécurité publiée dans la base NVD.';

    const metrics = cve.metrics ?? {};
    const cvssV4 = metrics.cvssMetricV40?.[0]?.cvssData?.baseScore;
    const cvssV31 = metrics.cvssMetricV31?.[0]?.cvssData?.baseScore;
    const cvssV30 = metrics.cvssMetricV30?.[0]?.cvssData?.baseScore;
    const cvssV2 = metrics.cvssMetricV2?.[0]?.cvssData?.baseScore;
    const cvssScore: number | undefined = cvssV4 ?? cvssV31 ?? cvssV30 ?? cvssV2;
    const severity = severityFromCvss(cvssScore);

    const isSalesforce = forceSalesforce || SALESFORCE_REGEX.test(rawDesc);
    const productMatch = rawDesc.match(/^([A-Z][A-Za-z0-9._ -]{2,35})/);
    const product = forceSalesforce
      ? 'Salesforce'
      : productMatch?.[1]?.trim() || 'Logiciel concerné';

    const explained = explainVulnerabilitySimply({
      title: cveId,
      description: rawDesc,
      product,
      isSalesforce,
      severity,
    });

    return {
      id: `${source}_${cveId}`,
      source,
      sourceLabel,
      title: `${cveId} · ${explained.detectedRiskType}`,
      cveId,
      simpleSummary: explained.simpleSummary,
      whatToDo: explained.whatToDo,
      technicalDetails: rawDesc,
      severity,
      cvssScore: typeof cvssScore === 'number' ? Number(cvssScore.toFixed(1)) : undefined,
      isSalesforce,
      product,
      publishedAt: cve.published || new Date().toISOString(),
      url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
    };
  });
}

export async function fetchNvdRecent(): Promise<SecurityAlert[]> {
  const end = new Date();
  const start = new Date(end.getTime() - 10 * 24 * 60 * 60 * 1000);
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(
    start.toISOString()
  )}&pubEndDate=${encodeURIComponent(end.toISOString())}&resultsPerPage=25`;

  const res = await fetchWithTimeout(url, 12000);
  if (!res.ok) throw new Error(`NVD HTTP ${res.status}`);
  const data = await res.json();
  return parseNvdResponse(data, 'nvd_cve', 'NVD / CVE');
}

export async function fetchSalesforceCves(): Promise<SecurityAlert[]> {
  const url =
    'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Salesforce&resultsPerPage=15';
  const res = await fetchWithTimeout(url, 12000);
  if (!res.ok) throw new Error(`Salesforce CVE HTTP ${res.status}`);
  const data = await res.json();
  return parseNvdResponse(data, 'salesforce_cve', 'Salesforce Sécurité', true);
}

export async function fetchSalesforceTrust(): Promise<SecurityAlert[]> {
  const res = await fetchWithTimeout(
    'https://api.status.salesforce.com/v1/incidents?limit=10&offset=0',
    10000
  );
  if (!res.ok) throw new Error(`Salesforce Trust HTTP ${res.status}`);
  const incidents = await res.json();
  const list: any[] = Array.isArray(incidents) ? incidents : [];

  if (list.length === 0) {
    return [
      {
        id: 'sf_trust_all_clear',
        source: 'salesforce_trust',
        sourceLabel: 'Salesforce Trust',
        title: 'Salesforce Trust · Aucun incident majeur signalé',
        simpleSummary:
          'Les services Salesforce semblent fonctionner normalement en ce moment.',
        whatToDo: [
          'Aucune action urgente requise.',
          'Consultez status.salesforce.com si votre instance spécifique ralentit.',
        ],
        technicalDetails: 'Statut retourné par api.status.salesforce.com : 0 incident actif.',
        severity: 'info',
        isSalesforce: true,
        product: 'Salesforce Cloud',
        publishedAt: new Date().toISOString(),
        url: 'https://status.salesforce.com/',
      },
    ];
  }

  return list.slice(0, 10).map((inc) => {
    const isResolved =
      String(inc.status ?? '').toLowerCase() === 'resolved' ||
      Boolean(inc.affectsAll === false && inc.endTime);
    const sevStr = String(inc.severity ?? '').toLowerCase();
    let severity: SeverityLevel = 'medium';
    if (!isResolved && (sevStr.includes('major') || sevStr.includes('critical'))) {
      severity = 'critical';
    } else if (!isResolved) {
      severity = 'high';
    } else {
      severity = 'info';
    }

    const serviceNames = Array.isArray(inc.serviceKeys)
      ? inc.serviceKeys.join(', ')
      : 'Salesforce';
    const instances = Array.isArray(inc.instanceKeys)
      ? inc.instanceKeys.slice(0, 5).join(', ')
      : '';
    const message =
      inc.message?.rootCause ||
      inc.message?.action ||
      inc.IncidentImpacts?.[0]?.type ||
      'Incident de service signalé sur Salesforce Trust.';

    return {
      id: `sf_trust_${inc.id ?? Math.random().toString(36).slice(2)}`,
      source: 'salesforce_trust',
      sourceLabel: 'Salesforce Trust',
      title: `Salesforce · ${isResolved ? 'Incident résolu' : 'Incident en cours'} (${serviceNames})`,
      simpleSummary: isResolved
        ? `Un problème technique sur ${serviceNames} a été résolu par Salesforce.${instances ? ` Instances touchées : ${instances}.` : ''}`
        : `Un incident est actuellement en cours sur ${serviceNames}. Certains utilisateurs peuvent avoir des coupures ou des lenteurs.${instances ? ` Instances : ${instances}.` : ''}`,
      whatToDo: isResolved
        ? [
            'Vérifiez que vos utilisateurs peuvent à nouveau travailler normalement.',
            'Consultez le rapport post-incident si votre instance était concernée.',
          ]
        : [
            'Prévenez vos utilisateurs Salesforce qu’un incident officiel est en cours.',
            'Suivez les mises à jour en direct sur status.salesforce.com.',
            'Évitez de lancer des imports ou déploiements massifs tant que l’incident dure.',
          ],
      technicalDetails: `${message}${instances ? `\nInstances : ${instances}` : ''}`,
      severity,
      isSalesforce: true,
      product: `Salesforce (${serviceNames})`,
      publishedAt: inc.createdAt || inc.updatedAt || new Date().toISOString(),
      url: inc.id
        ? `https://status.salesforce.com/incidents/${inc.id}`
        : 'https://status.salesforce.com/',
    };
  });
}

export async function fetchCertFr(): Promise<SecurityAlert[]> {
  const feeds = [
    { url: 'https://www.cert.ssi.gouv.fr/alerte/feed/', isAlert: true },
    { url: 'https://www.cert.ssi.gouv.fr/avis/feed/', isAlert: false },
  ];

  const results = await Promise.allSettled(
    feeds.map(async (f) => {
      const res = await fetchWithTimeout(f.url, 10000);
      if (!res.ok) throw new Error(`CERT-FR HTTP ${res.status}`);
      const xml = await res.text();
      return parseRssOrAtomXml(xml, 12).map((item): SecurityAlert => {
        const isSalesforce = SALESFORCE_REGEX.test(`${item.title} ${item.description}`);
        const severity: SeverityLevel = f.isAlert ? 'critical' : 'high';
        const explained = explainVulnerabilitySimply({
          title: item.title,
          description: item.description,
          product: item.title,
          activelyExploited: f.isAlert,
          isSalesforce,
          severity,
        });

        return {
          id: `certfr_${item.id}`,
          source: 'cert_fr',
          sourceLabel: f.isAlert ? 'CERT-FR Alerte' : 'CERT-FR Avis',
          title: item.title,
          simpleSummary: explained.simpleSummary,
          whatToDo: explained.whatToDo,
          technicalDetails: item.description,
          severity,
          activelyExploited: f.isAlert,
          isSalesforce,
          product: item.title.replace(/^Multiples vulnérabilités dans /i, ''),
          publishedAt: item.publishedAt,
          url: item.link || 'https://www.cert.ssi.gouv.fr/',
        };
      });
    })
  );

  const combined: SecurityAlert[] = [];
  for (const r of results) {
    if (r.status === 'fulfilled') combined.push(...r.value);
  }
  if (combined.length === 0) throw new Error('CERT-FR inaccessible');
  return combined;
}

export async function fetchCyberCanada(): Promise<SecurityAlert[]> {
  const res = await fetchWithTimeout(
    'https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=fr',
    12000
  );
  if (!res.ok) throw new Error(`Centre cyber Canada HTTP ${res.status}`);
  const xml = await res.text();
  const parsed = parseRssOrAtomXml(xml, 20);
  if (parsed.length === 0) throw new Error('Centre cyber Canada vide');

  return parsed.map((item) => {
    const combined = `${item.title} ${item.description}`;
    const isSalesforce = SALESFORCE_REGEX.test(combined);
    const isAlert = /\(AL\d{2}-/i.test(item.title) || /alerte/i.test(item.title);
    const severity: SeverityLevel = isAlert ? 'critical' : 'high';
    const cveMatch = combined.match(/CVE-\d{4}-\d{4,7}/i);
    const product = item.title
      .replace(/^\[[^\]]+\]\s*/g, '')
      .replace(/^Bulletin de sécurité\s+/i, '')
      .replace(/^Avis de sécurité\s+/i, '')
      .replace(/\s*\((?:AV|AL)\d{2}-\d+\).*$/i, '')
      .trim() || 'Logiciel visé';

    const explained = explainVulnerabilitySimply({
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
      simpleSummary: explained.simpleSummary,
      whatToDo: explained.whatToDo,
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

export async function fetchCustomRssFeed(feed: CustomRssFeed): Promise<SecurityAlert[]> {
  const res = await fetchWithTimeout(feed.url, 10000);
  if (!res.ok) throw new Error(`${feed.name} HTTP ${res.status}`);
  const xml = await res.text();
  const parsed = parseRssOrAtomXml(xml, 15);

  return parsed.map((item) => {
    const combined = `${item.title} ${item.description}`;
    const isSalesforce = SALESFORCE_REGEX.test(combined);
    const cveMatch = combined.match(/CVE-\d{4}-\d{4,7}/i);
    const isCritical = /zero-day|0-day|critical|critique|rce|exploited|ransomware/i.test(
      combined
    );
    const severity: SeverityLevel = isCritical ? 'high' : 'medium';
    const explained = explainVulnerabilitySimply({
      title: item.title,
      description: item.description,
      isSalesforce,
      severity,
    });

    return {
      id: `rss_${feed.id}_${item.id}`,
      source: 'custom_rss',
      sourceLabel: feed.name,
      title: item.title,
      cveId: cveMatch?.[0]?.toUpperCase(),
      simpleSummary: explained.simpleSummary,
      whatToDo: explained.whatToDo,
      technicalDetails: item.description,
      severity,
      isSalesforce,
      publishedAt: item.publishedAt,
      url: item.link || feed.url,
    };
  });
}

export const OFFLINE_DEMO_ALERTS: SecurityAlert[] = [
  {
    id: 'demo_sf_sec_1',
    source: 'salesforce_cve',
    sourceLabel: 'Salesforce Sécurité',
    title: 'Salesforce · Vérification des accès Connected Apps & OAuth',
    cveId: 'SF-ADVISORY',
    simpleSummary:
      'Exemple hors-ligne : surveillez les applications connectées à Salesforce ayant des droits trop larges ou des jetons OAuth non limités.',
    whatToDo: [
      'Ouvrez Salesforce Setup > Connected Apps OAuth Usage.',
      'Bloquez les applications inconnues et imposez le MFA.',
      'Tirez vers le bas pour actualiser les vraies alertes en direct dès que vous avez Internet.',
    ],
    technicalDetails:
      'Mode démonstration hors-ligne affiché uniquement si aucune source en direct n’a pu être jointe.',
    severity: 'high',
    cvssScore: 8.1,
    isSalesforce: true,
    product: 'Salesforce Platform',
    publishedAt: new Date(Date.now() - 2 * 3600 * 1000).toISOString(),
    url: 'https://help.salesforce.com/s/articleView?id=000387148&type=1',
  },
  {
    id: 'demo_kev_1',
    source: 'cisa_kev',
    sourceLabel: 'CISA KEV (Attaquée)',
    title: 'Exemple CISA KEV · Faille critique d’exécution à distance',
    cveId: 'CVE-2026-0001',
    simpleSummary:
      'Attention : cette faille est déjà utilisée par des pirates en ce moment. Un attaquant peut lancer des commandes à distance sans autorisation.',
    whatToDo: [
      'Installez la mise à jour officielle en priorité absolue.',
      'Vérifiez les équipements exposés sur Internet.',
    ],
    technicalDetails:
      'Donnée de démonstration hors-ligne. Sur iPhone avec accès Internet, SecuPoche récupère directement le catalogue officiel CISA KEV, NVD, Salesforce Trust et CERT-FR.',
    severity: 'critical',
    cvssScore: 9.8,
    activelyExploited: true,
    product: 'Serveur / Pare-feu',
    publishedAt: new Date(Date.now() - 4 * 3600 * 1000).toISOString(),
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  },
  {
    id: 'demo_certfr_1',
    source: 'cert_fr',
    sourceLabel: 'CERT-FR Avis',
    title: 'CERT-FR · Multiples vulnérabilités dans les navigateurs et postes de travail',
    simpleSummary:
      'Des failles de sécurité permettent à un site piégé de faire planter le navigateur ou d’exécuter du code malveillant.',
    whatToDo: [
      'Mettez à jour Chrome, Safari, Edge et iOS vers la dernière version.',
      'Redémarrez le navigateur pour appliquer le correctif.',
    ],
    technicalDetails:
      'Avis de démonstration hors-ligne. Actualisez avec Internet pour charger le flux officiel cert.ssi.gouv.fr.',
    severity: 'medium',
    cvssScore: 6.5,
    product: 'Navigateurs Web & OS',
    publishedAt: new Date(Date.now() - 8 * 3600 * 1000).toISOString(),
    url: 'https://www.cert.ssi.gouv.fr/',
  },
];

async function fetchWebSnapshot(settings: AppSettings): Promise<{
  alerts: SecurityAlert[];
  succeededSources: string[];
}> {
  const res = await fetchWithTimeout(`./feeds-snapshot.json?t=${Date.now()}`, 8000);
  if (!res.ok) throw new Error(`Snapshot HTTP ${res.status}`);
  const data = await res.json();
  const raw: SecurityAlert[] = Array.isArray(data?.alerts) ? data.alerts : [];
  const filtered = raw.filter((a) => {
    if (a.source === 'cisa_kev') return settings.sources.cisa_kev;
    if (a.source === 'salesforce_trust') return settings.sources.salesforce_trust;
    if (a.source === 'salesforce_cve') return settings.sources.salesforce_cve;
    if (a.source === 'cert_fr') return settings.sources.cert_fr;
    if (a.source === 'cyber_canada') return settings.sources.cyber_canada;
    if (a.source === 'nvd_cve') return settings.sources.nvd_cve;
    return true;
  });
  const succeededSources: string[] = Array.isArray(data?.succeededSources)
    ? data.succeededSources
    : ['Centre cyber Canada', 'CISA KEV', 'Salesforce', 'CERT-FR', 'NVD'];
  return { alerts: filtered, succeededSources };
}

export async function syncAllFeeds(settings: AppSettings): Promise<SyncReport> {
  const mergedMap = new Map<string, SecurityAlert>();
  const succeededSources: string[] = [];
  const failedSources: string[] = [];

  const mergeAlerts = (list: SecurityAlert[]) => {
    for (const alert of list) {
      // Keep Canadian Cyber Centre & CERT-FR advisories distinct so regional filters always show them
      const dedupKey =
        alert.source === 'cyber_canada' || alert.source === 'cert_fr'
          ? alert.id
          : alert.cveId
            ? `cve_${alert.cveId}`
            : alert.id;
      const existing = mergedMap.get(dedupKey);
      if (!existing) {
        mergedMap.set(dedupKey, alert);
      } else {
        mergedMap.set(dedupKey, {
          ...existing,
          activelyExploited: existing.activelyExploited || alert.activelyExploited,
          isSalesforce: existing.isSalesforce || alert.isSalesforce,
          cvssScore: existing.cvssScore ?? alert.cvssScore,
          severity:
            existing.severity === 'critical' || alert.severity === 'critical'
              ? 'critical'
              : existing.severity,
        });
      }
    }
  };

  if (Platform.OS === 'web') {
    const [snapRes, sfRes] = await Promise.allSettled([
      fetchWebSnapshot(settings),
      settings.sources.salesforce_trust ? fetchSalesforceTrust() : Promise.resolve([]),
    ]);

    if (sfRes.status === 'fulfilled' && sfRes.value.length > 0) {
      mergeAlerts(sfRes.value);
      succeededSources.push('Salesforce Trust (Direct)');
    }
    if (snapRes.status === 'fulfilled' && snapRes.value.alerts.length > 0) {
      mergeAlerts(snapRes.value.alerts);
      for (const s of snapRes.value.succeededSources) {
        if (!succeededSources.includes(s)) succeededSources.push(s);
      }
    }

    for (const feed of settings.customFeeds) {
      if (feed.enabled && feed.url.trim()) {
        try {
          const items = await fetchCustomRssFeed(feed);
          mergeAlerts(items);
          succeededSources.push(feed.name);
        } catch {
          failedSources.push(feed.name);
        }
      }
    }

    const sortedWeb = Array.from(mergedMap.values()).sort(
      (a, b) => new Date(b.publishedAt).getTime() - new Date(a.publishedAt).getTime()
    );

    if (sortedWeb.length > 0) {
      return {
        alerts: sortedWeb,
        succeededSources,
        failedSources,
        usedOfflineFallback: false,
      };
    }

    return {
      alerts: OFFLINE_DEMO_ALERTS,
      succeededSources,
      failedSources,
      usedOfflineFallback: true,
    };
  }

  const tasks: Array<{ name: string; promise: Promise<SecurityAlert[]> }> = [];

  if (settings.sources.cyber_canada) {
    tasks.push({ name: 'Centre cyber Canada', promise: fetchCyberCanada() });
  }
  if (settings.sources.cisa_kev) {
    tasks.push({ name: 'CISA KEV', promise: fetchCisaKev() });
  }
  if (settings.sources.salesforce_trust) {
    tasks.push({ name: 'Salesforce Trust', promise: fetchSalesforceTrust() });
  }
  if (settings.sources.salesforce_cve) {
    tasks.push({ name: 'Salesforce CVE', promise: fetchSalesforceCves() });
  }
  if (settings.sources.cert_fr) {
    tasks.push({ name: 'CERT-FR', promise: fetchCertFr() });
  }
  if (settings.sources.nvd_cve) {
    tasks.push({ name: 'NVD / CVE', promise: fetchNvdRecent() });
  }

  for (const feed of settings.customFeeds) {
    if (feed.enabled && feed.url.trim()) {
      tasks.push({ name: feed.name, promise: fetchCustomRssFeed(feed) });
    }
  }

  const settled = await Promise.allSettled(tasks.map((t) => t.promise));

  settled.forEach((result, idx) => {
    const sourceName = tasks[idx].name;
    if (result.status === 'fulfilled') {
      succeededSources.push(sourceName);
      mergeAlerts(result.value);
    } else {
      failedSources.push(sourceName);
    }
  });

  const sortedAlerts = Array.from(mergedMap.values()).sort(
    (a, b) => new Date(b.publishedAt).getTime() - new Date(a.publishedAt).getTime()
  );

  if (sortedAlerts.length === 0) {
    return {
      alerts: OFFLINE_DEMO_ALERTS,
      succeededSources,
      failedSources,
      usedOfflineFallback: true,
    };
  }

  return {
    alerts: sortedAlerts,
    succeededSources,
    failedSources,
    usedOfflineFallback: false,
  };
}
