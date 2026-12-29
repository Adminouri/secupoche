import { OsintApiKeys } from '../types';

export type ObservableType = 'ip' | 'domain' | 'hash' | 'unknown';

export interface OsintProviderResult {
  provider: string;
  status: 'clean' | 'suspicious' | 'malicious' | 'info' | 'needs_key' | 'error';
  summary: string;
  details: string[];
}

export function detectObservableType(raw: string): ObservableType {
  const val = raw.trim();
  if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(val)) {
    return 'ip';
  }
  if (/^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/.test(val)) {
    return 'hash';
  }
  if (/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/.test(val)) {
    return 'domain';
  }
  return 'unknown';
}

async function fetchJson(url: string, headers: Record<string, string> = {}): Promise<any> {
  const res = await fetch(url, { headers });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return res.json();
}

export async function runOsintLookup(
  rawObservable: string,
  keys: OsintApiKeys
): Promise<{ type: ObservableType; results: OsintProviderResult[] }> {
  const value = rawObservable.trim();
  const type = detectObservableType(value);
  if (type === 'unknown') {
    throw new Error(
      'Format non reconnu. Entrez une adresse IP (ex: 8.8.8.8), un domaine (ex: salesforce.com) ou un hash MD5/SHA256.'
    );
  }

  const tasks: Promise<OsintProviderResult>[] = [];

  // 1. Free IP Geo / Network info (no API key required)
  if (type === 'ip') {
    tasks.push(
      fetchJson(`https://ipwho.is/${encodeURIComponent(value)}`)
        .then((d): OsintProviderResult => {
          if (d?.success === false) {
            return {
              provider: 'Info Réseau & Pays (Gratuit)',
              status: 'info',
              summary: d.message || 'Aucune info trouvée.',
              details: [],
            };
          }
          return {
            provider: 'Info Réseau & Pays (Gratuit)',
            status: 'info',
            summary: `${d.country || 'Pays inconnu'} · ${d.connection?.isp || d.connection?.org || 'Opérateur inconnu'}`,
            details: [
              `Ville / Région : ${[d.city, d.region].filter(Boolean).join(', ') || '-'}`,
              `ASN : ${d.connection?.asn ? `AS${d.connection.asn}` : '-'}`,
              `Domaine opérateur : ${d.connection?.domain || '-'}`,
            ],
          };
        })
        .catch((err): OsintProviderResult => ({
          provider: 'Info Réseau & Pays (Gratuit)',
          status: 'error',
          summary: `Impossible de contacter ipwho.is (${err.message}).`,
          details: [],
        }))
    );
  }

  // 2. Free RDAP lookup for IP or Domain
  if (type === 'ip' || type === 'domain') {
    const rdapUrl =
      type === 'ip'
        ? `https://rdap.org/ip/${encodeURIComponent(value)}`
        : `https://rdap.org/domain/${encodeURIComponent(value)}`;

    tasks.push(
      fetchJson(rdapUrl)
        .then((d): OsintProviderResult => {
          const events: any[] = Array.isArray(d?.events) ? d.events : [];
          const reg = events.find((e) => e.eventAction === 'registration')?.eventDate;
          const exp = events.find((e) => e.eventAction === 'expiration')?.eventDate;
          return {
            provider: 'RDAP / Propriétaire officiel (Gratuit)',
            status: 'info',
            summary: d.name || d.ldhName || d.handle || 'Fiche trouvée',
            details: [
              `Pays : ${d.country || 'Non précisé'}`,
              `Statut : ${Array.isArray(d.status) ? d.status.join(', ') : '-'}`,
              reg ? `Créé le : ${new Date(reg).toLocaleDateString('fr-FR')}` : '',
              exp ? `Expire le : ${new Date(exp).toLocaleDateString('fr-FR')}` : '',
            ].filter(Boolean),
          };
        })
        .catch((): OsintProviderResult => ({
          provider: 'RDAP / Propriétaire officiel (Gratuit)',
          status: 'info',
          summary: 'Fiche RDAP indisponible pour cet élément.',
          details: [],
        }))
    );
  }

  // 3. VirusTotal (optional local API key)
  if (keys.virustotal.trim()) {
    const vtPath =
      type === 'ip'
        ? `ip_addresses/${encodeURIComponent(value)}`
        : type === 'domain'
          ? `domains/${encodeURIComponent(value)}`
          : `files/${encodeURIComponent(value)}`;

    tasks.push(
      fetchJson(`https://www.virustotal.com/api/v3/${vtPath}`, {
        'x-apikey': keys.virustotal.trim(),
      })
        .then((d): OsintProviderResult => {
          const stats = d?.data?.attributes?.last_analysis_stats ?? {};
          const mal = Number(stats.malicious ?? 0);
          const susp = Number(stats.suspicious ?? 0);
          const harmless = Number(stats.harmless ?? 0);
          const status = mal > 0 ? 'malicious' : susp > 0 ? 'suspicious' : 'clean';
          const summary =
            mal > 0
              ? `Danger détecté par ${mal} antivirus / moteurs de sécurité.`
              : susp > 0
                ? `Comportement suspect signalé par ${susp} moteur(s).`
                : `Rien de malveillant détecté (${harmless} moteurs rassurants).`;
          return {
            provider: 'VirusTotal',
            status,
            summary,
            details: [
              `Malveillant : ${mal} · Suspect : ${susp} · Sain : ${harmless}`,
            ],
          };
        })
        .catch((err): OsintProviderResult => ({
          provider: 'VirusTotal',
          status: 'error',
          summary: `Erreur VirusTotal (${err.message}). Vérifiez votre clé API dans Réglages.`,
          details: [],
        }))
    );
  } else {
    tasks.push(
      Promise.resolve({
        provider: 'VirusTotal',
        status: 'needs_key',
        summary: 'Ajoutez votre clé API gratuite VirusTotal dans l’onglet Réglages pour activer cette vérification.',
        details: [],
      })
    );
  }

  // 4. AbuseIPDB (optional local API key, IP only)
  if (type === 'ip') {
    if (keys.abuseipdb.trim()) {
      tasks.push(
        fetchJson(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`,
          {
            Key: keys.abuseipdb.trim(),
            Accept: 'application/json',
          }
        )
          .then((d): OsintProviderResult => {
            const score = Number(d?.data?.abuseConfidenceScore ?? 0);
            const reports = Number(d?.data?.totalReports ?? 0);
            const status = score >= 50 ? 'malicious' : score >= 15 ? 'suspicious' : 'clean';
            return {
              provider: 'AbuseIPDB',
              status,
              summary:
                score >= 50
                  ? `IP très suspecte (score d'abus : ${score}/100, ${reports} signalements).`
                  : score >= 15
                    ? `IP légèrement signalée (${score}/100, ${reports} signalements).`
                    : `IP propre (${reports} signalement récent).`,
              details: [
                `Usage : ${d?.data?.usageType || 'Non précisé'}`,
                `Fournisseur : ${d?.data?.isp || '-'}`,
              ],
            };
          })
          .catch((err): OsintProviderResult => ({
            provider: 'AbuseIPDB',
            status: 'error',
            summary: `Erreur AbuseIPDB (${err.message}).`,
            details: [],
          }))
      );
    } else {
      tasks.push(
        Promise.resolve({
          provider: 'AbuseIPDB',
          status: 'needs_key',
          summary: 'Ajoutez votre clé API gratuite AbuseIPDB dans Réglages pour voir si cette IP est signalée.',
          details: [],
        })
      );
    }

    // 5. Shodan (optional local API key, IP only)
    if (keys.shodan.trim()) {
      tasks.push(
        fetchJson(
          `https://api.shodan.io/shodan/host/${encodeURIComponent(value)}?key=${encodeURIComponent(
            keys.shodan.trim()
          )}`
        )
          .then((d): OsintProviderResult => {
            const ports: number[] = Array.isArray(d?.ports) ? d.ports : [];
            const vulns: string[] = Array.isArray(d?.vulns) ? d.vulns : [];
            return {
              provider: 'Shodan (Ports & Services exposés)',
              status: vulns.length > 0 ? 'suspicious' : 'info',
              summary: `${ports.length} port(s) ouvert(s) détecté(s)${vulns.length > 0 ? ` · ${vulns.length} faille(s) connue(s)` : ''}.`,
              details: [
                `Ports : ${ports.slice(0, 15).join(', ') || 'Aucun'}`,
                vulns.length > 0 ? `CVE vues : ${vulns.slice(0, 6).join(', ')}` : 'Aucune CVE listée par Shodan.',
              ],
            };
          })
          .catch((err): OsintProviderResult => ({
            provider: 'Shodan',
            status: 'error',
            summary: `Erreur Shodan (${err.message}).`,
            details: [],
          }))
      );
    } else {
      tasks.push(
        Promise.resolve({
          provider: 'Shodan',
          status: 'needs_key',
          summary: 'Ajoutez votre clé API Shodan dans Réglages pour voir les ports ouverts de cette IP.',
          details: [],
        })
      );
    }
  }

  const results = await Promise.all(tasks);
  return { type, results };
}
