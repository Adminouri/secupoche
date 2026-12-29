export interface SubnetResult {
  valid: boolean;
  error?: string;
  input: string;
  networkAddress: string;
  broadcastAddress: string;
  subnetMask: string;
  wildcardMask: string;
  firstUsable: string;
  lastUsable: string;
  usableHosts: number;
  totalAddresses: number;
  prefix: number;
  ipScope: string;
  plainExplanation: string;
}

function ipToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    result = ((result << 8) | n) >>> 0;
  }
  return result;
}

function intToIp(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

function describeIpScope(ipInt: number): string {
  const first = (ipInt >>> 24) & 255;
  const second = (ipInt >>> 16) & 255;
  if (first === 10) return 'Réseau privé interne (10.0.0.0/8)';
  if (first === 172 && second >= 16 && second <= 31) {
    return 'Réseau privé interne (172.16.0.0/12)';
  }
  if (first === 192 && second === 168) {
    return 'Réseau privé local (192.168.0.0/16)';
  }
  if (first === 127) return 'Boucle locale (cet appareil uniquement)';
  if (first === 169 && second === 254) return 'Adresse locale automatique (APIPA)';
  return 'Adresse publique (accessible sur Internet)';
}

export function calculateSubnet(cidrInput: string): SubnetResult {
  const clean = cidrInput.trim();
  const [ipPart, prefixPart] = clean.split('/');
  const ipInt = ipToInt(ipPart ?? '');
  const prefix = prefixPart === undefined ? 24 : Number(prefixPart);

  if (ipInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return {
      valid: false,
      error: 'Format invalide. Exemple attendu : 192.168.1.0/24 ou 10.0.0.1/16',
      input: clean,
      networkAddress: '-',
      broadcastAddress: '-',
      subnetMask: '-',
      wildcardMask: '-',
      firstUsable: '-',
      lastUsable: '-',
      usableHosts: 0,
      totalAddresses: 0,
      prefix: 0,
      ipScope: '-',
      plainExplanation: '',
    };
  }

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const wildcard = (~mask) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const broadcast = (network | wildcard) >>> 0;
  const totalAddresses = Math.pow(2, 32 - prefix);

  let usableHosts = Math.max(0, totalAddresses - 2);
  let firstUsable = network + 1;
  let lastUsable = broadcast - 1;

  if (prefix === 32) {
    usableHosts = 1;
    firstUsable = network;
    lastUsable = network;
  } else if (prefix === 31) {
    usableHosts = 2;
    firstUsable = network;
    lastUsable = broadcast;
  }

  const ipScope = describeIpScope(network);

  return {
    valid: true,
    input: `${ipPart}/${prefix}`,
    networkAddress: intToIp(network),
    broadcastAddress: intToIp(broadcast),
    subnetMask: intToIp(mask),
    wildcardMask: intToIp(wildcard),
    firstUsable: intToIp(firstUsable >>> 0),
    lastUsable: intToIp(lastUsable >>> 0),
    usableHosts,
    totalAddresses,
    prefix,
    ipScope,
    plainExplanation: `Ce sous-réseau peut connecter jusqu'à ${usableHosts.toLocaleString('fr-FR')} appareil(s), entre ${intToIp(firstUsable >>> 0)} et ${intToIp(lastUsable >>> 0)}.`,
  };
}

export interface ChmodPerm {
  read: boolean;
  write: boolean;
  exec: boolean;
}

export interface ChmodResult {
  octal: string;
  symbolic: string;
  command: string;
  plainExplanation: string;
}

function permToDigit(p: ChmodPerm): number {
  return (p.read ? 4 : 0) + (p.write ? 2 : 0) + (p.exec ? 1 : 0);
}

function permToSym(p: ChmodPerm): string {
  return `${p.read ? 'r' : '-'}${p.write ? 'w' : '-'}${p.exec ? 'x' : '-'}`;
}

function permToFrench(p: ChmodPerm): string {
  const parts: string[] = [];
  if (p.read) parts.push('lire');
  if (p.write) parts.push('modifier');
  if (p.exec) parts.push('exécuter');
  return parts.length > 0 ? parts.join(', ') : 'aucun accès';
}

export function calculateChmod(
  owner: ChmodPerm,
  group: ChmodPerm,
  other: ChmodPerm
): ChmodResult {
  const octal = `${permToDigit(owner)}${permToDigit(group)}${permToDigit(other)}`;
  const symbolic = `${permToSym(owner)}${permToSym(group)}${permToSym(other)}`;
  return {
    octal,
    symbolic,
    command: `chmod ${octal} mon_fichier`,
    plainExplanation: `Propriétaire : ${permToFrench(owner)} · Groupe : ${permToFrench(group)} · Autres : ${permToFrench(other)}.`,
  };
}

const FRENCH_PASSPHRASE_WORDS = [
  'soleil', 'montagne', 'riviere', 'etoile', 'nuage', 'foret', 'bouclier', 'phare',
  'oceans', 'vague', 'neige', 'tigre', 'aigle', 'cedre', 'sable', 'pierre',
  'comete', 'eclipse', 'flamme', 'jardin', 'cactus', 'corail', 'foudre', 'mistral',
  'cobalt', 'quartz', 'verger', 'horizon', 'zephyr', 'renard', 'loutre', 'faucon',
];

function secureRandomIndex(max: number): number {
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    const arr = new Uint32Array(1);
    globalThis.crypto.getRandomValues(arr);
    return arr[0] % max;
  }
  return Math.floor(Math.random() * max);
}

export function generateStrongPassword(options: {
  length: number;
  uppercase: boolean;
  numbers: boolean;
  symbols: boolean;
}): string {
  let charset = 'abcdefghijklmnopqrstuvwxyz';
  if (options.uppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (options.numbers) charset += '0123456789';
  if (options.symbols) charset += '!@#$%^&*-_+=?';

  const len = Math.max(8, Math.min(64, options.length));
  let output = '';
  for (let i = 0; i < len; i++) {
    output += charset[secureRandomIndex(charset.length)];
  }
  return output;
}

export function generateSimplePassphrase(wordCount = 4): string {
  const words: string[] = [];
  for (let i = 0; i < wordCount; i++) {
    const w = FRENCH_PASSPHRASE_WORDS[secureRandomIndex(FRENCH_PASSPHRASE_WORDS.length)];
    words.push(w.charAt(0).toUpperCase() + w.slice(1));
  }
  const num = 10 + secureRandomIndex(89);
  return `${words.join('-')}-${num}`;
}

export interface DnsCheckResult {
  domain: string;
  records: Record<string, string[]>;
  hasSpf: boolean;
  hasDmarc: boolean;
  emailSummary: string;
}

async function queryCloudflareDoh(domain: string, type: string): Promise<string[]> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(
    domain
  )}&type=${encodeURIComponent(type)}`;
  const res = await fetch(url, {
    headers: { Accept: 'application/dns-json' },
  });
  if (!res.ok) return [];
  const data = await res.json();
  const answers: any[] = Array.isArray(data?.Answer) ? data.Answer : [];
  return answers.map((a) => String(a.data ?? '').replace(/^"|"$/g, ''));
}

export async function lookupDnsRecords(rawDomain: string): Promise<DnsCheckResult> {
  const domain = rawDomain
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase();

  if (!domain || !domain.includes('.')) {
    throw new Error('Entrez un nom de domaine valide (ex : salesforce.com)');
  }

  const [a, aaaa, mx, ns, txt, dmarc] = await Promise.all([
    queryCloudflareDoh(domain, 'A'),
    queryCloudflareDoh(domain, 'AAAA'),
    queryCloudflareDoh(domain, 'MX'),
    queryCloudflareDoh(domain, 'NS'),
    queryCloudflareDoh(domain, 'TXT'),
    queryCloudflareDoh(`_dmarc.${domain}`, 'TXT'),
  ]);

  const hasSpf = txt.some((t) => /v=spf1/i.test(t));
  const hasDmarc = dmarc.some((t) => /v=DMARC1/i.test(t));

  let emailSummary = '';
  if (hasSpf && hasDmarc) {
    emailSummary =
      'Très bien : ce domaine est protégé contre l’usurpation d’emails (SPF et DMARC détectés).';
  } else if (hasSpf || hasDmarc) {
    emailSummary =
      'Protection partielle : une seule protection email est active (SPF ou DMARC manque).';
  } else {
    emailSummary =
      'Attention : aucune protection anti-usurpation d’email (SPF/DMARC) trouvée.';
  }

  return {
    domain,
    records: {
      'IPv4 (A)': a,
      'IPv6 (AAAA)': aaaa,
      'Serveurs Mail (MX)': mx,
      'Serveurs DNS (NS)': ns,
      'Texte (TXT)': txt,
      'DMARC (_dmarc)': dmarc,
    },
    hasSpf,
    hasDmarc,
    emailSummary,
  };
}

export interface HeaderCheckItem {
  name: string;
  present: boolean;
  value?: string;
  plainMeaning: string;
}

export interface WebHeaderAuditResult {
  url: string;
  status: number;
  isHttps: boolean;
  score: number;
  verdict: string;
  checks: HeaderCheckItem[];
}

export async function inspectWebSecurityHeaders(
  rawUrl: string
): Promise<WebHeaderAuditResult> {
  let clean = rawUrl.trim();
  if (!clean) throw new Error('Entrez une adresse de site (ex : salesforce.com)');
  if (!/^https?:\/\//i.test(clean)) {
    clean = `https://${clean}`;
  }

  const res = await fetch(clean, { method: 'GET' });
  const isHttps = clean.toLowerCase().startsWith('https://');

  const expected = [
    {
      key: 'strict-transport-security',
      name: 'HSTS (Force le HTTPS)',
      plainMeaning: 'Oblige le navigateur à toujours utiliser une connexion chiffrée sécurisée.',
    },
    {
      key: 'content-security-policy',
      name: 'CSP (Bloque les scripts pirates)',
      plainMeaning: 'Empêche les scripts malveillants (XSS) de s’exécuter sur la page.',
    },
    {
      key: 'x-frame-options',
      name: 'Protection Anti-Clickjacking',
      plainMeaning: 'Empêche un faux site d’afficher cette page dans un cadre caché.',
    },
    {
      key: 'x-content-type-options',
      name: 'Type de fichier strict',
      plainMeaning: 'Empêche le navigateur de deviner un mauvais type de fichier dangereux.',
    },
    {
      key: 'referrer-policy',
      name: 'Confidentialité des liens (Referrer)',
      plainMeaning: 'Limite les infos partagées quand on clique vers un autre site.',
    },
  ];

  const checks: HeaderCheckItem[] = expected.map((h) => {
    const val = res.headers.get(h.key);
    return {
      name: h.name,
      present: Boolean(val),
      value: val ?? undefined,
      plainMeaning: h.plainMeaning,
    };
  });

  const presentCount = checks.filter((c) => c.present).length;
  const score = Math.round((isHttps ? 25 : 0) + (presentCount / checks.length) * 75);

  let verdict = 'Sécurité faible : plusieurs protections importantes manquent.';
  if (score >= 85) verdict = 'Excellente configuration de sécurité web.';
  else if (score >= 60) verdict = 'Correct, mais quelques protections peuvent être ajoutées.';

  return {
    url: clean,
    status: res.status,
    isHttps,
    score,
    verdict,
    checks,
  };
}
