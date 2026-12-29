import { describe, expect, it } from 'vitest';
import {
  calculateCvss31,
  computeMd5,
  computeSha1,
  computeSha256,
  decodeBase64,
  decodeHex,
  decodeJwtToken,
  defangText,
  encodeBase64,
  encodeHex,
  extractIocs,
  refangText,
} from '../src/utils/cyberTools';
import {
  explainVulnerabilitySimply,
  severityFromCvss,
} from '../src/utils/plainFrench';
import { parseRssOrAtomXml } from '../src/utils/rssParser';
import {
  calculateChmod,
  calculateSubnet,
  generateSimplePassphrase,
  generateStrongPassword,
} from '../src/utils/sysadminTools';

describe('SecuPoche Core Engines', () => {
  it('translates RCE & Salesforce advisories into plain French', () => {
    expect(severityFromCvss(9.8)).toBe('critical');
    expect(severityFromCvss(7.5)).toBe('high');
    expect(severityFromCvss(5.3)).toBe('medium');
    expect(severityFromCvss(2.1)).toBe('low');

    const rce = explainVulnerabilitySimply({
      title: 'CVE-2026-1000',
      description: 'Unauthenticated Remote Code Execution vulnerability in Gateway',
      product: 'Gateway',
      activelyExploited: true,
      severity: 'critical',
    });
    expect(rce.simpleSummary).toMatch(/déjà utilisée par des pirates/i);
    expect(rce.simpleSummary).toMatch(/commandes à distance/i);
    expect(rce.whatToDo.length).toBeGreaterThanOrEqual(2);

    const sf = explainVulnerabilitySimply({
      title: 'Salesforce Apex Advisory',
      description: 'Issue affecting Salesforce Lightning and OAuth',
      product: 'Salesforce',
      isSalesforce: true,
    });
    expect(sf.detectedRiskType).toBe('Sécurité Salesforce');
  });

  it('parses RSS 2.0 and Atom XML feeds cleanly', () => {
    const rss = `<?xml version="1.0"?>
    <rss><channel>
      <item>
        <title><![CDATA[Multiples vulnérabilités dans Salesforce]]></title>
        <description>Des failles &amp; correctifs publiés.</description>
        <link>https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-001/</link>
        <pubDate>Mon, 28 Dec 2026 10:00:00 GMT</pubDate>
      </item>
    </channel></rss>`;
    const items = parseRssOrAtomXml(rss);
    expect(items).toHaveLength(1);
    expect(items[0].title).toBe('Multiples vulnérabilités dans Salesforce');
    expect(items[0].description).toBe('Des failles & correctifs publiés.');
    expect(items[0].link).toBe('https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-001/');

    const atom = `<feed><entry>
      <id>atom-1</id>
      <title>Alerte Atom</title>
      <summary>Résumé simple</summary>
      <link href="https://example.com/1"/>
      <updated>2026-12-28T12:00:00Z</updated>
    </entry></feed>`;
    const atomItems = parseRssOrAtomXml(atom);
    expect(atomItems).toHaveLength(1);
    expect(atomItems[0].link).toBe('https://example.com/1');
  });

  it('computes accurate IPv4 CIDR subnet ranges', () => {
    const s24 = calculateSubnet('192.168.1.45/24');
    expect(s24.valid).toBe(true);
    expect(s24.networkAddress).toBe('192.168.1.0');
    expect(s24.broadcastAddress).toBe('192.168.1.255');
    expect(s24.subnetMask).toBe('255.255.255.0');
    expect(s24.firstUsable).toBe('192.168.1.1');
    expect(s24.lastUsable).toBe('192.168.1.254');
    expect(s24.usableHosts).toBe(254);

    const s32 = calculateSubnet('8.8.8.8/32');
    expect(s32.valid).toBe(true);
    expect(s32.usableHosts).toBe(1);

    expect(calculateSubnet('999.1.1.1/24').valid).toBe(false);
  });

  it('calculates chmod and generates strong passwords & passphrases', () => {
    const res = calculateChmod(
      { read: true, write: true, exec: true },
      { read: true, write: false, exec: true },
      { read: true, write: false, exec: false }
    );
    expect(res.octal).toBe('754');
    expect(res.symbolic).toBe('rwxr-xr--');

    const pwd = generateStrongPassword({
      length: 20,
      uppercase: true,
      numbers: true,
      symbols: true,
    });
    expect(pwd).toHaveLength(20);

    const phrase = generateSimplePassphrase(4);
    expect(phrase.split('-')).toHaveLength(5);
  });

  it('computes exact FIRST.org CVSS 3.1 scores', () => {
    const max = calculateCvss31({
      AV: 'N',
      AC: 'L',
      PR: 'N',
      UI: 'N',
      S: 'C',
      C: 'H',
      I: 'H',
      A: 'H',
    });
    expect(max.score).toBe(10.0);
    expect(max.severity).toBe('critical');

    const rce98 = calculateCvss31({
      AV: 'N',
      AC: 'L',
      PR: 'N',
      UI: 'N',
      S: 'U',
      C: 'H',
      I: 'H',
      A: 'H',
    });
    expect(rce98.score).toBe(9.8);
  });

  it('encodes/decodes Base64, Hex, JWT and matches RFC/NIST hash vectors', () => {
    expect(decodeBase64(encodeBase64('Sécurité iOS 2026!'))).toBe('Sécurité iOS 2026!');
    expect(decodeHex(encodeHex('SecuPoche'))).toBe('SecuPoche');

    expect(computeMd5('abc')).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(computeSha1('abc')).toBe('a9993e364706816aba3e25717850c26c9cd0d89d');
    expect(computeSha256('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );

    const header = encodeBase64(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const payload = encodeBase64(JSON.stringify({ sub: 'admin', exp: 2000000000 }));
    const jwt = decodeJwtToken(`${header}.${payload}.sig`);
    expect(jwt.valid).toBe(true);
    expect(jwt.payload?.sub).toBe('admin');
  });

  it('extracts IOCs and defangs/refangs safely', () => {
    const sample =
      'Alerte: IP 185.220.101.4 lien hxxps://evil-salesforce[.]com/login CVE-2026-4455 hash 900150983cd24fb0d6963f7d28e17f72';
    const iocs = extractIocs(sample);
    expect(iocs.ips).toEqual(['185.220.101.4']);
    expect(iocs.urls).toEqual(['https://evil-salesforce.com/login']);
    expect(iocs.cves).toEqual(['CVE-2026-4455']);
    expect(iocs.hashes).toEqual(['900150983cd24fb0d6963f7d28e17f72']);

    const defanged = defangText('https://test.com 1.2.3.4');
    expect(defanged).toMatch(/hxxps:\/\/test\[\.\]com/);
    expect(defanged).toMatch(/1\[\.\]2\[\.\]3\[\.\]4/);
    expect(refangText(defanged)).toBe('https://test.com 1.2.3.4');
  });
});
