import { Ionicons } from '@expo/vector-icons';
import * as Clipboard from 'expo-clipboard';
import React, { useMemo, useState } from 'react';
import {
  ActivityIndicator,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import {
  OsintProviderResult,
  runOsintLookup,
} from '../services/osintService';
import { COLORS, SEVERITY_META } from '../theme/colors';
import { OsintApiKeys } from '../types';
import {
  calculateCvss31,
  computeMd5,
  computeSha1,
  computeSha256,
  Cvss31Input,
  decodeBase64,
  decodeHex,
  decodeJwtToken,
  defangText,
  encodeBase64,
  encodeHex,
  extractIocs,
  refangText,
} from '../utils/cyberTools';
import {
  calculateChmod,
  calculateSubnet,
  ChmodPerm,
  DnsCheckResult,
  generateSimplePassphrase,
  generateStrongPassword,
  inspectWebSecurityHeaders,
  lookupDnsRecords,
  WebHeaderAuditResult,
} from '../utils/sysadminTools';

type ToolId =
  | 'cidr'
  | 'dns'
  | 'headers'
  | 'password_chmod'
  | 'cvss'
  | 'encoder_jwt'
  | 'hash'
  | 'ioc'
  | 'osint';

interface ToolCardDef {
  id: ToolId;
  category: 'sysadmin' | 'cyber' | 'osint';
  title: string;
  subtitle: string;
  icon: keyof typeof Ionicons.glyphMap;
  accent: string;
}

const TOOLS: ToolCardDef[] = [
  {
    id: 'cidr',
    category: 'sysadmin',
    title: 'Calculateur Réseau (CIDR)',
    subtitle: 'Trouver les IP utilisables et le nombre d’appareils d’un sous-réseau.',
    icon: 'git-network-outline',
    accent: COLORS.primary,
  },
  {
    id: 'dns',
    category: 'sysadmin',
    title: 'DNS & Sécurité Email',
    subtitle: 'Voir les IP, serveurs mail et vérifier SPF / DMARC d’un domaine.',
    icon: 'globe-outline',
    accent: COLORS.salesforce,
  },
  {
    id: 'headers',
    category: 'sysadmin',
    title: 'Audit En-têtes Site Web',
    subtitle: 'Note sur 100 des protections HTTPS, HSTS et CSP d’un site.',
    icon: 'lock-closed-outline',
    accent: COLORS.success,
  },
  {
    id: 'password_chmod',
    category: 'sysadmin',
    title: 'Mots de passe & chmod',
    subtitle: 'Créer des mots de passe forts et calculer les droits Linux (755, 644).',
    icon: 'key-outline',
    accent: COLORS.warning,
  },
  {
    id: 'cvss',
    category: 'cyber',
    title: 'Calculateur Gravité (CVSS)',
    subtitle: 'Évaluer le niveau de danger d’une faille (0 à 10) avec des questions simples.',
    icon: 'speedometer-outline',
    accent: COLORS.danger,
  },
  {
    id: 'encoder_jwt',
    category: 'cyber',
    title: 'Décodeur Base64 / Hex / JWT',
    subtitle: 'Lire un texte codé ou inspecter un jeton JWT hors-ligne.',
    icon: 'code-slash-outline',
    accent: COLORS.purple,
  },
  {
    id: 'hash',
    category: 'cyber',
    title: 'Empreinte Hash (MD5 / SHA)',
    subtitle: 'Calculer l’empreinte unique d’un texte (MD5, SHA-1, SHA-256).',
    icon: 'finger-print-outline',
    accent: COLORS.primary,
  },
  {
    id: 'ioc',
    category: 'cyber',
    title: 'Extracteur & Defang d’IOC',
    subtitle: 'Extraire IP, liens, emails, CVE et rendre les liens non cliquables.',
    icon: 'scan-outline',
    accent: COLORS.warning,
  },
  {
    id: 'osint',
    category: 'osint',
    title: 'Vérifier IP / Domaine / Hash',
    subtitle: 'Contrôler une IP ou un hash (gratuit + VirusTotal / AbuseIPDB / Shodan).',
    icon: 'search-circle-outline',
    accent: COLORS.salesforce,
  },
];

interface Props {
  osintKeys: OsintApiKeys;
}

export function OutilsScreen({ osintKeys }: Props) {
  const [activeTool, setActiveTool] = useState<ToolId | null>(null);
  const [copiedNotice, setCopiedNotice] = useState<string | null>(null);

  // 1. CIDR state
  const [cidrInput, setCidrInput] = useState('192.168.1.0/24');
  const subnet = useMemo(() => calculateSubnet(cidrInput), [cidrInput]);

  // 2. DNS state
  const [dnsDomain, setDnsDomain] = useState('salesforce.com');
  const [dnsLoading, setDnsLoading] = useState(false);
  const [dnsResult, setDnsResult] = useState<DnsCheckResult | null>(null);
  const [dnsError, setDnsError] = useState<string | null>(null);

  // 3. Headers state
  const [headerUrl, setHeaderUrl] = useState('https://www.salesforce.com');
  const [headerLoading, setHeaderLoading] = useState(false);
  const [headerResult, setHeaderResult] = useState<WebHeaderAuditResult | null>(null);
  const [headerError, setHeaderError] = useState<string | null>(null);

  // 4. Password & chmod state
  const [pwdValue, setPwdValue] = useState(() =>
    generateStrongPassword({ length: 16, uppercase: true, numbers: true, symbols: true })
  );
  const [ownerPerm, setOwnerPerm] = useState<ChmodPerm>({ read: true, write: true, exec: true });
  const [groupPerm, setGroupPerm] = useState<ChmodPerm>({ read: true, write: false, exec: true });
  const [otherPerm, setOtherPerm] = useState<ChmodPerm>({ read: true, write: false, exec: false });
  const chmodRes = useMemo(
    () => calculateChmod(ownerPerm, groupPerm, otherPerm),
    [ownerPerm, groupPerm, otherPerm]
  );

  // 5. CVSS state
  const [cvss, setCvss] = useState<Cvss31Input>({
    AV: 'N',
    AC: 'L',
    PR: 'N',
    UI: 'N',
    S: 'U',
    C: 'H',
    I: 'H',
    A: 'H',
  });
  const cvssRes = useMemo(() => calculateCvss31(cvss), [cvss]);

  // 6. Encoder / JWT state
  const [encMode, setEncMode] = useState<'base64' | 'url' | 'hex' | 'jwt'>('base64');
  const [encInput, setEncInput] = useState('SecuPoche iOS');
  const [encOutput, setEncOutput] = useState('');
  const [encError, setEncError] = useState<string | null>(null);

  // 7. Hash state
  const [hashInput, setHashInput] = useState('SecuPoche');
  const hashes = useMemo(
    () => ({
      md5: computeMd5(hashInput),
      sha1: computeSha1(hashInput),
      sha256: computeSha256(hashInput),
    }),
    [hashInput]
  );

  // 8. IOC state
  const [iocInput, setIocInput] = useState(
    'Email suspect depuis 185.220.101.4 vers https://login-salesforce-verif.com/auth mentionnant CVE-2026-1234'
  );
  const iocs = useMemo(() => extractIocs(iocInput), [iocInput]);

  // 9. OSINT state
  const [osintInput, setOsintInput] = useState('8.8.8.8');
  const [osintLoading, setOsintLoading] = useState(false);
  const [osintResults, setOsintResults] = useState<OsintProviderResult[]>([]);
  const [osintError, setOsintError] = useState<string | null>(null);

  const copyText = async (text: string, label = 'Copié !') => {
    await Clipboard.setStringAsync(text);
    setCopiedNotice(label);
    setTimeout(() => setCopiedNotice(null), 1800);
  };

  const handleDnsRun = async () => {
    setDnsLoading(true);
    setDnsError(null);
    try {
      setDnsResult(await lookupDnsRecords(dnsDomain));
    } catch (e: any) {
      setDnsError(e?.message || 'Impossible de vérifier ce domaine.');
    } finally {
      setDnsLoading(false);
    }
  };

  const handleHeaderRun = async () => {
    setHeaderLoading(true);
    setHeaderError(null);
    try {
      setHeaderResult(await inspectWebSecurityHeaders(headerUrl));
    } catch (e: any) {
      setHeaderError(
        `Impossible de lire les en-têtes (${e?.message || 'erreur réseau'}). Certains sites bloquent les requêtes navigateur sur le web ; sur iPhone natif cela fonctionne directement.`
      );
    } finally {
      setHeaderLoading(false);
    }
  };

  const handleEncodeDecode = (direction: 'encode' | 'decode') => {
    setEncError(null);
    try {
      if (encMode === 'base64') {
        setEncOutput(direction === 'encode' ? encodeBase64(encInput) : decodeBase64(encInput));
      } else if (encMode === 'url') {
        setEncOutput(
          direction === 'encode'
            ? encodeURIComponent(encInput)
            : decodeURIComponent(encInput)
        );
      } else if (encMode === 'hex') {
        setEncOutput(direction === 'encode' ? encodeHex(encInput) : decodeHex(encInput));
      } else if (encMode === 'jwt') {
        const res = decodeJwtToken(encInput);
        if (!res.valid) {
          setEncError(res.error || 'JWT invalide');
          setEncOutput('');
        } else {
          setEncOutput(
            `${res.expiryText ? `Statut : ${res.expiryText}\n\n` : ''}En-tête :\n${JSON.stringify(
              res.header,
              null,
              2
            )}\n\nContenu :\n${JSON.stringify(res.payload, null, 2)}`
          );
        }
      }
    } catch (e: any) {
      setEncError(e?.message || 'Conversion impossible.');
    }
  };

  const handleOsintRun = async () => {
    setOsintLoading(true);
    setOsintError(null);
    try {
      const out = await runOsintLookup(osintInput, osintKeys);
      setOsintResults(out.results);
    } catch (e: any) {
      setOsintError(e?.message || 'Erreur lors de la vérification.');
      setOsintResults([]);
    } finally {
      setOsintLoading(false);
    }
  };

  const renderSection = (title: string, subtitle: string, cat: ToolCardDef['category']) => (
    <View style={styles.sectionBlock}>
      <Text style={styles.sectionTitle}>{title}</Text>
      <Text style={styles.sectionSub}>{subtitle}</Text>
      <View style={styles.cardsGrid}>
        {TOOLS.filter((t) => t.category === cat).map((tool) => (
          <Pressable
            key={tool.id}
            style={({ pressed }) => [styles.toolCard, pressed && { opacity: 0.84 }]}
            onPress={() => setActiveTool(tool.id)}
          >
            <View style={[styles.toolIconBox, { backgroundColor: `${tool.accent}22` }]}>
              <Ionicons name={tool.icon} size={22} color={tool.accent} />
            </View>
            <View style={styles.toolTextCol}>
              <Text style={styles.toolTitle}>{tool.title}</Text>
              <Text style={styles.toolSub}>{tool.subtitle}</Text>
            </View>
            <Ionicons name="chevron-forward" size={18} color={COLORS.textMuted} />
          </Pressable>
        ))}
      </View>
    </View>
  );

  const renderCvssOptionRow = <K extends keyof Cvss31Input>(
    label: string,
    field: K,
    options: Array<{ value: Cvss31Input[K]; text: string }>
  ) => (
    <View style={styles.cvssRow}>
      <Text style={styles.fieldLabel}>{label}</Text>
      <View style={styles.optionWrap}>
        {options.map((opt) => {
          const active = cvss[field] === opt.value;
          return (
            <Pressable
              key={String(opt.value)}
              style={[styles.pillBtn, active && styles.pillBtnActive]}
              onPress={() => setCvss((prev) => ({ ...prev, [field]: opt.value }))}
            >
              <Text style={[styles.pillBtnText, active && styles.pillBtnTextActive]}>
                {opt.text}
              </Text>
            </Pressable>
          );
        })}
      </View>
    </View>
  );

  const renderChmodRow = (
    label: string,
    perm: ChmodPerm,
    setter: React.Dispatch<React.SetStateAction<ChmodPerm>>
  ) => (
    <View style={styles.chmodRow}>
      <Text style={styles.chmodLabel}>{label}</Text>
      <View style={styles.chmodBtns}>
        {(['read', 'write', 'exec'] as const).map((k) => {
          const text = k === 'read' ? 'Lire (r)' : k === 'write' ? 'Écrire (w)' : 'Lancer (x)';
          const active = perm[k];
          return (
            <Pressable
              key={k}
              style={[styles.pillBtn, active && styles.pillBtnActive]}
              onPress={() => setter((prev) => ({ ...prev, [k]: !prev[k] }))}
            >
              <Text style={[styles.pillBtnText, active && styles.pillBtnTextActive]}>{text}</Text>
            </Pressable>
          );
        })}
      </View>
    </View>
  );

  const activeToolDef = TOOLS.find((t) => t.id === activeTool);

  return (
    <View style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.headerTitle}>Boîte à Outils</Text>
        <Text style={styles.headerSubtitle}>
          Outils SysAdmin & Analyste Cyber · simples et locaux
        </Text>
      </View>

      <ScrollView contentContainerStyle={styles.scrollContent}>
        {renderSection(
          'Admin Système & Réseau',
          'Pour diagnostiquer vos réseaux, domaines, sites web et serveurs.',
          'sysadmin'
        )}
        {renderSection(
          'Analyste Cybersécurité',
          'Pour évaluer les failles, décoder des traces et nettoyer des indices (IOC).',
          'cyber'
        )}
        {renderSection(
          'Enquête & Réputation (OSINT)',
          'Vérifier une IP, un domaine ou un fichier suspect en un clic.',
          'osint'
        )}
      </ScrollView>

      {/* Active Tool View: in-container on web PWA (respects iPhone safe area), native Modal on iOS/Android */}
      {activeTool && (() => {
        const toolContent = (
        <View style={styles.modalContainer}>
          <View style={styles.modalHeader}>
            <Pressable
              style={styles.backBtn}
              onPress={() => setActiveTool(null)}
              hitSlop={10}
              accessibilityLabel="Retour aux outils"
            >
              <Ionicons name="chevron-back" size={22} color={COLORS.primary} />
              <Text style={styles.backBtnText}>Retour</Text>
            </Pressable>
            <Text style={styles.modalTitle} numberOfLines={1}>
              {activeToolDef?.title}
            </Text>
            <Pressable style={styles.closeBtn} onPress={() => setActiveTool(null)} hitSlop={10}>
              <Ionicons name="close" size={20} color={COLORS.text} />
            </Pressable>
          </View>

          {copiedNotice && (
            <View style={styles.toastBar}>
              <Ionicons name="checkmark-circle" size={16} color={COLORS.success} />
              <Text style={styles.toastText}>{copiedNotice}</Text>
            </View>
          )}

          <ScrollView contentContainerStyle={styles.modalScroll} keyboardShouldPersistTaps="handled">
            {/* 1. CIDR */}
            {activeTool === 'cidr' && (
              <View style={styles.toolBody}>
                <Text style={styles.fieldLabel}>Adresse réseau (ex : 192.168.1.0/24 ou 10.0.0.1/16)</Text>
                <TextInput
                  style={styles.input}
                  value={cidrInput}
                  onChangeText={setCidrInput}
                  autoCapitalize="none"
                  placeholder="192.168.1.0/24"
                  placeholderTextColor={COLORS.textMuted}
                />
                {!subnet.valid ? (
                  <Text style={styles.errorText}>{subnet.error}</Text>
                ) : (
                  <>
                    <View style={styles.highlightCard}>
                      <Text style={styles.highlightTitle}>En clair</Text>
                      <Text style={styles.highlightBody}>{subnet.plainExplanation}</Text>
                      <Text style={styles.metaSub}>{subnet.ipScope}</Text>
                    </View>
                    <View style={styles.kvCard}>
                      {[
                        ['Adresse réseau', subnet.networkAddress],
                        ['Masque de sous-réseau', subnet.subnetMask],
                        ['Masque inversé (Wildcard)', subnet.wildcardMask],
                        ['Première IP utilisable', subnet.firstUsable],
                        ['Dernière IP utilisable', subnet.lastUsable],
                        ['Adresse de diffusion (Broadcast)', subnet.broadcastAddress],
                        ['Appareils possibles', subnet.usableHosts.toLocaleString('fr-FR')],
                      ].map(([k, v]) => (
                        <View key={k} style={styles.kvRow}>
                          <Text style={styles.kvKey}>{k}</Text>
                          <Text style={styles.kvVal}>{v}</Text>
                        </View>
                      ))}
                    </View>
                  </>
                )}
              </View>
            )}

            {/* 2. DNS */}
            {activeTool === 'dns' && (
              <View style={styles.toolBody}>
                <Text style={styles.fieldLabel}>Nom de domaine à vérifier</Text>
                <View style={styles.inlineInputRow}>
                  <TextInput
                    style={[styles.input, { flex: 1 }]}
                    value={dnsDomain}
                    onChangeText={setDnsDomain}
                    autoCapitalize="none"
                    placeholder="salesforce.com"
                    placeholderTextColor={COLORS.textMuted}
                  />
                  <Pressable style={styles.actionBtn} onPress={handleDnsRun} disabled={dnsLoading}>
                    {dnsLoading ? (
                      <ActivityIndicator size="small" color="#06121F" />
                    ) : (
                      <Text style={styles.actionBtnText}>Vérifier</Text>
                    )}
                  </Pressable>
                </View>
                {dnsError && <Text style={styles.errorText}>{dnsError}</Text>}
                {dnsResult && (
                  <>
                    <View style={styles.highlightCard}>
                      <Text style={styles.highlightTitle}>Sécurité Email (SPF & DMARC)</Text>
                      <Text style={styles.highlightBody}>{dnsResult.emailSummary}</Text>
                      <View style={styles.inlineBadges}>
                        <View
                          style={[
                            styles.miniBadge,
                            { backgroundColor: dnsResult.hasSpf ? COLORS.successSoft : COLORS.dangerSoft },
                          ]}
                        >
                          <Text
                            style={[
                              styles.miniBadgeText,
                              { color: dnsResult.hasSpf ? COLORS.success : COLORS.danger },
                            ]}
                          >
                            SPF : {dnsResult.hasSpf ? 'Actif' : 'Absent'}
                          </Text>
                        </View>
                        <View
                          style={[
                            styles.miniBadge,
                            { backgroundColor: dnsResult.hasDmarc ? COLORS.successSoft : COLORS.dangerSoft },
                          ]}
                        >
                          <Text
                            style={[
                              styles.miniBadgeText,
                              { color: dnsResult.hasDmarc ? COLORS.success : COLORS.danger },
                            ]}
                          >
                            DMARC : {dnsResult.hasDmarc ? 'Actif' : 'Absent'}
                          </Text>
                        </View>
                      </View>
                    </View>
                    {Object.entries(dnsResult.records).map(([label, vals]) => (
                      <View key={label} style={styles.kvCard}>
                        <Text style={styles.cardSubTitle}>{label}</Text>
                        {vals.length === 0 ? (
                          <Text style={styles.mutedLine}>Aucun enregistrement trouvé</Text>
                        ) : (
                          vals.map((v, i) => (
                            <Text key={i} style={styles.monoLine} selectable>
                              {v}
                            </Text>
                          ))
                        )}
                      </View>
                    ))}
                  </>
                )}
              </View>
            )}

            {/* 3. HTTP Headers */}
            {activeTool === 'headers' && (
              <View style={styles.toolBody}>
                <Text style={styles.fieldLabel}>Adresse du site à inspecter</Text>
                <View style={styles.inlineInputRow}>
                  <TextInput
                    style={[styles.input, { flex: 1 }]}
                    value={headerUrl}
                    onChangeText={setHeaderUrl}
                    autoCapitalize="none"
                    placeholder="https://www.salesforce.com"
                    placeholderTextColor={COLORS.textMuted}
                  />
                  <Pressable
                    style={styles.actionBtn}
                    onPress={handleHeaderRun}
                    disabled={headerLoading}
                  >
                    {headerLoading ? (
                      <ActivityIndicator size="small" color="#06121F" />
                    ) : (
                      <Text style={styles.actionBtnText}>Analyser</Text>
                    )}
                  </Pressable>
                </View>
                {headerError && <Text style={styles.errorText}>{headerError}</Text>}
                {headerResult && (
                  <>
                    <View style={styles.highlightCard}>
                      <Text style={styles.scoreBig}>{headerResult.score} / 100</Text>
                      <Text style={styles.highlightBody}>{headerResult.verdict}</Text>
                      <Text style={styles.metaSub}>
                        Code HTTP {headerResult.status} · {headerResult.isHttps ? 'HTTPS actif' : 'Attention : pas de HTTPS'}
                      </Text>
                    </View>
                    {headerResult.checks.map((c) => (
                      <View key={c.name} style={styles.kvCard}>
                        <View style={styles.kvRow}>
                          <Text style={styles.cardSubTitle}>{c.name}</Text>
                          <Text
                            style={{
                              fontWeight: '800',
                              color: c.present ? COLORS.success : COLORS.danger,
                            }}
                          >
                            {c.present ? 'Présent' : 'Manquant'}
                          </Text>
                        </View>
                        <Text style={styles.mutedLine}>{c.plainMeaning}</Text>
                      </View>
                    ))}
                  </>
                )}
              </View>
            )}

            {/* 4. Password & Chmod */}
            {activeTool === 'password_chmod' && (
              <View style={styles.toolBody}>
                <Text style={styles.cardSubTitle}>Générateur de mot de passe sécurisé</Text>
                <View style={styles.highlightCard}>
                  <Text style={styles.monoBig} selectable>
                    {pwdValue}
                  </Text>
                  <View style={styles.rowBtns}>
                    <Pressable
                      style={styles.actionBtn}
                      onPress={() =>
                        setPwdValue(
                          generateStrongPassword({
                            length: 18,
                            uppercase: true,
                            numbers: true,
                            symbols: true,
                          })
                        )
                      }
                    >
                      <Text style={styles.actionBtnText}>Fort (18 car.)</Text>
                    </Pressable>
                    <Pressable
                      style={styles.secondaryBtn}
                      onPress={() => setPwdValue(generateSimplePassphrase(4))}
                    >
                      <Text style={styles.secondaryBtnText}>Phrase simple</Text>
                    </Pressable>
                    <Pressable
                      style={styles.secondaryBtn}
                      onPress={() => copyText(pwdValue, 'Mot de passe copié !')}
                    >
                      <Ionicons name="copy-outline" size={16} color={COLORS.text} />
                    </Pressable>
                  </View>
                </View>

                <Text style={[styles.cardSubTitle, { marginTop: 10 }]}>
                  Calculateur de droits Linux (chmod)
                </Text>
                <View style={styles.kvCard}>
                  {renderChmodRow('Propriétaire', ownerPerm, setOwnerPerm)}
                  {renderChmodRow('Groupe', groupPerm, setGroupPerm)}
                  {renderChmodRow('Autres', otherPerm, setOtherPerm)}
                </View>
                <View style={styles.highlightCard}>
                  <Text style={styles.scoreBig}>
                    {chmodRes.octal} ({chmodRes.symbolic})
                  </Text>
                  <Text style={styles.highlightBody}>{chmodRes.plainExplanation}</Text>
                  <Pressable
                    style={[styles.secondaryBtn, { marginTop: 8 }]}
                    onPress={() => copyText(chmodRes.command, 'Commande chmod copiée !')}
                  >
                    <Ionicons name="copy-outline" size={16} color={COLORS.primary} />
                    <Text style={styles.secondaryBtnText}>{chmodRes.command}</Text>
                  </Pressable>
                </View>
              </View>
            )}

            {/* 5. CVSS */}
            {activeTool === 'cvss' && (
              <View style={styles.toolBody}>
                <View
                  style={[
                    styles.highlightCard,
                    { borderColor: SEVERITY_META[cvssRes.severity].color },
                  ]}
                >
                  <Text
                    style={[
                      styles.scoreBig,
                      { color: SEVERITY_META[cvssRes.severity].color },
                    ]}
                  >
                    {cvssRes.score.toFixed(1)} / 10 · {SEVERITY_META[cvssRes.severity].label}
                  </Text>
                  <Text style={styles.highlightBody}>{cvssRes.plainSummary}</Text>
                  <Pressable
                    onPress={() => copyText(cvssRes.vector, 'Vecteur CVSS copié !')}
                  >
                    <Text style={styles.monoSmall}>{cvssRes.vector} (appuyer pour copier)</Text>
                  </Pressable>
                </View>

                {renderCvssOptionRow('Comment le pirate attaque ?', 'AV', [
                  { value: 'N', text: 'Depuis Internet' },
                  { value: 'A', text: 'Même Wi-Fi' },
                  { value: 'L', text: 'Sur la machine' },
                  { value: 'P', text: 'Accès physique' },
                ])}
                {renderCvssOptionRow('Facilité de l’attaque', 'AC', [
                  { value: 'L', text: 'Facile' },
                  { value: 'H', text: 'Complexe' },
                ])}
                {renderCvssOptionRow('Compte / mot de passe requis ?', 'PR', [
                  { value: 'N', text: 'Aucun' },
                  { value: 'L', text: 'Compte normal' },
                  { value: 'H', text: 'Compte admin' },
                ])}
                {renderCvssOptionRow('La victime doit cliquer ?', 'UI', [
                  { value: 'N', text: 'Non (automatique)' },
                  { value: 'R', text: 'Oui (clic requis)' },
                ])}
                {renderCvssOptionRow('Vol de données confidentielles', 'C', [
                  { value: 'N', text: 'Aucun' },
                  { value: 'L', text: 'Partiel' },
                  { value: 'H', text: 'Total' },
                ])}
                {renderCvssOptionRow('Modification de données', 'I', [
                  { value: 'N', text: 'Aucune' },
                  { value: 'L', text: 'Partielle' },
                  { value: 'H', text: 'Totale' },
                ])}
                {renderCvssOptionRow('Panne / blocage du service', 'A', [
                  { value: 'N', text: 'Aucune' },
                  { value: 'L', text: 'Ralentissement' },
                  { value: 'H', text: 'Arrêt complet' },
                ])}
              </View>
            )}

            {/* 6. Encoder / JWT */}
            {activeTool === 'encoder_jwt' && (
              <View style={styles.toolBody}>
                <View style={styles.optionWrap}>
                  {(['base64', 'url', 'hex', 'jwt'] as const).map((m) => (
                    <Pressable
                      key={m}
                      style={[styles.pillBtn, encMode === m && styles.pillBtnActive]}
                      onPress={() => {
                        setEncMode(m);
                        setEncError(null);
                      }}
                    >
                      <Text
                        style={[
                          styles.pillBtnText,
                          encMode === m && styles.pillBtnTextActive,
                        ]}
                      >
                        {m.toUpperCase()}
                      </Text>
                    </Pressable>
                  ))}
                </View>

                <Text style={styles.fieldLabel}>
                  {encMode === 'jwt'
                    ? 'Collez votre jeton JWT (ex : eyJhbG...)'
                    : 'Texte d’entrée'}
                </Text>
                <TextInput
                  style={[styles.input, styles.textArea]}
                  multiline
                  value={encInput}
                  onChangeText={setEncInput}
                  autoCapitalize="none"
                  placeholder="Collez votre texte ici..."
                  placeholderTextColor={COLORS.textMuted}
                />

                <View style={styles.rowBtns}>
                  {encMode !== 'jwt' && (
                    <Pressable
                      style={styles.actionBtn}
                      onPress={() => handleEncodeDecode('encode')}
                    >
                      <Text style={styles.actionBtnText}>Encoder</Text>
                    </Pressable>
                  )}
                  <Pressable
                    style={styles.actionBtn}
                    onPress={() => handleEncodeDecode('decode')}
                  >
                    <Text style={styles.actionBtnText}>
                      {encMode === 'jwt' ? 'Lire le JWT' : 'Décoder'}
                    </Text>
                  </Pressable>
                </View>

                {encError && <Text style={styles.errorText}>{encError}</Text>}
                {encOutput !== '' && (
                  <View style={styles.highlightCard}>
                    <View style={styles.kvRow}>
                      <Text style={styles.highlightTitle}>Résultat</Text>
                      <Pressable onPress={() => copyText(encOutput, 'Résultat copié !')}>
                        <Text style={styles.copyLink}>Copier</Text>
                      </Pressable>
                    </View>
                    <Text style={styles.monoLine} selectable>
                      {encOutput}
                    </Text>
                  </View>
                )}
              </View>
            )}

            {/* 7. Hash */}
            {activeTool === 'hash' && (
              <View style={styles.toolBody}>
                <Text style={styles.fieldLabel}>Texte à transformer en empreinte (100% hors-ligne)</Text>
                <TextInput
                  style={[styles.input, styles.textArea]}
                  multiline
                  value={hashInput}
                  onChangeText={setHashInput}
                  placeholder="Entrez un texte..."
                  placeholderTextColor={COLORS.textMuted}
                />
                {[
                  ['SHA-256 (Recommandé)', hashes.sha256],
                  ['SHA-1', hashes.sha1],
                  ['MD5', hashes.md5],
                ].map(([label, value]) => (
                  <View key={label} style={styles.kvCard}>
                    <View style={styles.kvRow}>
                      <Text style={styles.cardSubTitle}>{label}</Text>
                      <Pressable onPress={() => copyText(value, `${label} copié !`)}>
                        <Text style={styles.copyLink}>Copier</Text>
                      </Pressable>
                    </View>
                    <Text style={styles.monoLine} selectable>
                      {value}
                    </Text>
                  </View>
                ))}
              </View>
            )}

            {/* 8. IOC Extractor & Defang */}
            {activeTool === 'ioc' && (
              <View style={styles.toolBody}>
                <Text style={styles.fieldLabel}>
                  Collez un email suspect, un log ou un rapport d’incident
                </Text>
                <TextInput
                  style={[styles.input, styles.textArea]}
                  multiline
                  value={iocInput}
                  onChangeText={setIocInput}
                  placeholder="Collez du texte contenant des IP, URLs, hash ou CVE..."
                  placeholderTextColor={COLORS.textMuted}
                />
                <View style={styles.rowBtns}>
                  <Pressable
                    style={styles.actionBtn}
                    onPress={() => setIocInput(defangText(iocInput))}
                  >
                    <Text style={styles.actionBtnText}>Rendre inoffensif (Defang)</Text>
                  </Pressable>
                  <Pressable
                    style={styles.secondaryBtn}
                    onPress={() => setIocInput(refangText(iocInput))}
                  >
                    <Text style={styles.secondaryBtnText}>Restaurer</Text>
                  </Pressable>
                </View>

                {[
                  ['Adresses IP', iocs.ips],
                  ['Liens (URL)', iocs.urls],
                  ['Domaines', iocs.domains],
                  ['Emails', iocs.emails],
                  ['Failles (CVE)', iocs.cves],
                  ['Empreintes (Hash)', iocs.hashes],
                ].map(([label, list]) => {
                  const arr = list as string[];
                  return (
                    <View key={label as string} style={styles.kvCard}>
                      <View style={styles.kvRow}>
                        <Text style={styles.cardSubTitle}>
                          {label as string} ({arr.length})
                        </Text>
                        {arr.length > 0 && (
                          <Pressable
                            onPress={() =>
                              copyText(defangText(arr.join('\n')), 'Liste sécurisée copiée !')
                            }
                          >
                            <Text style={styles.copyLink}>Copier (defang)</Text>
                          </Pressable>
                        )}
                      </View>
                      {arr.length === 0 ? (
                        <Text style={styles.mutedLine}>Aucun détecté</Text>
                      ) : (
                        arr.map((item) => (
                          <Text key={item} style={styles.monoLine} selectable>
                            {item}
                          </Text>
                        ))
                      )}
                    </View>
                  );
                })}
              </View>
            )}

            {/* 9. OSINT */}
            {activeTool === 'osint' && (
              <View style={styles.toolBody}>
                <Text style={styles.fieldLabel}>
                  Adresse IP, nom de domaine ou hash (MD5 / SHA-256)
                </Text>
                <View style={styles.inlineInputRow}>
                  <TextInput
                    style={[styles.input, { flex: 1 }]}
                    value={osintInput}
                    onChangeText={setOsintInput}
                    autoCapitalize="none"
                    placeholder="8.8.8.8 ou salesforce.com"
                    placeholderTextColor={COLORS.textMuted}
                  />
                  <Pressable
                    style={styles.actionBtn}
                    onPress={handleOsintRun}
                    disabled={osintLoading}
                  >
                    {osintLoading ? (
                      <ActivityIndicator size="small" color="#06121F" />
                    ) : (
                      <Text style={styles.actionBtnText}>Vérifier</Text>
                    )}
                  </Pressable>
                </View>
                {osintError && <Text style={styles.errorText}>{osintError}</Text>}
                {osintResults.map((res) => {
                  const badgeColor =
                    res.status === 'malicious'
                      ? COLORS.danger
                      : res.status === 'suspicious'
                        ? COLORS.warning
                        : res.status === 'clean'
                          ? COLORS.success
                          : COLORS.primary;
                  return (
                    <View key={res.provider} style={styles.kvCard}>
                      <View style={styles.kvRow}>
                        <Text style={styles.cardSubTitle}>{res.provider}</Text>
                        <View style={[styles.miniBadge, { backgroundColor: `${badgeColor}22` }]}>
                          <Text style={[styles.miniBadgeText, { color: badgeColor }]}>
                            {res.status === 'malicious'
                              ? 'Danger'
                              : res.status === 'suspicious'
                                ? 'Suspect'
                                : res.status === 'clean'
                                  ? 'Propre'
                                  : res.status === 'needs_key'
                                    ? 'Clé optionnelle'
                                    : 'Info'}
                          </Text>
                        </View>
                      </View>
                      <Text style={styles.highlightBody}>{res.summary}</Text>
                      {res.details.map((d, i) => (
                        <Text key={i} style={styles.mutedLine}>
                          • {d}
                        </Text>
                      ))}
                    </View>
                  );
                })}
              </View>
            )}
            <Pressable
              style={styles.bottomBackBtn}
              onPress={() => setActiveTool(null)}
            >
              <Ionicons name="arrow-back" size={18} color={COLORS.primary} />
              <Text style={styles.bottomBackText}>Retour aux outils</Text>
            </Pressable>
          </ScrollView>
        </View>
        );

        if (Platform.OS === 'web') {
          return <View style={styles.webOverlay}>{toolContent}</View>;
        }

        return (
          <Modal
            visible
            animationType="slide"
            presentationStyle="pageSheet"
            onRequestClose={() => setActiveTool(null)}
          >
            <SafeAreaView style={styles.modalContainer} edges={['top', 'bottom']}>
              {toolContent}
            </SafeAreaView>
          </Modal>
        );
      })()}
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: COLORS.bg },
  header: { paddingHorizontal: 18, paddingTop: 10, paddingBottom: 10 },
  headerTitle: { fontSize: 26, fontWeight: '800', color: COLORS.text, letterSpacing: -0.5 },
  headerSubtitle: { fontSize: 12.5, color: COLORS.textSecondary, marginTop: 2 },
  scrollContent: { paddingHorizontal: 18, paddingBottom: 32, gap: 20 },
  sectionBlock: { gap: 8 },
  sectionTitle: { fontSize: 17, fontWeight: '800', color: COLORS.text },
  sectionSub: { fontSize: 12.5, color: COLORS.textSecondary, marginBottom: 4 },
  cardsGrid: { gap: 10 },
  toolCard: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    backgroundColor: COLORS.surface,
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  toolIconBox: {
    width: 44,
    height: 44,
    borderRadius: 12,
    alignItems: 'center',
    justifyContent: 'center',
  },
  toolTextCol: { flex: 1 },
  toolTitle: { fontSize: 15, fontWeight: '700', color: COLORS.text },
  toolSub: { fontSize: 12.5, color: COLORS.textSecondary, marginTop: 2, lineHeight: 17 },
  webOverlay: {
    position: 'absolute',
    top: 0,
    left: 0,
    right: 0,
    bottom: 0,
    backgroundColor: COLORS.bg,
    zIndex: 20,
  },
  modalContainer: { flex: 1, backgroundColor: COLORS.bg },
  modalHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
    paddingHorizontal: 14,
    paddingTop: 12,
    paddingBottom: 12,
    borderBottomWidth: 1,
    borderBottomColor: COLORS.border,
  },
  backBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 2,
    paddingVertical: 6,
    paddingHorizontal: 6,
    borderRadius: 10,
    backgroundColor: COLORS.primarySoft,
  },
  backBtnText: { fontSize: 14, fontWeight: '700', color: COLORS.primary },
  modalTitle: { flex: 1, fontSize: 15.5, fontWeight: '800', color: COLORS.text, textAlign: 'center' },
  closeBtn: {
    width: 34,
    height: 34,
    borderRadius: 17,
    backgroundColor: COLORS.surface,
    alignItems: 'center',
    justifyContent: 'center',
  },
  bottomBackBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    paddingVertical: 12,
    borderRadius: 12,
    backgroundColor: COLORS.primarySoft,
    marginTop: 18,
  },
  bottomBackText: { fontSize: 14, fontWeight: '700', color: COLORS.primary },
  toastBar: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    backgroundColor: COLORS.successSoft,
    paddingVertical: 8,
  },
  toastText: { color: COLORS.success, fontWeight: '700', fontSize: 13 },
  modalScroll: { padding: 18, paddingBottom: 44 },
  toolBody: { gap: 12 },
  fieldLabel: { fontSize: 13, fontWeight: '700', color: COLORS.textSecondary },
  input: {
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingHorizontal: 12,
    paddingVertical: 11,
    color: COLORS.text,
    fontSize: 14.5,
  },
  textArea: { minHeight: 92, textAlignVertical: 'top' },
  inlineInputRow: { flexDirection: 'row', gap: 8, alignItems: 'center' },
  rowBtns: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  actionBtn: {
    backgroundColor: COLORS.primary,
    borderRadius: 12,
    paddingHorizontal: 16,
    paddingVertical: 12,
    alignItems: 'center',
    justifyContent: 'center',
  },
  actionBtnText: { color: '#06121F', fontWeight: '800', fontSize: 13.5 },
  secondaryBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
  },
  secondaryBtnText: { color: COLORS.text, fontWeight: '700', fontSize: 13 },
  highlightCard: {
    backgroundColor: COLORS.surfaceElevated,
    borderRadius: 14,
    padding: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
    gap: 6,
  },
  highlightTitle: { fontSize: 12.5, fontWeight: '800', color: COLORS.primary },
  highlightBody: { fontSize: 14, color: COLORS.text, lineHeight: 20 },
  metaSub: { fontSize: 12, color: COLORS.textSecondary },
  kvCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 14,
    padding: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
    gap: 8,
  },
  kvRow: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 10 },
  kvKey: { fontSize: 13, color: COLORS.textSecondary, flex: 1 },
  kvVal: { fontSize: 13.5, fontWeight: '700', color: COLORS.text },
  cardSubTitle: { fontSize: 14, fontWeight: '700', color: COLORS.text },
  mutedLine: { fontSize: 12.5, color: COLORS.textSecondary, lineHeight: 18 },
  monoLine: {
    fontSize: 12.5,
    color: COLORS.primary,
    fontFamily: 'Courier',
    lineHeight: 18,
  },
  monoBig: {
    fontSize: 16,
    fontWeight: '700',
    color: COLORS.primary,
    fontFamily: 'Courier',
    marginBottom: 6,
  },
  monoSmall: {
    fontSize: 11.5,
    color: COLORS.textSecondary,
    fontFamily: 'Courier',
    marginTop: 4,
  },
  scoreBig: { fontSize: 22, fontWeight: '800', color: COLORS.primary },
  errorText: { color: COLORS.danger, fontSize: 13, lineHeight: 19 },
  inlineBadges: { flexDirection: 'row', gap: 8, marginTop: 4 },
  miniBadge: { paddingHorizontal: 10, paddingVertical: 4, borderRadius: 8 },
  miniBadgeText: { fontSize: 12, fontWeight: '800' },
  cvssRow: { gap: 6 },
  optionWrap: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  pillBtn: {
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 10,
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  pillBtnActive: {
    backgroundColor: COLORS.primary,
    borderColor: COLORS.primary,
  },
  pillBtnText: { fontSize: 12.5, fontWeight: '700', color: COLORS.textSecondary },
  pillBtnTextActive: { color: '#06121F' },
  chmodRow: { gap: 6, marginBottom: 4 },
  chmodLabel: { fontSize: 13, fontWeight: '700', color: COLORS.text },
  chmodBtns: { flexDirection: 'row', gap: 8, flexWrap: 'wrap' },
  copyLink: { fontSize: 12.5, fontWeight: '800', color: COLORS.primary },
});
