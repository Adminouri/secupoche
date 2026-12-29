import { Ionicons } from '@expo/vector-icons';
import React, { useState } from 'react';
import {
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';
import { sendTestNotification } from '../services/notificationsService';
import { COLORS } from '../theme/colors';
import { AppSettings, NotificationThreshold, OsintApiKeys } from '../types';

interface Props {
  settings: AppSettings;
  osintKeys: OsintApiKeys;
  backgroundSyncActive: boolean;
  onUpdateSettings: (next: AppSettings) => void;
  onSaveOsintKeys: (next: OsintApiKeys) => Promise<void>;
  onClearCache: () => Promise<void>;
}

export function ReglagesScreen({
  settings,
  osintKeys,
  backgroundSyncActive,
  onUpdateSettings,
  onSaveOsintKeys,
  onClearCache,
}: Props) {
  const [newKeyword, setNewKeyword] = useState('');
  const [feedName, setFeedName] = useState('');
  const [feedUrl, setFeedUrl] = useState('');
  const [vtKey, setVtKey] = useState(osintKeys.virustotal);
  const [abuseKey, setAbuseKey] = useState(osintKeys.abuseipdb);
  const [shodanKey, setShodanKey] = useState(osintKeys.shodan);
  const [feedback, setFeedback] = useState<string | null>(null);

  const showNotice = (msg: string) => {
    setFeedback(msg);
    setTimeout(() => setFeedback(null), 3500);
  };

  const handleTestNotification = async () => {
    const res = await sendTestNotification();
    showNotice(res.message);
  };

  const handleAddKeyword = () => {
    const kw = newKeyword.trim();
    if (!kw) return;
    if (settings.watchKeywords.some((k) => k.toLowerCase() === kw.toLowerCase())) {
      setNewKeyword('');
      return;
    }
    onUpdateSettings({
      ...settings,
      watchKeywords: [...settings.watchKeywords, kw],
    });
    setNewKeyword('');
  };

  const handleRemoveKeyword = (kw: string) => {
    onUpdateSettings({
      ...settings,
      watchKeywords: settings.watchKeywords.filter((k) => k !== kw),
    });
  };

  const handleAddFeed = () => {
    const name = feedName.trim();
    const url = feedUrl.trim();
    if (!name || !/^https?:\/\//i.test(url)) {
      showNotice('Indiquez un nom et une adresse RSS commençant par https://');
      return;
    }
    onUpdateSettings({
      ...settings,
      customFeeds: [
        ...settings.customFeeds,
        {
          id: `feed_${Date.now()}`,
          name,
          url,
          enabled: true,
        },
      ],
    });
    setFeedName('');
    setFeedUrl('');
    showNotice(`Flux "${name}" ajouté ! Actualisez l’onglet Alertes.`);
  };

  const handleRemoveFeed = (id: string) => {
    onUpdateSettings({
      ...settings,
      customFeeds: settings.customFeeds.filter((f) => f.id !== id),
    });
  };

  const handleSaveKeys = async () => {
    await onSaveOsintKeys({
      virustotal: vtKey,
      abuseipdb: abuseKey,
      shodan: shodanKey,
    });
    showNotice('Clés API sauvegardées en sécurité dans le Trousseau local de votre iPhone.');
  };

  const setThreshold = (t: NotificationThreshold) => {
    onUpdateSettings({ ...settings, notificationThreshold: t });
  };

  const toggleSource = (key: keyof AppSettings['sources']) => {
    onUpdateSettings({
      ...settings,
      sources: {
        ...settings.sources,
        [key]: !settings.sources[key],
      },
    });
  };

  return (
    <View style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.headerTitle}>Réglages</Text>
        <Text style={styles.headerSubtitle}>
          Notifications iPhone, sources de veille & clés locales
        </Text>
      </View>

      {feedback && (
        <View style={styles.feedbackBar}>
          <Ionicons name="information-circle" size={16} color={COLORS.primary} />
          <Text style={styles.feedbackText}>{feedback}</Text>
        </View>
      )}

      <ScrollView contentContainerStyle={styles.scrollContent} keyboardShouldPersistTaps="handled">
        {/* Notifications */}
        <View style={styles.card}>
          <Text style={styles.sectionTitle}>Notifications sur mon iPhone</Text>

          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.rowTitle}>Activer les alertes locales</Text>
              <Text style={styles.rowSub}>
                Vérifie les failles directement depuis votre téléphone, sans serveur tiers.
              </Text>
            </View>
            <Switch
              value={settings.notificationsEnabled}
              onValueChange={(v) =>
                onUpdateSettings({ ...settings, notificationsEnabled: v })
              }
              trackColor={{ false: COLORS.surfaceSoft, true: COLORS.primaryDark }}
              thumbColor={settings.notificationsEnabled ? COLORS.primary : '#CBD5E1'}
            />
          </View>

          <Text style={styles.fieldLabel}>Quand m’avertir ?</Text>
          <View style={styles.pillRow}>
            {(
              [
                ['critical', 'Urgentes seulement'],
                ['high', 'Urgentes + Importantes'],
                ['all', 'Toutes les alertes'],
              ] as const
            ).map(([val, label]) => {
              const active = settings.notificationThreshold === val;
              return (
                <Pressable
                  key={val}
                  style={[styles.pillBtn, active && styles.pillBtnActive]}
                  onPress={() => setThreshold(val)}
                >
                  <Text style={[styles.pillText, active && styles.pillTextActive]}>
                    {label}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.rowTitle}>Toujours m’alerter pour Salesforce</Text>
              <Text style={styles.rowSub}>Incidents Salesforce Trust et failles Salesforce.</Text>
            </View>
            <Switch
              value={settings.alwaysAlertSalesforce}
              onValueChange={(v) =>
                onUpdateSettings({ ...settings, alwaysAlertSalesforce: v })
              }
              trackColor={{ false: COLORS.surfaceSoft, true: COLORS.primaryDark }}
              thumbColor={settings.alwaysAlertSalesforce ? COLORS.salesforce : '#CBD5E1'}
            />
          </View>

          <View style={styles.switchRow}>
            <View style={{ flex: 1 }}>
              <Text style={styles.rowTitle}>Toujours m’alerter si attaquée (CISA KEV)</Text>
              <Text style={styles.rowSub}>Failles déjà exploitées activement par des pirates.</Text>
            </View>
            <Switch
              value={settings.alwaysAlertExploited}
              onValueChange={(v) =>
                onUpdateSettings({ ...settings, alwaysAlertExploited: v })
              }
              trackColor={{ false: COLORS.surfaceSoft, true: COLORS.primaryDark }}
              thumbColor={settings.alwaysAlertExploited ? COLORS.danger : '#CBD5E1'}
            />
          </View>

          <Pressable style={styles.primaryBtn} onPress={handleTestNotification}>
            <Ionicons name="notifications-outline" size={18} color="#06121F" />
            <Text style={styles.primaryBtnText}>Envoyer une notification de test</Text>
          </Pressable>

          <Text style={styles.metaNote}>
            Actualisation en arrière-plan iOS :{' '}
            {backgroundSyncActive ? 'Active (gérée par iOS)' : 'En attente d’un appareil iOS natif'}
          </Text>
        </View>

        {/* Watch keywords */}
        <View style={styles.card}>
          <Text style={styles.sectionTitle}>Mots-clés surveillés</Text>
          <Text style={styles.rowSub}>
            Vous recevrez une notification dès qu’une faille mentionne un de ces produits.
          </Text>
          <View style={styles.inlineRow}>
            <TextInput
              style={[styles.input, { flex: 1 }]}
              placeholder="Ajouter (ex : Cisco, Apple, Slack...)"
              placeholderTextColor={COLORS.textMuted}
              value={newKeyword}
              onChangeText={setNewKeyword}
              onSubmitEditing={handleAddKeyword}
            />
            <Pressable style={styles.smallBtn} onPress={handleAddKeyword}>
              <Text style={styles.smallBtnText}>Ajouter</Text>
            </Pressable>
          </View>
          <View style={styles.tagsWrap}>
            {settings.watchKeywords.map((kw) => (
              <Pressable
                key={kw}
                style={styles.tag}
                onPress={() => handleRemoveKeyword(kw)}
              >
                <Text style={styles.tagText}>{kw}</Text>
                <Ionicons name="close" size={14} color={COLORS.primary} />
              </Pressable>
            ))}
          </View>
        </View>

        {/* Built-in sources */}
        <View style={styles.card}>
          <Text style={styles.sectionTitle}>Sources intégrées</Text>
          {(
            [
              ['cyber_canada', 'Centre cyber Canada 🇨🇦', 'Alertes et avis officiels canadiens en français (cyber.gc.ca)'],
              ['cisa_kev', 'CISA KEV', 'Failles activement attaquées dans le monde'],
              ['salesforce_trust', 'Salesforce Trust', 'Pannes et incidents Salesforce en direct'],
              ['salesforce_cve', 'Salesforce Sécurité', 'Failles touchant Salesforce, MuleSoft, Tableau'],
              ['cert_fr', 'CERT-FR / ANSSI', 'Alertes officielles en français (France)'],
              ['nvd_cve', 'NVD / NIST CVE', 'Nouvelles failles mondiales récentes'],
            ] as const
          ).map(([key, title, desc]) => (
            <View key={key} style={styles.switchRow}>
              <View style={{ flex: 1 }}>
                <Text style={styles.rowTitle}>{title}</Text>
                <Text style={styles.rowSub}>{desc}</Text>
              </View>
              <Switch
                value={settings.sources[key]}
                onValueChange={() => toggleSource(key)}
                trackColor={{ false: COLORS.surfaceSoft, true: COLORS.primaryDark }}
                thumbColor={settings.sources[key] ? COLORS.primary : '#CBD5E1'}
              />
            </View>
          ))}
        </View>

        {/* Custom RSS feeds */}
        <View style={styles.card}>
          <Text style={styles.sectionTitle}>Mes flux RSS personnalisés</Text>
          <Text style={styles.rowSub}>
            Ajoutez n’importe quel flux RSS ou Atom (ex : BleepingComputer, The Hacker News...).
          </Text>
          <TextInput
            style={styles.input}
            placeholder="Nom du flux (ex : BleepingComputer)"
            placeholderTextColor={COLORS.textMuted}
            value={feedName}
            onChangeText={setFeedName}
          />
          <TextInput
            style={styles.input}
            placeholder="URL RSS (https://...)"
            placeholderTextColor={COLORS.textMuted}
            value={feedUrl}
            onChangeText={setFeedUrl}
            autoCapitalize="none"
          />
          <Pressable style={styles.secondaryBtn} onPress={handleAddFeed}>
            <Ionicons name="add-circle-outline" size={18} color={COLORS.primary} />
            <Text style={styles.secondaryBtnText}>Ajouter ce flux RSS</Text>
          </Pressable>

          {settings.customFeeds.map((f) => (
            <View key={f.id} style={styles.feedRow}>
              <View style={{ flex: 1 }}>
                <Text style={styles.rowTitle}>{f.name}</Text>
                <Text style={styles.rowSub} numberOfLines={1}>
                  {f.url}
                </Text>
              </View>
              <Pressable onPress={() => handleRemoveFeed(f.id)} hitSlop={8}>
                <Ionicons name="trash-outline" size={18} color={COLORS.danger} />
              </Pressable>
            </View>
          ))}
        </View>

        {/* Local OSINT API Keys */}
        <View style={styles.card}>
          <Text style={styles.sectionTitle}>Clés API OSINT (Optionnel)</Text>
          <Text style={styles.rowSub}>
            Stockées uniquement dans le Trousseau chiffré de votre iPhone (SecureStore). Laissez vide si vous n’en avez pas.
          </Text>

          <Text style={styles.fieldLabel}>VirusTotal API Key</Text>
          <TextInput
            style={styles.input}
            secureTextEntry
            value={vtKey}
            onChangeText={setVtKey}
            placeholder="Clé gratuite VirusTotal (optionnel)"
            placeholderTextColor={COLORS.textMuted}
            autoCapitalize="none"
          />

          <Text style={styles.fieldLabel}>AbuseIPDB API Key</Text>
          <TextInput
            style={styles.input}
            secureTextEntry
            value={abuseKey}
            onChangeText={setAbuseKey}
            placeholder="Clé gratuite AbuseIPDB (optionnel)"
            placeholderTextColor={COLORS.textMuted}
            autoCapitalize="none"
          />

          <Text style={styles.fieldLabel}>Shodan API Key</Text>
          <TextInput
            style={styles.input}
            secureTextEntry
            value={shodanKey}
            onChangeText={setShodanKey}
            placeholder="Clé Shodan (optionnel)"
            placeholderTextColor={COLORS.textMuted}
            autoCapitalize="none"
          />

          <Pressable style={styles.primaryBtn} onPress={handleSaveKeys}>
            <Ionicons name="lock-closed-outline" size={18} color="#06121F" />
            <Text style={styles.primaryBtnText}>Enregistrer dans le Trousseau local</Text>
          </Pressable>
        </View>

        {/* Privacy & Cache */}
        <View style={styles.card}>
          <Text style={styles.sectionTitle}>Confidentialité & Données</Text>
          <Text style={styles.rowSub}>
            SecuPoche fonctionne 100% localement sur votre iPhone : aucun compte à créer, aucune publicité, aucun serveur intermédiaire.
          </Text>
          <Pressable
            style={[styles.secondaryBtn, { borderColor: COLORS.danger }]}
            onPress={async () => {
              await onClearCache();
              showNotice('Cache local vidé.');
            }}
          >
            <Ionicons name="trash-outline" size={18} color={COLORS.danger} />
            <Text style={[styles.secondaryBtnText, { color: COLORS.danger }]}>
              Vider le cache local des alertes
            </Text>
          </Pressable>
        </View>
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: COLORS.bg },
  header: { paddingHorizontal: 18, paddingTop: 10, paddingBottom: 10 },
  headerTitle: { fontSize: 26, fontWeight: '800', color: COLORS.text, letterSpacing: -0.5 },
  headerSubtitle: { fontSize: 12.5, color: COLORS.textSecondary, marginTop: 2 },
  feedbackBar: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    marginHorizontal: 18,
    marginBottom: 10,
    backgroundColor: COLORS.primarySoft,
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 9,
  },
  feedbackText: { flex: 1, fontSize: 12.5, fontWeight: '600', color: COLORS.primary },
  scrollContent: { paddingHorizontal: 18, paddingBottom: 40, gap: 14 },
  card: {
    backgroundColor: COLORS.surface,
    borderRadius: 16,
    padding: 15,
    borderWidth: 1,
    borderColor: COLORS.border,
    gap: 11,
  },
  sectionTitle: { fontSize: 16.5, fontWeight: '800', color: COLORS.text },
  switchRow: { flexDirection: 'row', alignItems: 'center', gap: 12 },
  rowTitle: { fontSize: 14, fontWeight: '700', color: COLORS.text },
  rowSub: { fontSize: 12.5, color: COLORS.textSecondary, lineHeight: 17, marginTop: 2 },
  fieldLabel: { fontSize: 12.5, fontWeight: '700', color: COLORS.textSecondary, marginTop: 2 },
  pillRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  pillBtn: {
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 10,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  pillBtnActive: { backgroundColor: COLORS.primary, borderColor: COLORS.primary },
  pillText: { fontSize: 12.5, fontWeight: '700', color: COLORS.textSecondary },
  pillTextActive: { color: '#06121F' },
  primaryBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    backgroundColor: COLORS.primary,
    borderRadius: 12,
    paddingVertical: 12,
  },
  primaryBtnText: { fontSize: 14, fontWeight: '800', color: '#06121F' },
  secondaryBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingVertical: 11,
  },
  secondaryBtnText: { fontSize: 13.5, fontWeight: '700', color: COLORS.text },
  metaNote: { fontSize: 11.5, color: COLORS.textMuted, textAlign: 'center' },
  inlineRow: { flexDirection: 'row', gap: 8, alignItems: 'center' },
  input: {
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingHorizontal: 12,
    paddingVertical: 10,
    color: COLORS.text,
    fontSize: 14,
  },
  smallBtn: {
    backgroundColor: COLORS.primary,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
  },
  smallBtnText: { color: '#06121F', fontWeight: '800', fontSize: 13 },
  tagsWrap: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  tag: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    backgroundColor: COLORS.primarySoft,
    paddingHorizontal: 11,
    paddingVertical: 6,
    borderRadius: 16,
  },
  tagText: { fontSize: 12.5, fontWeight: '700', color: COLORS.primary },
  feedRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    backgroundColor: COLORS.surfaceElevated,
    padding: 10,
    borderRadius: 10,
  },
});
