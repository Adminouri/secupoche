import { Ionicons } from '@expo/vector-icons';
import { StatusBar } from 'expo-status-bar';
import React, { useCallback, useEffect, useState } from 'react';
import { Platform, Pressable, StyleSheet, Text, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { AlertesScreen } from './src/screens/AlertesScreen';
import { GuidesScreen } from './src/screens/GuidesScreen';
import { OutilsScreen } from './src/screens/OutilsScreen';
import { ReglagesScreen } from './src/screens/ReglagesScreen';
import { syncAllFeeds } from './src/services/feedsService';
import {
  notifyNewAlerts,
  registerBackgroundSecuritySync,
  requestNotificationPermissions,
} from './src/services/notificationsService';
import {
  clearLocalCache,
  DEFAULT_OSINT_KEYS,
  DEFAULT_SETTINGS,
  loadCachedAlerts,
  loadFavoriteIds,
  loadLastSync,
  loadOsintKeys,
  loadPlaybookProgress,
  loadSettings,
  saveCachedAlerts,
  saveFavoriteIds,
  saveOsintKeys,
  savePlaybookProgress,
  saveSettings,
} from './src/services/storage';
import { COLORS } from './src/theme/colors';
import { AppSettings, OsintApiKeys, SecurityAlert } from './src/types';

type TabId = 'alertes' | 'outils' | 'guides' | 'reglages';

const TABS: Array<{
  id: TabId;
  label: string;
  icon: keyof typeof Ionicons.glyphMap;
  iconActive: keyof typeof Ionicons.glyphMap;
}> = [
  { id: 'alertes', label: 'Alertes', icon: 'shield-outline', iconActive: 'shield' },
  { id: 'outils', label: 'Outils', icon: 'construct-outline', iconActive: 'construct' },
  { id: 'guides', label: 'Guides', icon: 'book-outline', iconActive: 'book' },
  { id: 'reglages', label: 'Réglages', icon: 'settings-outline', iconActive: 'settings' },
];

function SecuPocheApp() {
  const [activeTab, setActiveTab] = useState<TabId>('alertes');
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [osintKeys, setOsintKeys] = useState<OsintApiKeys>(DEFAULT_OSINT_KEYS);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [favoriteIds, setFavoriteIds] = useState<string[]>([]);
  const [playbookProgress, setPlaybookProgress] = useState<Record<string, boolean>>({});
  const [lastSync, setLastSync] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [bgSyncActive, setBgSyncActive] = useState<boolean>(false);

  const performSync = useCallback(async (currentSettings: AppSettings) => {
    setLoading(true);
    try {
      const report = await syncAllFeeds(currentSettings);
      setAlerts(report.alerts);

      if (!report.usedOfflineFallback) {
        await saveCachedAlerts(report.alerts);
        setLastSync(new Date().toISOString());
        await notifyNewAlerts(report.alerts, currentSettings);
        if (report.failedSources.length > 0) {
          setStatusBanner(
            `Synchronisé (${report.succeededSources.join(', ')}). Temporairement indisponible : ${report.failedSources.join(', ')}.`
          );
        } else {
          setStatusBanner(null);
        }
      } else {
        setStatusBanner(
          Platform.OS === 'web'
            ? 'Mode aperçu web : certaines sources bloquent les navigateurs (CORS). Sur votre iPhone, les 5 sources se synchronisent directement.'
            : 'Mode hors-ligne : impossible de joindre Internet. Affichage des exemples locaux.'
        );
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let mounted = true;
    (async () => {
      const [loadedSettings, cached, syncDate, favs, keys, progress] =
        await Promise.all([
          loadSettings(),
          loadCachedAlerts(),
          loadLastSync(),
          loadFavoriteIds(),
          loadOsintKeys(),
          loadPlaybookProgress(),
        ]);

      if (!mounted) return;
      setSettings(loadedSettings);
      setFavoriteIds(favs);
      setOsintKeys(keys);
      setPlaybookProgress(progress);
      if (cached.length > 0) {
        setAlerts(cached);
        setLastSync(syncDate);
      }

      if (loadedSettings.notificationsEnabled && Platform.OS !== 'web') {
        await requestNotificationPermissions();
        const ok = await registerBackgroundSecuritySync(
          loadedSettings.refreshIntervalMinutes
        );
        if (mounted) setBgSyncActive(ok);
      }

      await performSync(loadedSettings);
    })();
    return () => {
      mounted = false;
    };
  }, [performSync]);

  const handleUpdateSettings = async (next: AppSettings) => {
    setSettings(next);
    await saveSettings(next);
    if (next.notificationsEnabled && Platform.OS !== 'web') {
      await requestNotificationPermissions();
      const ok = await registerBackgroundSecuritySync(next.refreshIntervalMinutes);
      setBgSyncActive(ok);
    }
  };

  const handleSaveOsintKeys = async (next: OsintApiKeys) => {
    setOsintKeys(next);
    await saveOsintKeys(next);
  };

  const handleToggleFavorite = async (id: string) => {
    const next = favoriteIds.includes(id)
      ? favoriteIds.filter((f) => f !== id)
      : [...favoriteIds, id];
    setFavoriteIds(next);
    await saveFavoriteIds(next);
  };

  const handleToggleStep = async (stepId: string) => {
    const next = { ...playbookProgress, [stepId]: !playbookProgress[stepId] };
    setPlaybookProgress(next);
    await savePlaybookProgress(next);
  };

  const handleResetPlaybook = async (stepIds: string[]) => {
    const next = { ...playbookProgress };
    for (const id of stepIds) delete next[id];
    setPlaybookProgress(next);
    await savePlaybookProgress(next);
  };

  const handleClearCache = async () => {
    await clearLocalCache();
    setAlerts([]);
    setLastSync(null);
    await performSync(settings);
  };

  const urgentCount = alerts.filter((a) => a.severity === 'critical').length;

  return (
    <SafeAreaView style={styles.safeArea} edges={['top', 'bottom']}>
      <StatusBar style="light" />
      <View style={styles.content}>
        {activeTab === 'alertes' && (
          <AlertesScreen
            alerts={alerts}
            favoriteIds={favoriteIds}
            loading={loading}
            lastSync={lastSync}
            statusBanner={statusBanner}
            onRefresh={() => performSync(settings)}
            onToggleFavorite={handleToggleFavorite}
          />
        )}
        {activeTab === 'outils' && <OutilsScreen osintKeys={osintKeys} />}
        {activeTab === 'guides' && (
          <GuidesScreen
            playbookProgress={playbookProgress}
            onToggleStep={handleToggleStep}
            onResetPlaybook={handleResetPlaybook}
          />
        )}
        {activeTab === 'reglages' && (
          <ReglagesScreen
            settings={settings}
            osintKeys={osintKeys}
            backgroundSyncActive={bgSyncActive}
            onUpdateSettings={handleUpdateSettings}
            onSaveOsintKeys={handleSaveOsintKeys}
            onClearCache={handleClearCache}
          />
        )}
      </View>

      {/* Bottom iOS Tab Bar */}
      <View style={styles.tabBar}>
        {TABS.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <Pressable
              key={tab.id}
              style={styles.tabBtn}
              onPress={() => setActiveTab(tab.id)}
            >
              <View style={styles.iconWrap}>
                <Ionicons
                  name={active ? tab.iconActive : tab.icon}
                  size={23}
                  color={active ? COLORS.primary : COLORS.textMuted}
                />
                {tab.id === 'alertes' && urgentCount > 0 && (
                  <View style={styles.badgeDot}>
                    <Text style={styles.badgeDotText}>
                      {urgentCount > 99 ? '99' : urgentCount}
                    </Text>
                  </View>
                )}
              </View>
              <Text style={[styles.tabLabel, active && styles.tabLabelActive]}>
                {tab.label}
              </Text>
            </Pressable>
          );
        })}
      </View>
    </SafeAreaView>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <SecuPocheApp />
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  safeArea: { flex: 1, backgroundColor: COLORS.bg },
  content: { flex: 1 },
  tabBar: {
    flexDirection: 'row',
    backgroundColor: COLORS.surface,
    borderTopWidth: 1,
    borderTopColor: COLORS.border,
    paddingTop: 8,
    paddingBottom: 6,
  },
  tabBtn: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 3 },
  iconWrap: { position: 'relative' },
  badgeDot: {
    position: 'absolute',
    top: -4,
    right: -11,
    minWidth: 18,
    height: 16,
    borderRadius: 8,
    backgroundColor: COLORS.danger,
    alignItems: 'center',
    justifyContent: 'center',
    paddingHorizontal: 4,
  },
  badgeDotText: { color: '#FFFFFF', fontSize: 10, fontWeight: '800' },
  tabLabel: { fontSize: 11, fontWeight: '600', color: COLORS.textMuted },
  tabLabelActive: { color: COLORS.primary, fontWeight: '800' },
});
