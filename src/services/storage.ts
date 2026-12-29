import AsyncStorage from '@react-native-async-storage/async-storage';
import * as SecureStore from 'expo-secure-store';
import { Platform } from 'react-native';
import { AppSettings, OsintApiKeys, SecurityAlert } from '../types';

const KEYS = {
  SETTINGS: 'secupoche_settings_v1',
  ALERTS_CACHE: 'secupoche_alerts_cache_v1',
  LAST_SYNC: 'secupoche_last_sync_v1',
  FAVORITES: 'secupoche_favorites_v1',
  SEEN_ALERT_IDS: 'secupoche_seen_alert_ids_v1',
  PLAYBOOK_PROGRESS: 'secupoche_playbook_progress_v1',
  OSINT_KEYS_WEB_FALLBACK: 'secupoche_osint_keys_fallback_v1',
};

const SECURE_KEY_PREFIX = 'secupoche_key_';

export const DEFAULT_SETTINGS: AppSettings = {
  notificationsEnabled: true,
  notificationThreshold: 'high',
  alwaysAlertSalesforce: true,
  alwaysAlertExploited: true,
  watchKeywords: ['Salesforce', 'iPhone', 'Windows', 'Fortinet', 'Microsoft', 'Chrome'],
  refreshIntervalMinutes: 30,
  sources: {
    cisa_kev: true,
    nvd_cve: true,
    salesforce_trust: true,
    salesforce_cve: true,
    cert_fr: true,
    cyber_canada: true,
  },
  customFeeds: [],
  simpleModeDefault: true,
};

export const DEFAULT_OSINT_KEYS: OsintApiKeys = {
  virustotal: '',
  abuseipdb: '',
  shodan: '',
};

export async function loadSettings(): Promise<AppSettings> {
  try {
    const raw = await AsyncStorage.getItem(KEYS.SETTINGS);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return {
      ...DEFAULT_SETTINGS,
      ...parsed,
      sources: {
        ...DEFAULT_SETTINGS.sources,
        ...(parsed.sources ?? {}),
      },
      customFeeds: Array.isArray(parsed.customFeeds) ? parsed.customFeeds : [],
      watchKeywords: Array.isArray(parsed.watchKeywords)
        ? parsed.watchKeywords
        : DEFAULT_SETTINGS.watchKeywords,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export async function saveSettings(settings: AppSettings): Promise<void> {
  await AsyncStorage.setItem(KEYS.SETTINGS, JSON.stringify(settings));
}

export async function loadCachedAlerts(): Promise<SecurityAlert[]> {
  try {
    const raw = await AsyncStorage.getItem(KEYS.ALERTS_CACHE);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export async function saveCachedAlerts(alerts: SecurityAlert[]): Promise<void> {
  await AsyncStorage.setItem(KEYS.ALERTS_CACHE, JSON.stringify(alerts.slice(0, 200)));
  await AsyncStorage.setItem(KEYS.LAST_SYNC, new Date().toISOString());
}

export async function loadLastSync(): Promise<string | null> {
  try {
    return await AsyncStorage.getItem(KEYS.LAST_SYNC);
  } catch {
    return null;
  }
}

export async function loadFavoriteIds(): Promise<string[]> {
  try {
    const raw = await AsyncStorage.getItem(KEYS.FAVORITES);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

export async function saveFavoriteIds(ids: string[]): Promise<void> {
  await AsyncStorage.setItem(KEYS.FAVORITES, JSON.stringify(ids));
}

export async function loadSeenAlertIds(): Promise<string[]> {
  try {
    const raw = await AsyncStorage.getItem(KEYS.SEEN_ALERT_IDS);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

export async function saveSeenAlertIds(ids: string[]): Promise<void> {
  await AsyncStorage.setItem(KEYS.SEEN_ALERT_IDS, JSON.stringify(ids.slice(-500)));
}

export async function loadPlaybookProgress(): Promise<Record<string, boolean>> {
  try {
    const raw = await AsyncStorage.getItem(KEYS.PLAYBOOK_PROGRESS);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

export async function savePlaybookProgress(progress: Record<string, boolean>): Promise<void> {
  await AsyncStorage.setItem(KEYS.PLAYBOOK_PROGRESS, JSON.stringify(progress));
}

export async function loadOsintKeys(): Promise<OsintApiKeys> {
  if (Platform.OS === 'web') {
    try {
      const raw = await AsyncStorage.getItem(KEYS.OSINT_KEYS_WEB_FALLBACK);
      return raw ? { ...DEFAULT_OSINT_KEYS, ...JSON.parse(raw) } : DEFAULT_OSINT_KEYS;
    } catch {
      return DEFAULT_OSINT_KEYS;
    }
  }

  try {
    const [virustotal, abuseipdb, shodan] = await Promise.all([
      SecureStore.getItemAsync(`${SECURE_KEY_PREFIX}vt`),
      SecureStore.getItemAsync(`${SECURE_KEY_PREFIX}abuse`),
      SecureStore.getItemAsync(`${SECURE_KEY_PREFIX}shodan`),
    ]);
    return {
      virustotal: virustotal ?? '',
      abuseipdb: abuseipdb ?? '',
      shodan: shodan ?? '',
    };
  } catch {
    return DEFAULT_OSINT_KEYS;
  }
}

export async function saveOsintKeys(keys: OsintApiKeys): Promise<void> {
  if (Platform.OS === 'web') {
    await AsyncStorage.setItem(KEYS.OSINT_KEYS_WEB_FALLBACK, JSON.stringify(keys));
    return;
  }

  const setOrDelete = async (key: string, value: string) => {
    const clean = value.trim();
    if (clean) {
      await SecureStore.setItemAsync(key, clean);
    } else {
      await SecureStore.deleteItemAsync(key);
    }
  };

  await Promise.all([
    setOrDelete(`${SECURE_KEY_PREFIX}vt`, keys.virustotal),
    setOrDelete(`${SECURE_KEY_PREFIX}abuse`, keys.abuseipdb),
    setOrDelete(`${SECURE_KEY_PREFIX}shodan`, keys.shodan),
  ]);
}

export async function clearLocalCache(): Promise<void> {
  await AsyncStorage.multiRemove([
    KEYS.ALERTS_CACHE,
    KEYS.LAST_SYNC,
    KEYS.SEEN_ALERT_IDS,
  ]);
}
