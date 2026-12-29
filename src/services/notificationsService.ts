import * as BackgroundTask from 'expo-background-task';
import * as Notifications from 'expo-notifications';
import * as TaskManager from 'expo-task-manager';
import { Platform } from 'react-native';
import { SEVERITY_META } from '../theme/colors';
import { AppSettings, SecurityAlert } from '../types';
import { syncAllFeeds } from './feedsService';
import {
  loadSeenAlertIds,
  loadSettings,
  saveCachedAlerts,
  saveSeenAlertIds,
} from './storage';

export const BACKGROUND_SYNC_TASK = 'SECUPOCHE_BACKGROUND_SECURITY_SYNC';

Notifications.setNotificationHandler({
  handleNotification: async () => ({
    shouldPlaySound: true,
    shouldSetBadge: true,
    shouldShowBanner: true,
    shouldShowList: true,
  }),
});

export function shouldNotifyForAlert(
  alert: SecurityAlert,
  settings: AppSettings
): boolean {
  if (!settings.notificationsEnabled) return false;
  if (settings.alwaysAlertSalesforce && alert.isSalesforce && alert.severity !== 'info') {
    return true;
  }
  if (settings.alwaysAlertExploited && alert.activelyExploited) {
    return true;
  }

  // Watch keywords match
  const haystack = `${alert.title} ${alert.product ?? ''} ${alert.technicalDetails}`.toLowerCase();
  const keywordMatch = settings.watchKeywords.some(
    (kw) => kw.trim().length >= 2 && haystack.includes(kw.trim().toLowerCase())
  );
  if (keywordMatch && alert.severity !== 'info') {
    return true;
  }

  if (settings.notificationThreshold === 'all') {
    return alert.severity !== 'info';
  }
  if (settings.notificationThreshold === 'high') {
    return alert.severity === 'critical' || alert.severity === 'high';
  }
  return alert.severity === 'critical';
}

export async function requestNotificationPermissions(): Promise<boolean> {
  if (Platform.OS === 'web') return false;
  const current = await Notifications.getPermissionsAsync();
  if (current.status === 'granted') return true;
  const req = await Notifications.requestPermissionsAsync({
    ios: {
      allowAlert: true,
      allowBadge: true,
      allowSound: true,
    },
  });
  return req.status === 'granted';
}

export async function sendLocalAlertNotification(alert: SecurityAlert): Promise<void> {
  if (Platform.OS === 'web') return;
  const sev = SEVERITY_META[alert.severity];
  const prefix = alert.isSalesforce
    ? '☁️ Alerte Salesforce'
    : alert.activelyExploited
      ? '🚨 Faille attaquée'
      : `🛡️ Sécurité (${sev.label})`;

  await Notifications.scheduleNotificationAsync({
    content: {
      title: `${prefix} · ${alert.product || alert.sourceLabel}`,
      body: alert.simpleSummary,
      sound: 'default',
      data: { alertId: alert.id, url: alert.url },
    },
    trigger: null,
  });
}

export async function sendTestNotification(): Promise<{ sent: boolean; message: string }> {
  if (Platform.OS === 'web') {
    return {
      sent: false,
      message:
        "Les notifications iPhone natives s'affichent sur votre iPhone (via Expo Go ou l'app iOS installée).",
    };
  }
  const granted = await requestNotificationPermissions();
  if (!granted) {
    return {
      sent: false,
      message:
        "Autorisation refusée. Activez les notifications dans Réglages iPhone > SecuPoche.",
    };
  }
  await Notifications.scheduleNotificationAsync({
    content: {
      title: '🛡️ SecuPoche · Test réussi !',
      body: 'Vos notifications locales de sécurité et Salesforce fonctionnent sur votre iPhone.',
      sound: 'default',
    },
    trigger: null,
  });
  return {
    sent: true,
    message: 'Notification de test envoyée sur votre iPhone !',
  };
}

export async function notifyNewAlerts(
  alerts: SecurityAlert[],
  settings: AppSettings
): Promise<number> {
  const seen = new Set(await loadSeenAlertIds());
  const isFirstRun = seen.size === 0;

  const newAlerts = alerts.filter((a) => !seen.has(a.id));
  const updatedSeen = [...seen, ...alerts.map((a) => a.id)];
  await saveSeenAlertIds(updatedSeen);

  // Avoid spamming 50 notifications on very first launch
  if (isFirstRun || !settings.notificationsEnabled || Platform.OS === 'web') {
    return 0;
  }

  const eligible = newAlerts.filter((a) => shouldNotifyForAlert(a, settings));
  const toSend = eligible.slice(0, 3);
  for (const alert of toSend) {
    await sendLocalAlertNotification(alert);
  }
  if (eligible.length > 3) {
    await Notifications.scheduleNotificationAsync({
      content: {
        title: `🛡️ +${eligible.length - 3} autres alertes sécurité`,
        body: 'Ouvrez SecuPoche pour voir le résumé simple de toutes les nouvelles failles.',
        sound: 'default',
      },
      trigger: null,
    });
  }
  return eligible.length;
}

if (Platform.OS !== 'web' && !TaskManager.isTaskDefined(BACKGROUND_SYNC_TASK)) {
  TaskManager.defineTask(BACKGROUND_SYNC_TASK, async () => {
    try {
      const settings = await loadSettings();
      const report = await syncAllFeeds(settings);
      if (!report.usedOfflineFallback) {
        await saveCachedAlerts(report.alerts);
        await notifyNewAlerts(report.alerts, settings);
      }
      return BackgroundTask.BackgroundTaskResult.Success;
    } catch {
      return BackgroundTask.BackgroundTaskResult.Failed;
    }
  });
}

export async function registerBackgroundSecuritySync(
  intervalMinutes = 30
): Promise<boolean> {
  if (Platform.OS === 'web') return false;
  try {
    const isRegistered = await TaskManager.isTaskRegisteredAsync(BACKGROUND_SYNC_TASK);
    if (isRegistered) {
      await BackgroundTask.unregisterTaskAsync(BACKGROUND_SYNC_TASK);
    }
    await BackgroundTask.registerTaskAsync(BACKGROUND_SYNC_TASK, {
      minimumInterval: Math.max(15, intervalMinutes),
    });
    return true;
  } catch {
    return false;
  }
}
