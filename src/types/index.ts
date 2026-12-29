export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FeedSourceId =
  | 'cisa_kev'
  | 'nvd_cve'
  | 'salesforce_trust'
  | 'salesforce_cve'
  | 'cert_fr'
  | 'cyber_canada'
  | 'custom_rss';

export interface SecurityAlert {
  id: string;
  source: FeedSourceId;
  sourceLabel: string;
  title: string;
  /** Original technical title or CVE identifier */
  cveId?: string;
  /** Simple French explanation generated for non-jargon understanding */
  simpleSummary: string;
  /** Plain-French actionable steps */
  whatToDo: string[];
  /** Original/technical description */
  technicalDetails: string;
  severity: SeverityLevel;
  /** Optional CVSS score (0.0 - 10.0) */
  cvssScore?: number;
  /** Whether actively exploited in the wild (e.g. CISA KEV) */
  activelyExploited?: boolean;
  /** Whether related to Salesforce ecosystem (Salesforce, MuleSoft, Tableau, Slack) */
  isSalesforce?: boolean;
  /** Vendor / product affected */
  product?: string;
  /** ISO date string */
  publishedAt: string;
  /** Reference URL */
  url?: string;
}

export interface CustomRssFeed {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
}

export interface SourceToggles {
  cisa_kev: boolean;
  nvd_cve: boolean;
  salesforce_trust: boolean;
  salesforce_cve: boolean;
  cert_fr: boolean;
  cyber_canada: boolean;
}

export type NotificationThreshold = 'critical' | 'high' | 'all';

export interface AppSettings {
  notificationsEnabled: boolean;
  notificationThreshold: NotificationThreshold;
  alwaysAlertSalesforce: boolean;
  alwaysAlertExploited: boolean;
  watchKeywords: string[];
  refreshIntervalMinutes: number;
  sources: SourceToggles;
  customFeeds: CustomRssFeed[];
  simpleModeDefault: boolean;
}

export interface OsintApiKeys {
  virustotal: string;
  abuseipdb: string;
  shodan: string;
}

export interface PlaybookStep {
  id: string;
  title: string;
  detail: string;
}

export interface IncidentPlaybook {
  id: string;
  title: string;
  subtitle: string;
  urgency: 'urgent' | 'important' | 'preventive';
  estimatedTime: string;
  steps: PlaybookStep[];
}

export interface CheatSheetItem {
  command: string;
  plainExplanation: string;
  example?: string;
}

export interface CheatSheetSection {
  id: string;
  category: 'linux' | 'windows' | 'salesforce' | 'glossary';
  title: string;
  subtitle: string;
  items: CheatSheetItem[];
}
