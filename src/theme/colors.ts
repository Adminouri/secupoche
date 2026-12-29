import { SeverityLevel } from '../types';

export const COLORS = {
  bg: '#090F1C',
  surface: '#111A2E',
  surfaceElevated: '#17233C',
  surfaceSoft: '#1E2D4A',
  border: '#243554',
  text: '#F1F5F9',
  textSecondary: '#94A3B8',
  textMuted: '#64748B',
  primary: '#38BDF8',
  primaryDark: '#0284C7',
  primarySoft: 'rgba(56, 189, 248, 0.14)',
  salesforce: '#00A1E0',
  salesforceSoft: 'rgba(0, 161, 224, 0.16)',
  danger: '#F43F5E',
  dangerSoft: 'rgba(244, 63, 94, 0.16)',
  warning: '#F59E0B',
  warningSoft: 'rgba(245, 158, 11, 0.16)',
  caution: '#EAB308',
  cautionSoft: 'rgba(234, 179, 8, 0.16)',
  success: '#10B981',
  successSoft: 'rgba(16, 185, 129, 0.16)',
  purple: '#A78BFA',
  purpleSoft: 'rgba(167, 139, 250, 0.16)',
};

export interface SeverityMeta {
  label: string;
  simpleLabel: string;
  color: string;
  bg: string;
  rank: number;
}

export const SEVERITY_META: Record<SeverityLevel, SeverityMeta> = {
  critical: {
    label: 'Critique',
    simpleLabel: 'Urgent · À corriger tout de suite',
    color: '#FB7185',
    bg: 'rgba(244, 63, 94, 0.18)',
    rank: 4,
  },
  high: {
    label: 'Élevée',
    simpleLabel: 'Important · À corriger vite',
    color: '#FBBF24',
    bg: 'rgba(245, 158, 11, 0.18)',
    rank: 3,
  },
  medium: {
    label: 'Moyenne',
    simpleLabel: 'Modéré · À planifier',
    color: '#FDE047',
    bg: 'rgba(234, 179, 8, 0.15)',
    rank: 2,
  },
  low: {
    label: 'Faible',
    simpleLabel: 'Mineur · Risque faible',
    color: '#38BDF8',
    bg: 'rgba(56, 189, 248, 0.15)',
    rank: 1,
  },
  info: {
    label: 'Info',
    simpleLabel: 'Information · À savoir',
    color: '#94A3B8',
    bg: 'rgba(148, 163, 184, 0.15)',
    rank: 0,
  },
};
