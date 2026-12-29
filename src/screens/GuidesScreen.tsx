import { Ionicons } from '@expo/vector-icons';
import * as Clipboard from 'expo-clipboard';
import React, { useState } from 'react';
import {
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import { CHEAT_SHEETS, INCIDENT_PLAYBOOKS } from '../data/guidesData';
import { COLORS } from '../theme/colors';
import { CheatSheetSection } from '../types';

interface Props {
  playbookProgress: Record<string, boolean>;
  onToggleStep: (stepId: string) => void;
  onResetPlaybook: (stepIds: string[]) => void;
}

export function GuidesScreen({
  playbookProgress,
  onToggleStep,
  onResetPlaybook,
}: Props) {
  const [segment, setSegment] = useState<'playbooks' | 'cheats'>('playbooks');
  const [expandedPlaybook, setExpandedPlaybook] = useState<string>('compromised_account');
  const [cheatCategory, setCheatCategory] =
    useState<CheatSheetSection['category']>('salesforce');
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const handleCopy = async (cmd: string) => {
    await Clipboard.setStringAsync(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 1600);
  };

  const activeSheet = CHEAT_SHEETS.find((c) => c.category === cheatCategory) ?? CHEAT_SHEETS[0];

  return (
    <View style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.headerTitle}>Guides Hors-Ligne</Text>
        <Text style={styles.headerSubtitle}>
          Checklists d’urgence, commandes & glossaire sans Internet
        </Text>
      </View>

      {/* Segmented control */}
      <View style={styles.segmentWrap}>
        <Pressable
          style={[styles.segmentBtn, segment === 'playbooks' && styles.segmentActive]}
          onPress={() => setSegment('playbooks')}
        >
          <Text
            style={[
              styles.segmentText,
              segment === 'playbooks' && styles.segmentTextActive,
            ]}
          >
            Plans d’urgence
          </Text>
        </Pressable>
        <Pressable
          style={[styles.segmentBtn, segment === 'cheats' && styles.segmentActive]}
          onPress={() => setSegment('cheats')}
        >
          <Text
            style={[
              styles.segmentText,
              segment === 'cheats' && styles.segmentTextActive,
            ]}
          >
            Fiches & Glossaire
          </Text>
        </Pressable>
      </View>

      {copiedCmd && (
        <View style={styles.toast}>
          <Ionicons name="checkmark-circle" size={16} color={COLORS.success} />
          <Text style={styles.toastText}>Copié dans le presse-papiers</Text>
        </View>
      )}

      {segment === 'playbooks' ? (
        <ScrollView contentContainerStyle={styles.scrollContent}>
          {INCIDENT_PLAYBOOKS.map((pb) => {
            const isOpen = expandedPlaybook === pb.id;
            const doneCount = pb.steps.filter((s) => playbookProgress[s.id]).length;
            const urgencyColor =
              pb.urgency === 'urgent'
                ? COLORS.danger
                : pb.urgency === 'important'
                  ? COLORS.warning
                  : COLORS.primary;

            return (
              <View key={pb.id} style={styles.card}>
                <Pressable
                  style={styles.pbHeader}
                  onPress={() => setExpandedPlaybook(isOpen ? '' : pb.id)}
                >
                  <View style={{ flex: 1 }}>
                    <View style={styles.badgeRow}>
                      <View style={[styles.badge, { backgroundColor: `${urgencyColor}22` }]}>
                        <Text style={[styles.badgeText, { color: urgencyColor }]}>
                          {pb.urgency === 'urgent'
                            ? 'Urgence immédiate'
                            : pb.urgency === 'important'
                              ? 'À traiter vite'
                              : 'Prévention'}
                        </Text>
                      </View>
                      <Text style={styles.metaText}>
                        {doneCount}/{pb.steps.length} fait · ~{pb.estimatedTime}
                      </Text>
                    </View>
                    <Text style={styles.pbTitle}>{pb.title}</Text>
                    <Text style={styles.pbSub}>{pb.subtitle}</Text>
                  </View>
                  <Ionicons
                    name={isOpen ? 'chevron-up' : 'chevron-down'}
                    size={20}
                    color={COLORS.textSecondary}
                  />
                </Pressable>

                {isOpen && (
                  <View style={styles.stepsWrap}>
                    {pb.steps.map((step, idx) => {
                      const checked = Boolean(playbookProgress[step.id]);
                      return (
                        <Pressable
                          key={step.id}
                          style={[styles.stepCard, checked && styles.stepCardDone]}
                          onPress={() => onToggleStep(step.id)}
                        >
                          <Ionicons
                            name={checked ? 'checkbox' : 'square-outline'}
                            size={22}
                            color={checked ? COLORS.success : COLORS.primary}
                          />
                          <View style={{ flex: 1 }}>
                            <Text style={[styles.stepTitle, checked && styles.stepTitleDone]}>
                              {idx + 1}. {step.title}
                            </Text>
                            <Text style={styles.stepDetail}>{step.detail}</Text>
                          </View>
                        </Pressable>
                      );
                    })}

                    {doneCount > 0 && (
                      <Pressable
                        style={styles.resetBtn}
                        onPress={() => onResetPlaybook(pb.steps.map((s) => s.id))}
                      >
                        <Ionicons name="refresh-outline" size={16} color={COLORS.textSecondary} />
                        <Text style={styles.resetText}>Réinitialiser cette checklist</Text>
                      </Pressable>
                    )}
                  </View>
                )}
              </View>
            );
          })}
        </ScrollView>
      ) : (
        <View style={{ flex: 1 }}>
          <View style={styles.chipsWrap}>
            <ScrollView
              horizontal
              showsHorizontalScrollIndicator={false}
              contentContainerStyle={styles.chipsList}
            >
              {(
                [
                  ['salesforce', 'Salesforce'],
                  ['linux', 'Linux'],
                  ['windows', 'Windows / PS'],
                  ['glossary', 'Mots simples'],
                ] as const
              ).map(([cat, label]) => {
                const active = cheatCategory === cat;
                return (
                  <Pressable
                    key={cat}
                    style={[styles.chip, active && styles.chipActive]}
                    onPress={() => setCheatCategory(cat)}
                  >
                    <Text style={[styles.chipText, active && styles.chipTextActive]}>
                      {label}
                    </Text>
                  </Pressable>
                );
              })}
            </ScrollView>
          </View>

          <ScrollView contentContainerStyle={styles.scrollContent}>
            <Text style={styles.sheetTitle}>{activeSheet.title}</Text>
            <Text style={styles.sheetSub}>{activeSheet.subtitle}</Text>

            {activeSheet.items.map((item, idx) => (
              <View key={idx} style={styles.cheatCard}>
                <View style={styles.cheatTop}>
                  <Text
                    style={
                      activeSheet.category === 'glossary'
                        ? styles.glossaryTerm
                        : styles.commandText
                    }
                    selectable
                  >
                    {item.command}
                  </Text>
                  {activeSheet.category !== 'glossary' && (
                    <Pressable
                      onPress={() => handleCopy(item.command)}
                      style={styles.copyIconBtn}
                    >
                      <Ionicons name="copy-outline" size={16} color={COLORS.primary} />
                    </Pressable>
                  )}
                </View>
                <Text style={styles.plainExp}>{item.plainExplanation}</Text>
              </View>
            ))}
          </ScrollView>
        </View>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: COLORS.bg },
  header: { paddingHorizontal: 18, paddingTop: 10, paddingBottom: 10 },
  headerTitle: { fontSize: 26, fontWeight: '800', color: COLORS.text, letterSpacing: -0.5 },
  headerSubtitle: { fontSize: 12.5, color: COLORS.textSecondary, marginTop: 2 },
  segmentWrap: {
    flexDirection: 'row',
    marginHorizontal: 18,
    marginBottom: 12,
    backgroundColor: COLORS.surface,
    borderRadius: 12,
    padding: 4,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  segmentBtn: {
    flex: 1,
    paddingVertical: 9,
    borderRadius: 9,
    alignItems: 'center',
  },
  segmentActive: { backgroundColor: COLORS.primary },
  segmentText: { fontSize: 13.5, fontWeight: '700', color: COLORS.textSecondary },
  segmentTextActive: { color: '#06121F' },
  toast: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    marginHorizontal: 18,
    marginBottom: 8,
    backgroundColor: COLORS.successSoft,
    borderRadius: 10,
    paddingVertical: 7,
  },
  toastText: { color: COLORS.success, fontSize: 12.5, fontWeight: '700' },
  scrollContent: { paddingHorizontal: 18, paddingBottom: 32, gap: 12 },
  card: {
    backgroundColor: COLORS.surface,
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  pbHeader: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  badgeRow: { flexDirection: 'row', alignItems: 'center', gap: 8, marginBottom: 6 },
  badge: { paddingHorizontal: 8, paddingVertical: 3, borderRadius: 8 },
  badgeText: { fontSize: 11.5, fontWeight: '800' },
  metaText: { fontSize: 12, color: COLORS.textMuted },
  pbTitle: { fontSize: 16, fontWeight: '800', color: COLORS.text },
  pbSub: { fontSize: 13, color: COLORS.textSecondary, marginTop: 3, lineHeight: 18 },
  stepsWrap: { marginTop: 12, gap: 8 },
  stepCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: 10,
    backgroundColor: COLORS.surfaceElevated,
    borderRadius: 12,
    padding: 11,
  },
  stepCardDone: { opacity: 0.7 },
  stepTitle: { fontSize: 13.5, fontWeight: '700', color: COLORS.text },
  stepTitleDone: { textDecorationLine: 'line-through', color: COLORS.textSecondary },
  stepDetail: { fontSize: 12.5, color: COLORS.textSecondary, marginTop: 3, lineHeight: 18 },
  resetBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    paddingVertical: 8,
  },
  resetText: { fontSize: 12.5, color: COLORS.textSecondary, fontWeight: '600' },
  chipsWrap: { marginBottom: 10 },
  chipsList: { paddingHorizontal: 18, gap: 8 },
  chip: {
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 20,
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  chipActive: { backgroundColor: COLORS.primary, borderColor: COLORS.primary },
  chipText: { fontSize: 13, fontWeight: '700', color: COLORS.textSecondary },
  chipTextActive: { color: '#06121F' },
  sheetTitle: { fontSize: 18, fontWeight: '800', color: COLORS.text },
  sheetSub: { fontSize: 13, color: COLORS.textSecondary, marginBottom: 4 },
  cheatCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 14,
    padding: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
    gap: 8,
  },
  cheatTop: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 },
  commandText: {
    flex: 1,
    fontSize: 13,
    fontWeight: '700',
    color: COLORS.primary,
    fontFamily: 'Courier',
    lineHeight: 19,
  },
  glossaryTerm: {
    flex: 1,
    fontSize: 15,
    fontWeight: '800',
    color: COLORS.primary,
  },
  copyIconBtn: {
    width: 32,
    height: 32,
    borderRadius: 8,
    backgroundColor: COLORS.primarySoft,
    alignItems: 'center',
    justifyContent: 'center',
  },
  plainExp: { fontSize: 13.5, color: COLORS.text, lineHeight: 19 },
});
