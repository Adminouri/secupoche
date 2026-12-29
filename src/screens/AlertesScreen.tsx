import { Ionicons } from '@expo/vector-icons';
import React, { useMemo, useState } from 'react';
import {
  ActivityIndicator,
  FlatList,
  Linking,
  Modal,
  Platform,
  Pressable,
  RefreshControl,
  ScrollView,
  Share,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { COLORS, SEVERITY_META } from '../theme/colors';
import { SecurityAlert } from '../types';
import { formatRelativeFrenchDate } from '../utils/plainFrench';

type FilterChip =
  | 'all'
  | 'urgent'
  | 'salesforce'
  | 'canada'
  | 'exploited'
  | 'certfr'
  | 'favorites';

interface Props {
  alerts: SecurityAlert[];
  favoriteIds: string[];
  loading: boolean;
  lastSync: string | null;
  statusBanner: string | null;
  onRefresh: () => void;
  onToggleFavorite: (id: string) => void;
}

const FILTER_CHIPS: Array<{ id: FilterChip; label: string }> = [
  { id: 'all', label: 'Tout' },
  { id: 'urgent', label: 'Urgent' },
  { id: 'salesforce', label: 'Salesforce' },
  { id: 'canada', label: 'Canada 🇨🇦' },
  { id: 'exploited', label: 'Attaquées' },
  { id: 'certfr', label: 'CERT-FR' },
  { id: 'favorites', label: 'Favoris' },
];

export function AlertesScreen({
  alerts,
  favoriteIds,
  loading,
  lastSync,
  statusBanner,
  onRefresh,
  onToggleFavorite,
}: Props) {
  const [filter, setFilter] = useState<FilterChip>('all');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<SecurityAlert | null>(null);
  const [showTech, setShowTech] = useState(false);

  const favSet = useMemo(() => new Set(favoriteIds), [favoriteIds]);

  const stats = useMemo(() => {
    const urgent = alerts.filter((a) => a.severity === 'critical').length;
    const sf = alerts.filter((a) => a.isSalesforce).length;
    const exploited = alerts.filter((a) => a.activelyExploited).length;
    return { urgent, sf, exploited };
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return alerts.filter((a) => {
      if (filter === 'urgent' && a.severity !== 'critical' && a.severity !== 'high') {
        return false;
      }
      if (filter === 'salesforce' && !a.isSalesforce) return false;
      if (filter === 'canada' && a.source !== 'cyber_canada') return false;
      if (filter === 'exploited' && !a.activelyExploited) return false;
      if (filter === 'certfr' && a.source !== 'cert_fr') return false;
      if (filter === 'favorites' && !favSet.has(a.id)) return false;

      if (q) {
        const hay = `${a.title} ${a.simpleSummary} ${a.product ?? ''} ${a.sourceLabel} ${a.cveId ?? ''}`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    });
  }, [alerts, filter, search, favSet]);

  const handleOpenDetail = (alert: SecurityAlert) => {
    setShowTech(false);
    setSelected(alert);
  };

  const handleShare = async (alert: SecurityAlert) => {
    try {
      await Share.share({
        message: `${alert.title}\n\nEn clair : ${alert.simpleSummary}\n\nQuoi faire :\n- ${alert.whatToDo.join('\n- ')}${alert.url ? `\n\nLien : ${alert.url}` : ''}`,
      });
    } catch {
      // Ignore share cancellation
    }
  };

  const renderCard = ({ item }: { item: SecurityAlert }) => {
    const sev = SEVERITY_META[item.severity];
    const isFav = favSet.has(item.id);

    return (
      <Pressable
        style={({ pressed }) => [styles.card, pressed && styles.cardPressed]}
        onPress={() => handleOpenDetail(item)}
      >
        <View style={styles.cardTopRow}>
          <View style={styles.badgesRow}>
            <View style={[styles.badge, { backgroundColor: sev.bg }]}>
              <Text style={[styles.badgeText, { color: sev.color }]}>{sev.label}</Text>
            </View>
            {item.isSalesforce && (
              <View style={[styles.badge, { backgroundColor: COLORS.salesforceSoft }]}>
                <Text style={[styles.badgeText, { color: COLORS.salesforce }]}>Salesforce</Text>
              </View>
            )}
            {item.source === 'cyber_canada' && (
              <View style={[styles.badge, { backgroundColor: COLORS.dangerSoft }]}>
                <Text style={[styles.badgeText, { color: COLORS.danger }]}>Canada 🇨🇦</Text>
              </View>
            )}
            {item.activelyExploited && (
              <View style={[styles.badge, { backgroundColor: COLORS.dangerSoft }]}>
                <Text style={[styles.badgeText, { color: COLORS.danger }]}>Attaquée</Text>
              </View>
            )}
            {item.cvssScore !== undefined && (
              <View style={[styles.badge, { backgroundColor: COLORS.surfaceSoft }]}>
                <Text style={[styles.badgeText, { color: COLORS.textSecondary }]}>
                  {item.cvssScore}/10
                </Text>
              </View>
            )}
          </View>

          <Pressable
            onPress={() => onToggleFavorite(item.id)}
            hitSlop={10}
            accessibilityLabel="Ajouter aux favoris"
          >
            <Ionicons
              name={isFav ? 'star' : 'star-outline'}
              size={20}
              color={isFav ? COLORS.warning : COLORS.textMuted}
            />
          </Pressable>
        </View>

        <Text style={styles.cardTitle} numberOfLines={2}>
          {item.title}
        </Text>

        <View style={styles.plainBox}>
          <Text style={styles.plainLabel}>En clair :</Text>
          <Text style={styles.plainText} numberOfLines={3}>
            {item.simpleSummary}
          </Text>
        </View>

        <View style={styles.cardFooter}>
          <Text style={styles.footerMeta} numberOfLines={1}>
            {item.sourceLabel} · {formatRelativeFrenchDate(item.publishedAt)}
          </Text>
          <View style={styles.readMoreRow}>
            <Text style={styles.readMoreText}>Quoi faire</Text>
            <Ionicons name="chevron-forward" size={14} color={COLORS.primary} />
          </View>
        </View>
      </Pressable>
    );
  };

  return (
    <View style={styles.container}>
      {/* Header */}
      <View style={styles.header}>
        <View>
          <Text style={styles.headerTitle}>Veille Sécurité</Text>
          <Text style={styles.headerSubtitle}>
            {lastSync
              ? `Mis à jour ${formatRelativeFrenchDate(lastSync)} · 100% local`
              : 'Alertes failles & Salesforce en mots simples'}
          </Text>
        </View>
        <Pressable
          style={styles.refreshBtn}
          onPress={onRefresh}
          disabled={loading}
        >
          {loading ? (
            <ActivityIndicator size="small" color={COLORS.primary} />
          ) : (
            <Ionicons name="refresh" size={20} color={COLORS.primary} />
          )}
        </Pressable>
      </View>

      {/* Summary pills */}
      <View style={styles.kpiRow}>
        <Pressable style={styles.kpiCard} onPress={() => setFilter('urgent')}>
          <Text style={[styles.kpiValue, { color: COLORS.danger }]}>{stats.urgent}</Text>
          <Text style={styles.kpiLabel}>Urgentes</Text>
        </Pressable>
        <Pressable style={styles.kpiCard} onPress={() => setFilter('salesforce')}>
          <Text style={[styles.kpiValue, { color: COLORS.salesforce }]}>{stats.sf}</Text>
          <Text style={styles.kpiLabel}>Salesforce</Text>
        </Pressable>
        <Pressable style={styles.kpiCard} onPress={() => setFilter('exploited')}>
          <Text style={[styles.kpiValue, { color: COLORS.warning }]}>{stats.exploited}</Text>
          <Text style={styles.kpiLabel}>Attaquées</Text>
        </Pressable>
      </View>

      {statusBanner && (
        <View style={styles.statusBanner}>
          <Ionicons name="information-circle-outline" size={16} color={COLORS.primary} />
          <Text style={styles.statusBannerText}>{statusBanner}</Text>
        </View>
      )}

      {/* Search */}
      <View style={styles.searchBox}>
        <Ionicons name="search" size={18} color={COLORS.textMuted} />
        <TextInput
          style={styles.searchInput}
          placeholder="Chercher un logiciel, Salesforce, CVE..."
          placeholderTextColor={COLORS.textMuted}
          value={search}
          onChangeText={setSearch}
          clearButtonMode="while-editing"
        />
        {search.length > 0 && (
          <Pressable onPress={() => setSearch('')}>
            <Ionicons name="close-circle" size={18} color={COLORS.textMuted} />
          </Pressable>
        )}
      </View>

      {/* Filter chips */}
      <View style={styles.chipsWrap}>
        <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chipsList}>
          {FILTER_CHIPS.map((c) => {
            const active = filter === c.id;
            return (
              <Pressable
                key={c.id}
                style={[styles.chip, active && styles.chipActive]}
                onPress={() => setFilter(c.id)}
              >
                <Text style={[styles.chipText, active && styles.chipTextActive]}>
                  {c.label}
                </Text>
              </Pressable>
            );
          })}
        </ScrollView>
      </View>

      {/* List */}
      <FlatList
        data={filteredAlerts}
        keyExtractor={(item) => item.id}
        renderItem={renderCard}
        contentContainerStyle={styles.listContent}
        refreshControl={
          <RefreshControl
            refreshing={loading}
            onRefresh={onRefresh}
            tintColor={COLORS.primary}
          />
        }
        ListEmptyComponent={
          <View style={styles.emptyBox}>
            <Ionicons name="shield-checkmark-outline" size={40} color={COLORS.textMuted} />
            <Text style={styles.emptyTitle}>Aucune alerte dans ce filtre</Text>
            <Text style={styles.emptySub}>
              Essayez un autre filtre ou tirez vers le bas pour actualiser les sources.
            </Text>
          </View>
        }
      />

      {/* Detail View: in-container on web PWA (respects iPhone safe area), native pageSheet Modal on iOS/Android */}
      {selected && (() => {
        const detailContent = (
          <View style={styles.modalContainer}>
            <View style={styles.modalHeader}>
              <Pressable
                onPress={() => setSelected(null)}
                style={styles.backBtn}
                hitSlop={10}
                accessibilityLabel="Retour aux alertes"
              >
                <Ionicons name="chevron-back" size={22} color={COLORS.primary} />
                <Text style={styles.backBtnText}>Retour</Text>
              </Pressable>
              <Text style={styles.modalHeaderTitle}>Détail</Text>
              <Pressable
                onPress={() => setSelected(null)}
                style={styles.closeBtn}
                hitSlop={10}
                accessibilityLabel="Fermer"
              >
                <Ionicons name="close" size={20} color={COLORS.text} />
              </Pressable>
            </View>

            <ScrollView contentContainerStyle={styles.modalScroll}>
              <View style={styles.badgesRow}>
                <View
                  style={[
                    styles.badge,
                    { backgroundColor: SEVERITY_META[selected.severity].bg },
                  ]}
                >
                  <Text
                    style={[
                      styles.badgeText,
                      { color: SEVERITY_META[selected.severity].color },
                    ]}
                  >
                    {SEVERITY_META[selected.severity].simpleLabel}
                  </Text>
                </View>
              </View>

              <Text style={styles.modalTitle}>{selected.title}</Text>
              <Text style={styles.modalMeta}>
                Source : {selected.sourceLabel} · {formatRelativeFrenchDate(selected.publishedAt)}
                {selected.cvssScore !== undefined ? ` · Note danger : ${selected.cvssScore}/10` : ''}
              </Text>

              {/* Plain French Card */}
              <View style={styles.detailCard}>
                <View style={styles.sectionHeaderRow}>
                  <Ionicons name="bulb-outline" size={18} color={COLORS.primary} />
                  <Text style={styles.sectionTitle}>Ce que ça veut dire (en clair)</Text>
                </View>
                <Text style={styles.detailBody}>{selected.simpleSummary}</Text>
              </View>

              {/* Action Steps */}
              <View style={styles.detailCard}>
                <View style={styles.sectionHeaderRow}>
                  <Ionicons name="checkmark-circle-outline" size={18} color={COLORS.success} />
                  <Text style={styles.sectionTitle}>Quoi faire maintenant ?</Text>
                </View>
                {selected.whatToDo.map((step, i) => (
                  <View key={i} style={styles.stepRow}>
                    <View style={styles.stepBullet}>
                      <Text style={styles.stepBulletText}>{i + 1}</Text>
                    </View>
                    <Text style={styles.stepText}>{step}</Text>
                  </View>
                ))}
              </View>

              {/* Collapsible Technical Details */}
              <Pressable
                style={styles.techToggle}
                onPress={() => setShowTech((v) => !v)}
              >
                <Text style={styles.techToggleText}>
                  {showTech ? 'Masquer les détails techniques' : 'Voir les détails techniques (pro)'}
                </Text>
                <Ionicons
                  name={showTech ? 'chevron-up' : 'chevron-down'}
                  size={18}
                  color={COLORS.textSecondary}
                />
              </Pressable>

              {showTech && (
                <View style={styles.techBox}>
                  {selected.cveId && (
                    <Text style={styles.techMeta}>Identifiant : {selected.cveId}</Text>
                  )}
                  {selected.product && (
                    <Text style={styles.techMeta}>Produit : {selected.product}</Text>
                  )}
                  <Text style={styles.techBody}>{selected.technicalDetails}</Text>
                </View>
              )}

              {/* Actions */}
              <View style={styles.modalActions}>
                <Pressable
                  style={styles.secondaryBtn}
                  onPress={() => handleShare(selected)}
                >
                  <Ionicons name="share-outline" size={18} color={COLORS.text} />
                  <Text style={styles.secondaryBtnText}>Partager</Text>
                </Pressable>

                {selected.url && (
                  <Pressable
                    style={styles.primaryBtn}
                    onPress={() => Linking.openURL(selected.url!)}
                  >
                    <Ionicons name="open-outline" size={18} color="#06121F" />
                    <Text style={styles.primaryBtnText}>Ouvrir la source</Text>
                  </Pressable>
                )}
              </View>

              <Pressable
                style={styles.bottomBackBtn}
                onPress={() => setSelected(null)}
              >
                <Ionicons name="arrow-back" size={18} color={COLORS.primary} />
                <Text style={styles.bottomBackText}>Retour à la liste des alertes</Text>
              </Pressable>
            </ScrollView>
          </View>
        );

        if (Platform.OS === 'web') {
          return <View style={styles.webOverlay}>{detailContent}</View>;
        }

        return (
          <Modal
            visible
            animationType="slide"
            presentationStyle="pageSheet"
            onRequestClose={() => setSelected(null)}
          >
            <SafeAreaView style={styles.modalContainer} edges={['top', 'bottom']}>
              {detailContent}
            </SafeAreaView>
          </Modal>
        );
      })()}
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: COLORS.bg },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingHorizontal: 18,
    paddingTop: 10,
    paddingBottom: 10,
  },
  headerTitle: { fontSize: 26, fontWeight: '800', color: COLORS.text, letterSpacing: -0.5 },
  headerSubtitle: { fontSize: 12.5, color: COLORS.textSecondary, marginTop: 2 },
  refreshBtn: {
    width: 40,
    height: 40,
    borderRadius: 12,
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
    alignItems: 'center',
    justifyContent: 'center',
  },
  kpiRow: {
    flexDirection: 'row',
    gap: 10,
    paddingHorizontal: 18,
    marginBottom: 10,
  },
  kpiCard: {
    flex: 1,
    backgroundColor: COLORS.surface,
    borderRadius: 14,
    paddingVertical: 10,
    paddingHorizontal: 12,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  kpiValue: { fontSize: 20, fontWeight: '800' },
  kpiLabel: { fontSize: 12, color: COLORS.textSecondary, marginTop: 2 },
  statusBanner: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    marginHorizontal: 18,
    marginBottom: 10,
    backgroundColor: COLORS.primarySoft,
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 8,
  },
  statusBannerText: { flex: 1, fontSize: 12, color: COLORS.primary },
  searchBox: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    marginHorizontal: 18,
    marginBottom: 10,
    backgroundColor: COLORS.surface,
    borderRadius: 12,
    borderWidth: 1,
    borderColor: COLORS.border,
    paddingHorizontal: 12,
    height: 42,
  },
  searchInput: { flex: 1, color: COLORS.text, fontSize: 14 },
  chipsWrap: { marginBottom: 8 },
  chipsList: { paddingHorizontal: 18, gap: 8 },
  chip: {
    paddingHorizontal: 14,
    paddingVertical: 7,
    borderRadius: 20,
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  chipActive: {
    backgroundColor: COLORS.primary,
    borderColor: COLORS.primary,
  },
  chipText: { fontSize: 13, fontWeight: '600', color: COLORS.textSecondary },
  chipTextActive: { color: '#06121F' },
  listContent: { paddingHorizontal: 18, paddingBottom: 28, gap: 12 },
  card: {
    backgroundColor: COLORS.surface,
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  cardPressed: { opacity: 0.85 },
  cardTopRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 8,
  },
  badgesRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 6, flex: 1, marginRight: 8 },
  badge: { paddingHorizontal: 8, paddingVertical: 3, borderRadius: 8 },
  badgeText: { fontSize: 11.5, fontWeight: '700' },
  cardTitle: { fontSize: 15.5, fontWeight: '700', color: COLORS.text, lineHeight: 21 },
  plainBox: {
    marginTop: 8,
    backgroundColor: COLORS.surfaceElevated,
    borderRadius: 10,
    padding: 10,
  },
  plainLabel: { fontSize: 11, fontWeight: '700', color: COLORS.primary, marginBottom: 3 },
  plainText: { fontSize: 13.5, color: COLORS.text, lineHeight: 19 },
  cardFooter: {
    marginTop: 10,
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  footerMeta: { fontSize: 12, color: COLORS.textMuted, flex: 1, marginRight: 8 },
  readMoreRow: { flexDirection: 'row', alignItems: 'center', gap: 2 },
  readMoreText: { fontSize: 12.5, fontWeight: '700', color: COLORS.primary },
  emptyBox: { alignItems: 'center', paddingVertical: 50, paddingHorizontal: 24 },
  emptyTitle: { fontSize: 16, fontWeight: '700', color: COLORS.text, marginTop: 10 },
  emptySub: { fontSize: 13, color: COLORS.textSecondary, textAlign: 'center', marginTop: 6 },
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
  modalHeaderTitle: { fontSize: 16, fontWeight: '700', color: COLORS.text },
  closeBtn: {
    width: 34,
    height: 34,
    borderRadius: 17,
    backgroundColor: COLORS.surface,
    alignItems: 'center',
    justifyContent: 'center',
  },
  modalScroll: { padding: 18, paddingBottom: 40, gap: 14 },
  modalTitle: { fontSize: 20, fontWeight: '800', color: COLORS.text, lineHeight: 26 },
  modalMeta: { fontSize: 13, color: COLORS.textSecondary },
  detailCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 14,
    padding: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
    gap: 10,
  },
  sectionHeaderRow: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  sectionTitle: { fontSize: 15, fontWeight: '700', color: COLORS.text },
  detailBody: { fontSize: 14.5, color: COLORS.text, lineHeight: 21 },
  stepRow: { flexDirection: 'row', alignItems: 'flex-start', gap: 10 },
  stepBullet: {
    width: 22,
    height: 22,
    borderRadius: 11,
    backgroundColor: COLORS.successSoft,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 1,
  },
  stepBulletText: { fontSize: 12, fontWeight: '800', color: COLORS.success },
  stepText: { flex: 1, fontSize: 14, color: COLORS.text, lineHeight: 20 },
  techToggle: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    backgroundColor: COLORS.surface,
    padding: 14,
    borderRadius: 12,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  techToggleText: { fontSize: 13.5, fontWeight: '600', color: COLORS.textSecondary },
  techBox: {
    backgroundColor: COLORS.surfaceElevated,
    padding: 14,
    borderRadius: 12,
    gap: 6,
  },
  techMeta: { fontSize: 12.5, fontWeight: '700', color: COLORS.primary },
  techBody: { fontSize: 12.5, color: COLORS.textSecondary, lineHeight: 19 },
  modalActions: { flexDirection: 'row', gap: 10, marginTop: 6 },
  secondaryBtn: {
    flex: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    backgroundColor: COLORS.surface,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingVertical: 13,
  },
  secondaryBtnText: { fontSize: 14, fontWeight: '700', color: COLORS.text },
  primaryBtn: {
    flex: 1.4,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    backgroundColor: COLORS.primary,
    borderRadius: 12,
    paddingVertical: 13,
  },
  primaryBtnText: { fontSize: 14, fontWeight: '800', color: '#06121F' },
  bottomBackBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    paddingVertical: 12,
    borderRadius: 12,
    backgroundColor: COLORS.primarySoft,
    marginTop: 4,
  },
  bottomBackText: { fontSize: 14, fontWeight: '700', color: COLORS.primary },
});
