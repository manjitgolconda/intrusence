import { useCallback, useMemo } from 'react';
import {
  useAppStore,
  type GlobalFilters,
  type PrimarySection,
  type SectionFilterKey,
  type SectionFiltersMap,
  type UserPreferences,
} from '../store/useAppStore';
import type { TimePreferences } from '../utils/dateTime';

export function useGlobalFilters() {
  const filters = useAppStore((s) => s.global);
  const setFilters = useAppStore((s) => s.setGlobalFilters);
  const resetFilters = useAppStore((s) => s.resetGlobalFilters);
  return useMemo(() => ({ filters, setFilters, resetFilters }), [filters, setFilters, resetFilters]);
}

export function useSectionFilters<K extends SectionFilterKey>(section: K) {
  const filters = useAppStore((s) => s.sections[section]);
  const setSectionFilters = useAppStore((s) => s.setSectionFilters);
  const resetSectionFilters = useAppStore((s) => s.resetSectionFilters);

  const setFilters = useCallback(
    (patch: Partial<SectionFiltersMap[K]>) => setSectionFilters(section, patch),
    [section, setSectionFilters]
  );
  const resetFilters = useCallback(
    () => resetSectionFilters(section),
    [section, resetSectionFilters]
  );

  return useMemo(() => ({ filters, setFilters, resetFilters }), [filters, setFilters, resetFilters]);
}

export function usePersistentFilters<K extends SectionFilterKey>(section: K) {
  const global = useGlobalFilters();
  const local = useSectionFilters(section);
  return useMemo(
    () => ({
      global: global.filters,
      setGlobal: global.setFilters,
      resetGlobal: global.resetFilters,
      filters: local.filters,
      setFilters: local.setFilters,
      resetFilters: local.resetFilters,
    }),
    [global, local]
  );
}

export function useTableState(tableKey: string) {
  const density = useAppStore((s) => s.preferences.tableDensity);
  const visibilityMap = useAppStore((s) => s.preferences.columnVisibility[tableKey]);
  const setPreferences = useAppStore((s) => s.setPreferences);
  const toggleColumnVisibility = useAppStore((s) => s.toggleColumnVisibility);
  const scrollPosition = useAppStore((s) => s.scrollPositions[tableKey] ?? 0);
  const setScrollPosition = useAppStore((s) => s.setScrollPosition);

  const isColumnVisible = useCallback(
    (colKey: string) => visibilityMap?.[colKey] !== false,
    [visibilityMap]
  );
  const toggleColumn = useCallback(
    (colKey: string) => toggleColumnVisibility(tableKey, colKey),
    [tableKey, toggleColumnVisibility]
  );
  const setDensity = useCallback(
    (tableDensity: 'comfortable' | 'compact') => setPreferences({ tableDensity }),
    [setPreferences]
  );
  const saveScroll = useCallback(
    (y: number) => setScrollPosition(tableKey, y),
    [tableKey, setScrollPosition]
  );

  return useMemo(
    () => ({
      density,
      setDensity,
      isColumnVisible,
      toggleColumn,
      scrollPosition,
      saveScroll,
    }),
    [density, setDensity, isColumnVisible, toggleColumn, scrollPosition, saveScroll]
  );
}

export function useNavigationState() {
  const lastSection = useAppStore((s) => s.lastSection);
  const lastTabs = useAppStore((s) => s.lastTabs);
  const setLastSection = useAppStore((s) => s.setLastSection);
  const setLastTab = useAppStore((s) => s.setLastTab);

  const getTabForSection = useCallback(
    (section: PrimarySection) => lastTabs[section],
    [lastTabs]
  );

  return useMemo(
    () => ({ lastSection, lastTabs, setLastSection, setLastTab, getTabForSection }),
    [lastSection, lastTabs, setLastSection, setLastTab, getTabForSection]
  );
}

export function useUserPreferences() {
  const preferences = useAppStore((s) => s.preferences);
  const setPreferences = useAppStore((s) => s.setPreferences);
  const resetAllPreferences = useAppStore((s) => s.resetAllPreferences);

  const toggleDisplayMode = useCallback(
    () =>
      setPreferences({
        displayMode: preferences.displayMode === 'standard' ? 'advanced' : 'standard',
      }),
    [preferences.displayMode, setPreferences]
  );
  const toggleSidebar = useCallback(
    () => setPreferences({ sidebarCollapsed: !preferences.sidebarCollapsed }),
    [preferences.sidebarCollapsed, setPreferences]
  );

  return useMemo(
    () => ({
      preferences,
      setPreferences,
      resetAllPreferences,
      toggleDisplayMode,
      toggleSidebar,
      displayMode: preferences.displayMode,
      isAdvanced: preferences.displayMode === 'advanced',
    }),
    [preferences, setPreferences, resetAllPreferences, toggleDisplayMode, toggleSidebar]
  );
}

export function useSavedFilterPresets(section?: SectionFilterKey) {
  const allPresets = useAppStore((s) => s.savedPresets);
  const savePresetRaw = useAppStore((s) => s.savePreset);
  const applyPreset = useAppStore((s) => s.applyPreset);
  const deletePreset = useAppStore((s) => s.deletePreset);

  const presets = useMemo(
    () => (section ? allPresets.filter((p) => p.section === section) : allPresets),
    [allPresets, section]
  );

  const savePreset = useCallback(
    (name: string, targetSection?: SectionFilterKey) => {
      const s = targetSection || section;
      if (s) savePresetRaw(s, name);
    },
    [savePresetRaw, section]
  );

  return useMemo(
    () => ({ presets, allPresets, savePreset, applyPreset, deletePreset }),
    [presets, allPresets, savePreset, applyPreset, deletePreset]
  );
}

export function useTimePreferences() {
  const timePrefs = useAppStore((s) => s.preferences.timePrefs);
  const setPreferences = useAppStore((s) => s.setPreferences);
  const updateTimePrefs = useCallback(
    (patch: Partial<TimePreferences>) =>
      setPreferences({ timePrefs: { ...useAppStore.getState().preferences.timePrefs, ...patch } }),
    [setPreferences]
  );
  return useMemo(() => ({ timePrefs, updateTimePrefs }), [timePrefs, updateTimePrefs]);
}

export type { GlobalFilters, UserPreferences, TimePreferences };
