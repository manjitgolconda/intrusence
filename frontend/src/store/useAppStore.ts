import { create } from 'zustand';
import type { DisplayMode } from '../utils/terminology';
import { DEFAULT_TIME_PREFERENCES, type TimePreferences } from '../utils/dateTime';

export type PrimarySection =
  | 'dashboard'
  | 'network-monitor'
  | 'security-center'
  | 'analytics-reports'
  | 'ai-research'
  | 'system';

export type DataSourceFilter = 'all' | 'live' | 'pcap' | 'demo' | 'dataset';
export type TimeRangeFilter =
  | '5m'
  | '15m'
  | '30m'
  | '1h'
  | '6h'
  | '12h'
  | '24h'
  | 'today'
  | 'yesterday'
  | '7d'
  | '30d'
  | 'custom'
  | 'all';
export type ProtocolFilter = 'ALL' | 'TCP' | 'UDP' | 'ICMP' | 'ICMPv6';
export type SeverityFilter = 'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type RiskLevelFilter = 'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface GlobalFilters {
  dataSource: DataSourceFilter;
  timeRange: TimeRangeFilter;
  customStartDate?: string;
  customEndDate?: string;
  protocol: ProtocolFilter;
  severity: SeverityFilter;
  riskLevel: RiskLevelFilter;
  sessionId: string;
}

export interface LiveTrafficFilters {
  search: string;
  port: string;
  protocol: string;
  direction: string;
  limit: number;
  paused: boolean;
}

export interface NetworkFlowsFilters {
  tab: 'active' | 'history';
  sourceIp: string;
  destinationIp: string;
  protocol: string;
  minDuration: string;
  dataSource: string;
  sortBy: string;
  sortDir: 'asc' | 'desc';
  page: number;
  pageSize: number;
}

export interface FlowInvestigationFilters {
  selectedFlowId: string | null;
  search: string;
  decision: string;
  selectedGroup: string;
}

export interface NetworkMapFilters {
  selectedHost: string | null;
  riskLevel: string;
  protocol: string;
  zoom: number;
  timeRange: TimeRangeFilter;
  dataSource: string;
  viewMode: 'graph' | 'list';
  clusterExternal: boolean;
  search: string;
}

export interface DetectionsFilters {
  attackType: string;
  severity: string;
  minConfidence: number;
  riskLevel: string;
  dataSource: string;
  decisionCategory: string;
  enrichedDecision: string;
  evidenceStrength: string;
  enrichmentStatus: string;
  reviewed: string;
  search: string;
}

export interface AlertsFilters {
  status: string;
  severity: string;
  dataSource: string;
  attackType: string;
  riskLevel: string;
  search: string;
  sortBy: string;
  sortDir: 'asc' | 'desc';
  page: number;
  pageSize: number;
}

export interface IncidentsFilters {
  status: string;
  severity: string;
  riskLevel: string;
  dataSource: string;
  search: string;
  sortBy: string;
  sortDir: 'asc' | 'desc';
  page: number;
  pageSize: number;
}

export interface EventHistoryFilters {
  sourceIp: string;
  destinationIp: string;
  prediction: string;
  attackType: string;
  protocol: string;
  severity: string;
  dataSource: string;
  timeRange: TimeRangeFilter;
  customStartDate: string;
  customEndDate: string;
  page: number;
  pageSize: number;
}

export interface AnalyticsFilters {
  chartView: string;
  timeRange: TimeRangeFilter;
  dataSource: string;
  sessionId: string;
  classificationView: 'effective' | 'original';
}

export interface ResearchFilters {
  selectedGraph: string | null;
  category: string;
  search: string;
  selectedExperiment: string;
  selectedModelVersion: string;
}

export interface ReportsFilters {
  reportType: string;
  reportStyle: 'executive' | 'detailed' | 'technical';
  format: 'pdf' | 'csv' | 'json';
  dataSource: string;
  sessionId: string;
  dateRange: string;
}

export interface AuditLogsFilters {
  actor: string;
  role: string;
  action: string;
  dateRange: string;
  search: string;
}

export interface SectionFiltersMap {
  liveTraffic: LiveTrafficFilters;
  networkFlows: NetworkFlowsFilters;
  flowInvestigation: FlowInvestigationFilters;
  networkMap: NetworkMapFilters;
  detections: DetectionsFilters;
  alerts: AlertsFilters;
  incidents: IncidentsFilters;
  eventHistory: EventHistoryFilters;
  analytics: AnalyticsFilters;
  research: ResearchFilters;
  reports: ReportsFilters;
  auditLogs: AuditLogsFilters;
}

export type SectionFilterKey = keyof SectionFiltersMap;

export interface FilterPreset {
  id: string;
  name: string;
  section: SectionFilterKey;
  filters: Record<string, unknown>;
  createdAt: string;
}

export interface UserPreferences {
  sidebarCollapsed: boolean;
  displayMode: DisplayMode;
  tableDensity: 'comfortable' | 'compact';
  autoRefresh: boolean;
  columnVisibility: Record<string, Record<string, boolean>>;
  onboardingDismissed: boolean;
  timePrefs: TimePreferences;
}

export const DEFAULT_GLOBAL_FILTERS: GlobalFilters = {
  dataSource: 'all',
  timeRange: '24h',
  protocol: 'ALL',
  severity: 'ALL',
  riskLevel: 'ALL',
  sessionId: '',
};

export const DEFAULT_SECTION_FILTERS: SectionFiltersMap = {
  liveTraffic: { search: '', port: '', protocol: 'ALL', direction: 'ALL', limit: 100, paused: false },
  networkFlows: {
    tab: 'active',
    sourceIp: '',
    destinationIp: '',
    protocol: 'ALL',
    minDuration: '',
    dataSource: 'all',
    sortBy: 'duration_s',
    sortDir: 'desc',
    page: 1,
    pageSize: 25,
  },
  flowInvestigation: { selectedFlowId: null, search: '', decision: 'ALL', selectedGroup: 'all' },
  networkMap: {
    selectedHost: null,
    riskLevel: 'ALL',
    protocol: 'ALL',
    zoom: 1,
    timeRange: '24h',
    dataSource: 'all',
    viewMode: 'graph',
    clusterExternal: true,
    search: '',
  },
  detections: { attackType: 'All Types', severity: 'ALL', minConfidence: 0, riskLevel: 'ALL', dataSource: 'all', decisionCategory: 'ALL', enrichedDecision: 'ALL', evidenceStrength: 'ALL', enrichmentStatus: 'ALL', reviewed: 'ALL', search: '' },
  alerts: { status: 'ALL', severity: 'ALL', dataSource: 'all', attackType: 'All Types', riskLevel: 'ALL', search: '', sortBy: 'timestamp', sortDir: 'desc', page: 1, pageSize: 25 },
  incidents: { status: 'ALL', severity: 'ALL', riskLevel: 'ALL', dataSource: 'all', search: '', sortBy: 'last_seen', sortDir: 'desc', page: 1, pageSize: 20 },
  eventHistory: {
    sourceIp: '',
    destinationIp: '',
    prediction: 'ALL',
    attackType: 'All Types',
    protocol: 'ALL',
    severity: 'ALL',
    dataSource: 'all',
    timeRange: 'all',
    customStartDate: '',
    customEndDate: '',
    page: 1,
    pageSize: 15,
  },
  analytics: { chartView: 'overview', timeRange: '24h', dataSource: 'all', sessionId: 'latest', classificationView: 'effective' },
  research: { selectedGraph: null, category: 'All', search: '', selectedExperiment: 'all', selectedModelVersion: '' },
  reports: { reportType: 'daily_summary', reportStyle: 'detailed', format: 'pdf', dataSource: 'all', sessionId: 'latest', dateRange: 'all' },
  auditLogs: { actor: '', role: 'ALL', action: 'ALL', dateRange: 'all', search: '' },
};

export const DEFAULT_LAST_TABS: Record<PrimarySection, string> = {
  dashboard: '/dashboard',
  'network-monitor': '/network-monitor/capture',
  'security-center': '/security-center/alerts',
  'analytics-reports': '/analytics-reports/risk',
  'ai-research': '/ai-research/overview',
  system: '/system/health',
};

export const DEFAULT_PREFERENCES: UserPreferences = {
  sidebarCollapsed: false,
  displayMode: 'standard',
  tableDensity: 'comfortable',
  autoRefresh: true,
  columnVisibility: {},
  onboardingDismissed: false,
  timePrefs: { ...DEFAULT_TIME_PREFERENCES },
};

// Sensitive investigation fields kept in sessionStorage only & cleared on logout
const SENSITIVE_FIELDS: Record<SectionFilterKey, string[]> = {
  liveTraffic: ['search', 'port'],
  networkFlows: ['sourceIp', 'destinationIp'],
  flowInvestigation: ['selectedFlowId', 'search'],
  networkMap: ['selectedHost', 'search'],
  detections: ['search'],
  alerts: ['search'],
  incidents: ['search'],
  eventHistory: ['sourceIp', 'destinationIp'],
  analytics: [],
  research: ['search'],
  reports: [],
  auditLogs: ['actor', 'search'],
};

const localKey = (user: string) => `intrusence_ui_v2_${user}`;
const sessionKey = (user: string) => `intrusence_inv_v2_${user}`;

function safeReadJson<T>(storage: Storage | undefined, key: string): Partial<T> | null {
  if (!storage) return null;
  try {
    const raw = storage.getItem(key);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Partial<T>;
    }
    return null;
  } catch {
    try {
      storage.removeItem(key);
    } catch {
      // ignore storage errors
    }
    return null;
  }
}

function safeWriteJson(storage: Storage | undefined, key: string, value: unknown) {
  if (!storage) return;
  try {
    storage.setItem(key, JSON.stringify(value));
  } catch {
    // ignore quota / privacy errors
  }
}

function splitSections(sections: SectionFiltersMap) {
  const nonSensitive: Record<string, Record<string, unknown>> = {};
  const sensitive: Record<string, Record<string, unknown>> = {};
  (Object.keys(sections) as SectionFilterKey[]).forEach((sectionKey) => {
    const sensKeys = new Set(SENSITIVE_FIELDS[sectionKey] || []);
    const src = sections[sectionKey] as unknown as Record<string, unknown>;
    nonSensitive[sectionKey] = {};
    sensitive[sectionKey] = {};
    Object.entries(src).forEach(([k, v]) => {
      if (sensKeys.has(k)) {
        sensitive[sectionKey][k] = v;
      } else {
        nonSensitive[sectionKey][k] = v;
      }
    });
  });
  return { nonSensitive, sensitive };
}

function mergeSections(
  nonSens?: Record<string, unknown> | null,
  sens?: Record<string, unknown> | null
): SectionFiltersMap {
  const out = {} as SectionFiltersMap;
  (Object.keys(DEFAULT_SECTION_FILTERS) as SectionFilterKey[]).forEach((k) => {
    const def = DEFAULT_SECTION_FILTERS[k] as unknown as Record<string, unknown>;
    const ns = (nonSens?.[k] && typeof nonSens[k] === 'object' ? nonSens[k] : {}) as Record<string, unknown>;
    const s = (sens?.[k] && typeof sens[k] === 'object' ? sens[k] : {}) as Record<string, unknown>;
    // Never allow non-sensitive blob to inject sensitive keys
    const sensSet = new Set(SENSITIVE_FIELDS[k]);
    const filteredNs: Record<string, unknown> = {};
    Object.entries(ns).forEach(([fk, fv]) => {
      if (!sensSet.has(fk) && fk in def) filteredNs[fk] = fv;
    });
    const filteredS: Record<string, unknown> = {};
    Object.entries(s).forEach(([fk, fv]) => {
      if (sensSet.has(fk) && fk in def) filteredS[fk] = fv;
    });
    (out as unknown as Record<string, unknown>)[k] = { ...def, ...filteredNs, ...filteredS };
  });
  return out;
}

interface PersistedLocalShape {
  global: GlobalFilters;
  sections: Record<string, unknown>;
  lastSection: PrimarySection;
  lastTabs: Record<PrimarySection, string>;
  preferences: UserPreferences;
  savedPresets: FilterPreset[];
}

export interface AppStoreState {
  activeUserKey: string | null;
  global: GlobalFilters;
  sections: SectionFiltersMap;
  lastSection: PrimarySection;
  lastTabs: Record<PrimarySection, string>;
  scrollPositions: Record<string, number>;
  preferences: UserPreferences;
  savedPresets: FilterPreset[];

  // Lifecycle
  hydrateForUser: (username: string) => void;
  clearSensitiveOnLogout: () => void;

  // Global filter actions
  setGlobalFilters: (patch: Partial<GlobalFilters>) => void;
  resetGlobalFilters: () => void;

  // Section filter actions
  setSectionFilters: <K extends SectionFilterKey>(section: K, patch: Partial<SectionFiltersMap[K]>) => void;
  resetSectionFilters: <K extends SectionFilterKey>(section: K) => void;

  // Navigation actions
  setLastSection: (section: PrimarySection) => void;
  setLastTab: (section: PrimarySection, path: string) => void;
  setScrollPosition: (key: string, y: number) => void;

  // Preferences actions
  setPreferences: (patch: Partial<UserPreferences>) => void;
  toggleColumnVisibility: (tableKey: string, colKey: string) => void;
  resetAllPreferences: () => void;

  // Presets actions
  savePreset: (section: SectionFilterKey, name: string) => void;
  applyPreset: (presetId: string) => void;
  deletePreset: (presetId: string) => void;
}

const getStorage = () => {
  if (typeof window === 'undefined') return { local: undefined, session: undefined };
  return { local: window.localStorage, session: window.sessionStorage };
};

function persistState(state: AppStoreState) {
  const user = state.activeUserKey;
  if (!user) return;
  const { local, session } = getStorage();
  const { nonSensitive, sensitive } = splitSections(state.sections);
  const localPayload: PersistedLocalShape = {
    global: state.global,
    sections: nonSensitive,
    lastSection: state.lastSection,
    lastTabs: state.lastTabs,
    preferences: state.preferences,
    savedPresets: state.savedPresets,
  };
  safeWriteJson(local, localKey(user), localPayload);
  safeWriteJson(session, sessionKey(user), sensitive);
}

function getInitialUserKey(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem('ainids_user');
    if (!raw) return null;
    const u = JSON.parse(raw);
    return u?.username ? String(u.username) : null;
  } catch {
    return null;
  }
}

function loadUserSnapshot(username: string | null) {
  if (!username) {
    return {
      activeUserKey: null,
      global: { ...DEFAULT_GLOBAL_FILTERS },
      sections: mergeSections(null, null),
      lastSection: 'dashboard' as PrimarySection,
      lastTabs: { ...DEFAULT_LAST_TABS },
      scrollPositions: {} as Record<string, number>,
      preferences: { ...DEFAULT_PREFERENCES },
      savedPresets: [] as FilterPreset[],
    };
  }
  const { local, session } = getStorage();
  const loc = safeReadJson<PersistedLocalShape>(local, localKey(username));
  const sess = safeReadJson<Record<string, unknown>>(session, sessionKey(username));

  return {
    activeUserKey: username,
    global: { ...DEFAULT_GLOBAL_FILTERS, ...(loc?.global || {}) },
    sections: mergeSections(loc?.sections as Record<string, unknown> | undefined, sess),
    lastSection: (loc?.lastSection && loc.lastSection in DEFAULT_LAST_TABS
      ? loc.lastSection
      : 'dashboard') as PrimarySection,
    lastTabs: { ...DEFAULT_LAST_TABS, ...(loc?.lastTabs || {}) },
    scrollPositions: {} as Record<string, number>,
    preferences: {
      ...DEFAULT_PREFERENCES,
      ...(loc?.preferences || {}),
      timePrefs: { ...DEFAULT_TIME_PREFERENCES, ...(loc?.preferences?.timePrefs || {}) },
    },
    savedPresets: Array.isArray(loc?.savedPresets) ? loc.savedPresets : [],
  };
}

const initialSnapshot = loadUserSnapshot(getInitialUserKey());

export const useAppStore = create<AppStoreState>((set, get) => ({
  ...initialSnapshot,

  hydrateForUser: (username: string) => {
    const snap = loadUserSnapshot(username);
    set(snap);
  },

  clearSensitiveOnLogout: () => {
    const user = get().activeUserKey;
    const { session } = getStorage();
    if (session && user) {
      try {
        session.removeItem(sessionKey(user));
      } catch {
        // ignore
      }
    }
    set({
      activeUserKey: null,
      global: { ...DEFAULT_GLOBAL_FILTERS },
      sections: mergeSections(null, null),
      lastSection: 'dashboard',
      lastTabs: { ...DEFAULT_LAST_TABS },
      scrollPositions: {},
      preferences: { ...DEFAULT_PREFERENCES },
      savedPresets: [],
    });
  },

  setGlobalFilters: (patch) => {
    set((state) => {
      const next = { ...state, global: { ...state.global, ...patch } };
      persistState(next);
      return { global: next.global };
    });
  },

  resetGlobalFilters: () => {
    set((state) => {
      const next = { ...state, global: { ...DEFAULT_GLOBAL_FILTERS } };
      persistState(next);
      return { global: next.global };
    });
  },

  setSectionFilters: (section, patch) => {
    set((state) => {
      const updated = {
        ...state.sections,
        [section]: { ...state.sections[section], ...patch },
      };
      const next = { ...state, sections: updated };
      persistState(next);
      return { sections: updated };
    });
  },

  resetSectionFilters: (section) => {
    set((state) => {
      const updated = {
        ...state.sections,
        [section]: { ...DEFAULT_SECTION_FILTERS[section] },
      };
      const next = { ...state, sections: updated };
      persistState(next);
      return { sections: updated };
    });
  },

  setLastSection: (section) => {
    set((state) => {
      if (state.lastSection === section) return state;
      const next = { ...state, lastSection: section };
      persistState(next);
      return { lastSection: section };
    });
  },

  setLastTab: (section, path) => {
    set((state) => {
      if (state.lastTabs[section] === path) return state;
      const lastTabs = { ...state.lastTabs, [section]: path };
      const next = { ...state, lastTabs };
      persistState(next);
      return { lastTabs };
    });
  },

  setScrollPosition: (key, y) => {
    set((state) => ({
      scrollPositions: { ...state.scrollPositions, [key]: y },
    }));
  },

  setPreferences: (patch) => {
    set((state) => {
      const preferences = { ...state.preferences, ...patch };
      const next = { ...state, preferences };
      persistState(next);
      return { preferences };
    });
  },

  toggleColumnVisibility: (tableKey, colKey) => {
    set((state) => {
      const currentTable = state.preferences.columnVisibility[tableKey] || {};
      const currentVal = currentTable[colKey] !== false;
      const preferences = {
        ...state.preferences,
        columnVisibility: {
          ...state.preferences.columnVisibility,
          [tableKey]: { ...currentTable, [colKey]: !currentVal },
        },
      };
      const next = { ...state, preferences };
      persistState(next);
      return { preferences };
    });
  },

  resetAllPreferences: () => {
    set((state) => {
      const next: AppStoreState = {
        ...state,
        global: { ...DEFAULT_GLOBAL_FILTERS },
        sections: mergeSections(null, null),
        preferences: { ...DEFAULT_PREFERENCES },
        savedPresets: [],
      };
      persistState(next);
      return {
        global: next.global,
        sections: next.sections,
        preferences: next.preferences,
        savedPresets: next.savedPresets,
      };
    });
  },

  savePreset: (section, name) => {
    const trimmed = name.trim();
    if (!trimmed) return;
    set((state) => {
      // Only persist non-sensitive filter fields in saved presets
      const sensSet = new Set(SENSITIVE_FIELDS[section] || []);
      const cleanFilters: Record<string, unknown> = {};
      Object.entries(state.sections[section] as unknown as Record<string, unknown>).forEach(([k, v]) => {
        if (!sensSet.has(k)) cleanFilters[k] = v;
      });
      const preset: FilterPreset = {
        id: `${section}-${Date.now()}`,
        name: trimmed,
        section,
        filters: cleanFilters,
        createdAt: new Date().toISOString(),
      };
      const savedPresets = [preset, ...state.savedPresets].slice(0, 30);
      const next = { ...state, savedPresets };
      persistState(next);
      return { savedPresets };
    });
  },

  applyPreset: (presetId) => {
    const preset = get().savedPresets.find((p) => p.id === presetId);
    if (!preset) return;
    set((state) => {
      const updated = {
        ...state.sections,
        [preset.section]: {
          ...state.sections[preset.section],
          ...preset.filters,
        },
      };
      const next = { ...state, sections: updated };
      persistState(next);
      return { sections: updated };
    });
  },

  deletePreset: (presetId) => {
    set((state) => {
      const savedPresets = state.savedPresets.filter((p) => p.id !== presetId);
      const next = { ...state, savedPresets };
      persistState(next);
      return { savedPresets };
    });
  },
}));
