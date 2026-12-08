(function () {
  'use strict';

  const invoke = window.__TAURI__?.core?.invoke;
  const listen = window.__TAURI__?.event?.listen;
  const getCurrentWindow = window.__TAURI__?.window?.getCurrentWindow;

  const state = {
    config: null,
    snapshot: null,
    tgProxy: null,
    driverStatus: null,
    driverInstalling: false,
    driverInstallError: null,
    serviceProbes: new Map(),
    diagnostics: null,
    hostsStatus: null,
    hostsResetting: false,
    vpnStatus: null,
    vpnBannerDismissed: false,
    vpnPollTicks: 0,
    adblockView: 'categories',
    adblockAddAllow: false,
    adblockRuleCount: null,
    adblockExpandedGroups: new Set(),
    adblockPreviewTimer: null,
    adblockSyncingUrls: new Set(),
    probingServices: false,
    wasBypassRunning: false,
    recentDomains: [],
    logs: [],
    lastProbesSig: null,
    lastDiagChecksSig: null,
    lastRecentSig: null,
    lastLogsSig: null,
    diagBusy: false,
    activeTab: 'home',
    listView: 'include',
    listSearch: '',
    selectedSiteTag: null,
    expandedGroups: new Set(),
    expandedSites: new Set(),
    expandedSources: new Set(),
    sourcePreviewCache: new Map(),
    listSearchTimer: null,
    collapsedListSections: new Set(
      (() => {
        try {
          const saved = JSON.parse(localStorage.getItem('openway_collapsed_list_sections') || '[]');
          return Array.isArray(saved) ? saved : [];
        } catch (_) {
          return [];
        }
      })()
    ),
    staleHoverArmedAt: 0,
    selectedIpKind: 'include',
    selectedSourceListKind: 'include',
    benchmarkRunning: false,
    benchmarkProgressPct: 0,
    powerToggling: false,
    lastPowerActive: false,
    clipboardSuggestion: null,
    dismissedClipboardRaw: null,
    bulkInputCount: 0,
    editingSiteMetaId: null,
    editingSiteMetaTags: [],
    activeContextTriggerBtn: null,
    hubInstalled: false,
    appVersion: '1.0.0',
    updateInfo: null,
    updateBannerDismissed: false,
    updateInstalling: false,
    checkingUpdate: false,
    previewTimer: null,
    pollTimer: null,
    hubSyncTimer: null,
    openDropdownId: null,
  };

  const dropdownRegistry = new Map();

  const TRASH_SVG =
    '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"></polyline><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path><line x1="10" y1="11" x2="10" y2="17"></line><line x1="14" y1="11" x2="14" y2="17"></line></svg>';

  const CHEVRON_DOWN_SVG =
    '<svg class="expand-chevron" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>';

  const SVG_BRAND = {
    youtube:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M21.58 7.19a2.51 2.51 0 0 0-1.76-1.77C18.25 5 12 5 12 5s-6.25 0-7.82.42A2.51 2.51 0 0 0 2.42 7.2 26.2 26.2 0 0 0 2 12a26.2 26.2 0 0 0 .42 4.81 2.51 2.51 0 0 0 1.76 1.77C5.75 19 12 19 12 19s6.25 0 7.82-.42a2.51 2.51 0 0 0 1.76-1.77A26.2 26.2 0 0 0 22 12a26.2 26.2 0 0 0-.42-4.81zM10 15V9l5.2 3L10 15z"/></svg>',
    discord:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M19.27 5.33A18.3 18.3 0 0 0 14.74 4a12.3 12.3 0 0 0-.59 1.21 16.9 16.9 0 0 0-4.3 0A12.3 12.3 0 0 0 9.26 4a18.2 18.2 0 0 0-4.54 1.34C1.84 9.61 1.06 13.78 1.45 17.9a18.4 18.4 0 0 0 5.56 2.81c.45-.61.85-1.26 1.19-1.94-.65-.24-1.27-.55-1.85-.9.15-.11.3-.23.45-.35 3.58 1.65 7.47 1.65 11.01 0 .15.12.3.24.45.35-.59.35-1.21.66-1.86.9.34.68.74 1.33 1.19 1.94a18.3 18.3 0 0 0 5.57-2.81c.46-4.77-.78-8.9-3.89-12.57zM8.68 15.36c-1.08 0-1.98-.99-1.98-2.2 0-1.22.87-2.21 1.98-2.21 1.1 0 1.99.99 1.97 2.21 0 1.21-.87 2.2-1.97 2.2zm6.64 0c-1.08 0-1.98-.99-1.98-2.2 0-1.22.87-2.21 1.98-2.21 1.11 0 1.99.99 1.97 2.21 0 1.21-.87 2.2-1.97 2.2z"/></svg>',
    telegram:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M21.05 4.2 2.95 11.2c-1.15.45-1.14 1.1-.2 1.38l4.64 1.45 1.78 5.36c.22.6.11.84.76.84.5 0 .72-.23 1-.5l2.24-2.18 4.65 3.43c.86.47 1.48.23 1.7-.8l3.07-14.48c.31-1.26-.48-1.83-1.54-1.5zM9.45 14.28l8.96-5.65c.42-.26.8-.12.48.16l-7.4 6.68-.29 3.07-1.75-4.26z"/></svg>',
    google:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12.2 10.2v3.9h5.5c-.2 1.3-1.5 3.8-5.5 3.8-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.9 1.5l2.6-2.5C17 3.3 14.8 2.4 12.2 2.4 6.9 2.4 2.6 6.7 2.6 12s4.3 9.6 9.6 9.6c5.5 0 9.2-3.9 9.2-9.4 0-.6-.1-1.1-.2-1.6h-9z"/></svg>',
    instagram:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1" fill="currentColor" stroke="none"/></svg>',
    facebook:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M14 13.5h2.5l1-4H14v-2c0-1.03 0-2 2-2h1.5V2.14c-.33-.04-1.56-.14-2.86-.14-2.72 0-4.64 1.66-4.64 4.7v2.8H7v4h3V22h4v-8.5z"/></svg>',
    pinterest:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 2C6.48 2 2 6.48 2 12c0 4.24 2.64 7.86 6.37 9.31-.09-.79-.17-2.01.04-2.88.18-.78 1.2-5.08 1.2-5.08s-.31-.61-.31-1.52c0-1.42.83-2.49 1.85-2.49.87 0 1.3.66 1.3 1.44 0 .88-.56 2.19-.85 3.41-.24 1.02.51 1.85 1.52 1.85 1.82 0 3.22-1.92 3.22-4.69 0-2.45-1.76-4.17-4.28-4.17-2.92 0-4.63 2.19-4.63 4.45 0 .88.34 1.83.76 2.34.08.1.1.19.07.29-.08.32-.25 1.02-.29 1.16-.05.19-.15.23-.35.14-1.31-.61-2.13-2.52-2.13-4.06 0-3.31 2.4-6.34 6.93-6.34 3.64 0 6.47 2.59 6.47 6.06 0 3.62-2.28 6.53-5.45 6.53-1.06 0-2.06-.55-2.41-1.21l-.66 2.5c-.24.91-.88 2.06-1.31 2.76.99.31 2.04.47 3.13.47 5.52 0 10-4.48 10-10S17.52 2 12 2z"/></svg>',
    medium:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><circle cx="7" cy="12" r="5"/><ellipse cx="15.7" cy="12" rx="2.6" ry="4.7"/><ellipse cx="20.4" cy="12" rx="1.1" ry="4.2"/></svg>',
    twitch:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M4.5 2.5 3.2 5.9v12.8h4.5v2.8l3-2.8h3.4l5.7-5.8V2.5H4.5zm13.4 9.4-2.8 2.8h-4.4l-2.3 2.3v-2.3H5.6V4.3h12.3v7.6zM14.7 7h1.6v4.6h-1.6V7zm-4.1 0h1.6v4.6h-1.6V7z"/></svg>',
    spotify:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm4.6 14.45a.7.7 0 0 1-.96.23c-2.63-1.61-5.94-1.97-9.84-1.08a.7.7 0 1 1-.31-1.36c4.27-.98 7.93-.56 10.88 1.25.33.2.43.63.23.96zm1.23-2.73a.87.87 0 0 1-1.2.29c-3.01-1.85-7.6-2.39-11.16-1.3a.87.87 0 1 1-.51-1.67c4.07-1.24 9.13-.64 12.58 1.48.41.25.54.79.29 1.2zm.1-2.84C14.32 8.74 8.36 8.54 4.91 9.59a1.05 1.05 0 1 1-.61-2c3.96-1.2 10.54-.97 14.7 1.5a1.05 1.05 0 0 1-1.07 1.79z"/></svg>',
    soundcloud:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M2.5 13.2a.75.75 0 0 1 1.5 0v2.6a.75.75 0 0 1-1.5 0v-2.6zm2.5-1.7a.75.75 0 0 1 1.5 0v4.3a.75.75 0 0 1-1.5 0v-4.3zm2.5-1.3a.75.75 0 0 1 1.5 0v5.6a.75.75 0 0 1-1.5 0v-5.6zm2.5-1.1a.75.75 0 0 1 1.5 0v6.7a.75.75 0 0 1-1.5 0V9.1zm2.8-1.4A4.6 4.6 0 0 1 19 10.8a2.9 2.9 0 0 1-.4 5.75h-5.8a.8.8 0 0 1-.8-.8V8.4c0-.35.22-.64.8-.7z"/></svg>',
    vimeo:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M21.5 7.5c-.1 2.1-1.6 5-4.4 8.7-2.9 3.8-5.4 5.6-7.4 5.6-1.3 0-2.3-1.1-3.2-3.4l-1.7-6.3c-.6-2.2-1.3-3.4-2.1-3.4-.2 0-.6.3-1.4.8l-.8-1.1c1-.9 2-1.8 3-2.7 1.5-1.3 2.6-2 3.5-2.1 1.5-.1 2.5.9 2.9 3.1.4 2.5.7 4.1.9 4.8.5 2.1 1.1 3.2 1.6 3.2.5 0 1.2-.8 2.1-2.2.9-1.4 1.4-2.5 1.5-3.3.1-1.2-.4-1.8-1.5-1.8-.5 0-1.1.1-1.7.4 1.1-3.6 3.2-5.4 6.4-5.3 2.3.1 3.4 1.6 3.3 4.7z"/></svg>',
    github:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 2.2a10 10 0 0 0-3.16 19.49c.5.09.68-.22.68-.48v-1.7c-2.78.6-3.37-1.34-3.37-1.34-.45-1.15-1.11-1.46-1.11-1.46-.91-.62.07-.61.07-.61 1 .07 1.53 1.03 1.53 1.03.89 1.52 2.34 1.08 2.91.83.09-.65.35-1.08.63-1.33-2.22-.25-4.55-1.11-4.55-4.94 0-1.09.39-1.98 1.03-2.68-.1-.25-.45-1.27.1-2.64 0 0 .84-.27 2.75 1.02a9.6 9.6 0 0 1 5 0c1.91-1.29 2.75-1.02 2.75-1.02.55 1.37.2 2.39.1 2.64.64.7 1.03 1.59 1.03 2.68 0 3.84-2.34 4.68-4.57 4.93.36.31.68.92.68 1.85v2.74c0 .27.18.58.69.48A10 10 0 0 0 12 2.2z"/></svg>',
    cursor:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 2 20.66 7v10L12 22 3.34 17V7L12 2z" fill-opacity="0.22"/><path d="M12 2 20.66 7 12 12 3.34 7 12 2z" fill-opacity="0.45"/><path d="M12 12 20.66 7v10L12 22V12z" fill-opacity="0.72"/><path d="M20.66 7 12 12v10L3.34 7h17.32z"/></svg>',
    gemini:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 2C12 7.8 16.2 12 22 12C16.2 12 12 16.2 12 22C12 16.2 7.8 12 2 12C7.8 12 12 7.8 12 2Z"/></svg>',
    devTools:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="8 7 3 12 8 17"/><polyline points="16 7 21 12 16 17"/><line x1="14" y1="5" x2="10" y2="19"/></svg>',
    cdnMedia:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2.5"/><circle cx="8.5" cy="9.5" r="1.5"/><path d="m21 15-4.8-4.8a1.5 1.5 0 0 0-2.1 0L6 18.5"/></svg>',
    telegraph:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z"/></svg>',
    bank:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 10h18L12 3 3 10z"/><path d="M5 10v8M9.5 10v8M14.5 10v8M19 10v8"/><path d="M3 20h18"/></svg>',
    tvMedia:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.5" y="6" width="19" height="13" rx="2.5"/><path d="m8 3 4 3 4-3"/></svg>',
    x:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M18.24 3h2.99l-6.53 7.46L22.38 21h-6.02l-4.71-6.16L6.26 21H3.27l6.98-7.98L2.9 3h6.17l4.26 5.63L18.24 3zm-1.05 16.17h1.66L8.14 4.74H6.36l10.83 14.43z"/></svg>',
    cloudflare:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.5 18H8.5a4.5 4.5 0 1 1 .85-8.92A5.5 5.5 0 0 1 20 12.2a3.1 3.1 0 0 1-2.5 5.8z"/></svg>',
    social:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M16 8v5a3 3 0 0 0 6 0v-1a10 10 0 1 0-4 8"/></svg>',
    streaming:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 18v-6a9 9 0 0 1 18 0v6"/><path d="M21 19a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3z"/><path d="M3 19a2 2 0 0 0 2 2h1a2 2 0 0 0 2-2v-3a2 2 0 0 0-2-2H3z"/></svg>',
    aidev:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4" rx="0.5"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>',
    games:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="6" y1="12" x2="10" y2="12"/><line x1="8" y1="10" x2="8" y2="14"/><line x1="15" y1="13" x2="15.01" y2="13"/><line x1="18" y1="11" x2="18.01" y2="11"/><rect x="2" y="6" width="20" height="12" rx="4"/></svg>',
    shield:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
    steam:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 2a10 10 0 0 0-9.9 8.6l5.3 2.2a2.9 2.9 0 0 1 1.6-.5h.2l2.4-3.5v-.1a4 4 0 1 1 4 4h-.1l-3.4 2.5v.1a3 3 0 0 1-5.8 1.1l-3.8-1.6A10 10 0 1 0 12 2zm3.6 4.4a2.3 2.3 0 1 0 0 4.6 2.3 2.3 0 0 0 0-4.6zM9 14a1.6 1.6 0 1 0 0 3.2A1.6 1.6 0 0 0 9 14z"/></svg>',
    riot:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M13.4 2.5 3.2 7.2l2.3 8.8 1.9-.2-.5-5.3.7-.3 1.1 5.4 2.2-.3-.5-6.2.7-.3 1.3 6.3 2.3-.3-.4-7.1.7-.3 1.4 7.1 2.7-.3 1.7-7.7L13.4 2.5zM8.2 17.8l-.2 1.5 10.6 2.2.8-3.4-11.2-.3z"/></svg>',
    epic:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M4.5 3A1.5 1.5 0 0 0 3 4.5v11.1c0 .9.5 1.7 1.3 2.1L12 21.8l7.7-4.1c.8-.4 1.3-1.2 1.3-2.1V4.5A1.5 1.5 0 0 0 19.5 3h-15zm4 4h7v2.2h-4.5v1.9h4v2.1h-4v2h4.6v2.2H8.5V7z"/></svg>',
    ea:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12.1 7.2H5.6l-1.1 2h6.5l1.1-2zm-1.6 3.5H4.1L2.2 14c-.4.7.1 1.6.9 1.6h6.4l1.1-2H5.1l.6-1h3.8l1-1.9zm5.9-3.5-4.6 8.4h2.5l1-1.8h2.6l.4 1.8h2.6l-2.1-8.4h-2.4zm-.1 4.8 1.1-2 .5 2h-1.6z"/></svg>',
    blizzard:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2v20M2 12h20M4.9 4.9l14.2 14.2M19.1 4.9 4.9 19.1"/><path d="M9.5 4.5 12 7l2.5-2.5M9.5 19.5 12 17l2.5 2.5M4.5 9.5 7 12l-2.5 2.5M19.5 9.5 17 12l2.5 2.5"/></svg>',
    faceit:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M21 4.4c0-.3-.3-.5-.6-.3-3 1.9-6.4 4.1-9 5.9H3.5c-.4 0-.6.5-.2.8 4.4 2.5 12.1 6.7 16.9 9.1.4.2.8-.1.8-.5V4.4z"/></svg>',
    minecraft:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M4.5 3A1.5 1.5 0 0 0 3 4.5v15A1.5 1.5 0 0 0 4.5 21h15a1.5 1.5 0 0 0 1.5-1.5v-15A1.5 1.5 0 0 0 19.5 3h-15zm2.2 3.8h3.7v3.7H6.7V6.8zm6.9 0h3.7v3.7h-3.7V6.8zm-3.4 3.7h3.6v2.6h1.8v4.6h-1.9v-1.8h-3.4v1.8H8.4v-4.6h1.8v-2.6z"/></svg>',
    roblox:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M6.8 2.6 21.4 6.8 17.2 21.4 2.6 17.2 6.8 2.6zm4.4 7.3-.9 3.1 3.1.9.9-3.1-3.1-.9z"/></svg>',
    userSite:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18"/></svg>',
    ipNode:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="1" fill="currentColor" stroke="none"/><circle cx="7" cy="17" r="1" fill="currentColor" stroke="none"/></svg>',
    pack:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m12 2 9 4.5v11L12 22l-9-4.5v-11L12 2z"/><path d="m12 11 9-4.5M12 11v11M12 11 3 6.5"/></svg>',
    photon:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="3.5" r="1.4" fill="currentColor" stroke="none"/><circle cx="19.3" cy="16.2" r="1.4" fill="currentColor" stroke="none"/><circle cx="4.7" cy="16.2" r="1.4" fill="currentColor" stroke="none"/></svg>',
    listFile:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><circle cx="4" cy="6" r="1" fill="currentColor" stroke="none"/><circle cx="4" cy="12" r="1" fill="currentColor" stroke="none"/><circle cx="4" cy="18" r="1" fill="currentColor" stroke="none"/></svg>',
  };

  function getGroupIconMeta(group) {
    const id = group?.id || '';
    const key = group?.icon_key || '';
    if (id === 'grp-youtube' || key === 'video') return { svg: SVG_BRAND.youtube, tone: 'tone-youtube' };
    if (id === 'grp-discord' || key === 'message') return { svg: SVG_BRAND.discord, tone: 'tone-discord' };
    if (id === 'grp-telegram' || key === 'send') return { svg: SVG_BRAND.telegram, tone: 'tone-telegram' };
    if (id === 'grp-social-media' || key === 'globe') return { svg: SVG_BRAND.social, tone: 'tone-social' };
    if (id === 'grp-streaming' || key === 'play') return { svg: SVG_BRAND.streaming, tone: 'tone-streaming' };
    if (id === 'grp-ai-dev' || key === 'code') return { svg: SVG_BRAND.aidev, tone: 'tone-aidev' };
    if (id === 'grp-games' || key === 'gamepad') return { svg: SVG_BRAND.games, tone: 'tone-games' };
    if (id === 'grp-exclude-ru' || key === 'shield' || group?.list_kind === 'exclude') {
      return { svg: SVG_BRAND.shield, tone: 'tone-shield' };
    }
    return { svg: SVG_BRAND.userSite, tone: 'is-user' };
  }

  function getSubgroupIconSvg(subId) {
    switch (subId) {
      case 'sub-youtube': return SVG_BRAND.youtube;
      case 'sub-google': return SVG_BRAND.google;
      case 'sub-discord-core': return SVG_BRAND.discord;
      case 'sub-discord-cdn': return SVG_BRAND.cdnMedia;
      case 'sub-telegram-web': return SVG_BRAND.telegram;
      case 'sub-telegram-extra': return SVG_BRAND.telegraph;
      case 'sub-x': return SVG_BRAND.x;
      case 'sub-instagram': return SVG_BRAND.instagram;
      case 'sub-facebook': return SVG_BRAND.facebook;
      case 'sub-pinterest': return SVG_BRAND.pinterest;
      case 'sub-medium': return SVG_BRAND.medium;
      case 'sub-twitch':
      case 'sub-twitch-ext': return SVG_BRAND.twitch;
      case 'sub-spotify': return SVG_BRAND.spotify;
      case 'sub-soundcloud': return SVG_BRAND.soundcloud;
      case 'sub-vimeo': return SVG_BRAND.vimeo;
      case 'sub-github': return SVG_BRAND.github;
      case 'sub-cursor-ai': return SVG_BRAND.cursor;
      case 'sub-gemini': return SVG_BRAND.gemini;
      case 'sub-dev-tools': return SVG_BRAND.devTools;
      case 'sub-photon': return SVG_BRAND.photon;
      case 'sub-steam': return SVG_BRAND.steam;
      case 'sub-riot': return SVG_BRAND.riot;
      case 'sub-roblox': return SVG_BRAND.roblox;
      case 'sub-epic': return SVG_BRAND.epic;
      case 'sub-ea': return SVG_BRAND.ea;
      case 'sub-blizzard': return SVG_BRAND.blizzard;
      case 'sub-ubisoft-faceit': return SVG_BRAND.faceit;
      case 'sub-mods': return SVG_BRAND.minecraft;
      case 'sub-cloudflare': return SVG_BRAND.cloudflare;
      case 'sub-ru-banks': return SVG_BRAND.bank;
      case 'sub-ru-services': return SVG_BRAND.shield;
      case 'sub-ru-media-isp': return SVG_BRAND.tvMedia;
      default: return SVG_BRAND.games;
    }
  }

  function getProbeIconMeta(probeId) {
    switch (probeId) {
      case 'probe-youtube': return { svg: SVG_BRAND.youtube, tone: 'tone-youtube' };
      case 'probe-google': return { svg: SVG_BRAND.google, tone: 'tone-google' };
      case 'probe-discord': return { svg: SVG_BRAND.discord, tone: 'tone-discord' };
      case 'probe-telegram': return { svg: SVG_BRAND.telegram, tone: 'tone-telegram' };
      case 'probe-instagram': return { svg: SVG_BRAND.instagram, tone: 'tone-social' };
      case 'probe-twitch': return { svg: SVG_BRAND.twitch, tone: 'tone-twitch' };
      case 'probe-spotify': return { svg: SVG_BRAND.spotify, tone: 'tone-streaming' };
      case 'probe-x': return { svg: SVG_BRAND.x, tone: '' };
      case 'probe-cloudflare': return { svg: SVG_BRAND.cloudflare, tone: 'tone-cloudflare' };
      default: return { svg: SVG_BRAND.userSite, tone: '' };
    }
  }

  function getSourceListKind(src) {
    if (src?.list_kind === 'exclude' || src?.list_kind === 'include') {
      return src.list_kind;
    }
    if (
      src?.kind === 'domain_exclude' ||
      src?.kind === 'ip_exclude' ||
      src?.kind === 'mixed_exclude'
    ) {
      return 'exclude';
    }
    return 'include';
  }

  function getSourceFormatKey(src) {
    if (src?.detected_format) return src.detected_format;
    switch (src?.kind) {
      case 'open_way_pack': return 'openway_pack';
      case 'ip_include':
      case 'ip_exclude': return 'ip_list';
      case 'mixed_include':
      case 'mixed_exclude': return 'mixed_list';
      default: return 'domain_txt';
    }
  }

  function getSourceIconMeta(src) {
    const listKind = getSourceListKind(src);
    if (listKind === 'exclude') {
      return { svg: SVG_BRAND.shield, cls: 'tone-shield' };
    }
    const fmt = getSourceFormatKey(src);
    switch (fmt) {
      case 'openway_pack':
      case 'json_list':
        return { svg: SVG_BRAND.pack, cls: 'tone-aidev' };
      case 'ip_list':
        return { svg: SVG_BRAND.ipNode, cls: 'is-ip' };
      default:
        return { svg: SVG_BRAND.listFile, cls: 'is-user' };
    }
  }

  function t(key, params) {
    return window.I18nManager ? window.I18nManager.t(key, params) : key;
  }

  function getCatalog() {
    const lang = window.I18nManager?.getLanguage() || 'ru';
    const locales = window.OPENWAY_LOCALES || {};
    return locales[lang]?.catalog || locales.ru?.catalog || {};
  }

  function getStrategyName(sOrId, fallbackName) {
    const id = typeof sOrId === 'string' ? sOrId : sOrId?.id;
    const fallback = fallbackName ?? (typeof sOrId === 'object' ? sOrId?.name : '');
    const cat = getCatalog();
    if (id && cat.strategies?.[id]?.name) {
      return cat.strategies[id].name;
    }
    if (id) {
      const m = /^ow-synth-(\d+)$/.exec(id);
      if (m) return t('catalog.synthProfileName', { num: m[1] });
    }
    return fallback || id || '';
  }

  function getStrategyDesc(s) {
    const id = s?.id;
    const cat = getCatalog();
    if (id && cat.strategies?.[id]?.desc) {
      return cat.strategies[id].desc;
    }
    if (id && /^ow-synth-\d+$/.test(id)) {
      return t('catalog.synthProfileDesc');
    }
    return s?.description || '';
  }

  function getGroupNameById(id, fallback) {
    const cat = getCatalog();
    if (id && cat.groups?.[id]?.name) return cat.groups[id].name;
    return fallback || id || '';
  }

  function getGroupName(g) {
    return getGroupNameById(g?.id, g?.name);
  }

  function getGroupDesc(g) {
    const cat = getCatalog();
    if (g?.id && cat.groups?.[g.id]?.desc) return cat.groups[g.id].desc;
    return g?.description || '';
  }

  function getSubgroupName(sub) {
    const cat = getCatalog();
    if (sub?.id && cat.subgroups?.[sub.id]) return cat.subgroups[sub.id];
    return sub?.name || '';
  }

  function getAdblockGroupNameById(id, fallback) {
    const cat = getCatalog();
    if (id && cat.adblockGroups?.[id]?.name) return cat.adblockGroups[id].name;
    return fallback || id || '';
  }

  function getAdblockGroupName(g) {
    return getAdblockGroupNameById(g?.id, g?.name);
  }

  function getAdblockGroupDesc(g) {
    const cat = getCatalog();
    if (g?.id && cat.adblockGroups?.[g.id]?.desc) return cat.adblockGroups[g.id].desc;
    return g?.description || '';
  }

  function formatProbeError(rawErr) {
    if (!rawErr) return t('home.serviceFail');
    const str = String(rawErr);
    if (str.startsWith('cdn:')) {
      return `CDN: ${formatProbeError(str.slice(4))}`;
    }
    switch (str) {
      case 'stream_interrupted': return t('home.probeStreamInterrupted');
      case 'timeout': return t('home.probeTimeout');
      case 'reset': return t('home.probeReset');
      case 'unreachable': return t('home.probeUnreachable');
      default: return str;
    }
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatUptime(totalSecs) {
    const s = Math.max(0, Math.floor(totalSecs || 0));
    const hrs = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const secs = s % 60;
    const pad = (n) => String(n).padStart(2, '0');
    return hrs > 0 ? `${pad(hrs)}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
  }

  const MAX_TOASTS = 5;

  function scheduleToastDismiss(item) {
    if (item._dismissTimer) clearTimeout(item._dismissTimer);
    if (item._removeTimer) clearTimeout(item._removeTimer);
    item.style.opacity = '';
    item.style.transform = '';
    item.style.transition = '';
    item._dismissTimer = setTimeout(() => {
      item.dataset.toastClosing = '1';
      item.style.opacity = '0';
      item.style.transform = 'translateX(20px) scale(0.96)';
      item.style.transition = 'all 0.3s var(--ease-smooth)';
      item._removeTimer = setTimeout(() => {
        if (item.parentElement) item.remove();
      }, 300);
    }, 3200);
  }

  function showToast(message, type = 'info') {
    const shelf = document.getElementById('toast-shelf');
    if (!shelf) return;
    const normType = type || 'info';
    const key = `${normType}|${message}`;
    for (const existing of shelf.children) {
      if (existing.dataset.toastKey === key && !existing.dataset.toastClosing) {
        scheduleToastDismiss(existing);
        return;
      }
    }
    while (shelf.children.length >= MAX_TOASTS) {
      shelf.firstElementChild.remove();
    }
    const item = document.createElement('div');
    item.className = `toast-msg${normType !== 'info' ? ` ${normType}` : ''}`;
    item.dataset.toastKey = key;
    item.textContent = message;
    shelf.appendChild(item);
    scheduleToastDismiss(item);
  }

  const AUTO_TRUNCATE_SELECTOR = [
    '.dropdown-label',
    '.dropdown-item > span:first-child',
    '.service-name',
    '.service-meta',
    '.site-title',
    '.site-sub',
    '.site-note-text',
    '.site-domain-code',
    '.subgroup-name',
    '.subgroup-domains-preview',
    '.strategy-name',
    '.strategy-desc',
    '.strategy-quick-desc',
    '.diag-title',
    '.diag-detail',
    '.hero-status-sub',
    '.compact-label',
    '.compact-sub',
    '.setting-label',
    '.setting-subtext',
    '.adblock-preset-name',
    '.adblock-preset-desc',
    '[data-auto-ellipsis-tooltip]',
  ].join(', ');

  function isElementTextTruncated(el) {
    if (!el || typeof el.textContent !== 'string') return false;
    const text = el.textContent.trim();
    if (!text) return false;

    if (el.scrollWidth - el.clientWidth > 1) {
      return true;
    }

    if (el.scrollHeight - el.clientHeight > 1) {
      const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
      if (!style) return true;
      const overflowY = style.overflowY || style.overflow;
      const lineClamp = style.webkitLineClamp || style.getPropertyValue('-webkit-line-clamp');
      if (
        overflowY === 'hidden' ||
        overflowY === 'clip' ||
        (lineClamp && lineClamp !== 'none')
      ) {
        return true;
      }
    }

    return false;
  }

  function resolveTooltipTarget(rawTarget) {
    if (!rawTarget || typeof rawTarget.closest !== 'function') return null;

    const explicitEl = rawTarget.closest('[data-tooltip], [title]');
    const truncEl = rawTarget.closest(AUTO_TRUNCATE_SELECTOR);

    if (truncEl && isElementTextTruncated(truncEl)) {
      const isOwnExplicit =
        explicitEl === truncEl &&
        (truncEl.hasAttribute('data-tooltip') || truncEl.hasAttribute('title'));
      const isInsideExplicitContainer =
        !explicitEl || (explicitEl !== truncEl && explicitEl.contains(truncEl));

      if (!isOwnExplicit && isInsideExplicitContainer) {
        return {
          el: truncEl,
          text: truncEl.textContent.trim(),
          hotkey: '',
          isAutoTruncated: true,
        };
      }
    }

    if (!explicitEl) return null;

    if (explicitEl.hasAttribute('title') && !explicitEl.getAttribute('data-tooltip')) {
      const rawTitle = explicitEl.getAttribute('title').trim();
      explicitEl.removeAttribute('title');
      explicitEl.setAttribute('data-tooltip', rawTitle);
    } else if (explicitEl.hasAttribute('title')) {
      explicitEl.removeAttribute('title');
    }

    const text = explicitEl.getAttribute('data-tooltip');
    if (!text) return null;

    return {
      el: explicitEl,
      text,
      hotkey: explicitEl.getAttribute('data-tooltip-hotkey') || '',
      isAutoTruncated: false,
    };
  }

  function initRichTooltips() {
    const tooltip = document.getElementById('rich-tooltip');
    if (!tooltip) return;
    const textEl = tooltip.querySelector('.tooltip-text');
    const kbdEl = tooltip.querySelector('.tooltip-kbd');
    let showTimer = null;
    let hideTimer = null;
    let activeTarget = null;
    let activeText = '';

    function hideTooltip() {
      if (showTimer) {
        clearTimeout(showTimer);
        showTimer = null;
      }
      if (hideTimer) {
        clearTimeout(hideTimer);
        hideTimer = null;
      }
      tooltip.classList.remove('visible');
      tooltip.setAttribute('aria-hidden', 'true');
      activeTarget = null;
      activeText = '';
      hideTimer = setTimeout(() => {
        if (!tooltip.classList.contains('visible')) {
          tooltip.classList.add('hidden');
        }
        hideTimer = null;
      }, 150);
    }

    function showTooltipFor(rawTarget) {
      const resolved = resolveTooltipTarget(rawTarget);
      if (!resolved) {
        hideTooltip();
        return;
      }

      const { el, text, hotkey, isAutoTruncated } = resolved;

      if (
        activeTarget === el &&
        activeText === text &&
        tooltip.classList.contains('visible')
      ) {
        return;
      }

      activeTarget = el;
      activeText = text;
      if (showTimer) clearTimeout(showTimer);
      if (hideTimer) {
        clearTimeout(hideTimer);
        hideTimer = null;
      }

      const delay = tooltip.classList.contains('visible') ? 80 : 400;
      showTimer = setTimeout(() => {
        if (activeTarget !== el || !document.contains(el)) return;
        textEl.textContent = text;

        const cleanHotkey = (hotkey || '').trim();
        if (cleanHotkey) {
          kbdEl.textContent = cleanHotkey;
          kbdEl.classList.remove('hidden');
          kbdEl.style.display = '';
        } else {
          kbdEl.textContent = '';
          kbdEl.classList.add('hidden');
          kbdEl.style.display = 'none';
        }

        tooltip.classList.toggle('multiline', isAutoTruncated || text.length > 64);
        tooltip.classList.remove('hidden');

        const rect = el.getBoundingClientRect();
        const tipRect = tooltip.getBoundingClientRect();

        let top = Math.round(rect.top - tipRect.height - 8);
        let left = Math.round(rect.left + rect.width / 2 - tipRect.width / 2);

        if (top < 8) {
          top = Math.round(rect.bottom + 8);
        }
        if (top + tipRect.height > window.innerHeight - 8) {
          top = Math.round(Math.max(8, window.innerHeight - tipRect.height - 8));
        }
        left = Math.round(Math.max(8, Math.min(window.innerWidth - tipRect.width - 8, left)));

        tooltip.style.left = `${left}px`;
        tooltip.style.top = `${top}px`;
        tooltip.setAttribute('aria-hidden', 'false');

        requestAnimationFrame(() => {
          if (activeTarget === el) {
            tooltip.classList.add('visible');
          }
        });
      }, delay);
    }

    document.addEventListener('mouseover', (e) => showTooltipFor(e.target));
    document.addEventListener('mouseout', (e) => {
      const related = e.relatedTarget;
      if (activeTarget && (!related || !activeTarget.contains(related))) {
        hideTooltip();
      }
    });
    document.addEventListener('mousedown', hideTooltip, true);
    document.addEventListener('click', hideTooltip, true);
    document.addEventListener('wheel', hideTooltip, { passive: true, capture: true });
    document.addEventListener('keydown', hideTooltip, true);
    window.addEventListener('blur', hideTooltip);
  }

  function hideContextMenu() {
    const el = document.getElementById('app-context-menu');
    if (el) {
      el.classList.add('hidden');
      el.setAttribute('aria-hidden', 'true');
      el.innerHTML = '';
    }
    if (state.activeContextTriggerBtn) {
      state.activeContextTriggerBtn.classList.remove('active');
      state.activeContextTriggerBtn = null;
    }
  }

  function positionAndShowContextMenu(x, y, alignRight = false, triggerBtn = null) {
    const menu = document.getElementById('app-context-menu');
    if (!menu) return;
    closeAllDropdowns();
    if (triggerBtn) {
      triggerBtn.classList.add('active');
      state.activeContextTriggerBtn = triggerBtn;
    }
    menu.classList.remove('hidden');
    menu.setAttribute('aria-hidden', 'false');

    const menuWidth = menu.offsetWidth || 236;
    const menuHeight = menu.offsetHeight || 220;

    let posX = alignRight ? x - menuWidth : x;
    let posY = y;
    let originX = alignRight ? 'right' : 'left';
    let originY = 'top';

    if (posX + menuWidth > window.innerWidth - 8) {
      posX = window.innerWidth - menuWidth - 8;
      originX = 'right';
    }
    if (posX < 8) {
      posX = 8;
      originX = 'left';
    }
    if (posY + menuHeight > window.innerHeight - 8) {
      posY = Math.max(8, alignRight ? y - menuHeight - 28 : y - menuHeight);
      originY = 'bottom';
    }

    menu.style.transformOrigin = `${originY} ${originX}`;
    menu.style.left = `${Math.round(posX)}px`;
    menu.style.top = `${Math.round(posY)}px`;
  }

  const MAX_CUSTOM_SITE_TAGS = 10;
  const activeSiteFlipAnims = new Set();

  function getPresetSiteTags() {
    const lang = window.I18nManager ? window.I18nManager.getLanguage() : 'ru';
    const list = window.OPENWAY_LOCALES?.[lang]?.lists?.tagPresets;
    if (Array.isArray(list) && list.length > 0) return list;
    return lang === 'en' ? ['Work', 'Study', 'Games', 'Media'] : ['Работа', 'Учёба', 'Игры', 'Медиа'];
  }

  function getAllPresetTagSet() {
    const set = new Set();
    ['ru', 'en'].forEach((lang) => {
      const list = window.OPENWAY_LOCALES?.[lang]?.lists?.tagPresets;
      if (Array.isArray(list)) list.forEach((tg) => set.add(tg));
    });
    return set;
  }

  function getExistingCustomTags(extraTags = []) {
    const presetSet = getAllPresetTagSet();
    const custom = new Set();
    (state.config?.user_sites || []).forEach((s) => {
      (Array.isArray(s.tags) ? s.tags : []).forEach((tg) => {
        if (!presetSet.has(tg)) custom.add(tg);
      });
    });
    extraTags.forEach((tg) => {
      if (!presetSet.has(tg)) custom.add(tg);
    });
    return custom;
  }

  function canAddCustomTag(tag) {
    const presetSet = getAllPresetTagSet();
    if (presetSet.has(tag)) return true;
    const existing = getExistingCustomTags(state.editingSiteMetaTags);
    if (existing.has(tag)) return true;
    return existing.size < MAX_CUSTOM_SITE_TAGS;
  }

  function domainMatchesRuleJs(candidate, rule) {
    const c = String(candidate || '').trim().toLowerCase().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
    const r = String(rule || '').trim().toLowerCase().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
    if (!c || !r) return false;
    return c === r || c.endsWith(`.${r}`);
  }

  function isDomainCoveredInKind(domain, kind) {
    if (!state.config || !domain) return false;
    const userSecEnabled =
      kind === 'exclude'
        ? state.config.user_exclude_enabled !== false
        : state.config.user_include_enabled !== false;

    if (userSecEnabled) {
      for (const s of state.config.user_sites || []) {
        if (!s.enabled || s.list_kind !== kind) continue;
        if (
          domainMatchesRuleJs(domain, s.domain) ||
          (s.related_domains || []).some((d) => domainMatchesRuleJs(domain, d))
        ) {
          return true;
        }
      }
    }

    for (const g of state.config.site_groups || []) {
      if (!g.enabled || g.list_kind !== kind) continue;
      if ((g.domains || []).some((d) => domainMatchesRuleJs(domain, d))) return true;
      for (const sub of g.subgroups || []) {
        if (sub.enabled && (sub.domains || []).some((d) => domainMatchesRuleJs(domain, d))) {
          return true;
        }
      }
    }

    for (const src of state.config.sources || []) {
      if (!src.enabled) continue;
      if (getSourceListKind(src) === kind && (src.cached_domains || []).some((d) => domainMatchesRuleJs(domain, d))) {
        return true;
      }
    }

    return false;
  }

  async function toggleSiteTag(siteId, tag) {
    if (!state.config) return;
    const site = state.config.user_sites.find((s) => s.id === siteId);
    if (!site) return;
    if (!Array.isArray(site.tags)) site.tags = [];
    const idx = site.tags.indexOf(tag);
    if (idx >= 0) site.tags.splice(idx, 1);
    else site.tags.push(tag);
    await saveCurrentConfig(false);
    renderListsTab();
  }

  function openSiteMetaModal(siteId) {
    if (!state.config) return;
    const site = state.config.user_sites.find((s) => s.id === siteId);
    if (!site) return;
    state.editingSiteMetaId = site.id;
    state.editingSiteMetaTags = Array.isArray(site.tags) ? [...site.tags] : [];

    const badge = document.getElementById('site-meta-domain-badge');
    if (badge) badge.textContent = site.domain;
    const noteInput = document.getElementById('input-site-meta-note');
    if (noteInput) noteInput.value = site.note || '';
    const customInput = document.getElementById('input-site-meta-tag');
    if (customInput) customInput.value = '';

    renderSiteMetaModalTags();
    openModal('modal-site-meta');
    setTimeout(() => noteInput?.focus(), 60);
  }

  function renderSiteMetaModalTags() {
    const container = document.getElementById('site-meta-preset-tags');
    if (!container) return;
    const allCustom = [...getExistingCustomTags(state.editingSiteMetaTags)];
    const merged = [...new Set([...getPresetSiteTags(), ...allCustom])];
    container.innerHTML = merged
      .map((tag) => {
        const selected = state.editingSiteMetaTags.includes(tag);
        return `<button type="button" class="site-meta-tag-chip${selected ? ' selected' : ''}" data-meta-tag="${escapeHtml(tag)}">${escapeHtml(tag)}</button>`;
      })
      .join('');
  }

  function showUserSiteContextMenu(site, x, y) {
    const menu = document.getElementById('app-context-menu');
    if (!menu || !site) return;
    hideContextMenu();

    const isExclude = site.list_kind === 'exclude';
    const tags = Array.isArray(site.tags) ? site.tags : [];
    const allCustom = [...getExistingCustomTags(tags)];
    const availableTags = [...new Set([...getPresetSiteTags(), ...allCustom])];
    const statusText = site.enabled ? t('ctx.statusEnabled') : t('ctx.statusDisabled');
    const toggleLabel = site.enabled ? t('ctx.disable') : t('ctx.enable');
    const moveLabel = isExclude ? t('ctx.moveToInclude') : t('ctx.moveToExclude');
    const iconSvg = isExclude ? SVG_BRAND.shield : SVG_BRAND.userSite;

    menu.innerHTML = `
      <div class="context-menu-header">
        <div class="context-menu-header-icon" aria-hidden="true">${iconSvg}</div>
        <div class="context-menu-header-info">
          <span class="context-menu-header-name">${escapeHtml(site.label || site.domain)}</span>
          <div class="context-menu-header-meta">
            <span>${escapeHtml(site.domain)}</span>
            <span class="context-menu-header-badge">${escapeHtml(statusText)}</span>
          </div>
        </div>
      </div>
      <div class="context-menu-section-label">${escapeHtml(t('ctx.tagsHeading'))}</div>
      <div class="context-menu-tags-grid">
        ${availableTags
          .map((tag) => {
            const active = tags.includes(tag);
            return `<button type="button" class="context-menu-tag-btn${active ? ' is-active' : ''}" data-ctx-tag="${escapeHtml(tag)}">${escapeHtml(tag)}</button>`;
          })
          .join('')}
      </div>
      <button class="context-menu-item primary" type="button" data-action="edit_meta">
        <div class="context-menu-item-left">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"></path>
            <line x1="7" y1="7" x2="7.01" y2="7"></line>
          </svg>
          <span>${escapeHtml(t('ctx.editMeta'))}</span>
        </div>
      </button>
      <div class="context-menu-divider"></div>
      <button class="context-menu-item" type="button" data-action="toggle_enabled">
        <div class="context-menu-item-left">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M18.36 6.64a9 9 0 1 1-12.73 0"></path>
            <line x1="12" y1="2" x2="12" y2="12"></line>
          </svg>
          <span>${escapeHtml(toggleLabel)}</span>
        </div>
      </button>
      <button class="context-menu-item" type="button" data-action="move_kind">
        <div class="context-menu-item-left">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="17 1 21 5 17 9"></polyline>
            <path d="M3 11V9a4 4 0 0 1 4-4h14"></path>
            <polyline points="7 23 3 19 7 15"></polyline>
            <path d="M21 13v2a4 4 0 0 1-4 4H3"></path>
          </svg>
          <span>${escapeHtml(moveLabel)}</span>
        </div>
      </button>
      <button class="context-menu-item" type="button" data-action="copy_domain">
        <div class="context-menu-item-left">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
          </svg>
          <span>${escapeHtml(t('ctx.copyDomain'))}</span>
        </div>
      </button>
      <div class="context-menu-divider"></div>
      <button class="context-menu-item danger" type="button" data-action="delete_site">
        <div class="context-menu-item-left">
          ${TRASH_SVG}
          <span>${escapeHtml(t('ctx.delete'))}</span>
        </div>
      </button>
    `;

    positionAndShowContextMenu(x, y, false, null);

    menu.querySelectorAll('[data-ctx-tag]').forEach((tagBtn) => {
      tagBtn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const tag = tagBtn.dataset.ctxTag;
        if (!tag) return;
        await toggleSiteTag(site.id, tag);
        const updated = state.config?.user_sites.find((s) => s.id === site.id);
        if (updated) {
          const isNowActive = (updated.tags || []).includes(tag);
          tagBtn.classList.toggle('is-active', isNowActive);
        }
      });
    });

    menu.querySelectorAll('.context-menu-item').forEach((item) => {
      item.addEventListener('click', async (e) => {
        e.stopPropagation();
        const action = item.dataset.action;
        hideContextMenu();
        if (!state.config) return;
        const target = state.config.user_sites.find((s) => s.id === site.id);
        if (!target) return;

        if (action === 'edit_meta') {
          openSiteMetaModal(target.id);
        } else if (action === 'toggle_enabled') {
          target.enabled = !target.enabled;
          await saveCurrentConfig(false);
          renderListsTab();
          renderHomeTab();
        } else if (action === 'move_kind') {
          target.list_kind = target.list_kind === 'exclude' ? 'include' : 'exclude';
          await saveCurrentConfig(false);
          showToast(t('toasts.siteMoved', { domain: target.domain }), 'info');
          renderListsTab();
          renderHomeTab();
        } else if (action === 'copy_domain') {
          try {
            await navigator.clipboard.writeText(target.domain);
            showToast(t('toasts.domainCopied', { domain: target.domain }), 'success');
          } catch (_) {}
        } else if (action === 'delete_site') {
          state.config.user_sites = state.config.user_sites.filter((s) => s.id !== target.id);
          await saveCurrentConfig(false);
          showToast(t('toasts.siteRemoved'), 'info');
          renderListsTab();
          renderHomeTab();
        }
      });
    });
  }

  function showRecentDomainContextMenu(entry, x, y, alignRight = false, triggerBtn = null) {
    const menu = document.getElementById('app-context-menu');
    if (!menu || !entry) return;

    if (
      triggerBtn &&
      state.activeContextTriggerBtn === triggerBtn &&
      !menu.classList.contains('hidden')
    ) {
      hideContextMenu();
      return;
    }
    hideContextMenu();

    const statusBadge = entry.desynced ? t('diagnostics.badgeBypassed') : t('diagnostics.badgeDirect');
    const inInclude = isDomainCoveredInKind(entry.domain, 'include');
    const inExclude = isDomainCoveredInKind(entry.domain, 'exclude');

    let actionsHtml = '';
    if (!inInclude) {
      actionsHtml += `
        <button class="context-menu-item primary" type="button" data-action="add_include">
          <div class="context-menu-item-left">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="12" y1="5" x2="12" y2="19"></line>
              <line x1="5" y1="12" x2="19" y2="12"></line>
            </svg>
            <span>${escapeHtml(t('ctx.addToBypass'))}</span>
          </div>
        </button>
      `;
    }
    if (!inExclude) {
      actionsHtml += `
        <button class="context-menu-item warning" type="button" data-action="add_exclude">
          <div class="context-menu-item-left">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            </svg>
            <span>${escapeHtml(t('ctx.addToExclude'))}</span>
          </div>
        </button>
      `;
    }
    if (actionsHtml) {
      actionsHtml += '<div class="context-menu-divider"></div>';
    }

    menu.innerHTML = `
      <div class="context-menu-header">
        <div class="context-menu-header-icon" aria-hidden="true">${SVG_BRAND.userSite}</div>
        <div class="context-menu-header-info">
          <span class="context-menu-header-name">${escapeHtml(entry.domain)}</span>
          <div class="context-menu-header-meta">
            <span>${escapeHtml(entry.protocol)} ×${entry.hits}</span>
            <span class="context-menu-header-badge">${escapeHtml(statusBadge)}</span>
          </div>
        </div>
      </div>
      ${actionsHtml}
      <button class="context-menu-item" type="button" data-action="copy_domain">
        <div class="context-menu-item-left">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
          </svg>
          <span>${escapeHtml(t('ctx.copyDomain'))}</span>
        </div>
      </button>
    `;

    positionAndShowContextMenu(x, y, alignRight, triggerBtn);

    menu.querySelectorAll('.context-menu-item').forEach((item) => {
      item.addEventListener('click', async (e) => {
        e.stopPropagation();
        const action = item.dataset.action;
        hideContextMenu();
        if (!invoke) return;

        if (action === 'add_include' || action === 'add_exclude') {
          const kind = action === 'add_exclude' ? 'exclude' : 'include';
          try {
            await invoke('add_user_site', {
              rawInput: entry.domain,
              customLabel: null,
              listKind: kind,
            });
            state.config = await invoke('get_config');
            showToast(t('toasts.siteAdded', { name: entry.domain }), 'success');
            renderListsTab();
            renderHomeTab();
          } catch (err) {
            showToast(String(err), 'error');
          }
        } else if (action === 'copy_domain') {
          try {
            await navigator.clipboard.writeText(entry.domain);
            showToast(t('toasts.domainCopied', { domain: entry.domain }), 'success');
          } catch (_) {}
        }
      });
    });
  }

  function setupSmartContextMenu() {
    document.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      if (e.target.closest('#app-context-menu')) return;

      const userCard = e.target.closest('.site-card[data-user-site-id]');
      if (userCard && state.config) {
        const siteId = userCard.dataset.userSiteId;
        const site = state.config.user_sites.find((s) => s.id === siteId);
        if (site) {
          showUserSiteContextMenu(site, e.clientX, e.clientY);
          return;
        }
      }

      const recentRow = e.target.closest('.recent-domain-row[data-recent-domain]');
      if (recentRow) {
        const domain = recentRow.dataset.recentDomain;
        const entry = state.recentDomains.find((r) => r.domain === domain);
        if (entry) {
          showRecentDomainContextMenu(entry, e.clientX, e.clientY, false, null);
          return;
        }
      }

      hideContextMenu();
    });

    document.addEventListener('pointerdown', (e) => {
      const menu = document.getElementById('app-context-menu');
      if (!menu || menu.classList.contains('hidden')) return;
      if (e.button === 2) return;
      if (!e.target.closest('#app-context-menu') && !e.target.closest('.recent-domain-more-btn')) {
        hideContextMenu();
      }
    });

    window.addEventListener('resize', hideContextMenu);
    document.getElementById('app-content')?.addEventListener('scroll', hideContextMenu, { passive: true });
    document.getElementById('diag-recent-domains')?.addEventListener('scroll', hideContextMenu, { passive: true });
  }

  function initDesktopHardening() {
    document.addEventListener(
      'wheel',
      (e) => {
        if (e.ctrlKey) e.preventDefault();
      },
      { passive: false }
    );
    document.addEventListener('keydown', (e) => {
      if (state.shieldLocked) {
        e.preventDefault();
        e.stopPropagation();
        return;
      }

      if (/^F([1-9]|1[0-2])$/.test(e.key)) {
        e.preventDefault();
        return;
      }
      if (e.altKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
        e.preventDefault();
        return;
      }

      if (e.ctrlKey && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        if (state.activeTab === 'lists' && !hasOpenModal()) {
          const searchInput = document.getElementById('input-lists-search');
          if (searchInput) {
            searchInput.focus();
            searchInput.select();
          }
        }
        return;
      }

      if (e.key === 'Escape') {
        const ctxMenu = document.getElementById('app-context-menu');
        if (ctxMenu && !ctxMenu.classList.contains('hidden')) {
          hideContextMenu();
          return;
        }
        if (state.openDropdownId) {
          closeAllDropdowns();
          return;
        }
        if (isModalVisible('modal-site-meta')) {
          closeModal('modal-site-meta');
          return;
        }
        if (isModalVisible('modal-confirm')) {
          closeModal('modal-confirm');
          return;
        }
        if (isModalVisible('modal-settings')) {
          closeModal('modal-settings');
          return;
        }
        const searchInput = document.getElementById('input-lists-search');
        if (
          state.activeTab === 'lists' &&
          searchInput &&
          (document.activeElement === searchInput || searchInput.value.length > 0)
        ) {
          searchInput.value = '';
          state.listSearch = '';
          updateSearchClearVisibility();
          searchInput.blur();
          renderListsTab();
        }
      }
    });
  }

  function isModalVisible(id) {
    const el = document.getElementById(id);
    return el && !el.classList.contains('hidden');
  }

  function hasOpenModal() {
    return (
      isModalVisible('modal-settings') ||
      isModalVisible('modal-confirm') ||
      isModalVisible('modal-site-meta') ||
      isModalVisible('modal-hub-guard')
    );
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    closeAllDropdowns();
    hideContextMenu();
    if (document.activeElement && typeof document.activeElement.blur === 'function') {
      document.activeElement.blur();
    }
    el.classList.remove('overlay-closing');
    el.classList.remove('hidden');
    el.setAttribute('aria-hidden', 'false');
  }

  function closeModal(id) {
    if (id === 'modal-app-update' && (state.updateInstalling || state.updateMandatory)) return;
    const el = document.getElementById(id);
    if (!el || el.classList.contains('hidden')) return;
    closeAllDropdowns();
    if (document.activeElement && typeof document.activeElement.blur === 'function') {
      document.activeElement.blur();
    }
    el.classList.add('overlay-closing');
    setTimeout(() => {
      el.classList.add('hidden');
      el.classList.remove('overlay-closing');
      el.setAttribute('aria-hidden', 'true');
    }, 140);
  }

  function bindStandardModal(backdropId, closeBtnIds) {
    const backdrop = document.getElementById(backdropId);
    if (!backdrop) return;
    backdrop.addEventListener('mousedown', (e) => {
      if (e.target === backdrop) closeModal(backdropId);
    });
    closeBtnIds.forEach((btnId) => {
      const btn = document.getElementById(btnId);
      if (btn) btn.addEventListener('click', () => closeModal(backdropId));
    });
  }

  function closeAllDropdowns() {
    state.openDropdownId = null;
    document.querySelectorAll('.custom-dropdown.open').forEach((dd) => dd.classList.remove('open'));
    const portal = document.getElementById('dropdown-portal');
    if (portal) portal.innerHTML = '';
  }

  function registerDropdown(wrapperId, labelId, options, selectedValue, onSelect) {
    const labelEl = document.getElementById(labelId);
    const current = options.find((o) => o.value === selectedValue) || options[0];
    if (labelEl && current) {
      labelEl.textContent = current.label;
    }
    dropdownRegistry.set(wrapperId, { options, selectedValue, onSelect, labelId });
  }

  function openPortalDropdown(wrapperId) {
    const dd = document.getElementById(wrapperId);
    const cfg = dropdownRegistry.get(wrapperId);
    const portal = document.getElementById('dropdown-portal');
    if (!dd || !cfg || !portal) return;

    const trigger = dd.querySelector('.dropdown-trigger');
    if (!trigger) return;

    closeAllDropdowns();
    dd.classList.add('open');
    state.openDropdownId = wrapperId;

    const menu = document.createElement('div');
    menu.className = 'portal-dropdown-menu';
    menu.dataset.forDropdown = wrapperId;

    const scrollWrap = document.createElement('div');
    scrollWrap.className = 'portal-dropdown-scroll';

    cfg.options.forEach((opt) => {
      const isSelected = opt.value === cfg.selectedValue;
      const item = document.createElement('button');
      item.type = 'button';
      item.className = `dropdown-item${isSelected ? ' selected' : ''}`;
      item.innerHTML = `
        <span>${escapeHtml(opt.label)}</span>
        <span class="dropdown-item-right">
          ${opt.badge ? `<span class="badge">${escapeHtml(opt.badge)}</span>` : ''}
          ${isSelected ? '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12" /></svg>' : ''}
        </span>
      `;
      item.addEventListener('click', (e) => {
        e.stopPropagation();
        const lbl = document.getElementById(cfg.labelId);
        if (lbl) lbl.textContent = opt.label;
        closeAllDropdowns();
        cfg.onSelect(opt.value, e);
      });
      scrollWrap.appendChild(item);
    });

    menu.appendChild(scrollWrap);
    portal.appendChild(menu);

    const rect = trigger.getBoundingClientRect();
    const width = Math.max(Math.round(rect.width), 170);
    menu.style.width = `${width}px`;

    let left = Math.round(rect.left);
    if (left + width > window.innerWidth - 8) {
      left = Math.max(8, Math.round(window.innerWidth - width - 8));
    }
    menu.style.left = `${left}px`;

    const menuHeight = Math.min(scrollWrap.scrollHeight + 2, 234);
    const spaceBelow = window.innerHeight - rect.bottom - 10;
    if (spaceBelow < menuHeight && rect.top > menuHeight + 10) {
      menu.style.top = `${Math.round(rect.top - menuHeight - 4)}px`;
      menu.style.transformOrigin = 'bottom center';
    } else {
      menu.style.top = `${Math.round(rect.bottom + 4)}px`;
      menu.style.transformOrigin = 'top center';
    }
  }

  function setupPortalDropdowns() {
    document.addEventListener('click', (e) => {
      const trigger = e.target.closest('.dropdown-trigger');
      if (trigger) {
        if (e.button !== 0) return;
        e.stopPropagation();
        const dd = trigger.closest('.custom-dropdown');
        if (!dd || !dd.id) return;
        if (state.openDropdownId === dd.id) {
          closeAllDropdowns();
        } else {
          openPortalDropdown(dd.id);
        }
        return;
      }
      if (!e.target.closest('.portal-dropdown-menu')) {
        closeAllDropdowns();
      }
    });

    document.addEventListener('mousedown', (e) => {
      if (!state.openDropdownId) return;
      if (e.target.closest('.dropdown-trigger') || e.target.closest('.portal-dropdown-menu')) {
        return;
      }
      closeAllDropdowns();
    });

    window.addEventListener('resize', closeAllDropdowns);
    document.getElementById('app-content')?.addEventListener('scroll', closeAllDropdowns, { passive: true });
    document.querySelector('#modal-settings .overlay-body')?.addEventListener('scroll', closeAllDropdowns, { passive: true });
  }

  function resolveThemeTransitionOptions(source) {
    if (source === false) return null;
    if (!source) {
      return { animate: true, type: 'crossfade' };
    }
    if (
      typeof source.clientX === 'number' &&
      typeof source.clientY === 'number' &&
      (source.clientX !== 0 || source.clientY !== 0)
    ) {
      return { animate: true, type: 'radial', x: source.clientX, y: source.clientY };
    }
    const el =
      source.currentTarget instanceof Element
        ? source.currentTarget
        : source instanceof Element
          ? source
          : null;
    if (el) {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        return {
          animate: true,
          type: 'radial',
          x: rect.left + rect.width / 2,
          y: rect.top + rect.height / 2,
        };
      }
    }
    return { animate: true, type: 'crossfade' };
  }

  function applyConfigAppearanceToUi(cfg, transitionOpts = null) {
    if (!cfg) return;
    if (cfg.theme && cfg.theme !== window.ThemeManager.getTheme()) {
      window.ThemeManager.setTheme(cfg.theme, true, transitionOpts);
    }
    if (cfg.theme_mode && cfg.theme_mode !== window.ThemeManager.getMode()) {
      window.ThemeManager.setMode(cfg.theme_mode, true, transitionOpts);
    }
    if (Boolean(cfg.high_contrast) !== window.ThemeManager.getHighContrast()) {
      window.ThemeManager.setHighContrast(Boolean(cfg.high_contrast), true, transitionOpts);
    }
    if (cfg.language && cfg.language !== window.I18nManager.getLanguage()) {
      window.I18nManager.setLanguage(cfg.language, true);
      state.lastProbesSig = null;
      renderAll();
      if (state.diagnostics) {
        refreshDiagnostics(false);
      }
      if (state.vpnStatus?.active) {
        refreshVpnStatus();
      }
    }
  }

  async function syncThemeAndLangFromHub() {
    if (!invoke) return;
    try {
      const fresh = await invoke('get_hub_sync');
      if (!fresh) return;
      const prevHubInstalled = state.hubInstalled;
      state.hubInstalled = Boolean(fresh.hub_installed);
      if (prevHubInstalled !== state.hubInstalled) {
        renderSettingsModal();
      }
      if (!state.hubInstalled || !state.config?.sync_with_hub) {
        return;
      }

      const prevTheme = window.ThemeManager.getTheme();
      const prevMode = window.ThemeManager.getMode();
      const prevHighContrast = window.ThemeManager.getHighContrast();
      const prevLang = window.I18nManager.getLanguage();

      if (fresh.theme && fresh.theme !== prevTheme) {
        if (state.config) state.config.theme = fresh.theme;
        window.ThemeManager.setTheme(fresh.theme, true);
      }
      if (fresh.theme_mode && fresh.theme_mode !== prevMode) {
        if (state.config) state.config.theme_mode = fresh.theme_mode;
        window.ThemeManager.setMode(fresh.theme_mode, true);
      }
      if (typeof fresh.high_contrast === 'boolean' && fresh.high_contrast !== prevHighContrast) {
        if (state.config) state.config.high_contrast = fresh.high_contrast;
        window.ThemeManager.setHighContrast(fresh.high_contrast, true);
      }
      if (fresh.language && fresh.language !== prevLang) {
        if (state.config) state.config.language = fresh.language;
        window.I18nManager.setLanguage(fresh.language, true);
        state.lastProbesSig = null;
        renderAll();
        if (state.diagnostics) {
          refreshDiagnostics(false);
        }
        if (state.vpnStatus?.active) {
          refreshVpnStatus();
        }
      } else if (
        (fresh.theme && fresh.theme !== prevTheme) ||
        (fresh.theme_mode && fresh.theme_mode !== prevMode) ||
        (typeof fresh.high_contrast === 'boolean' && fresh.high_contrast !== prevHighContrast)
      ) {
        renderSettingsModal();
      }
    } catch (_) {}
  }

  async function refreshAdblockRuleCount() {
    if (!invoke) return;
    try {
      const cnt = await invoke('get_adblock_rule_count_cmd');
      if (typeof cnt === 'number') state.adblockRuleCount = cnt;
    } catch (_) {}
  }

  async function saveCurrentConfig(showFeedback = false) {
    if (!invoke || !state.config) return;
    try {
      state.config = await invoke('save_config_cmd', { newConfig: state.config });
      await refreshAdblockRuleCount();
      if (showFeedback) showToast(t('toasts.saved'), 'success');
    } catch (err) {
      showToast(String(err), 'error');
    }
  }

  function updateVersionBadges() {
    const label = `v${state.appVersion || '1.0.0'}`;
    const tb = document.getElementById('titlebar-version-tag');
    const ab = document.getElementById('about-version-tag');
    if (tb) tb.textContent = label;
    if (ab) ab.textContent = label;
  }

  function renderUpdateBanner() {
    const banner = document.getElementById('app-update-banner');
    if (!banner) return;
    const info = state.updateInfo;
    const show = Boolean(info?.has_update && !state.updateBannerDismissed);
    banner.classList.toggle('hidden', !show);
    if (show) {
      const verEl = document.getElementById('update-banner-version');
      if (verEl) verEl.textContent = `v${info.latest_version}`;
    }
  }

  function openUpdateModal(mandatory = false) {
    const info = state.updateInfo;
    if (!info || !info.has_update) return;
    if (mandatory === true) {
      state.updateMandatory = true;
    }
    const isMandatory = Boolean(state.updateMandatory);
    const modalEl = document.getElementById('modal-app-update');
    const titleEl = document.getElementById('update-modal-title');
    const descEl = document.getElementById('update-modal-desc');
    const badgeEl = document.getElementById('update-mandatory-badge');
    const closeBtn = document.getElementById('btn-close-update-modal');
    const laterBtn = document.getElementById('btn-update-later');
    const curEl = document.getElementById('update-cur-ver');
    const newEl = document.getElementById('update-new-ver');
    const ghLink = document.getElementById('update-github-link');
    const errBox = document.getElementById('update-error-box');
    const progWrap = document.getElementById('update-progress-wrap');

    modalEl?.classList.toggle('is-mandatory', isMandatory);
    badgeEl?.classList.toggle('hidden', !isMandatory);
    closeBtn?.classList.toggle('hidden', isMandatory);
    laterBtn?.classList.toggle('hidden', isMandatory);
    if (titleEl) {
      titleEl.textContent = t(isMandatory ? 'update.mandatoryTitle' : 'update.modalTitle');
    }
    if (descEl) {
      descEl.textContent = t(isMandatory ? 'update.mandatoryDesc' : 'update.modalDesc');
    }

    if (curEl) curEl.textContent = `v${info.current_version}`;
    if (newEl) newEl.textContent = `v${info.latest_version}`;
    if (ghLink) {
      ghLink.dataset.externalUrl = info.release_page_url || 'https://github.com/foidy/OpenWay/releases/latest';
    }
    if (!state.updateInstalling) {
      errBox?.classList.add('hidden');
      progWrap?.classList.add('hidden');
    }
    openModal('modal-app-update');
  }

  async function checkForAppUpdates(manual = false) {
    if (!invoke || state.checkingUpdate) return;
    state.checkingUpdate = true;
    const btn = document.getElementById('btn-check-app-update');
    const btnLbl = document.getElementById('btn-check-app-update-label');
    const statusEl = document.getElementById('about-update-status');
    if (manual) {
      if (btn) btn.disabled = true;
      if (btnLbl) btnLbl.textContent = t('update.checkingBtn');
      if (statusEl) {
        statusEl.textContent = '';
        statusEl.classList.remove('is-available');
      }
    }
    try {
      const info = await invoke('check_app_update_cmd');
      state.updateInfo = info;
      if (info?.has_update) {
        state.updateBannerDismissed = false;
        renderUpdateBanner();
        if (statusEl) {
          statusEl.textContent = t('update.availableStatus', { version: info.latest_version });
          statusEl.classList.add('is-available');
        }
        closeModal('modal-settings');
        openUpdateModal(true);
        if (!manual && state.config?.auto_update !== false && !state.updateInstalling) {
          startAppUpdate();
        }
      } else if (manual) {
        if (statusEl) {
          statusEl.textContent = '';
          statusEl.classList.remove('is-available');
        }
        showToast(t('update.upToDate'), 'success');
      }
    } catch (err) {
      if (manual) {
        showToast(String(err), 'error');
      }
    } finally {
      state.checkingUpdate = false;
      if (btn) btn.disabled = false;
      if (btnLbl) btnLbl.textContent = t('update.checkBtn');
    }
  }

  async function startAppUpdate() {
    if (!invoke || state.updateInstalling || !state.updateInfo?.download_url) return;
    state.updateInstalling = true;

    const startBtn = document.getElementById('btn-start-app-update');
    const startText = document.getElementById('btn-start-update-text');
    const laterBtn = document.getElementById('btn-update-later');
    const closeBtn = document.getElementById('btn-close-update-modal');
    const progWrap = document.getElementById('update-progress-wrap');
    const stageEl = document.getElementById('update-progress-stage');
    const statsEl = document.getElementById('update-progress-stats');
    const fillEl = document.getElementById('update-progress-fill');
    const errBox = document.getElementById('update-error-box');

    if (startBtn) startBtn.disabled = true;
    if (laterBtn) laterBtn.disabled = true;
    if (closeBtn) closeBtn.disabled = true;
    if (startText) startText.textContent = t('update.downloadingBtn');
    errBox?.classList.add('hidden');
    progWrap?.classList.remove('hidden');
    if (stageEl) stageEl.textContent = t('update.stageDownloading');
    if (statsEl) statsEl.textContent = '0%';
    if (fillEl) fillEl.style.width = '2%';

    try {
      await invoke('install_app_update_cmd', {
        downloadUrl: state.updateInfo.download_url,
        isInstaller: Boolean(state.updateInfo.is_installer),
      });
    } catch (err) {
      state.updateInstalling = false;
      if (startBtn) startBtn.disabled = false;
      if (laterBtn) laterBtn.disabled = false;
      if (closeBtn) closeBtn.disabled = false;
      if (startText) startText.textContent = t('update.updateBtn');
      if (errBox) {
        errBox.textContent = String(err);
        errBox.classList.remove('hidden');
      }
    }
  }

  function setHeroTextWithMorph(el, nextText, stateKey) {
    if (!el) return;
    const prev = state[stateKey];
    if (prev === nextText) return;
    state[stateKey] = nextText;
    el.textContent = nextText;
    if (prev !== null) {
      el.classList.remove('is-morphing');
      void el.offsetWidth;
      el.classList.add('is-morphing');
    }
  }

  function updatePowerBenchmarkRing(pct) {
    const powerBtn = document.getElementById('btn-power');
    if (!powerBtn) return;
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    state.benchmarkProgressPct = clamped;
    const circumference = 371;
    const dashOffset = Math.round(circumference * (1 - clamped / 100));
    powerBtn.style.setProperty('--bench-dashoffset', `${dashOffset}`);
  }

  function renderHomeTab() {
    if (!state.config) return;
    const snap = state.snapshot || {
      running: false,
      uptime_secs: 0,
      packets_inspected: 0,
      packets_desynced: 0,
      active_include_domains: 0,
    };

    const driverReady = Boolean(state.driverStatus?.installed);
    const driverBusy = Boolean(state.driverInstalling);

    const powerBtn = document.getElementById('btn-power');
    const heroCard = document.getElementById('hero-card');
    const titleEl = document.getElementById('hero-status-title');
    const subEl = document.getElementById('hero-status-sub');

    const isActive = Boolean(snap.running && !state.benchmarkRunning);
    const isBusy = Boolean(state.benchmarkRunning || driverBusy);

    powerBtn.disabled = !driverReady || driverBusy || state.benchmarkRunning || state.powerToggling;
    powerBtn.classList.toggle('is-active', isActive);
    powerBtn.classList.toggle('is-busy', isBusy);
    powerBtn.classList.toggle('is-toggling', Boolean(state.powerToggling));
    powerBtn.classList.toggle('is-benchmarking', Boolean(state.benchmarkRunning));
    if (state.benchmarkRunning) {
      updatePowerBenchmarkRing(state.benchmarkProgressPct);
    }
    powerBtn.setAttribute('aria-pressed', String(isActive));
    heroCard?.classList.toggle('is-active', isActive);

    if (isActive && !state.lastPowerActive) {
      powerBtn.classList.remove('just-activated');
      void powerBtn.offsetWidth;
      powerBtn.classList.add('just-activated');
    } else if (!isActive) {
      powerBtn.classList.remove('just-activated');
    }
    state.lastPowerActive = isActive;

    let nextTitle;
    let nextSub;
    if (driverBusy || (!driverReady && !state.driverInstallError)) {
      nextTitle = t('home.statusInstallingDriver');
      nextSub = t('home.statusDriverWait');
    } else if (!driverReady && state.driverInstallError) {
      nextTitle = t('home.statusStopped');
      nextSub = t('home.statusDriverFailed');
    } else if (state.benchmarkRunning) {
      nextTitle = t('home.statusBenchmarking');
      nextSub = t('home.statusSubRunning');
    } else if (snap.running) {
      nextTitle = t('home.statusRunning');
      nextSub =
        getStrategyName(snap.active_strategy_id, snap.active_strategy_name) ||
        t('home.statusSubRunning');
    } else {
      nextTitle = t('home.statusStopped');
      nextSub = t('home.statusSubStopped');
    }
    setHeroTextWithMorph(titleEl, nextTitle, 'lastHeroTitle');
    setHeroTextWithMorph(subEl, nextSub, 'lastHeroSub');

    renderOdometerValue(document.getElementById('stat-desynced'), String(snap.packets_desynced || 0));
    renderOdometerValue(
      document.getElementById('stat-domains'),
      String(snap.running ? snap.active_include_domains : countEnabledIncludeDomains())
    );
    document.getElementById('stat-uptime').textContent = formatUptime(snap.uptime_secs);

    const bannerAdmin = document.getElementById('banner-admin');
    if (state.driverStatus) {
      bannerAdmin.classList.toggle('hidden', state.driverStatus.elevated);
    }

    const bannerErr = document.getElementById('banner-driver-error');
    const showErr = !driverReady && !driverBusy && Boolean(state.driverInstallError);
    bannerErr.classList.toggle('hidden', !showErr);
    if (showErr) {
      document.getElementById('driver-error-detail').textContent = state.driverInstallError || '';
    }

    renderHostsBanner();
    renderVpnBanner();

    const btnAutoPick = document.getElementById('btn-home-autopick');
    if (btnAutoPick) btnAutoPick.disabled = !driverReady || driverBusy || state.benchmarkRunning;

    const stratOpts = state.config.strategies.map((s) => ({
      value: s.id,
      label: getStrategyName(s),
      badge: s.last_score !== null && s.last_score !== undefined ? `${s.last_score}%` : null,
    }));
    registerDropdown(
      'dd-home-strategy',
      'dd-home-strategy-label',
      stratOpts,
      state.config.active_strategy_id,
      async (val) => {
        state.config.active_strategy_id = val;
        await saveCurrentConfig(false);
        renderHomeTab();
        renderStrategiesTab();
      }
    );

    const activeStrat = state.config.strategies.find((s) => s.id === state.config.active_strategy_id);
    document.getElementById('home-strategy-desc').textContent = activeStrat ? getStrategyDesc(activeStrat) : '';

    document.getElementById('toggle-home-game-filter').checked = Boolean(state.config.game_filter_enabled);
    const tgToggle = document.getElementById('toggle-home-tg-proxy');
    const tgEnabled = Boolean(state.config.tg_proxy_enabled);
    if (tgToggle) tgToggle.checked = tgEnabled;
    const tgStatusEl = document.getElementById('home-tg-proxy-status');
    const tgConnectBtn = document.getElementById('btn-home-tg-connect');
    const tgPort = state.tgProxy?.port || state.config.tg_proxy_port || 1080;
    const tgActive = Boolean(state.tgProxy?.running && tgEnabled);
    if (tgStatusEl) {
      tgStatusEl.textContent = tgActive
        ? t(
            state.tgProxy?.auto_reassigned
              ? 'home.tgProxyRunningReassigned'
              : 'home.tgProxyRunning',
            { port: tgPort }
          )
        : tgEnabled && state.tgProxy?.last_error
        ? state.tgProxy.last_error
        : t('home.tgProxyStopped');
    }
    if (tgConnectBtn) {
      tgConnectBtn.disabled = !tgActive;
    }
    registerDropdown(
      'dd-home-filter-mode',
      'dd-home-filter-mode-label',
      [
        { value: 'include_lists', label: t('home.filterInclude') },
        { value: 'all_except_exclude', label: t('home.filterAll') },
      ],
      state.config.filter_mode,
      async (val) => {
        state.config.filter_mode = val;
        await saveCurrentConfig(false);
        renderHomeTab();
      }
    );

    renderServiceProbes();
  }

  function countEnabledIncludeDomains() {
    if (!state.config) return 0;
    const unique = new Set();
    const addNorm = (raw) => {
      if (typeof raw !== 'string') return;
      const norm = raw.trim().toLowerCase().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
      if (norm) unique.add(norm);
    };
    state.config.site_groups.forEach((g) => {
      if (g.enabled && g.list_kind === 'include') {
        g.domains.forEach(addNorm);
        (g.subgroups || []).forEach((sub) => {
          if (sub.enabled) sub.domains.forEach(addNorm);
        });
      }
    });
    if (state.config.user_include_enabled !== false) {
      state.config.user_sites.forEach((s) => {
        if (s.enabled && s.list_kind === 'include') {
          addNorm(s.domain);
          (s.related_domains || []).forEach(addNorm);
        }
      });
    }
    let externalExtra = 0;
    state.config.sources.forEach((src) => {
      if (src.enabled && getSourceListKind(src) === 'include') {
        if (Array.isArray(src.cached_domains) && src.cached_domains.length > 0) {
          src.cached_domains.forEach(addNorm);
        } else if (src.domain_count > 0) {
          externalExtra += src.domain_count;
        }
      }
    });
    return unique.size + externalExtra;
  }

  const ODO_REDUCED_MOTION = () =>
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const ODO_SETTLE_MS = 360;

  function commitOdometerStatic(el, text) {
    if (!el) return;
    if (el._odoSettleTimer) {
      clearTimeout(el._odoSettleTimer);
      el._odoSettleTimer = null;
    }
    el.textContent = text;
  }

  function renderOdometerValue(el, rawVal) {
    if (!el) return;
    const nextStr = String(rawVal ?? '0');
    const prevStr = el.dataset.odoValue;
    if (prevStr === nextStr) return;
    el.dataset.odoValue = nextStr;

    const animate = !document.hidden && !ODO_REDUCED_MOTION() && el.offsetParent !== null;
    if (!animate) {
      commitOdometerStatic(el, nextStr);
      return;
    }

    if (el._odoSettleTimer) {
      clearTimeout(el._odoSettleTimer);
      el._odoSettleTimer = null;
    }

    const chars = nextStr.split('');
    const existingSlots = el.querySelectorAll(':scope > .odo-readout > .odo-slot');
    const canUpdateInPlace =
      existingSlots.length === chars.length &&
      chars.every((ch, i) => {
        const isDigit = ch >= '0' && ch <= '9';
        return isDigit === existingSlots[i].classList.contains('odo-digit');
      });

    const seq = (el._odoSeq = (el._odoSeq || 0) + 1);
    const scheduleSettle = () => {
      el._odoSettleTimer = setTimeout(() => {
        el._odoSettleTimer = null;
        if (el._odoSeq === seq && el.dataset.odoValue === nextStr) {
          el.textContent = nextStr;
        }
      }, ODO_SETTLE_MS);
    };

    if (canUpdateInPlace) {
      chars.forEach((ch, i) => {
        if (ch >= '0' && ch <= '9') {
          const strip = existingSlots[i].firstElementChild;
          if (strip) {
            strip.classList.remove('no-anim');
            strip.style.setProperty('--odo-d', ch);
          }
        } else {
          existingSlots[i].textContent = ch;
        }
      });
      scheduleSettle();
      return;
    }

    const cs = getComputedStyle(el);
    const fontSize = parseFloat(cs.fontSize) || 13;
    const lineHeight = parseFloat(cs.lineHeight);
    const slotHeight =
      Number.isFinite(lineHeight) && lineHeight > 0
        ? Math.round(lineHeight)
        : Math.round(fontSize * 1.35);

    const prevPadded =
      prevStr && /^\d+$/.test(prevStr) && /^\d+$/.test(nextStr)
        ? prevStr.padStart(chars.length, '0').slice(-chars.length)
        : null;

    const wrap = document.createElement('span');
    wrap.className = 'odo-readout';
    wrap.style.setProperty('--odo-h', `${slotHeight}px`);
    const stripsToAnimate = [];

    chars.forEach((ch, i) => {
      if (ch >= '0' && ch <= '9') {
        const startDigit = prevPadded ? prevPadded[i] : '0';
        if (startDigit === ch) {
          const stat = document.createElement('span');
          stat.className = 'odo-slot odo-digit-static';
          stat.textContent = ch;
          wrap.appendChild(stat);
        } else {
          const slot = document.createElement('span');
          slot.className = 'odo-slot odo-digit';
          const strip = document.createElement('span');
          strip.className = 'odo-strip';
          strip.innerHTML =
            '<span>0</span><span>1</span><span>2</span><span>3</span><span>4</span><span>5</span><span>6</span><span>7</span><span>8</span><span>9</span>';
          strip.style.setProperty('--odo-d', startDigit);
          slot.appendChild(strip);
          wrap.appendChild(slot);
          stripsToAnimate.push([strip, ch]);
        }
      } else {
        const sep = document.createElement('span');
        sep.className = 'odo-slot odo-sep';
        sep.textContent = ch;
        wrap.appendChild(sep);
      }
    });

    if (stripsToAnimate.length === 0) {
      commitOdometerStatic(el, nextStr);
      return;
    }

    el.textContent = '';
    el.appendChild(wrap);
    void wrap.offsetHeight;

    requestAnimationFrame(() => {
      if (el._odoSeq !== seq) return;
      stripsToAnimate.forEach(([strip, targetDigit]) => {
        strip.style.setProperty('--odo-d', targetDigit);
      });
    });
    scheduleSettle();
  }

  function renderBadgeWithOdometer(badgeEl, templateKey, count) {
    if (!badgeEl) return;
    const marker = '__ODO__';
    const rendered = t(templateKey, { count: marker });
    const [prefix, suffix = ''] = rendered.split(marker);
    let numHost = badgeEl.querySelector(':scope > .odo-badge-num');
    if (!numHost || badgeEl.dataset.odoPrefix !== prefix || badgeEl.dataset.odoSuffix !== suffix) {
      const prevNum = numHost?.dataset?.odoValue;
      if (numHost?._odoSettleTimer) clearTimeout(numHost._odoSettleTimer);
      badgeEl.dataset.odoPrefix = prefix;
      badgeEl.dataset.odoSuffix = suffix;
      badgeEl.textContent = '';
      if (prefix) badgeEl.appendChild(document.createTextNode(prefix));
      numHost = document.createElement('span');
      numHost.className = 'odo-badge-num';
      if (prevNum !== undefined) {
        numHost.dataset.odoValue = prevNum;
        numHost.textContent = prevNum;
      }
      badgeEl.appendChild(numHost);
      if (suffix) badgeEl.appendChild(document.createTextNode(suffix));
    }
    renderOdometerValue(numHost, String(count));
  }

  function renderVpnBanner() {
    const banner = document.getElementById('banner-vpn-conflict');
    if (!banner) return;
    const vpn = state.vpnStatus;
    const bypassActive = Boolean(state.snapshot?.running);
    const hasDpi = Boolean(vpn?.has_dpi_conflict && vpn.detected_dpi_tools?.length > 0);
    const hasVpn = Boolean((vpn?.detected_vpns?.length || 0) > 0 || (vpn?.detected_adapters?.length || 0) > 0);
    const hasProxyOnly = Boolean(!hasDpi && !hasVpn && vpn?.system_proxy);
    const shouldShow = Boolean(
      vpn?.active && !state.vpnBannerDismissed && (hasDpi || bypassActive)
    );
    banner.classList.toggle('hidden', !shouldShow);
    if (!shouldShow) return;

    const titleEl = document.getElementById('vpn-conflict-title');
    const badgeEl = document.getElementById('vpn-conflict-badge');
    const descEl = document.getElementById('vpn-conflict-desc');
    const stopBtn = document.getElementById('btn-stop-dpi-conflict');
    const pauseBtn = document.getElementById('btn-vpn-pause-bypass');

    if (stopBtn) stopBtn.classList.toggle('hidden', !hasDpi);
    if (pauseBtn) pauseBtn.classList.toggle('hidden', !bypassActive);

    if (hasDpi) {
      const tools = vpn.detected_dpi_tools;
      if (titleEl) titleEl.textContent = t('home.dpiConflictTitle');
      if (badgeEl) badgeEl.textContent = tools.slice(0, 2).join(', ');
      if (descEl) descEl.textContent = t('home.dpiConflictDesc', { tools: tools.join(', ') });
    } else if (hasProxyOnly) {
      if (titleEl) titleEl.textContent = t('home.proxyConflictTitle');
      if (badgeEl) badgeEl.textContent = vpn.system_proxy;
      if (descEl) descEl.textContent = t('home.proxyConflictDesc', { proxy: vpn.system_proxy });
    } else {
      const names = (vpn.detected_vpns && vpn.detected_vpns.length > 0)
        ? vpn.detected_vpns
        : vpn.detected_adapters || ['VPN'];
      if (titleEl) titleEl.textContent = t('home.vpnBannerTitle');
      if (badgeEl) badgeEl.textContent = names.slice(0, 2).join(', ');
      if (descEl) descEl.textContent = t('home.vpnBannerDesc', { vpns: names.join(', ') });
    }
  }

  async function refreshVpnStatus() {
    if (!invoke) return;
    try {
      const prevActive = Boolean(state.vpnStatus?.active);
      state.vpnStatus = await invoke('get_vpn_status_cmd');
      if (!state.vpnStatus?.active && prevActive) {
        state.vpnBannerDismissed = false;
      }
      renderVpnBanner();
    } catch (_) {}
  }

  function renderHostsBanner() {
    const banner = document.getElementById('banner-hosts-conflict');
    if (!banner) return;
    const hs = state.hostsStatus;
    const show = Boolean(hs && !hs.is_default);
    banner.classList.toggle('hidden', !show);
    if (!show) return;

    const badge = document.getElementById('hosts-conflict-badge');
    const desc = document.getElementById('hosts-conflict-desc');
    const btn = document.getElementById('btn-home-reset-hosts');
    if (badge) {
      badge.textContent = t('home.hostsBannerBadge', { count: hs.custom_entries_count || 0 });
    }
    if (desc) {
      const conflicts = Array.isArray(hs.conflicting_domains) ? hs.conflicting_domains : [];
      if (conflicts.length > 0) {
        const preview = conflicts.slice(0, 3).join(', ');
        const domainsText =
          conflicts.length > 3 ? `${preview} +${conflicts.length - 3}` : preview;
        desc.textContent = t('home.hostsBannerDescConflicts', { domains: domainsText });
      } else {
        desc.textContent = t('home.hostsBannerDescGeneric', {
          count: hs.custom_entries_count || 0,
        });
      }
    }
    if (btn) {
      btn.disabled = Boolean(state.hostsResetting || state.benchmarkRunning || state.driverInstalling);
      btn.textContent = state.hostsResetting ? t('home.hostsResetting') : t('home.hostsResetBtn');
    }
  }

  function renderServiceProbes() {
    const grid = document.getElementById('services-grid');
    if (!grid || !state.config) return;
    const enabledTargets = state.config.probe_targets.filter((pt) => pt.enabled);
    const activeLang = window.I18nManager?.getLanguage() || 'ru';
    const sig =
      activeLang +
      '|' +
      enabledTargets
        .map((pt) => {
          const res = state.serviceProbes.get(pt.id);
          return `${pt.id}:${pt.name}:${res ? `${res.reachable ? 1 : 0}:${res.latency_ms ?? ''}:${res.error || ''}` : '-'}`;
        })
        .join('|');
    if (sig === state.lastProbesSig && grid.childElementCount === enabledTargets.length) {
      return;
    }
    state.lastProbesSig = sig;
    grid.innerHTML = '';

    enabledTargets.forEach((pt) => {
      const res = state.serviceProbes.get(pt.id);
      const dotClass = !res ? '' : res.reachable ? 'ok' : 'fail';
      const metaClass = !res ? '' : res.reachable ? 'ok' : 'fail';
      const metaText = !res
        ? t('home.serviceIdle')
        : res.reachable
        ? `${res.latency_ms ?? 0} ms · ${t('home.serviceOk')}`
        : formatProbeError(res.error);

      const iconMeta = getProbeIconMeta(pt.id);
      const chip = document.createElement('div');
      chip.className = 'service-chip';
      chip.innerHTML = `
        <div class="service-chip-top">
          <span class="service-brand-icon ${iconMeta.tone}" aria-hidden="true">${iconMeta.svg}</span>
          <span class="service-name">${escapeHtml(pt.name)}</span>
          <span class="service-dot ${dotClass}"></span>
        </div>
        <span class="service-meta ${metaClass}">${escapeHtml(metaText)}</span>
      `;
      grid.appendChild(chip);
    });
    snapshotGridFlip(grid);
  }

  function renderStrategiesTab() {
    const container = document.getElementById('strategies-list');
    if (!container || !state.config) return;
    container.innerHTML = '';

    const btnBench = document.getElementById('btn-strat-benchmark');
    if (btnBench) {
      btnBench.disabled = !state.driverStatus?.installed || state.driverInstalling || state.benchmarkRunning;
    }

    state.config.strategies.forEach((s) => {
      const isSelected = s.id === state.config.active_strategy_id;
      const originBadge = s.auto_generated
        ? `<span class="badge badge-success">${escapeHtml(t('strategies.autoBadge'))}</span>`
        : '';

      const scoreBadge =
        s.last_score !== null && s.last_score !== undefined
          ? `<span class="badge ${s.last_score >= 70 ? 'badge-success' : s.last_score > 0 ? 'badge-warn' : 'badge-danger'}">${s.last_score}%${s.last_latency_ms ? ` · ${s.last_latency_ms} ms` : ''}</span>`
          : '';

      const routeBadges = Array.isArray(s.route_overrides) && s.route_overrides.length > 0
        ? `<div class="strategy-tags">${s.route_overrides
            .map((ov) => {
              const svc = ov.service_key === 'youtube' ? 'YouTube' : ov.service_key === 'discord' ? 'Discord' : ov.service_key;
              const targetName = getStrategyName(
                ov.strategy_id,
                ov.strategy_name ||
                  state.config.strategies.find((x) => x.id === ov.strategy_id)?.name ||
                  ov.strategy_id
              );
              return `<span class="badge">${escapeHtml(svc)}: ${escapeHtml(targetName)}</span>`;
            })
            .join('')}</div>`
        : '';

      const card = document.createElement('div');
      card.className = `strategy-card${isSelected ? ' is-selected' : ''}`;
      card.innerHTML = `
        <div class="strategy-main">
          <div class="strategy-head-line">
            <span class="strategy-name">${escapeHtml(getStrategyName(s))}</span>
            ${isSelected ? `<span class="badge badge-primary">${escapeHtml(t('strategies.activeBadge'))}</span>` : ''}
            ${originBadge}
            ${scoreBadge}
          </div>
          <p class="strategy-desc">${escapeHtml(getStrategyDesc(s))}</p>
          ${routeBadges}
        </div>
        <div class="strategy-actions">
          ${!isSelected ? `<button class="btn-primary btn-sm" data-select-strat="${escapeHtml(s.id)}" type="button">${escapeHtml(t('strategies.selectBtn'))}</button>` : ''}
        </div>
      `;
      container.appendChild(card);
    });
  }

  function updateSearchClearVisibility() {
    const input = document.getElementById('input-lists-search');
    const clearBtn = document.getElementById('btn-clear-lists-search');
    if (input && clearBtn) {
      clearBtn.classList.toggle('hidden', input.value.length === 0);
    }
  }

  function renderListsTab(options = {}) {
    if (!state.config) return;
    const isIp = state.listView === 'ip';
    document.getElementById('lists-add-site-box').classList.toggle('hidden', isIp);
    document.getElementById('lists-add-ip-box').classList.toggle('hidden', !isIp);
    const body = document.getElementById('lists-dynamic-body');
    if (!body) return;

    registerDropdown(
      'dd-ip-kind',
      'dd-ip-kind-label',
      [
        { value: 'include', label: t('lists.tabInclude') },
        { value: 'exclude', label: t('lists.tabExclude') },
      ],
      state.selectedIpKind,
      (val) => {
        state.selectedIpKind = val;
      }
    );

    const reduceMotion =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const shouldFlip = Boolean(options.flipUserSites && !isIp && !reduceMotion);

    const firstCardSnapshots = new Map();
    let prevGroupsTop = null;
    if (shouldFlip) {
      for (const anim of activeSiteFlipAnims) {
        try {
          anim.cancel();
        } catch (_) {}
      }
      activeSiteFlipAnims.clear();

      const prevGrid = body.querySelector('[data-user-sites-grid]');
      if (prevGrid) {
        const gridRect = prevGrid.getBoundingClientRect();
        prevGrid.querySelectorAll('.site-card[data-user-site-id]').forEach((card) => {
          const id = card.dataset.userSiteId;
          if (!id) return;
          const rect = card.getBoundingClientRect();
          firstCardSnapshots.set(id, {
            rect,
            relLeft: rect.left - gridRect.left,
            relTop: rect.top - gridRect.top,
            width: rect.width,
            height: rect.height,
            clone: card.cloneNode(true),
          });
        });
      }
      const prevGrpSec = body.querySelector('[data-list-section$=":groups"]');
      if (prevGrpSec) {
        prevGroupsTop = prevGrpSec.getBoundingClientRect().top;
      }
    }

    body.innerHTML = '';
    const q = state.listSearch.trim().toLowerCase();

    if (isIp) {
      const rules = state.config.ip_rules.filter(
        (r) => !q || r.cidr.toLowerCase().includes(q) || r.label.toLowerCase().includes(q)
      );
      const activeIpCount = state.config.ip_rules.filter((r) => r.enabled).length;
      const sec = document.createElement('div');
      sec.className = 'lists-section';
      sec.innerHTML = `
        <div class="lists-section-head">
          <div class="lists-section-title-group">
            <h3 class="lists-section-title">${escapeHtml(t('lists.sectionIpRules'))}</h3>
            <span class="badge">${rules.length}</span>
          </div>
          <span class="lists-section-meta" data-section-meta="ip">${escapeHtml(
            t('lists.enabledOfTotal', { active: activeIpCount, total: state.config.ip_rules.length })
          )}</span>
        </div>
      `;

      const wrap = document.createElement('div');
      wrap.className = 'sites-grid';
      if (rules.length === 0) {
        wrap.innerHTML = q
          ? `<div class="card empty-state"><div>${escapeHtml(t('lists.emptySearch', { query: state.listSearch.trim() }))}</div><button class="btn-secondary btn-sm empty-state-action" data-reset-lists-search="1" type="button">${escapeHtml(t('lists.resetSearch'))}</button></div>`
          : `<div class="card empty-state">${escapeHtml(t('lists.emptyUserSites'))}</div>`;
      } else {
        rules.forEach((r) => {
          const isExclude = r.list_kind === 'exclude';
          const card = document.createElement('div');
          card.className = `site-card${r.enabled ? '' : ' is-disabled'}`;
          card.innerHTML = `
            <div class="site-card-top">
              <div class="site-card-left">
                <div class="site-icon-box ${isExclude ? 'is-exclude' : 'is-ip'}" aria-hidden="true">${SVG_BRAND.ipNode}</div>
                <div class="site-info">
                  <div class="site-title-row">
                    <span class="site-title">${escapeHtml(r.label)}</span>
                    <span class="site-domain-code">${escapeHtml(r.cidr)}</span>
                    <span class="badge ${isExclude ? 'badge-warn' : 'badge-primary'}">${escapeHtml(
                      isExclude ? t('lists.tabExclude') : t('lists.tabInclude')
                    )}</span>
                  </div>
                </div>
              </div>
              <div class="site-card-controls">
                <label class="toggle-switch">
                  <input type="checkbox" data-toggle-ip="${escapeHtml(r.id)}" ${r.enabled ? 'checked' : ''} />
                  <span class="toggle-slider"></span>
                </label>
                <button class="btn-icon danger" data-del-ip="${escapeHtml(r.id)}" type="button" data-tooltip="${escapeHtml(t('lists.deleteSite'))}">
                  ${TRASH_SVG}
                </button>
              </div>
            </div>
          `;
          wrap.appendChild(card);
        });
      }
      sec.appendChild(wrap);
      body.appendChild(sec);
      return;
    }

    const kind = state.listView;
    const userSectionEnabled =
      kind === 'exclude'
        ? state.config.user_exclude_enabled !== false
        : state.config.user_include_enabled !== false;

    const allKindUserSites = state.config.user_sites.filter((s) => s.list_kind === kind);

    const tagCounts = new Map();
    allKindUserSites.forEach((s) => {
      (Array.isArray(s.tags) ? s.tags : []).forEach((tg) => {
        tagCounts.set(tg, (tagCounts.get(tg) || 0) + 1);
      });
    });
    if (state.selectedSiteTag && !tagCounts.has(state.selectedSiteTag)) {
      state.selectedSiteTag = null;
    }

    const userSites = allKindUserSites.filter((s) => {
      if (state.selectedSiteTag) {
        if (!Array.isArray(s.tags) || !s.tags.includes(state.selectedSiteTag)) return false;
      }
      if (!q) return true;
      return (
        s.label.toLowerCase().includes(q) ||
        s.domain.toLowerCase().includes(q) ||
        (s.note || '').toLowerCase().includes(q) ||
        (Array.isArray(s.tags) && s.tags.some((tg) => tg.toLowerCase().includes(q))) ||
        (s.related_domains || []).some((d) => d.toLowerCase().includes(q))
      );
    });

    const allKindGroups = state.config.site_groups.filter((g) => g.list_kind === kind);
    const groups = allKindGroups.filter((g) => {
      if (!q) return true;
      return (
        g.name.toLowerCase().includes(q) ||
        getGroupName(g).toLowerCase().includes(q) ||
        g.description.toLowerCase().includes(q) ||
        getGroupDesc(g).toLowerCase().includes(q) ||
        g.domains.some((d) => d.toLowerCase().includes(q)) ||
        (g.subgroups || []).some(
          (sub) =>
            sub.name.toLowerCase().includes(q) ||
            getSubgroupName(sub).toLowerCase().includes(q) ||
            sub.domains.some((d) => d.toLowerCase().includes(q))
        )
      );
    });

    if (q && userSites.length === 0 && groups.length === 0) {
      body.innerHTML = `<div class="card empty-state"><div>${escapeHtml(
        t('lists.emptySearch', { query: state.listSearch.trim() })
      )}</div><button class="btn-secondary btn-sm empty-state-action" data-reset-lists-search="1" type="button">${escapeHtml(
        t('lists.resetSearch')
      )}</button></div>`;
      return;
    }

    if (!q || userSites.length > 0) {
      const userSectionKey = `${kind}:user`;
      const userCollapsed = !q && state.collapsedListSections.has(userSectionKey);
      const userSection = document.createElement('div');
      userSection.className = `lists-section${userCollapsed ? ' is-collapsed' : ''}${
        userSectionEnabled ? '' : ' is-section-paused'
      }`;
      userSection.dataset.listSection = userSectionKey;
      const activeUserCount = userSectionEnabled
        ? allKindUserSites.filter((s) => s.enabled).length
        : 0;
      userSection.innerHTML = `
        <div class="lists-section-head">
          <button class="lists-section-toggle" type="button" data-toggle-list-section="${escapeHtml(userSectionKey)}" aria-expanded="${String(!userCollapsed)}">
            <div class="lists-section-title-group">
              <svg class="lists-section-chevron" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <polyline points="6 9 12 15 18 9"></polyline>
              </svg>
              <h3 class="lists-section-title">${escapeHtml(t('lists.sectionUserSites'))}</h3>
              <span class="badge">${userSites.length}</span>
            </div>
          </button>
          <div class="lists-section-right">
            ${
              allKindUserSites.length > 0
                ? `<span class="lists-section-meta" data-section-meta="user">${escapeHtml(
                    t('lists.enabledOfTotal', { active: activeUserCount, total: allKindUserSites.length })
                  )}</span>`
                : ''
            }
            <label class="toggle-switch">
              <input type="checkbox" data-toggle-user-section="${escapeHtml(kind)}" ${userSectionEnabled ? 'checked' : ''} />
              <span class="toggle-slider"></span>
            </label>
          </div>
        </div>
      `;

      const userBody = document.createElement('div');
      userBody.className = 'lists-section-body';
      const userInner = document.createElement('div');
      userInner.className = 'lists-section-inner';

      if (tagCounts.size > 0) {
        const tagBar = document.createElement('div');
        tagBar.className = 'site-tags-filter-bar';
        let tagHtml = `<button type="button" class="tag-filter-pill${state.selectedSiteTag === null ? ' active' : ''}" data-filter-site-tag="">${escapeHtml(t('lists.tagAll'))}<span class="tag-filter-count">${allKindUserSites.length}</span></button>`;
        tagCounts.forEach((cnt, tg) => {
          const isAct = state.selectedSiteTag === tg;
          tagHtml += `<button type="button" class="tag-filter-pill${isAct ? ' active' : ''}" data-filter-site-tag="${escapeHtml(tg)}">${escapeHtml(tg)}<span class="tag-filter-count">${cnt}</span></button>`;
        });
        tagBar.innerHTML = tagHtml;
        userInner.appendChild(tagBar);
      }

      const userWrap = document.createElement('div');
      userWrap.className = 'sites-grid';
      userWrap.dataset.userSitesGrid = '1';
      if (userSites.length === 0) {
        userWrap.innerHTML = `<div class="card empty-state">${escapeHtml(t('lists.emptyUserSites'))}</div>`;
      } else {
        const userIconCls = kind === 'exclude' ? 'is-exclude' : 'is-user';
        const userIconSvg = kind === 'exclude' ? SVG_BRAND.shield : SVG_BRAND.userSite;
        userSites.forEach((s) => {
          const relCount = s.related_domains?.length || 0;
          const expanded = state.expandedSites.has(s.id);
          const displayLabel =
            (s.label && s.label.trim()) ||
            ((s.domain || '').split('.')[0]
              ? s.domain.split('.')[0].charAt(0).toUpperCase() + s.domain.split('.')[0].slice(1)
              : s.domain);
          const tags = Array.isArray(s.tags) ? s.tags : [];
          const noteText = (s.note || '').trim();

          const card = document.createElement('div');
          card.className = `site-card${s.enabled ? '' : ' is-disabled'}${expanded ? ' is-expanded' : ''}`;
          card.dataset.userSiteId = s.id;
          card.innerHTML = `
            <div class="site-card-top">
              <div class="site-card-left${relCount > 0 ? ' is-clickable' : ''}"${relCount > 0 ? ` data-expand-site="${escapeHtml(s.id)}"` : ''}>
                <div class="site-icon-box ${userIconCls}" aria-hidden="true">${userIconSvg}</div>
                <div class="site-info">
                  <div class="site-title-row">
                    <span class="site-title">${escapeHtml(displayLabel)}</span>
                    ${relCount > 0 ? `<span class="badge badge-primary">${escapeHtml(t('lists.relatedCount', { count: relCount }))}</span>` : ''}
                    ${tags.map((tg) => `<span class="site-tag-pill">${escapeHtml(tg)}</span>`).join('')}
                  </div>
                  <div class="site-sub site-domain-code">${escapeHtml(s.domain)}</div>
                  ${noteText ? `<div class="site-note-text">${escapeHtml(noteText)}</div>` : ''}
                </div>
              </div>
              <div class="site-card-controls">
                ${
                  relCount > 0
                    ? `<button class="btn-secondary btn-sm expand-btn${expanded ? ' is-open' : ''}" data-expand-site="${escapeHtml(s.id)}" type="button"><span data-site-expand-label="${escapeHtml(s.id)}">${escapeHtml(expanded ? t('lists.collapseDomains') : t('lists.expandDomains'))}</span>${CHEVRON_DOWN_SVG}</button>`
                    : ''
                }
                <label class="toggle-switch">
                  <input type="checkbox" data-toggle-site="${escapeHtml(s.id)}" ${s.enabled ? 'checked' : ''} ${userSectionEnabled ? '' : 'disabled'} />
                  <span class="toggle-slider"></span>
                </label>
                <button class="btn-icon danger" data-del-site="${escapeHtml(s.id)}" type="button" data-tooltip="${escapeHtml(t('lists.deleteSite'))}">
                  ${TRASH_SVG}
                </button>
              </div>
            </div>
            ${
              relCount > 0
                ? `<div class="card-drawer-collapse"><div class="card-drawer-inner"><div class="domains-drawer">${[s.domain, ...s.related_domains].map((d) => `<span class="domain-chip">${escapeHtml(d)}</span>`).join('')}</div></div></div>`
                : ''
            }
          `;
          userWrap.appendChild(card);
        });
      }
      userInner.appendChild(userWrap);
      userBody.appendChild(userInner);
      userSection.appendChild(userBody);
      body.appendChild(userSection);
    }

    if (groups.length > 0) {
      const grpSectionKey = `${kind}:groups`;
      const grpCollapsed = !q && state.collapsedListSections.has(grpSectionKey);
      const grpSection = document.createElement('div');
      grpSection.className = `lists-section${grpCollapsed ? ' is-collapsed' : ''}`;
      grpSection.dataset.listSection = grpSectionKey;
      const activeGrpCount = allKindGroups.filter((g) => g.enabled).length;
      grpSection.innerHTML = `
        <div class="lists-section-head">
          <button class="lists-section-toggle" type="button" data-toggle-list-section="${escapeHtml(grpSectionKey)}" aria-expanded="${String(!grpCollapsed)}">
            <div class="lists-section-title-group">
              <svg class="lists-section-chevron" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <polyline points="6 9 12 15 18 9"></polyline>
              </svg>
              <h3 class="lists-section-title">${escapeHtml(t('lists.sectionBuiltinGroups'))}</h3>
              <span class="badge">${groups.length}</span>
            </div>
            <span class="lists-section-meta" data-section-meta="groups">${escapeHtml(
              t('lists.enabledOfTotal', { active: activeGrpCount, total: allKindGroups.length })
            )}</span>
          </button>
        </div>
      `;

      const grpBody = document.createElement('div');
      grpBody.className = 'lists-section-body';
      const grpInner = document.createElement('div');
      grpInner.className = 'lists-section-inner';
      const grpWrap = document.createElement('div');
      grpWrap.className = 'sites-grid';
      groups.forEach((g) => {
        const hasSubs = Array.isArray(g.subgroups) && g.subgroups.length > 0;
        const expanded = state.expandedGroups.has(g.id);
        const iconMeta = getGroupIconMeta(g);
        const totalDomCount =
          g.domains.length +
          (g.subgroups || []).reduce((acc, s) => acc + (s.enabled ? s.domains.length : 0), 0);
        const activeSubCount = (g.subgroups || []).filter((s) => s.enabled).length;

        const expandLabel = expanded
          ? t('lists.collapseDomains')
          : hasSubs
          ? t('lists.expandServices', { active: activeSubCount, total: g.subgroups.length })
          : t('lists.expandDomains');

        const innerDrawerHtml = hasSubs
          ? `<div class="subgroups-drawer">${g.subgroups
              .map(
                (sub) => `
                  <div class="subgroup-row${!g.enabled || !sub.enabled ? ' is-muted' : ''}">
                    <div class="subgroup-left">
                      <span class="subgroup-icon-box" aria-hidden="true">${getSubgroupIconSvg(sub.id)}</span>
                      <div class="subgroup-info">
                        <div class="subgroup-name-row">
                          <span class="subgroup-name">${escapeHtml(getSubgroupName(sub))}</span>
                          <span class="badge">${escapeHtml(t('lists.domainsCount', { count: sub.domains.length }))}</span>
                        </div>
                        <div class="subgroup-domains-preview">${escapeHtml(sub.domains.join(', '))}</div>
                      </div>
                    </div>
                    <label class="toggle-switch">
                      <input type="checkbox" data-toggle-subgroup="${escapeHtml(g.id)}:${escapeHtml(sub.id)}" ${sub.enabled ? 'checked' : ''} ${!g.enabled ? 'disabled' : ''} />
                      <span class="toggle-slider"></span>
                    </label>
                  </div>
                `
              )
              .join('')}</div>`
          : `<div class="domains-drawer">${g.domains
              .map((d) => `<span class="domain-chip">${escapeHtml(d)}</span>`)
              .join('')}</div>`;

        const card = document.createElement('div');
        card.className = `site-card${g.enabled ? '' : ' is-disabled'}${expanded ? ' is-expanded' : ''}`;
        card.dataset.groupCard = g.id;
        card.innerHTML = `
          <div class="site-card-top">
            <div class="site-card-left is-clickable" data-expand-group="${escapeHtml(g.id)}">
              <div class="site-icon-box ${iconMeta.tone}" aria-hidden="true">${iconMeta.svg}</div>
              <div class="site-info">
                <div class="site-title-row">
                  <span class="site-title">${escapeHtml(getGroupName(g))}</span>
                  <span class="badge" data-group-domains-badge="${escapeHtml(g.id)}">${escapeHtml(t('lists.domainsCount', { count: totalDomCount }))}</span>
                </div>
                <div class="site-sub">${escapeHtml(getGroupDesc(g))}</div>
              </div>
            </div>
            <div class="site-card-controls">
              <button class="btn-secondary btn-sm expand-btn${expanded ? ' is-open' : ''}" data-expand-group="${escapeHtml(g.id)}" type="button"><span data-group-expand-label="${escapeHtml(g.id)}">${escapeHtml(expandLabel)}</span>${CHEVRON_DOWN_SVG}</button>
              <label class="toggle-switch">
                <input type="checkbox" data-toggle-group="${escapeHtml(g.id)}" ${g.enabled ? 'checked' : ''} />
                <span class="toggle-slider"></span>
              </label>
            </div>
          </div>
          <div class="card-drawer-collapse"><div class="card-drawer-inner">${innerDrawerHtml}</div></div>
        `;
        grpWrap.appendChild(card);
      });
      grpInner.appendChild(grpWrap);
      grpBody.appendChild(grpInner);
      grpSection.appendChild(grpBody);
      body.appendChild(grpSection);
    }

    if (shouldFlip && firstCardSnapshots.size > 0) {
      const FLIP_EASE = 'cubic-bezier(0.23, 1, 0.32, 1)';
      const ENTER_STAGGER_MS = [0, 20, 40, 60, 80, 100];
      const trackAnim = (anim) => {
        if (!anim) return;
        activeSiteFlipAnims.add(anim);
        const done = () => activeSiteFlipAnims.delete(anim);
        anim.onfinish = done;
        anim.oncancel = done;
      };

      const nextGrid = body.querySelector('[data-user-sites-grid]');
      if (nextGrid) {
        const nextCards = Array.from(nextGrid.querySelectorAll('.site-card[data-user-site-id]'));
        const nextIds = new Set(nextCards.map((c) => c.dataset.userSiteId));

        firstCardSnapshots.forEach((snap, id) => {
          if (nextIds.has(id)) return;
          const ghost = snap.clone;
          ghost.classList.add('site-card-flip-ghost');
          ghost.removeAttribute('data-user-site-id');
          ghost.style.left = `${Math.round(snap.relLeft)}px`;
          ghost.style.top = `${Math.round(snap.relTop)}px`;
          ghost.style.width = `${Math.round(snap.width)}px`;
          ghost.style.height = `${Math.round(snap.height)}px`;
          nextGrid.appendChild(ghost);
          if (typeof ghost.animate === 'function') {
            const anim = ghost.animate(
              [
                { opacity: 1, transform: 'translate3d(0, 0, 0) scale(1)' },
                { opacity: 0, transform: 'translate3d(0, 0, 0) scale(0.95)' },
              ],
              { duration: 150, easing: FLIP_EASE, fill: 'forwards' }
            );
            anim.onfinish = () => ghost.remove();
            anim.oncancel = () => ghost.remove();
            activeSiteFlipAnims.add(anim);
          } else {
            ghost.remove();
          }
        });

        let enterIdx = 0;
        nextCards.forEach((card) => {
          if (typeof card.animate !== 'function') return;
          const id = card.dataset.userSiteId;
          const first = firstCardSnapshots.get(id);
          const lastRect = card.getBoundingClientRect();
          if (first) {
            const dx = first.rect.left - lastRect.left;
            const dy = first.rect.top - lastRect.top;
            if (Math.abs(dx) >= 0.5 || Math.abs(dy) >= 0.5) {
              trackAnim(
                card.animate(
                  [
                    { transform: `translate3d(${dx}px, ${dy}px, 0)` },
                    { transform: 'translate3d(0, 0, 0)' },
                  ],
                  { duration: 245, easing: FLIP_EASE }
                )
              );
            }
          } else {
            const delay = ENTER_STAGGER_MS[Math.min(enterIdx, ENTER_STAGGER_MS.length - 1)];
            enterIdx += 1;
            trackAnim(
              card.animate(
                [
                  { opacity: 0, transform: 'translate3d(0, 7px, 0) scale(0.975)' },
                  { opacity: 1, transform: 'translate3d(0, 0, 0) scale(1)' },
                ],
                { duration: 190, delay, easing: FLIP_EASE, fill: 'backwards' }
              )
            );
          }
        });
      }

      const nextGrpSec = body.querySelector('[data-list-section$=":groups"]');
      if (nextGrpSec && prevGroupsTop !== null && typeof nextGrpSec.animate === 'function') {
        const dy = prevGroupsTop - nextGrpSec.getBoundingClientRect().top;
        if (Math.abs(dy) >= 1) {
          trackAnim(
            nextGrpSec.animate(
              [
                { transform: `translate3d(0, ${dy}px, 0)` },
                { transform: 'translate3d(0, 0, 0)' },
              ],
              { duration: 245, easing: FLIP_EASE }
            )
          );
        }
      }
    }
  }

  const ADBLOCK_PRESETS = [
    {
      id: 'preset-adguard-dns',
      name: 'AdGuard DNS Filter',
      url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
      descRu: 'Открытый фильтр AdGuard с хорошим покрытием RU-сегмента и мировых сетей',
      descEn: 'Open-source AdGuard DNS filter with strong regional and global coverage',
      badgeKey: 'adblock.presetBadgeRuGlobal',
    },
  ];

  function countActiveAdblockRules() {
    if (!state.config) return 0;
    let total = 0;
    (state.config.adblock_groups || []).forEach((g) => {
      if (g.enabled) total += (g.domains || []).length;
    });
    (state.config.adblock_user_rules || []).forEach((r) => {
      if (r.enabled && !r.allow) total += 1;
    });
    (state.config.adblock_sources || []).forEach((s) => {
      if (s.enabled) total += s.item_count || 0;
    });
    return total;
  }

  function updateAdblockLiveBadges() {
    if (!state.config) return;
    const blocked = state.snapshot?.adblock_blocked || 0;
    const fallbackRules =
      typeof state.adblockRuleCount === 'number'
        ? state.adblockRuleCount
        : countActiveAdblockRules();
    const snapRules = state.snapshot?.adblock_active_rules;
    const activeRules =
      state.snapshot?.running &&
      state.config.adblock_enabled &&
      typeof snapRules === 'number' &&
      (snapRules > 0 || fallbackRules === 0)
        ? snapRules
        : fallbackRules;
    const blockedEl = document.getElementById('adblock-blocked-badge');
    const rulesEl = document.getElementById('adblock-rules-badge');
    const hintEl = document.getElementById('adblock-bypass-hint');
    if (blockedEl) renderBadgeWithOdometer(blockedEl, 'adblock.blockedBadge', blocked);
    if (rulesEl) renderBadgeWithOdometer(rulesEl, 'adblock.rulesBadge', activeRules);
    if (hintEl) {
      hintEl.classList.toggle('hidden', !state.config.adblock_enabled || Boolean(state.snapshot?.running));
    }
  }

  function renderAdblockTab() {
    if (!state.config) return;
    const enabled = Boolean(state.config.adblock_enabled);
    const masterToggle = document.getElementById('toggle-adblock-master');
    const masterCard = document.getElementById('adblock-master-card');
    const tabAdblock = document.getElementById('tab-adblock');
    if (masterToggle) masterToggle.checked = enabled;
    if (masterCard) masterCard.classList.toggle('is-active', enabled);
    if (tabAdblock) tabAdblock.classList.toggle('is-adblock-paused', !enabled);
    updateAdblockLiveBadges();

    document.querySelectorAll('#adblock-view-tabs .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.abView === state.adblockView);
    });
    document.getElementById('adblock-pane-categories')?.classList.toggle('hidden', state.adblockView !== 'categories');
    document.getElementById('adblock-pane-rules')?.classList.toggle('hidden', state.adblockView !== 'rules');
    document.getElementById('adblock-pane-sources')?.classList.toggle('hidden', state.adblockView !== 'sources');

    const groupsEl = document.getElementById('adblock-groups-list');
    if (groupsEl) {
      groupsEl.innerHTML = '';
      (state.config.adblock_groups || []).forEach((g) => {
        const expanded = state.adblockExpandedGroups.has(g.id);
        const card = document.createElement('div');
        card.className = `site-card${g.enabled ? '' : ' is-disabled'}${expanded ? ' is-expanded' : ''}`;
        card.dataset.abGroupCard = g.id;
        const doms = g.domains || [];
        const drawerHtml = `<div class="domains-drawer">${doms
          .map((d) => `<span class="domain-chip">${escapeHtml(d)}</span>`)
          .join('')}</div>`;
        card.innerHTML = `
          <div class="site-card-top">
            <div class="site-card-left is-clickable" data-ab-expand-group="${escapeHtml(g.id)}">
              <div class="site-icon-box tone-shield" aria-hidden="true">${SVG_BRAND.shield}</div>
              <div class="site-info">
                <div class="site-title-row">
                  <span class="site-title">${escapeHtml(getAdblockGroupName(g))}</span>
                  <span class="badge">${escapeHtml(t('lists.domainsCount', { count: doms.length }))}</span>
                </div>
                <div class="site-sub">${escapeHtml(getAdblockGroupDesc(g))}</div>
              </div>
            </div>
            <div class="site-card-controls">
              <button class="btn-secondary btn-sm expand-btn${expanded ? ' is-open' : ''}" data-ab-expand-group="${escapeHtml(g.id)}" type="button">
                <span data-ab-group-expand-label="${escapeHtml(g.id)}">${escapeHtml(expanded ? t('lists.collapseDomains') : t('lists.expandDomains'))}</span>${CHEVRON_DOWN_SVG}
              </button>
              <label class="toggle-switch">
                <input type="checkbox" data-ab-toggle-group="${escapeHtml(g.id)}" ${g.enabled ? 'checked' : ''} ${enabled ? '' : 'disabled'} />
                <span class="toggle-slider"></span>
              </label>
            </div>
          </div>
          <div class="card-drawer-collapse"><div class="card-drawer-inner">${drawerHtml}</div></div>
        `;
        groupsEl.appendChild(card);
      });
    }

    registerDropdown(
      'dd-adblock-rule-kind',
      'dd-adblock-rule-kind-label',
      [
        { value: 'block', label: t('adblock.modeBlock') },
        { value: 'allow', label: t('adblock.modeAllow') },
      ],
      state.adblockAddAllow ? 'allow' : 'block',
      (val) => {
        state.adblockAddAllow = val === 'allow';
        if (typeof state.triggerAdblockRulePreview === 'function') {
          state.triggerAdblockRulePreview();
        }
      }
    );

    const rulesBody = document.getElementById('adblock-user-rules-body');
    if (rulesBody) {
      const allRules = state.config.adblock_user_rules || [];
      const blockRules = allRules.filter((r) => !r.allow);
      const allowRules = allRules.filter((r) => r.allow);
      const renderRuleSection = (title, emptyText, items, isAllow) => {
        const activeCnt = items.filter((r) => r.enabled).length;
        const kindKey = isAllow ? 'allow' : 'block';
        const rowsHtml =
          items.length === 0
            ? `<div class="card empty-state">${escapeHtml(emptyText)}</div>`
            : `<div class="sites-grid">${items
                .map(
                  (r) => `
                  <div class="site-card${r.enabled ? '' : ' is-disabled'}" data-ab-rule-card="${escapeHtml(r.id)}">
                    <div class="site-card-top">
                      <div class="site-card-left">
                        <div class="site-icon-box ${isAllow ? 'tone-shield' : 'is-user'}" aria-hidden="true">${isAllow ? SVG_BRAND.shield : SVG_BRAND.userSite}</div>
                        <div class="site-info">
                          <div class="site-title-row">
                            <span class="site-domain-code selectable-text">${escapeHtml(r.domain)}</span>
                            <span class="badge ${isAllow ? 'badge-success' : 'badge-warn'}">${escapeHtml(isAllow ? t('adblock.badgeAllowed') : t('adblock.badgeBlocked'))}</span>
                          </div>
                        </div>
                      </div>
                      <div class="site-card-controls">
                        <label class="toggle-switch">
                          <input type="checkbox" data-ab-toggle-rule="${escapeHtml(r.id)}" ${r.enabled ? 'checked' : ''} ${enabled ? '' : 'disabled'} />
                          <span class="toggle-slider"></span>
                        </label>
                        <button class="btn-icon danger" data-ab-del-rule="${escapeHtml(r.id)}" type="button" data-tooltip="${escapeHtml(t('lists.deleteSite'))}">
                          ${TRASH_SVG}
                        </button>
                      </div>
                    </div>
                  </div>
                `
                )
                .join('')}</div>`;
        return `
          <div class="section-row-head adblock-section-head">
            <div class="section-heading-group">
              <h3 class="section-heading">${escapeHtml(title)}</h3>
              <span class="badge" data-ab-rules-count="${kindKey}">${escapeHtml(t('lists.enabledOfTotal', { active: activeCnt, total: items.length }))}</span>
            </div>
          </div>
          ${rowsHtml}
        `;
      };
      rulesBody.innerHTML =
        renderRuleSection(t('adblock.sectionUserBlock'), t('adblock.emptyUserBlock'), blockRules, false) +
        renderRuleSection(t('adblock.sectionUserAllow'), t('adblock.emptyUserAllow'), allowRules, true);
    }

    const presetsGrid = document.getElementById('adblock-presets-grid');
    const abSources = state.config.adblock_sources || [];
    const isRu = (window.I18nManager?.getLanguage() || 'ru') === 'ru';
    if (presetsGrid) {
      presetsGrid.innerHTML = '';
      ADBLOCK_PRESETS.forEach((p) => {
        const connected = abSources.some((s) => s.url.toLowerCase() === p.url.toLowerCase());
        const syncing = state.adblockSyncingUrls.has(p.url);
        const card = document.createElement('div');
        card.className = 'adblock-preset-card';
        card.innerHTML = `
          <div class="adblock-preset-info">
            <div class="adblock-preset-title-row">
              <span class="adblock-preset-name">${escapeHtml(p.name)}</span>
              <span class="badge">${escapeHtml(t(p.badgeKey))}</span>
            </div>
            <div class="adblock-preset-desc">${escapeHtml(isRu ? p.descRu : p.descEn)}</div>
          </div>
          <button
            class="${connected ? 'btn-secondary' : 'btn-primary'} btn-sm"
            type="button"
            data-ab-preset-id="${escapeHtml(p.id)}"
            ${connected || syncing ? 'disabled' : ''}
          >${escapeHtml(syncing ? t('adblock.presetConnecting') : connected ? t('adblock.presetConnected') : t('adblock.presetConnect'))}</button>
        `;
        presetsGrid.appendChild(card);
      });
    }

    const sourcesList = document.getElementById('adblock-sources-list');
    if (sourcesList) {
      sourcesList.innerHTML = '';
      if (abSources.length === 0) {
        sourcesList.innerHTML = `<div class="card empty-state">${escapeHtml(t('adblock.emptySources'))}</div>`;
      } else {
        abSources.forEach((src) => {
          const syncMeta = src.last_updated
            ? t('sources.updatedAt', { time: src.last_updated })
            : t('sources.neverUpdated');
          const card = document.createElement('div');
          card.className = `site-card${src.enabled ? '' : ' is-disabled'}`;
          card.dataset.abSrcCard = src.id;
          card.innerHTML = `
            <div class="site-card-top">
              <div class="site-card-left">
                <div class="site-icon-box tone-shield" aria-hidden="true">${SVG_BRAND.listFile}</div>
                <div class="site-info">
                  <div class="site-title-row">
                    <span class="site-title">${escapeHtml(src.name)}</span>
                    <span class="badge badge-primary">${escapeHtml(t('sources.domainsBadge', { count: src.item_count || 0 }))}</span>
                    ${src.skipped_existing > 0 ? `<span class="badge">${escapeHtml(t('sources.skippedBadge', { count: src.skipped_existing }))}</span>` : ''}
                  </div>
                  <div class="site-sub">${escapeHtml(src.url)} · ${escapeHtml(syncMeta)}</div>
                  ${src.last_error ? `<div class="site-sub" style="color: hsl(var(--destructive-text));">${escapeHtml(src.last_error)}</div>` : ''}
                </div>
              </div>
              <div class="site-card-controls">
                <button class="btn-secondary btn-sm" data-ab-refresh-src="${escapeHtml(src.id)}" type="button">${escapeHtml(t('sources.refreshOne'))}</button>
                <label class="toggle-switch">
                  <input type="checkbox" data-ab-toggle-src="${escapeHtml(src.id)}" ${src.enabled ? 'checked' : ''} ${enabled ? '' : 'disabled'} />
                  <span class="toggle-slider"></span>
                </label>
                <button class="btn-icon danger" data-ab-del-src="${escapeHtml(src.id)}" type="button" data-tooltip="${escapeHtml(t('sources.deleteSource'))}">
                  ${TRASH_SVG}
                </button>
              </div>
            </div>
          `;
          sourcesList.appendChild(card);
        });
      }
    }
  }

  function renderSourcesTab() {
    if (!state.config) return;

    registerDropdown(
      'dd-source-kind',
      'dd-source-kind-label',
      [
        { value: 'include', label: t('sources.targetInclude') },
        { value: 'exclude', label: t('sources.targetExclude') },
      ],
      state.selectedSourceListKind,
      (val) => {
        state.selectedSourceListKind = val;
      }
    );

    const list = document.getElementById('sources-list');
    list.innerHTML = '';

    if (state.config.sources.length === 0) {
      list.innerHTML = `<div class="card empty-state">${escapeHtml(t('sources.emptySources'))}</div>`;
      return;
    }

    const formatLabelMap = {
      openway_pack: t('sources.fmtOpenWayPack'),
      json_list: t('sources.fmtJsonList'),
      domain_txt: t('sources.fmtDomainTxt'),
      ip_list: t('sources.fmtIpList'),
      mixed_list: t('sources.fmtMixedList'),
    };

    state.config.sources.forEach((src) => {
      const card = document.createElement('div');
      card.className = `site-card${src.enabled ? '' : ' is-disabled'}`;
      const syncMeta = src.last_updated
        ? t('sources.updatedAt', { time: src.last_updated })
        : t('sources.neverUpdated');

      const inlineDomains = src.cached_domains || [];
      const inlineCidrs = src.cached_cidrs || [];
      const domainCount = src.domain_count || inlineDomains.length;
      const cidrCount = src.cidr_count || inlineCidrs.length;
      const totalItems = domainCount + cidrCount;
      const expanded = state.expandedSources.has(src.id);
      const listKind = getSourceListKind(src);
      const isExclude = listKind === 'exclude';
      const fmtKey = getSourceFormatKey(src);
      const srcIcon = getSourceIconMeta(src);

      const countBadges = [
        domainCount > 0
          ? `<span class="badge badge-primary">${escapeHtml(t('sources.domainsBadge', { count: domainCount }))}</span>`
          : '',
        cidrCount > 0
          ? `<span class="badge badge-primary">${escapeHtml(t('sources.cidrsBadge', { count: cidrCount }))}</span>`
          : '',
        totalItems === 0
          ? `<span class="badge">${escapeHtml(t('sources.itemsCount', { count: src.item_count || 0 }))}</span>`
          : '',
        src.skipped_existing > 0
          ? `<span class="badge">${escapeHtml(t('sources.skippedBadge', { count: src.skipped_existing }))}</span>`
          : '',
      ].join('');

      let drawerHtml = '';
      if (totalItems > 0) {
        const previewLimit = 80;
        const cachedPreview = state.sourcePreviewCache.get(src.id);
        const visible = cachedPreview
          ? cachedPreview
          : [...inlineDomains, ...inlineCidrs].slice(0, previewLimit);
        const hiddenCount = Math.max(0, totalItems - visible.length);
        drawerHtml = `<div class="card-drawer-collapse"><div class="card-drawer-inner"><div class="domains-drawer" data-src-drawer="${escapeHtml(src.id)}">${visible
          .map((item) => `<span class="domain-chip">${escapeHtml(item)}</span>`)
          .join('')}${
          visible.length > 0 && hiddenCount > 0
            ? `<span class="badge">${escapeHtml(t('sources.moreItems', { count: hiddenCount }))}</span>`
            : ''
        }</div></div></div>`;
        if (expanded && !cachedPreview && inlineDomains.length === 0 && inlineCidrs.length === 0) {
          loadSourcePreviewIntoDrawer(src.id, totalItems);
        }
      }

      card.classList.toggle('is-expanded', expanded);
      card.innerHTML = `
        <div class="site-card-top">
          <div class="site-card-left${totalItems > 0 ? ' is-clickable' : ''}"${totalItems > 0 ? ` data-expand-src="${escapeHtml(src.id)}"` : ''}>
            <div class="site-icon-box ${srcIcon.cls}" aria-hidden="true">${srcIcon.svg}</div>
            <div class="site-info">
              <div class="site-title-row">
                <span class="site-title">${escapeHtml(src.name)}</span>
                <span class="badge ${isExclude ? 'badge-warn' : 'badge-primary'}">${escapeHtml(
                  isExclude ? t('sources.badgeExclude') : t('sources.badgeInclude')
                )}</span>
                <span class="badge">${escapeHtml(formatLabelMap[fmtKey] || fmtKey)}</span>
                ${countBadges}
              </div>
              <div class="site-sub">${escapeHtml(src.url)} · ${escapeHtml(syncMeta)}</div>
              ${src.last_error ? `<div class="site-sub" style="color: hsl(var(--destructive-text));">${escapeHtml(src.last_error)}</div>` : ''}
            </div>
          </div>
          <div class="site-card-controls">
            ${
              totalItems > 0
                ? `<button class="btn-secondary btn-sm expand-btn${expanded ? ' is-open' : ''}" data-expand-src="${escapeHtml(src.id)}" type="button"><span data-src-expand-label="${escapeHtml(src.id)}">${escapeHtml(
                    expanded ? t('sources.collapseItems') : t('sources.expandItems')
                  )}</span>${CHEVRON_DOWN_SVG}</button>`
                : ''
            }
            <button class="btn-secondary btn-sm" data-refresh-src="${escapeHtml(src.id)}" type="button">${escapeHtml(t('sources.refreshOne'))}</button>
            <label class="toggle-switch">
              <input type="checkbox" data-toggle-src="${escapeHtml(src.id)}" ${src.enabled ? 'checked' : ''} />
              <span class="toggle-slider"></span>
            </label>
            <button class="btn-icon danger" data-del-src="${escapeHtml(src.id)}" type="button" data-tooltip="${escapeHtml(t('sources.deleteSource'))}">
              ${TRASH_SVG}
            </button>
          </div>
        </div>
        ${drawerHtml}
      `;
      list.appendChild(card);
    });
  }

  async function loadSourcePreviewIntoDrawer(sourceId, totalItems) {
    if (!invoke) return;
    try {
      let items = state.sourcePreviewCache.get(sourceId);
      if (!items) {
        items = await invoke('get_external_source_preview_cmd', { sourceId, limit: 80 });
        if (Array.isArray(items)) {
          state.sourcePreviewCache.set(sourceId, items);
        } else {
          items = [];
        }
      }
      const drawer = document.querySelector(`[data-src-drawer="${CSS.escape(sourceId)}"]`);
      if (!drawer) return;
      const hiddenCount = Math.max(0, totalItems - items.length);
      drawer.innerHTML =
        items.map((item) => `<span class="domain-chip">${escapeHtml(item)}</span>`).join('') +
        (hiddenCount > 0
          ? `<span class="badge">${escapeHtml(t('sources.moreItems', { count: hiddenCount }))}</span>`
          : '');
    } catch (_) {}
  }

  function renderDiagnosticsTab(forceRebuild = false) {
    const checksGrid = document.getElementById('diag-checks-grid');
    if (checksGrid) {
      const checks = state.diagnostics?.checks || [];
      const checksSig = checks.length > 0
        ? checks.map((chk) => `${chk.status}|${chk.title}|${chk.detail}`).join('||')
        : 'skeleton';
      if (forceRebuild || checksSig !== state.lastDiagChecksSig || checksGrid.childElementCount === 0) {
        state.lastDiagChecksSig = checksSig;
        checksGrid.innerHTML = '';
        if (checks.length > 0) {
          checks.forEach((chk) => {
            const card = document.createElement('div');
            card.className = 'diag-card';
            card.innerHTML = `
              <span class="diag-indicator ${escapeHtml(chk.status)}"></span>
              <div class="diag-card-body">
                <div class="diag-title">${escapeHtml(chk.title)}</div>
                <div class="diag-detail">${escapeHtml(chk.detail)}</div>
              </div>
            `;
            checksGrid.appendChild(card);
          });
        } else {
          for (let i = 0; i < 5; i++) {
            const skel = document.createElement('div');
            skel.className = 'diag-card is-skeleton';
            skel.setAttribute('aria-hidden', 'true');
            skel.innerHTML = `
              <span class="skeleton-dot"></span>
              <div class="diag-card-body">
                <div class="skeleton-line w-title"></div>
                <div class="skeleton-line w-detail"></div>
                <div class="skeleton-line w-detail-short"></div>
              </div>
            `;
            checksGrid.appendChild(skel);
          }
        }
        snapshotGridFlip(checksGrid);
      }
    }

    const recentCountEl = document.getElementById('recent-domains-count');
    if (recentCountEl) {
      recentCountEl.textContent = String(state.recentDomains.length);
      recentCountEl.classList.toggle('hidden', state.recentDomains.length === 0);
    }

    const recentBox = document.getElementById('diag-recent-domains');
    if (recentBox) {
      const sig = state.recentDomains
        .map((i) => `${i.domain}|${i.protocol}|${i.action}|${i.dst_ip}:${i.dst_port}|${i.hits}|${i.last_seen}`)
        .join(';');
      if (forceRebuild || sig !== state.lastRecentSig) {
        state.lastRecentSig = sig;
        const prevScroll = recentBox.scrollTop;
        recentBox.innerHTML = '';
        if (!state.recentDomains.length) {
          recentBox.innerHTML = `<div class="empty-state">${escapeHtml(t('diagnostics.emptyRecent'))}</div>`;
        } else {
          state.recentDomains.forEach((item) => {
            const row = document.createElement('div');
            row.className = 'recent-domain-row';
            row.dataset.recentDomain = item.domain;

            let badgeClass = item.desynced ? 'badge-success' : '';
            let badgeText = item.desynced ? t('diagnostics.badgeBypassed') : t('diagnostics.badgeDirect');
            if (item.action === 'rst' || item.protocol === 'RST') {
              badgeClass = 'badge-danger';
              badgeText = t('diagnostics.badgeRst');
            } else if (item.action === 'adblock' || item.protocol === 'ADBLOCK') {
              badgeClass = 'badge-warn';
              badgeText = t('diagnostics.badgeAdblock');
            } else if (item.action === 'quic_drop') {
              badgeClass = 'badge-info';
              badgeText = t('diagnostics.badgeQuicDrop');
            } else if (item.action === 'doh' || item.protocol === 'DNS') {
              badgeClass = 'badge-info';
              badgeText = t('diagnostics.badgeDns');
            }

            const endpointStr =
              item.dst_ip && item.dst_port > 0
                ? `${item.dst_ip}:${item.dst_port}`
                : item.dst_ip || '';

            row.innerHTML = `
              <div class="recent-domain-left">
                <span class="recent-domain-time">${escapeHtml(item.last_seen || '')}</span>
                <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
                <span class="site-domain-code selectable-text">${escapeHtml(item.domain)}</span>
                ${endpointStr ? `<span class="recent-domain-endpoint selectable-text">${escapeHtml(endpointStr)}</span>` : ''}
                ${item.detail ? `<span class="recent-domain-detail" title="${escapeHtml(item.detail)}">${escapeHtml(item.detail)}</span>` : ''}
                <span class="badge">${escapeHtml(item.protocol)} ×${item.hits}</span>
              </div>
              <div class="recent-domain-actions">
                <button class="recent-domain-more-btn" data-recent-menu="${escapeHtml(item.domain)}" type="button" aria-label="${escapeHtml(t('diagnostics.menuAria'))}">
                  <svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true">
                    <circle cx="5" cy="12" r="1.75"></circle>
                    <circle cx="12" cy="12" r="1.75"></circle>
                    <circle cx="19" cy="12" r="1.75"></circle>
                  </svg>
                </button>
              </div>
            `;
            recentBox.appendChild(row);
          });
          recentBox.scrollTop = prevScroll;
        }
      }
    }

    const logsCountEl = document.getElementById('logs-count');
    if (logsCountEl) {
      logsCountEl.textContent = String(state.logs.length);
      logsCountEl.classList.toggle('hidden', state.logs.length === 0);
    }

    const logsBox = document.getElementById('diag-logs-box');
    if (logsBox) {
      const visibleLogs = state.logs.slice(-150);
      const sig = visibleLogs.map((l) => `${l.time}|${l.level}|${l.message}`).join('\n');
      if (forceRebuild || sig !== state.lastLogsSig) {
        const wasNearBottom =
          logsBox.scrollHeight - logsBox.scrollTop - logsBox.clientHeight < 32 ||
          state.lastLogsSig === null;
        state.lastLogsSig = sig;
        logsBox.innerHTML = '';
        if (!visibleLogs.length) {
          logsBox.innerHTML = `<div class="empty-state">${escapeHtml(t('diagnostics.emptyLogs'))}</div>`;
        } else {
          visibleLogs.forEach((entry) => {
            const line = document.createElement('div');
            line.className = 'log-line';
            line.innerHTML = `
              <span class="log-time">[${escapeHtml(entry.time)}]</span>
              <span class="log-msg selectable-text ${escapeHtml(entry.level)}">${escapeHtml(entry.message)}</span>
            `;
            logsBox.appendChild(line);
          });
          if (wasNearBottom) {
            logsBox.scrollTop = logsBox.scrollHeight;
          }
        }
      }
    }
  }

  function renderSettingsModal() {
    if (!state.config) return;

    const hubInstalled = Boolean(state.hubInstalled);
    const syncActive = hubInstalled && Boolean(state.config.sync_with_hub);

    const rowSync = document.getElementById('row-sync-with-hub');
    const wrapSync = document.getElementById('toggle-wrap-sync-with-hub');
    const setSync = document.getElementById('set-sync-with-hub');
    const syncDesc = document.getElementById('sync-with-hub-desc');
    if (rowSync) rowSync.classList.toggle('is-row-muted', !hubInstalled);
    if (setSync) {
      setSync.disabled = !hubInstalled;
      setSync.checked = syncActive;
    }
    if (wrapSync) {
      if (!hubInstalled) {
        wrapSync.setAttribute('data-tooltip', t('settings.syncWithHubTooltip'));
      } else {
        wrapSync.removeAttribute('data-tooltip');
      }
    }
    if (syncDesc) {
      syncDesc.textContent = t(
        hubInstalled ? 'settings.syncWithHubDesc' : 'settings.syncWithHubUnavailable'
      );
    }

    ['row-appearance-lang', 'row-appearance-theme', 'row-appearance-mode', 'row-appearance-hc'].forEach(
      (rowId) => {
        const row = document.getElementById(rowId);
        if (!row) return;
        row.classList.toggle('is-row-muted', syncActive);
        row.querySelectorAll('button, input').forEach((ctrl) => {
          ctrl.disabled = syncActive;
        });
      }
    );

    const curLang = state.config.language || window.I18nManager?.getLanguage() || 'ru';
    document.querySelectorAll('#lang-switcher .mode-seg-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.langVal === curLang);
    });

    const curMode = state.config.theme_mode || window.ThemeManager?.getMode() || 'dark';
    document.querySelectorAll('#theme-mode-switcher .mode-seg-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.modeVal === curMode);
    });

    const setHc = document.getElementById('set-high-contrast');
    if (setHc) setHc.checked = Boolean(state.config.high_contrast);

    registerDropdown(
      'dd-theme-preset',
      'dd-theme-preset-label',
      [
        { value: 'monochrome', label: t('settings.themeMonochrome') },
        { value: 'purple', label: t('settings.themePurple') },
        { value: 'oled', label: t('settings.themeOled') },
      ],
      state.config.theme || 'monochrome',
      async (val, clickEv) => {
        if (!state.config || (state.hubInstalled && state.config.sync_with_hub)) return;
        state.config.theme = val;
        window.ThemeManager.setTheme(val, true, resolveThemeTransitionOptions(clickEv));
        await saveCurrentConfig(true);
      }
    );

    const setAutoUpdate = document.getElementById('set-auto-update');
    if (setAutoUpdate) setAutoUpdate.checked = state.config.auto_update !== false;

    const autostartOn = Boolean(state.config.autostart);
    const setAutostart = document.getElementById('set-autostart');
    if (setAutostart) setAutostart.checked = autostartOn;
    document.getElementById('set-auto-start-bypass').checked = Boolean(state.config.auto_start_bypass);
    const minTrayOn = state.config.close_action !== 'quit';
    const setMinTray = document.getElementById('set-minimize-to-tray');
    if (setMinTray) setMinTray.checked = minTrayOn;

    const rowStartMin = document.getElementById('row-start-minimized');
    const wrapStartMin = document.getElementById('toggle-wrap-start-minimized');
    const setStartMin = document.getElementById('set-start-minimized');
    if (rowStartMin) rowStartMin.classList.toggle('is-row-muted', !minTrayOn);
    if (setStartMin) {
      setStartMin.disabled = !minTrayOn;
      setStartMin.checked = Boolean(state.config.start_minimized);
    }
    if (wrapStartMin) {
      if (!minTrayOn) {
        wrapStartMin.setAttribute('data-tooltip', t('settings.startMinimizedRequiresTray'));
      } else {
        wrapStartMin.removeAttribute('data-tooltip');
      }
    }

    document.getElementById('set-auto-hostlist').checked = Boolean(state.config.auto_hostlist_enabled);
    const setDoh = document.getElementById('set-doh-enabled');
    const dohOn = state.config.doh_enabled !== false;
    if (setDoh) setDoh.checked = dohOn;
    document.getElementById('row-doh-provider')?.classList.toggle('is-row-muted', !dohOn);
    document.getElementById('set-game-ports').value = state.config.game_filter_ports || '1024-65535';
    const setTgPort = document.getElementById('set-tg-proxy-port');
    if (setTgPort) setTgPort.value = String(state.config.tg_proxy_port || 1080);

    registerDropdown(
      'dd-quic-mode',
      'dd-quic-mode-label',
      [
        { value: 'drop_fallback_tcp', label: t('settings.quicDrop') },
        { value: 'desync', label: t('settings.quicDesync') },
        { value: 'crypto_split', label: t('settings.quicCryptoSplit') },
        { value: 'passthrough', label: t('settings.quicPassthrough') },
      ],
      state.config.quic_mode,
      async (val) => {
        state.config.quic_mode = val;
        await saveCurrentConfig(true);
      }
    );

    registerDropdown(
      'dd-doh-provider',
      'dd-doh-provider-label',
      [
        { value: 'auto', label: t('settings.dohAuto') },
        { value: 'google', label: t('settings.dohGoogle') },
        { value: 'cloudflare', label: t('settings.dohCloudflare') },
        { value: 'quad9', label: t('settings.dohQuad9') },
        { value: 'adguard', label: t('settings.dohAdguard') },
      ],
      state.config.doh_provider || 'auto',
      async (val) => {
        state.config.doh_provider = val;
        await saveCurrentConfig(true);
      }
    );

    updateVersionBadges();
    const aboutStatus = document.getElementById('about-update-status');
    if (aboutStatus && state.updateInfo) {
      if (state.updateInfo.has_update) {
        aboutStatus.textContent = t('update.availableStatus', {
          version: state.updateInfo.latest_version,
        });
        aboutStatus.classList.add('is-available');
      } else {
        aboutStatus.textContent = '';
        aboutStatus.classList.remove('is-available');
      }
    }
  }

  function renderAll() {
    renderHomeTab();
    renderStrategiesTab();
    renderListsTab();
    renderAdblockTab();
    renderSourcesTab();
    renderDiagnosticsTab(true);
    renderSettingsModal();
  }

  async function toggleBypass() {
    if (
      !invoke ||
      state.benchmarkRunning ||
      state.driverInstalling ||
      state.powerToggling ||
      !state.driverStatus?.installed
    ) {
      return;
    }
    state.powerToggling = true;
    renderHomeTab();
    try {
      if (state.snapshot?.running) {
        state.snapshot = await invoke('stop_bypass');
        state.wasBypassRunning = false;
        showToast(t('toasts.bypassStopped'), 'info');
      } else if (state.config && !state.config.first_run_tuned) {
        state.powerToggling = false;
        await runAutoBenchmark();
        return;
      } else {
        state.snapshot = await invoke('start_bypass');
        state.wasBypassRunning = Boolean(state.snapshot?.running);
        showToast(t('toasts.bypassStarted'), 'success');
        if (state.snapshot?.running) {
          setTimeout(() => runServiceProbes(), 250);
        }
      }
    } catch (err) {
      showToast(String(err), 'error');
    } finally {
      state.powerToggling = false;
      renderHomeTab();
    }
  }

  async function installDriverFlow() {
    if (!invoke || state.driverInstalling) return;
    state.driverInstalling = true;
    state.driverInstallError = null;
    renderHomeTab();
    try {
      state.driverStatus = await invoke('install_driver_cmd');
      state.driverInstallError = null;
      showToast(t('toasts.driverInstalled'), 'success');
      await refreshDiagnostics();
    } catch (err) {
      state.driverInstallError = String(err);
      showToast(String(err), 'error');
    } finally {
      state.driverInstalling = false;
      renderAll();
    }
  }

  async function refreshHostsStatus() {
    if (!invoke) return;
    try {
      state.hostsStatus = await invoke('get_hosts_status_cmd');
      renderHostsBanner();
    renderVpnBanner();
    } catch (_) {}
  }

  async function resetHostsFlow() {
    if (!invoke || state.hostsResetting || state.benchmarkRunning) return;
    state.hostsResetting = true;
    renderHostsBanner();
    renderVpnBanner();
    try {
      const res = await invoke('reset_hosts_to_default_cmd');
      state.hostsStatus = res.status;
      renderHostsBanner();
    renderVpnBanner();
      const fileName = String(res.backup_path || '').split(/[\\/]/).pop() || 'hosts_backup.txt';
      showToast(t('toasts.hostsResetDone', { file: fileName }), 'success');
      state.hostsResetting = false;
      renderHostsBanner();
    renderVpnBanner();
      if (state.driverStatus?.installed && !state.driverInstalling) {
        await runAutoBenchmark();
      }
      refreshDiagnostics(false);
    } catch (err) {
      state.hostsResetting = false;
      renderHostsBanner();
    renderVpnBanner();
      showToast(String(err), 'error');
    }
  }

  async function runServiceProbes() {
    if (!invoke || state.probingServices) return;
    state.probingServices = true;
    const btn = document.getElementById('btn-probe-services');
    const span = btn?.querySelector('span');
    if (btn) btn.disabled = true;
    if (span) span.textContent = t('home.checkingServices');
    try {
      const results = await invoke('probe_services_cmd');
      state.serviceProbes.clear();
      results.forEach((r) => state.serviceProbes.set(r.id, r));
      renderServiceProbes();
    } catch (err) {
      showToast(String(err), 'error');
    } finally {
      state.probingServices = false;
      if (btn) btn.disabled = false;
      if (span) span.textContent = t('home.checkServices');
    }
  }

  async function runAutoBenchmark() {
    if (!invoke || state.benchmarkRunning || !state.driverStatus?.installed || state.driverInstalling) {
      return;
    }

    state.benchmarkRunning = true;
    state.benchmarkProgressPct = 4;
    updatePowerBenchmarkRing(4);
    ['home-benchmark-bar', 'strat-benchmark-bar'].forEach((id) => {
      document.getElementById(id)?.classList.remove('hidden');
    });
    renderHomeTab();
    renderStrategiesTab();

    try {
      const summary = await invoke('run_benchmark_cmd');
      updatePowerBenchmarkRing(100);
      state.config = await invoke('get_config');
      state.snapshot = await invoke('get_engine_snapshot');
      if (summary.best_strategy_name) {
        if (summary.synthesized_profile) {
          showToast(t('toasts.benchmarkSynthDone', { score: summary.best_score }), 'success');
        } else {
          showToast(
            t('toasts.benchmarkDone', {
              name: getStrategyName(summary.best_strategy_id, summary.best_strategy_name),
              score: summary.best_score,
            }),
            'success'
          );
        }
        await runServiceProbes();
      } else {
        showToast(t('toasts.benchmarkNoWinner'), 'error');
      }
    } catch (err) {
      showToast(String(err), 'error');
    } finally {
      state.benchmarkRunning = false;
      state.benchmarkProgressPct = 0;
      ['home-benchmark-bar', 'strat-benchmark-bar'].forEach((id) => {
        document.getElementById(id)?.classList.add('hidden');
      });
      renderAll();
    }
  }

  async function refreshDiagnostics(showFeedback = false) {
    if (!invoke || state.diagBusy) return;
    state.diagBusy = true;
    const btn = document.getElementById('btn-diag-refresh');
    if (btn) {
      btn.disabled = true;
      btn.textContent = t('diagnostics.checking');
    }
    try {
      const [diag, recent, logs] = await Promise.all([
        invoke('run_diagnostics_cmd'),
        invoke('get_recent_domains'),
        invoke('get_engine_logs'),
      ]);
      state.diagnostics = diag;
      if (diag.hosts) state.hostsStatus = diag.hosts;
      state.driverStatus = diag.driver;
      state.recentDomains = recent;
      state.logs = logs;
      renderDiagnosticsTab(false);
      renderHomeTab();
      renderStrategiesTab();
      if (showFeedback) {
        showToast(t('toasts.diagRefreshed'), 'success');
      }
    } catch (err) {
      if (showFeedback) showToast(String(err), 'error');
    } finally {
      state.diagBusy = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = t('diagnostics.runCheck');
      }
    }
  }

  async function pollRuntimeTelemetry() {
    if (!invoke || document.hidden) return;
    try {
      const prevRunning = state.wasBypassRunning;
      state.snapshot = await invoke('get_engine_snapshot');
      state.tgProxy = await invoke('get_tg_proxy_snapshot_cmd');
      const nowRunning = Boolean(state.snapshot?.running);
      state.wasBypassRunning = nowRunning;
      renderHomeTab();
      updateAdblockLiveBadges();
      state.vpnPollTicks = (state.vpnPollTicks + 1) % 4;
      const onVpnAwareTab = state.activeTab === 'home' || state.activeTab === 'diagnostics';
      if (state.vpnPollTicks === 0 && nowRunning && onVpnAwareTab) {
        refreshVpnStatus();
      }
      if (!prevRunning && nowRunning && !state.benchmarkRunning && !state.powerToggling) {
        setTimeout(() => runServiceProbes(), 250);
        if (onVpnAwareTab) refreshVpnStatus();
      }
      if (state.activeTab === 'diagnostics') {
        state.recentDomains = await invoke('get_recent_domains');
        state.logs = await invoke('get_engine_logs');
        renderDiagnosticsTab();
      }
    } catch (_) {}
  }

  async function updateMaximizeState() {
    const win = getCurrentWindow ? getCurrentWindow() : null;
    if (!win) return;
    try {
      const isMax = await win.isMaximized();
      document.body.classList.toggle('is-maximized', isMax);
      const maxBtn = document.getElementById('btn-win-max');
      if (maxBtn) {
        maxBtn.querySelector('.icon-maximize')?.classList.toggle('hidden', isMax);
        maxBtn.querySelector('.icon-restore')?.classList.toggle('hidden', !isMax);
        maxBtn.setAttribute('data-tooltip', isMax ? t('titlebar.restore') : t('titlebar.maximize'));
      }
    } catch (_) {}
  }

  function armStaleHoverReset() {
    state.staleHoverArmedAt = performance.now();
    document.body.classList.add('suppress-stale-hover');
    if (document.activeElement && typeof document.activeElement.blur === 'function') {
      document.activeElement.blur();
    }
  }

  const FLIP_RESIZE_EASE = 'cubic-bezier(0.23, 1, 0.32, 1)';
  const FLIP_RESIZE_DURATION = 250;
  const gridFlipControllers = new WeakMap();

  function getGridFlipController(grid) {
    if (!grid) return null;
    let ctrl = gridFlipControllers.get(grid);
    if (!ctrl) {
      ctrl = {
        rects: new Map(),
        anims: new WeakMap(),
        observer: null,
      };
      gridFlipControllers.set(grid, ctrl);
    }
    return ctrl;
  }

  function snapshotGridFlip(grid) {
    const ctrl = getGridFlipController(grid);
    if (!ctrl) return;
    ctrl.rects.clear();
    if (grid.offsetParent === null || grid.offsetWidth === 0) return;
    for (const el of grid.children) {
      ctrl.rects.set(el, {
        left: el.offsetLeft,
        top: el.offsetTop,
        width: el.offsetWidth,
        height: el.offsetHeight,
      });
    }
  }

  function handleGridResizeFlip(grid) {
    const ctrl = getGridFlipController(grid);
    if (!ctrl) return;
    if (grid.offsetParent === null || grid.offsetWidth === 0) {
      ctrl.rects.clear();
      return;
    }
    const children = Array.from(grid.children);
    if (children.length === 0) {
      ctrl.rects.clear();
      return;
    }
    const reduceMotion =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (ctrl.rects.size === 0 || reduceMotion) {
      snapshotGridFlip(grid);
      return;
    }

    const gridRect = grid.getBoundingClientRect();
    const moves = [];

    for (const el of children) {
      const nl = el.offsetLeft;
      const nt = el.offsetTop;
      const nw = el.offsetWidth;
      const nh = el.offsetHeight;
      const prev = ctrl.rects.get(el);
      ctrl.rects.set(el, { left: nl, top: nt, width: nw, height: nh });
      if (!prev || typeof el.animate !== 'function') continue;

      const prevAnim = ctrl.anims.get(el);
      let dx = prev.left - nl;
      let dy = prev.top - nt;
      if (prevAnim) {
        const elRect = el.getBoundingClientRect();
        dx = elRect.left - gridRect.left - nl;
        dy = elRect.top - gridRect.top - nt;
      }

      if (Math.abs(dy) >= 2 || Math.abs(dx) >= 16) {
        moves.push({ el, dx, dy, prevAnim });
      }
    }

    if (ctrl.rects.size > children.length) {
      const liveSet = new Set(children);
      for (const key of ctrl.rects.keys()) {
        if (!liveSet.has(key)) ctrl.rects.delete(key);
      }
    }

    for (const { el, dx, dy, prevAnim } of moves) {
      if (prevAnim) {
        try {
          prevAnim.cancel();
        } catch (_) {}
      }
      const anim = el.animate(
        [
          { transform: `translate3d(${dx}px, ${dy}px, 0)` },
          { transform: 'translate3d(0, 0, 0)' },
        ],
        {
          duration: FLIP_RESIZE_DURATION,
          easing: FLIP_RESIZE_EASE,
        }
      );
      ctrl.anims.set(el, anim);
      const cleanup = () => {
        if (ctrl.anims.get(el) === anim) {
          ctrl.anims.delete(el);
        }
      };
      anim.onfinish = cleanup;
      anim.oncancel = cleanup;
    }
  }

  function setupGridResizeFlip() {
    if (typeof ResizeObserver !== 'function') return;
    const ids = ['services-grid', 'diag-checks-grid'];
    ids.forEach((id) => {
      const grid = document.getElementById(id);
      if (!grid) return;
      const ctrl = getGridFlipController(grid);
      if (ctrl.observer) return;
      snapshotGridFlip(grid);
      ctrl.observer = new ResizeObserver(() => handleGridResizeFlip(grid));
      ctrl.observer.observe(grid);
    });
  }

  function bindEvents() {
    const win = getCurrentWindow ? getCurrentWindow() : null;
    document.getElementById('btn-win-min')?.addEventListener('click', (e) => {
      e.stopPropagation();
      armStaleHoverReset();
      win?.minimize();
    });
    document.getElementById('btn-win-max')?.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!win) return;
      const maximized = await win.isMaximized();
      if (maximized) await win.unmaximize();
      else await win.maximize();
      await updateMaximizeState();
    });
    document.getElementById('app-titlebar')?.addEventListener('dblclick', async (e) => {
      if (e.target.closest('button, input, a, .no-drag')) return;
      if (!win) return;
      const maximized = await win.isMaximized();
      if (maximized) await win.unmaximize();
      else await win.maximize();
      await updateMaximizeState();
    });
    document.getElementById('btn-win-close')?.addEventListener('click', (e) => {
      e.stopPropagation();
      armStaleHoverReset();
      win?.close();
    });
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        armStaleHoverReset();
      } else {
        syncThemeAndLangFromHub();
        pollRuntimeTelemetry();
        refreshHostsStatus();
      }
    });
    window.addEventListener('pointermove', () => {
      if (
        !document.hidden &&
        document.body.classList.contains('suppress-stale-hover') &&
        performance.now() - state.staleHoverArmedAt >= 120
      ) {
        document.body.classList.remove('suppress-stale-hover');
      }
    });
    window.addEventListener('resize', updateMaximizeState);

    document.querySelectorAll('#main-nav .nav-tab').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const tab = btn.dataset.tab;
        if (!tab) return;
        closeAllDropdowns();
        hideContextMenu();
        state.activeTab = tab;
        document.querySelectorAll('#main-nav .nav-tab').forEach((b) => b.classList.toggle('active', b === btn));
        document.querySelectorAll('.tab-pane').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
        if (tab === 'home') {
          snapshotGridFlip(document.getElementById('services-grid'));
        } else if (tab === 'lists') {
          checkClipboardForSiteSuggestion();
        } else if (tab === 'adblock') {
          renderAdblockTab();
        } else if (tab === 'diagnostics') {
          renderDiagnosticsTab(false);
          snapshotGridFlip(document.getElementById('diag-checks-grid'));
          await refreshDiagnostics(false);
        }
      });
    });

    document.getElementById('btn-power')?.addEventListener('click', toggleBypass);
    document.getElementById('btn-restart-admin')?.addEventListener('click', async () => {
      if (!invoke) return;
      const btn = document.getElementById('btn-restart-admin');
      if (btn) {
        btn.disabled = true;
        btn.textContent = t('home.restartingAdmin');
      }
      try {
        const svc = await invoke('ensure_service_cmd');
        state.driverStatus = await invoke('get_driver_status');
        renderHomeTab();
        if (state.activeTab === 'diagnostics') {
          refreshDiagnostics(false);
        }
        if (svc?.connected || svc?.fallback_elevated) {
          showToast(t('toasts.serviceReady'), 'success');
        }
      } catch (err) {
        showToast(String(err), 'error');
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = t('home.restartAdminBtn');
        }
      }
    });
    document.getElementById('btn-home-retry-driver')?.addEventListener('click', installDriverFlow);
    document.getElementById('btn-home-reset-hosts')?.addEventListener('click', resetHostsFlow);
    document.getElementById('btn-home-autopick')?.addEventListener('click', runAutoBenchmark);
    document.getElementById('btn-probe-services')?.addEventListener('click', runServiceProbes);

    document.getElementById('toggle-home-game-filter')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.game_filter_enabled = e.target.checked;
      await saveCurrentConfig(false);
    });

    document.getElementById('toggle-home-tg-proxy')?.addEventListener('change', async (e) => {
      if (!state.config || !invoke) return;
      state.config.tg_proxy_enabled = e.target.checked;
      await saveCurrentConfig(false);
      try {
        state.tgProxy = await invoke('get_tg_proxy_snapshot_cmd');
      } catch (_) {}
      renderHomeTab();
    });

    document.getElementById('btn-home-tg-connect')?.addEventListener('click', async () => {
      if (!invoke) return;
      try {
        await invoke('open_tg_proxy_link_cmd');
      } catch (err) {
        showToast(String(err), 'error');
      }
    });

    document.getElementById('btn-strat-benchmark')?.addEventListener('click', runAutoBenchmark);
    document.getElementById('strategies-list')?.addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-select-strat]');
      if (!btn || !state.config) return;
      state.config.active_strategy_id = btn.dataset.selectStrat;
      await saveCurrentConfig(false);
      renderHomeTab();
      renderStrategiesTab();
    });

    const guideBtn = document.getElementById('btn-toggle-lists-guide');
    const guideCard = document.getElementById('lists-guide');
    guideBtn?.addEventListener('click', () => {
      if (!guideCard) return;
      const collapsed = guideCard.classList.toggle('collapsed');
      guideBtn.setAttribute('aria-expanded', String(!collapsed));
    });

    document.querySelectorAll('#lists-kind-tabs .seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        hideContextMenu();
        state.listView = btn.dataset.listView || 'include';
        state.selectedSiteTag = null;
        document.querySelectorAll('#lists-kind-tabs .seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
        renderListsTab();
        updateSitePreview();
        checkClipboardForSiteSuggestion();
      });
    });

    const urlInput = document.getElementById('input-site-url');
    const labelInput = document.getElementById('input-site-label');
    const addSiteBtnLabel = document.getElementById('btn-add-site-label');
    const previewEl = document.getElementById('site-live-preview');

    function isBulkSiteInput(raw) {
      const trimmed = (raw || '').trim();
      if (!trimmed) return false;
      if (trimmed.includes('\n') || trimmed.includes(',') || trimmed.includes(';')) return true;
      return /\s+/.test(trimmed);
    }

    function autoResizeSiteInput() {
      if (!urlInput) return;
      const isMulti = urlInput.value.includes('\n');
      urlInput.classList.toggle('is-multiline', isMulti);
      urlInput.style.height = '38px';
      if (isMulti) {
        const nextH = Math.min(112, Math.max(38, urlInput.scrollHeight));
        urlInput.style.height = `${nextH}px`;
      }
    }

    function syncBulkInputUi(bulkCount) {
      state.bulkInputCount = bulkCount;
      if (labelInput) {
        labelInput.disabled = bulkCount > 1;
        labelInput.classList.toggle('hidden', bulkCount > 1);
      }
      if (addSiteBtnLabel) {
        addSiteBtnLabel.textContent =
          bulkCount > 1 ? t('lists.bulkAddBtn', { count: bulkCount }) : t('lists.addBtn');
      }
    }

    function showBulkAddToast(res) {
      if (res.added > 0 && res.skipped_existing > 0) {
        showToast(
          t('toasts.bulkAddedWithSkipped', { added: res.added, skipped: res.skipped_existing }),
          'success'
        );
      } else if (res.added > 0) {
        showToast(t('toasts.bulkAdded', { added: res.added }), 'success');
      } else {
        showToast(t('toasts.bulkAllExisting', { count: res.skipped_existing }), 'info');
      }
    }

    async function updateSitePreview() {
      if (!urlInput || !previewEl) return;
      const val = urlInput.value.trim();
      const listKind = state.listView === 'exclude' ? 'exclude' : 'include';
      if (!val || !invoke || state.listView === 'ip') {
        previewEl.classList.add('hidden');
        previewEl.classList.remove('is-warn', 'is-error');
        syncBulkInputUi(0);
        return;
      }

      if (isBulkSiteInput(val)) {
        try {
          const bulk = await invoke('preview_bulk_sites_cmd', { rawInput: val, listKind });
          syncBulkInputUi(bulk.valid_count);
          if (bulk.valid_count === 0) {
            previewEl.classList.remove('hidden', 'is-warn');
            previewEl.classList.add('is-error');
            previewEl.textContent = t('lists.bulkPreviewInvalid', { count: bulk.invalid_count });
            return;
          }
          previewEl.classList.remove('hidden', 'is-error');
          previewEl.classList.toggle(
            'is-warn',
            bulk.already_in_list_count > 0 || bulk.covered_by_groups_count > 0
          );
          const badges = [];
          if (bulk.already_in_list_count > 0) {
            badges.push(
              `<span class="badge badge-warn">${escapeHtml(
                t('lists.bulkPreviewExisting', { count: bulk.already_in_list_count })
              )}</span>`
            );
          }
          if (bulk.covered_by_groups_count > 0) {
            badges.push(
              `<span class="badge badge-warn">${escapeHtml(
                t('lists.bulkPreviewCovered', { count: bulk.covered_by_groups_count })
              )}</span>`
            );
          }
          if (bulk.invalid_count > 0) {
            badges.push(
              `<span class="badge">${escapeHtml(
                t('lists.bulkPreviewInvalid', { count: bulk.invalid_count })
              )}</span>`
            );
          }
          previewEl.innerHTML = `<span>${escapeHtml(
            t('lists.bulkPreview', { count: bulk.valid_count })
          )}</span>${badges.join('')}`;
        } catch (err) {
          syncBulkInputUi(0);
          previewEl.classList.remove('hidden', 'is-warn');
          previewEl.classList.add('is-error');
          previewEl.textContent = String(err);
        }
        return;
      }

      syncBulkInputUi(0);
      try {
        const info = await invoke('preview_site_input', { rawInput: val, listKind });
        const cov = info.coverage || {};
        const relBadge =
          info.related_domains && info.related_domains.length > 0
            ? `<span class="badge badge-primary">${escapeHtml(t('lists.previewRelated', { count: info.related_domains.length }))}</span>`
            : '';

        let dupBadge = '';
        if (cov.already_in_user_sites) {
          dupBadge = `<span class="badge badge-warn">${escapeHtml(
            cov.user_site_enabled ? t('lists.dupInUserSites') : t('lists.dupInUserSitesDisabled')
          )}</span>`;
        } else if (cov.covered_by_group) {
          const grpDisplay = getGroupNameById(cov.covered_by_group_id, cov.covered_by_group);
          dupBadge = `<span class="badge badge-warn">${escapeHtml(
            cov.covered_group_enabled
              ? t('lists.dupInGroup', { group: grpDisplay })
              : t('lists.dupInGroupDisabled', { group: grpDisplay })
          )}</span>`;
        } else if (cov.covered_by_source) {
          dupBadge = `<span class="badge badge-warn">${escapeHtml(
            t('lists.dupInSource', { source: cov.covered_by_source })
          )}</span>`;
        }
        const abConflictBadge = cov.blocked_by_adblock
          ? `<span class="badge badge-danger">${escapeHtml(
              t('lists.adblockConflict', { source: cov.blocked_by_adblock })
            )}</span>`
          : '';

        previewEl.classList.remove('hidden', 'is-error');
        previewEl.classList.toggle('is-warn', Boolean(dupBadge || abConflictBadge));
        previewEl.innerHTML = `<span>${escapeHtml(
          t('lists.previewMatched', { label: info.label, domain: info.domain })
        )}</span>${relBadge}${dupBadge}${abConflictBadge}`;
      } catch (err) {
        previewEl.classList.remove('hidden', 'is-warn');
        previewEl.classList.add('is-error');
        previewEl.textContent = String(err);
      }
    }

    urlInput?.addEventListener('input', () => {
      autoResizeSiteInput();
      clearTimeout(state.previewTimer);
      state.previewTimer = setTimeout(updateSitePreview, 140);
    });
    urlInput?.addEventListener('focus', () => {
      checkClipboardForSiteSuggestion();
    });
    urlInput?.addEventListener('mousedown', () => {
      checkClipboardForSiteSuggestion();
    });
    urlInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        document.getElementById('btn-add-site')?.click();
      }
    });

    function hideClipboardSuggestion() {
      state.clipboardSuggestion = null;
      document.getElementById('clipboard-site-bar')?.classList.add('hidden');
    }

    async function checkClipboardForSiteSuggestion() {
      if (!invoke || state.activeTab !== 'lists' || state.listView === 'ip') {
        hideClipboardSuggestion();
        return;
      }
      try {
        const raw = await invoke('read_clipboard_text_cmd');
        if (!raw || typeof raw !== 'string') {
          hideClipboardSuggestion();
          return;
        }
        const trimmed = raw.trim();
        if (state.dismissedClipboardRaw && state.dismissedClipboardRaw !== trimmed) {
          state.dismissedClipboardRaw = null;
        }
        if (
          !trimmed ||
          trimmed.length > 512 ||
          /[\r\n\s]/.test(trimmed) ||
          !trimmed.includes('.') ||
          state.dismissedClipboardRaw === trimmed
        ) {
          hideClipboardSuggestion();
          return;
        }
        const listKind = state.listView === 'exclude' ? 'exclude' : 'include';
        const info = await invoke('preview_site_input', { rawInput: trimmed, listKind });
        const cov = info.coverage || {};
        if (
          cov.already_in_user_sites ||
          (cov.covered_by_group && cov.covered_group_enabled) ||
          cov.covered_by_source
        ) {
          hideClipboardSuggestion();
          return;
        }
        state.clipboardSuggestion = { raw: trimmed, domain: info.domain, label: info.label };
        const lbl = document.getElementById('clipboard-site-label');
        if (lbl) lbl.textContent = t('lists.clipboardAdd', { domain: info.domain });
        document.getElementById('clipboard-site-bar')?.classList.remove('hidden');
      } catch (_) {
        hideClipboardSuggestion();
      }
    }

    document.getElementById('btn-clipboard-add-site')?.addEventListener('click', async () => {
      if (!invoke || !state.clipboardSuggestion) return;
      const item = state.clipboardSuggestion;
      const listKind = state.listView === 'exclude' ? 'exclude' : 'include';
      try {
        const entry = await invoke('add_user_site', {
          rawInput: item.raw,
          customLabel: null,
          listKind,
        });
        state.config = await invoke('get_config');
        state.dismissedClipboardRaw = item.raw;
        hideClipboardSuggestion();
        showToast(t('toasts.siteAdded', { name: `${entry.label} (${entry.domain})` }), 'success');
        renderListsTab();
        renderHomeTab();
      } catch (err) {
        showToast(String(err), 'error');
      }
    });

    document.getElementById('btn-clipboard-dismiss')?.addEventListener('click', () => {
      if (state.clipboardSuggestion?.raw) {
        state.dismissedClipboardRaw = state.clipboardSuggestion.raw;
      }
      hideClipboardSuggestion();
    });

    document.getElementById('btn-add-site')?.addEventListener('click', async () => {
      if (!invoke) return;
      const rawInput = urlInput.value.trim();
      const customLabel = labelInput.value.trim() || null;
      const listKind = state.listView === 'exclude' ? 'exclude' : 'include';
      if (!rawInput) return;

      try {
        if (isBulkSiteInput(rawInput)) {
          const res = await invoke('add_user_sites_bulk_cmd', { rawInput, listKind });
          state.config = await invoke('get_config');
          urlInput.value = '';
          labelInput.value = '';
          autoResizeSiteInput();
          syncBulkInputUi(0);
          previewEl.classList.add('hidden');
          showBulkAddToast(res);
          renderListsTab();
          renderHomeTab();
          checkClipboardForSiteSuggestion();
          return;
        }
        const entry = await invoke('add_user_site', { rawInput, customLabel, listKind });
        state.config = await invoke('get_config');
        urlInput.value = '';
        labelInput.value = '';
        autoResizeSiteInput();
        previewEl.classList.add('hidden');
        showToast(t('toasts.siteAdded', { name: `${entry.label} (${entry.domain})` }), 'success');
        renderListsTab();
        renderHomeTab();
        checkClipboardForSiteSuggestion();
      } catch (err) {
        showToast(String(err), 'error');
      }
    });

    state.checkClipboardSuggestion = checkClipboardForSiteSuggestion;

    document.getElementById('btn-add-ip')?.addEventListener('click', async () => {
      if (!invoke) return;
      const cidrEl = document.getElementById('input-ip-cidr');
      const labelEl = document.getElementById('input-ip-label');
      const cidr = cidrEl.value.trim();
      if (!cidr) return;
      try {
        await invoke('add_ip_rule', {
          cidr,
          label: labelEl.value.trim(),
          listKind: state.selectedIpKind,
        });
        state.config = await invoke('get_config');
        cidrEl.value = '';
        labelEl.value = '';
        showToast(t('toasts.ipAdded'), 'success');
        renderListsTab();
      } catch (err) {
        showToast(String(err), 'error');
      }
    });

    const searchEl = document.getElementById('input-lists-search');
    searchEl?.addEventListener('input', () => {
      state.listSearch = searchEl.value;
      updateSearchClearVisibility();
      clearTimeout(state.listSearchTimer);
      state.listSearchTimer = setTimeout(() => renderListsTab(), 120);
    });
    document.getElementById('btn-clear-lists-search')?.addEventListener('click', () => {
      if (!searchEl) return;
      clearTimeout(state.listSearchTimer);
      searchEl.value = '';
      state.listSearch = '';
      updateSearchClearVisibility();
      renderListsTab();
      searchEl.focus();
    });

    const listsBody = document.getElementById('lists-dynamic-body');
    listsBody?.addEventListener('change', async (e) => {
      if (!state.config) return;
      const input = e.target;
      const cardEl = input.closest('.site-card');
      const kind = state.listView;

      if (input.dataset.toggleUserSection) {
        const secKind = input.dataset.toggleUserSection;
        const enabled = input.checked;
        if (secKind === 'exclude') state.config.user_exclude_enabled = enabled;
        else state.config.user_include_enabled = enabled;

        const secEl = input.closest('.lists-section');
        secEl?.classList.toggle('is-section-paused', !enabled);
        secEl?.querySelectorAll('input[data-toggle-site]').forEach((siteInput) => {
          siteInput.disabled = !enabled;
        });
        const allKind = state.config.user_sites.filter((s) => s.list_kind === secKind);
        const metaEl = listsBody.querySelector('[data-section-meta="user"]');
        if (metaEl) {
          metaEl.textContent = t('lists.enabledOfTotal', {
            active: enabled ? allKind.filter((s) => s.enabled).length : 0,
            total: allKind.length,
          });
        }
        await saveCurrentConfig(false);
        renderHomeTab();
      } else if (input.dataset.toggleSite) {
        const site = state.config.user_sites.find((s) => s.id === input.dataset.toggleSite);
        if (site) {
          site.enabled = input.checked;
          cardEl?.classList.toggle('is-disabled', !site.enabled);
          const secEnabled =
            kind === 'exclude'
              ? state.config.user_exclude_enabled !== false
              : state.config.user_include_enabled !== false;
          const allKind = state.config.user_sites.filter((s) => s.list_kind === kind);
          const metaEl = listsBody.querySelector('[data-section-meta="user"]');
          if (metaEl) {
            metaEl.textContent = t('lists.enabledOfTotal', {
              active: secEnabled ? allKind.filter((s) => s.enabled).length : 0,
              total: allKind.length,
            });
          }
          await saveCurrentConfig(false);
          renderHomeTab();
        }
      } else if (input.dataset.toggleGroup) {
        const grp = state.config.site_groups.find((g) => g.id === input.dataset.toggleGroup);
        if (grp) {
          grp.enabled = input.checked;
          cardEl?.classList.toggle('is-disabled', !grp.enabled);
          cardEl?.querySelectorAll('.subgroup-row').forEach((row) => {
            const subInput = row.querySelector('input[data-toggle-subgroup]');
            if (subInput) {
              subInput.disabled = !grp.enabled;
              row.classList.toggle('is-muted', !grp.enabled || !subInput.checked);
            }
          });
          const allKind = state.config.site_groups.filter((g) => g.list_kind === kind);
          const metaEl = listsBody.querySelector('[data-section-meta="groups"]');
          if (metaEl) {
            metaEl.textContent = t('lists.enabledOfTotal', {
              active: allKind.filter((g) => g.enabled).length,
              total: allKind.length,
            });
          }
          await saveCurrentConfig(false);
          renderHomeTab();
        }
      } else if (input.dataset.toggleSubgroup) {
        const [grpId, subId] = input.dataset.toggleSubgroup.split(':');
        const grp = state.config.site_groups.find((g) => g.id === grpId);
        const sub = grp?.subgroups?.find((s) => s.id === subId);
        if (grp && sub) {
          sub.enabled = input.checked;
          const rowEl = input.closest('.subgroup-row');
          rowEl?.classList.toggle('is-muted', !grp.enabled || !sub.enabled);
          const totalDom =
            grp.domains.length +
            (grp.subgroups || []).reduce((acc, s) => acc + (s.enabled ? s.domains.length : 0), 0);
          const domBadge = cardEl?.querySelector(`[data-group-domains-badge="${grp.id}"]`);
          if (domBadge) {
            domBadge.textContent = t('lists.domainsCount', { count: totalDom });
          }
          await saveCurrentConfig(false);
          renderHomeTab();
        }
      } else if (input.dataset.toggleIp) {
        const rule = state.config.ip_rules.find((r) => r.id === input.dataset.toggleIp);
        if (rule) {
          rule.enabled = input.checked;
          cardEl?.classList.toggle('is-disabled', !rule.enabled);
          const metaEl = listsBody.querySelector('[data-section-meta="ip"]');
          if (metaEl) {
            metaEl.textContent = t('lists.enabledOfTotal', {
              active: state.config.ip_rules.filter((r) => r.enabled).length,
              total: state.config.ip_rules.length,
            });
          }
          await saveCurrentConfig(false);
        }
      }
    });

    listsBody?.addEventListener('click', async (e) => {
      if (!state.config) return;
      const toggleSecBtn = e.target.closest('[data-toggle-list-section]');
      if (toggleSecBtn) {
        const key = toggleSecBtn.dataset.toggleListSection;
        const secEl = toggleSecBtn.closest('.lists-section');
        if (key && secEl) {
          const collapsed = secEl.classList.toggle('is-collapsed');
          toggleSecBtn.setAttribute('aria-expanded', String(!collapsed));
          if (collapsed) state.collapsedListSections.add(key);
          else state.collapsedListSections.delete(key);
          try {
            localStorage.setItem(
              'openway_collapsed_list_sections',
              JSON.stringify([...state.collapsedListSections])
            );
          } catch (_) {}
        }
        return;
      }
      if (e.target.closest('[data-reset-lists-search]')) {
        clearTimeout(state.listSearchTimer);
        if (searchEl) searchEl.value = '';
        state.listSearch = '';
        updateSearchClearVisibility();
        renderListsTab();
        return;
      }
      const filterTagBtn = e.target.closest('[data-filter-site-tag]');
      if (filterTagBtn) {
        const val = filterTagBtn.dataset.filterSiteTag || '';
        const nextTag = val || null;
        if (state.selectedSiteTag === nextTag) return;
        state.selectedSiteTag = nextTag;
        renderListsTab({ flipUserSites: true });
        return;
      }
      const expandSiteBtn = e.target.closest('[data-expand-site]');
      if (expandSiteBtn) {
        const id = expandSiteBtn.dataset.expandSite;
        const card = expandSiteBtn.closest('.site-card');
        const nextOpen = !state.expandedSites.has(id);
        if (nextOpen) state.expandedSites.add(id);
        else state.expandedSites.delete(id);
        if (card) {
          card.classList.toggle('is-expanded', nextOpen);
          const btnEl = card.querySelector(`button.expand-btn[data-expand-site="${CSS.escape(id)}"]`);
          btnEl?.classList.toggle('is-open', nextOpen);
          const lblEl = card.querySelector(`[data-site-expand-label="${CSS.escape(id)}"]`);
          if (lblEl) {
            lblEl.textContent = nextOpen ? t('lists.collapseDomains') : t('lists.expandDomains');
          }
        }
        return;
      }
      const expandGrpBtn = e.target.closest('[data-expand-group]');
      if (expandGrpBtn) {
        const id = expandGrpBtn.dataset.expandGroup;
        const card = expandGrpBtn.closest('.site-card');
        const nextOpen = !state.expandedGroups.has(id);
        if (nextOpen) state.expandedGroups.add(id);
        else state.expandedGroups.delete(id);
        if (card) {
          card.classList.toggle('is-expanded', nextOpen);
          const btnEl = card.querySelector(`button.expand-btn[data-expand-group="${CSS.escape(id)}"]`);
          btnEl?.classList.toggle('is-open', nextOpen);
          const lblEl = card.querySelector(`[data-group-expand-label="${CSS.escape(id)}"]`);
          const grp = state.config.site_groups.find((g) => g.id === id);
          if (lblEl && grp) {
            const hasSubs = Array.isArray(grp.subgroups) && grp.subgroups.length > 0;
            const activeSubCount = (grp.subgroups || []).filter((s) => s.enabled).length;
            lblEl.textContent = nextOpen
              ? t('lists.collapseDomains')
              : hasSubs
              ? t('lists.expandServices', { active: activeSubCount, total: grp.subgroups.length })
              : t('lists.expandDomains');
          }
        }
        return;
      }
      const delSiteBtn = e.target.closest('[data-del-site]');
      if (delSiteBtn) {
        const id = delSiteBtn.dataset.delSite;
        state.config.user_sites = state.config.user_sites.filter((s) => s.id !== id);
        await saveCurrentConfig(false);
        showToast(t('toasts.siteRemoved'), 'info');
        renderListsTab();
        renderHomeTab();
        return;
      }
      const delIpBtn = e.target.closest('[data-del-ip]');
      if (delIpBtn) {
        const id = delIpBtn.dataset.delIp;
        state.config.ip_rules = state.config.ip_rules.filter((r) => r.id !== id);
        await saveCurrentConfig(false);
        renderListsTab();
      }
    });

    document.getElementById('btn-add-source')?.addEventListener('click', async () => {
      if (!invoke) return;
      const nameEl = document.getElementById('input-source-name');
      const urlEl = document.getElementById('input-source-url');
      const btn = document.getElementById('btn-add-source');
      if (!urlEl.value.trim()) return;
      btn.disabled = true;
      try {
        const src = await invoke('add_and_sync_source', {
          name: nameEl.value.trim(),
          url: urlEl.value.trim(),
          listKind: state.selectedSourceListKind,
        });
        state.config = await invoke('get_config');
        nameEl.value = '';
        urlEl.value = '';
        if (src.skipped_existing > 0) {
          showToast(
            t('toasts.sourceAddedFiltered', {
              count: src.item_count,
              skipped: src.skipped_existing,
            }),
            'success'
          );
        } else {
          showToast(t('toasts.sourceAdded', { count: src.item_count }), 'success');
        }
        renderSourcesTab();
        renderStrategiesTab();
        renderHomeTab();
      } catch (err) {
        showToast(String(err), 'error');
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('btn-sources-refresh-all')?.addEventListener('click', async () => {
      if (!invoke || !state.config?.sources.length) return;
      for (const src of state.config.sources) {
        try {
          await invoke('refresh_source_cmd', { sourceId: src.id });
        } catch (_) {}
      }
      state.sourcePreviewCache.clear();
      state.config = await invoke('get_config');
      showToast(t('toasts.saved'), 'success');
      renderSourcesTab();
      renderStrategiesTab();
      renderHomeTab();
    });

    const sourcesList = document.getElementById('sources-list');
    sourcesList?.addEventListener('change', async (e) => {
      const id = e.target.dataset?.toggleSrc;
      if (!id || !state.config) return;
      const src = state.config.sources.find((s) => s.id === id);
      if (src) {
        src.enabled = e.target.checked;
        e.target.closest('.site-card')?.classList.toggle('is-disabled', !src.enabled);
        await saveCurrentConfig(false);
        renderHomeTab();
      }
    });

    sourcesList?.addEventListener('click', async (e) => {
      const expandBtn = e.target.closest('[data-expand-src]');
      if (expandBtn) {
        const id = expandBtn.dataset.expandSrc;
        const card = expandBtn.closest('.site-card');
        const nextOpen = !state.expandedSources.has(id);
        if (nextOpen) state.expandedSources.add(id);
        else state.expandedSources.delete(id);
        if (card) {
          card.classList.toggle('is-expanded', nextOpen);
          const btnEl = card.querySelector(`button.expand-btn[data-expand-src="${CSS.escape(id)}"]`);
          btnEl?.classList.toggle('is-open', nextOpen);
          const lblEl = card.querySelector(`[data-src-expand-label="${CSS.escape(id)}"]`);
          if (lblEl) {
            lblEl.textContent = nextOpen ? t('sources.collapseItems') : t('sources.expandItems');
          }
        }
        if (nextOpen && !state.sourcePreviewCache.has(id)) {
          const src = state.config?.sources?.find((s) => s.id === id);
          const totalItems =
            (src?.domain_count || (src?.cached_domains || []).length) +
            (src?.cidr_count || (src?.cached_cidrs || []).length);
          if (totalItems > 0) {
            loadSourcePreviewIntoDrawer(id, totalItems);
          }
        }
        return;
      }
      const refBtn = e.target.closest('[data-refresh-src]');
      if (refBtn && invoke) {
        const sid = refBtn.dataset.refreshSrc;
        refBtn.disabled = true;
        try {
          const updated = await invoke('refresh_source_cmd', { sourceId: sid });
          state.sourcePreviewCache.delete(sid);
          state.config = await invoke('get_config');
          showToast(t('toasts.sourceUpdated', { count: updated.item_count }), 'success');
          renderSourcesTab();
          renderHomeTab();
        } catch (err) {
          showToast(String(err), 'error');
        } finally {
          refBtn.disabled = false;
        }
        return;
      }
      const delBtn = e.target.closest('[data-del-src]');
      if (delBtn && state.config) {
        const id = delBtn.dataset.delSrc;
        state.expandedSources.delete(id);
        state.sourcePreviewCache.delete(id);
        state.config.sources = state.config.sources.filter((s) => s.id !== id);
        await saveCurrentConfig(false);
        renderSourcesTab();
        renderHomeTab();
      }
    });

    document.getElementById('btn-diag-refresh')?.addEventListener('click', () => refreshDiagnostics(true));
    document.getElementById('btn-diag-emergency')?.addEventListener('click', async () => {
      if (!invoke) return;
      const btn = document.getElementById('btn-diag-emergency');
      if (btn) {
        btn.disabled = true;
        btn.textContent = t('diagnostics.resetting');
      }
      try {
        const msg = await invoke('emergency_reset_cmd');
        state.snapshot = await invoke('get_engine_snapshot');
        showToast(msg || t('toasts.emergencyOk'), 'info');
        renderHomeTab();
        await refreshDiagnostics(false);
      } catch (err) {
        showToast(String(err), 'error');
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = t('diagnostics.emergencyReset');
        }
      }
    });

    document.getElementById('btn-recent-copy')?.addEventListener('click', async () => {
      if (!invoke) return;
      try {
        const report = await invoke('export_network_report_cmd');
        await navigator.clipboard.writeText(report);
        showToast(t('toasts.recentCopied'), 'success');
      } catch (e) {
        showToast(String(e), 'error');
      }
    });

    document.getElementById('btn-recent-save')?.addEventListener('click', async () => {
      if (!invoke) return;
      try {
        const savedPath = await invoke('save_network_report_cmd');
        const file = String(savedPath).split(/[\\/]/).pop() || savedPath;
        showToast(t('toasts.recentSaved', { file }), 'success');
      } catch (e) {
        showToast(String(e), 'error');
      }
    });

    document.getElementById('btn-recent-clear')?.addEventListener('click', async () => {
      if (!invoke) return;
      await invoke('clear_recent_domains');
      state.recentDomains = [];
      renderDiagnosticsTab(true);
    });

    document.getElementById('diag-recent-domains')?.addEventListener('click', (e) => {
      const moreBtn = e.target.closest('[data-recent-menu]');
      if (moreBtn) {
        e.stopPropagation();
        const domain = moreBtn.dataset.recentMenu;
        const entry = state.recentDomains.find((r) => r.domain === domain);
        if (entry) {
          const rect = moreBtn.getBoundingClientRect();
          showRecentDomainContextMenu(entry, rect.right, rect.bottom + 4, true, moreBtn);
        }
      }
    });

    document.getElementById('btn-logs-clear')?.addEventListener('click', async () => {
      if (!invoke) return;
      await invoke('clear_engine_logs');
      state.logs = [];
      renderDiagnosticsTab(true);
    });
    document.getElementById('btn-logs-copy')?.addEventListener('click', async () => {
      const text = state.logs.map((l) => `[${l.time}] [${l.level.toUpperCase()}] ${l.message}`).join('\n');
      try {
        await navigator.clipboard.writeText(text);
        showToast(t('toasts.logsCopied'), 'success');
      } catch (_) {}
    });

    document.getElementById('btn-open-settings')?.addEventListener('click', () => {
      renderSettingsModal();
      openModal('modal-settings');
    });

    document.querySelectorAll('.settings-tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        closeAllDropdowns();
        const target = btn.dataset.settingsTab;
        document.querySelectorAll('.settings-tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
        document.querySelectorAll('.settings-pane').forEach((p) => {
          p.classList.toggle('active', p.id === `tab-${target}`);
        });
      });
    });

    document.getElementById('set-sync-with-hub')?.addEventListener('change', async (e) => {
      if (!state.config || !state.hubInstalled) return;
      state.config.sync_with_hub = e.target.checked;
      await saveCurrentConfig(true);
      applyConfigAppearanceToUi(state.config, { animate: true, type: 'crossfade' });
      renderSettingsModal();
    });

    document.getElementById('lang-switcher')?.addEventListener('click', async (e) => {
      const btn = e.target.closest('.mode-seg-btn[data-lang-val]');
      if (!btn || !state.config || (state.hubInstalled && state.config.sync_with_hub)) return;
      const lang = btn.dataset.langVal;
      if (!lang || lang === state.config.language) return;
      state.config.language = lang;
      window.I18nManager.setLanguage(lang, true);
      await saveCurrentConfig(true);
      state.lastProbesSig = null;
      renderAll();
      if (state.diagnostics) {
        refreshDiagnostics(false);
      }
      if (state.vpnStatus?.active) {
        refreshVpnStatus();
      }
    });

    document.getElementById('theme-mode-switcher')?.addEventListener('click', async (e) => {
      const btn = e.target.closest('.mode-seg-btn[data-mode-val]');
      if (!btn || !state.config || (state.hubInstalled && state.config.sync_with_hub)) return;
      const mode = btn.dataset.modeVal;
      if (!mode || mode === state.config.theme_mode) return;
      state.config.theme_mode = mode;
      window.ThemeManager.setMode(mode, true, resolveThemeTransitionOptions(e));
      renderSettingsModal();
      await saveCurrentConfig(true);
    });

    document.getElementById('set-high-contrast')?.addEventListener('change', async (e) => {
      if (!state.config || (state.hubInstalled && state.config.sync_with_hub)) return;
      const hc = e.target.checked;
      state.config.high_contrast = hc;
      window.ThemeManager.setHighContrast(hc, true, resolveThemeTransitionOptions(false));
      await saveCurrentConfig(true);
    });

    document.getElementById('set-auto-update')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_update = e.target.checked;
      await saveCurrentConfig(true);
    });

    document.getElementById('set-autostart')?.addEventListener('change', async (e) => {
      if (!state.config || !invoke) return;
      const target = e.target.checked;
      e.target.disabled = true;
      try {
        const actual = await invoke('set_autostart_cmd', { enabled: target });
        state.config.autostart = Boolean(actual);
        e.target.checked = Boolean(actual);
        renderSettingsModal();
        showToast(t(actual ? 'toasts.autostartEnabled' : 'toasts.autostartDisabled'), 'success');
      } catch (err) {
        e.target.checked = Boolean(state.config.autostart);
        showToast(String(err), 'error');
      } finally {
        e.target.disabled = false;
      }
    });

    document.getElementById('set-auto-start-bypass')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_start_bypass = e.target.checked;
      await saveCurrentConfig(true);
    });
    document.getElementById('set-start-minimized')?.addEventListener('change', async (e) => {
      if (!state.config || state.config.close_action === 'quit') return;
      state.config.start_minimized = e.target.checked;
      await saveCurrentConfig(true);
    });
    document.getElementById('set-minimize-to-tray')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.close_action = e.target.checked ? 'minimize_to_tray' : 'quit';
      renderSettingsModal();
      await saveCurrentConfig(true);
    });

    document.getElementById('btn-check-app-update')?.addEventListener('click', () => {
      checkForAppUpdates(true);
    });
    document.getElementById('btn-open-update-modal')?.addEventListener('click', openUpdateModal);
    document.getElementById('btn-dismiss-update-banner')?.addEventListener('click', () => {
      state.updateBannerDismissed = true;
      renderUpdateBanner();
    });
    document.getElementById('btn-start-app-update')?.addEventListener('click', startAppUpdate);
    document.getElementById('update-github-link')?.addEventListener('click', (e) => {
      e.preventDefault();
      const url = e.currentTarget.dataset.externalUrl || 'https://github.com/foidy/OpenWay/releases/latest';
      invoke?.('open_external_url', { url });
    });
    document.getElementById('set-auto-hostlist')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_hostlist_enabled = e.target.checked;
      await saveCurrentConfig(true);
    });
    document.getElementById('set-doh-enabled')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.doh_enabled = e.target.checked;
      document.getElementById('row-doh-provider')?.classList.toggle('is-row-muted', !e.target.checked);
      await saveCurrentConfig(true);
    });
    document.getElementById('set-game-ports')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.game_filter_ports = e.target.value.trim() || '1024-65535';
      await saveCurrentConfig(true);
    });
    let tgPortSaveTimer = null;
    const commitTgProxyPort = async (rawVal, immediate = false) => {
      if (!state.config) return;
      const inputEl = document.getElementById('set-tg-proxy-port');
      const parsed = parseInt(rawVal, 10);
      const clamped = Number.isFinite(parsed) ? Math.min(65535, Math.max(1024, parsed)) : 1080;
      if (inputEl) inputEl.value = String(clamped);
      state.config.tg_proxy_port = clamped;
      clearTimeout(tgPortSaveTimer);
      const doSave = async () => {
        await saveCurrentConfig(true);
        if (invoke) {
          state.tgProxy = await invoke('get_tg_proxy_snapshot_cmd');
          renderHomeTab();
        }
      };
      if (immediate) {
        await doSave();
      } else {
        tgPortSaveTimer = setTimeout(doSave, 350);
      }
    };

    document.getElementById('set-tg-proxy-port')?.addEventListener('change', (e) => {
      commitTgProxyPort(e.target.value, true);
    });

    const bindPortStepper = (btnId, delta) => {
      const btn = document.getElementById(btnId);
      if (!btn) return;
      let holdTimer = null;
      let repeatInterval = null;
      const stepOnce = () => {
        const inputEl = document.getElementById('set-tg-proxy-port');
        if (!inputEl) return;
        const cur = parseInt(inputEl.value, 10) || 1080;
        const next = Math.min(65535, Math.max(1024, cur + delta));
        commitTgProxyPort(next, false);
      };
      const stopHold = () => {
        clearTimeout(holdTimer);
        clearInterval(repeatInterval);
        holdTimer = null;
        repeatInterval = null;
      };
      btn.addEventListener('mousedown', (e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        stepOnce();
        holdTimer = setTimeout(() => {
          repeatInterval = setInterval(stepOnce, 65);
        }, 360);
      });
      ['mouseup', 'mouseleave', 'blur'].forEach((ev) => btn.addEventListener(ev, stopHold));
    };
    bindPortStepper('btn-tg-port-up', 1);
    bindPortStepper('btn-tg-port-down', -1);

    document.getElementById('btn-stop-dpi-conflict')?.addEventListener('click', async () => {
      if (!invoke) return;
      const btn = document.getElementById('btn-stop-dpi-conflict');
      if (btn) {
        btn.disabled = true;
        btn.textContent = t('home.stoppingConflict');
      }
      try {
        const stopped = await invoke('stop_conflicting_dpi_tools_cmd');
        if (Array.isArray(stopped) && stopped.length > 0) {
          showToast(t('toasts.conflictStopped', { tools: stopped.join(', ') }), 'success');
        } else {
          showToast(t('toasts.conflictNoneStopped'), 'info');
        }
        await refreshVpnStatus();
        if (state.activeTab === 'diagnostics') {
          refreshDiagnostics(false);
        }
      } catch (err) {
        showToast(String(err), 'error');
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = t('home.stopConflictBtn');
        }
      }
    });
    document.getElementById('btn-vpn-pause-bypass')?.addEventListener('click', async () => {
      if (state.snapshot?.running) {
        await toggleBypass();
      }
      renderVpnBanner();
    });
    document.getElementById('btn-vpn-dismiss')?.addEventListener('click', () => {
      state.vpnBannerDismissed = true;
      renderVpnBanner();
    });

    document.getElementById('toggle-adblock-master')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      const enabled = e.target.checked;
      state.config.adblock_enabled = enabled;
      document.getElementById('adblock-master-card')?.classList.toggle('is-active', enabled);
      const tabAb = document.getElementById('tab-adblock');
      tabAb?.classList.toggle('is-adblock-paused', !enabled);
      tabAb
        ?.querySelectorAll('input[data-ab-toggle-group], input[data-ab-toggle-rule], input[data-ab-toggle-src]')
        .forEach((inp) => {
          inp.disabled = !enabled;
        });
      updateAdblockLiveBadges();
      await saveCurrentConfig(true);
      if (invoke && state.snapshot?.running) {
        try {
          state.snapshot = await invoke('get_engine_snapshot');
        } catch (_) {}
      }
      updateAdblockLiveBadges();
    });

    document.querySelectorAll('#adblock-view-tabs .seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.adblockView = btn.dataset.abView || 'categories';
        renderAdblockTab();
      });
    });

    const abInput = document.getElementById('input-adblock-rule');
    const abPreview = document.getElementById('adblock-rule-preview');
    const abAddLbl = document.getElementById('btn-add-adblock-rule-label');

    async function triggerAdblockRulePreview() {
      if (!abInput || !abPreview || !invoke) return;
      const raw = abInput.value.trim();
      if (!raw) {
        abPreview.classList.add('hidden');
        abPreview.innerHTML = '';
        if (abAddLbl) abAddLbl.textContent = t('adblock.addRuleBtn');
        return;
      }
      const lines = raw.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
      if (lines.length > 1) {
        if (abAddLbl) abAddLbl.textContent = t('adblock.bulkAddRuleBtn', { count: lines.length });
        abPreview.classList.remove('hidden');
        abPreview.innerHTML = `<span class="badge badge-primary">${escapeHtml(t('lists.bulkPreview', { count: lines.length }))}</span>`;
        return;
      }
      if (abAddLbl) abAddLbl.textContent = t('adblock.addRuleBtn');
      try {
        const res = await invoke('preview_adblock_domain_cmd', {
          rawInput: raw,
          allow: state.adblockAddAllow,
        });
        const cov = res.coverage || {};
        let badgeHtml = '';
        if (cov.already_in_user_rules) {
          badgeHtml = `<span class="badge badge-warn">${escapeHtml(
            cov.user_rule_allow ? t('adblock.dupInUserAllow') : t('adblock.dupInUserBlock')
          )}</span>`;
        } else if (cov.covered_by_group) {
          const abGrpDisplay = getAdblockGroupNameById(cov.covered_by_group_id, cov.covered_by_group);
          badgeHtml = `<span class="badge badge-warn">${escapeHtml(
            t(cov.covered_group_enabled ? 'adblock.dupInGroup' : 'adblock.dupInGroupDisabled', {
              group: abGrpDisplay,
            })
          )}</span>`;
        } else if (cov.covered_by_source) {
          badgeHtml = `<span class="badge badge-warn">${escapeHtml(
            t('adblock.dupInSource', { source: cov.covered_by_source })
          )}</span>`;
        } else {
          badgeHtml = `<span class="badge ${state.adblockAddAllow ? 'badge-success' : 'badge-primary'}">${escapeHtml(
            t(state.adblockAddAllow ? 'adblock.previewAllow' : 'adblock.previewBlock', {
              domain: res.domain,
            })
          )}</span>`;
        }
        const bypassConflictHtml =
          !state.adblockAddAllow && cov.covered_by_bypass
            ? ` <span class="badge badge-danger">${escapeHtml(
                t('adblock.bypassConflict', { target: cov.covered_by_bypass })
              )}</span>`
            : '';
        abPreview.classList.remove('hidden');
        abPreview.innerHTML = badgeHtml + bypassConflictHtml;
      } catch (_) {
        abPreview.classList.add('hidden');
        abPreview.innerHTML = '';
      }
    }
    state.triggerAdblockRulePreview = triggerAdblockRulePreview;

    function autoResizeAdblockInput() {
      if (!abInput) return;
      const isMulti = abInput.value.includes('\n');
      abInput.classList.toggle('is-multiline', isMulti);
      abInput.style.height = '38px';
      if (isMulti) {
        const nextH = Math.min(112, Math.max(38, abInput.scrollHeight));
        abInput.style.height = `${nextH}px`;
      }
    }

    abInput?.addEventListener('input', () => {
      autoResizeAdblockInput();
      clearTimeout(state.adblockPreviewTimer);
      state.adblockPreviewTimer = setTimeout(triggerAdblockRulePreview, 180);
    });
    abInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        document.getElementById('btn-add-adblock-rule')?.click();
      }
    });

    document.getElementById('btn-add-adblock-rule')?.addEventListener('click', async () => {
      if (!invoke || !abInput) return;
      const raw = abInput.value.trim();
      if (!raw) return;
      try {
        const res = await invoke('add_adblock_user_rules_cmd', {
          rawInput: raw,
          allow: state.adblockAddAllow,
        });
        state.config = res.config;
        await refreshAdblockRuleCount();
        abInput.value = '';
        autoResizeAdblockInput();
        if (abPreview) {
          abPreview.classList.add('hidden');
          abPreview.innerHTML = '';
        }
        if (abAddLbl) abAddLbl.textContent = t('adblock.addRuleBtn');
        if (res.added === 0 && res.skipped_existing > 0) {
          showToast(t('toasts.adblockRuleAllExisting', { count: res.skipped_existing }), 'info');
        } else if (res.skipped_existing > 0) {
          showToast(
            t('toasts.adblockRuleAddedSkipped', { added: res.added, skipped: res.skipped_existing }),
            'success'
          );
        } else {
          showToast(t('toasts.adblockRuleAdded', { added: res.added }), 'success');
        }
        renderAdblockTab();
      } catch (err) {
        showToast(String(err), 'error');
      }
    });

    const tabAdblockEl = document.getElementById('tab-adblock');
    tabAdblockEl?.addEventListener('click', async (e) => {
      const expandBtn = e.target.closest('[data-ab-expand-group]');
      if (expandBtn) {
        const gid = expandBtn.dataset.abExpandGroup;
        const willExpand = !state.adblockExpandedGroups.has(gid);
        if (willExpand) state.adblockExpandedGroups.add(gid);
        else state.adblockExpandedGroups.delete(gid);
        const card = tabAdblockEl.querySelector(`.site-card[data-ab-group-card="${gid}"]`);
        if (card) {
          card.classList.toggle('is-expanded', willExpand);
          const btnEl = card.querySelector('.expand-btn');
          if (btnEl) btnEl.classList.toggle('is-open', willExpand);
          const lblEl = card.querySelector(`[data-ab-group-expand-label="${gid}"]`);
          if (lblEl) lblEl.textContent = willExpand ? t('lists.collapseDomains') : t('lists.expandDomains');
        }
        return;
      }

      const delRuleBtn = e.target.closest('[data-ab-del-rule]');
      if (delRuleBtn && state.config) {
        const rid = delRuleBtn.dataset.abDelRule;
        state.config.adblock_user_rules = (state.config.adblock_user_rules || []).filter((r) => r.id !== rid);
        await saveCurrentConfig(false);
        renderAdblockTab();
        return;
      }

      const presetBtn = e.target.closest('[data-ab-preset-id]');
      if (presetBtn && invoke) {
        const pid = presetBtn.dataset.abPresetId;
        const preset = ADBLOCK_PRESETS.find((p) => p.id === pid);
        if (!preset || state.adblockSyncingUrls.has(preset.url)) return;
        state.adblockSyncingUrls.add(preset.url);
        renderAdblockTab();
        try {
          const res = await invoke('add_and_sync_adblock_source_cmd', {
            name: preset.name,
            url: preset.url,
          });
          state.config = res.config;
          await refreshAdblockRuleCount();
          if (res.skipped_existing > 0) {
            showToast(
              t('toasts.adblockSourceAddedFiltered', {
                count: res.added_count,
                skipped: res.skipped_existing,
              }),
              'success'
            );
          } else {
            showToast(t('toasts.adblockSourceAdded', { count: res.added_count }), 'success');
          }
        } catch (err) {
          showToast(String(err), 'error');
        } finally {
          state.adblockSyncingUrls.delete(preset.url);
          renderAdblockTab();
        }
        return;
      }

      const refreshSrcBtn = e.target.closest('[data-ab-refresh-src]');
      if (refreshSrcBtn && invoke) {
        const sid = refreshSrcBtn.dataset.abRefreshSrc;
        refreshSrcBtn.disabled = true;
        try {
          const res = await invoke('refresh_adblock_source_cmd', { sourceId: sid });
          state.config = res.config;
          await refreshAdblockRuleCount();
          showToast(t('toasts.adblockSourceUpdated', { count: res.added_count }), 'success');
        } catch (err) {
          showToast(String(err), 'error');
        } finally {
          renderAdblockTab();
        }
        return;
      }

      const delSrcBtn = e.target.closest('[data-ab-del-src]');
      if (delSrcBtn && invoke) {
        const sid = delSrcBtn.dataset.abDelSrc;
        try {
          state.config = await invoke('remove_adblock_source_cmd', { sourceId: sid });
          await refreshAdblockRuleCount();
          showToast(t('toasts.adblockSourceRemoved'), 'info');
          renderAdblockTab();
        } catch (err) {
          showToast(String(err), 'error');
        }
      }
    });

    tabAdblockEl?.addEventListener('change', async (e) => {
      if (!state.config) return;
      const grpToggle = e.target.closest('[data-ab-toggle-group]');
      if (grpToggle) {
        const gid = grpToggle.dataset.abToggleGroup;
        const g = (state.config.adblock_groups || []).find((x) => x.id === gid);
        if (g) {
          g.enabled = grpToggle.checked;
          const card = tabAdblockEl.querySelector(`.site-card[data-ab-group-card="${gid}"]`);
          if (card) card.classList.toggle('is-disabled', !g.enabled);
          await saveCurrentConfig(false);
          if (invoke && state.snapshot?.running && state.config.adblock_enabled) {
            try {
              state.snapshot = await invoke('get_engine_snapshot');
            } catch (_) {}
          }
          updateAdblockLiveBadges();
        }
        return;
      }
      const ruleToggle = e.target.closest('[data-ab-toggle-rule]');
      if (ruleToggle) {
        const rid = ruleToggle.dataset.abToggleRule;
        const r = (state.config.adblock_user_rules || []).find((x) => x.id === rid);
        if (r) {
          r.enabled = ruleToggle.checked;
          const card = tabAdblockEl.querySelector(`.site-card[data-ab-rule-card="${rid}"]`);
          if (card) card.classList.toggle('is-disabled', !r.enabled);
          const kindKey = r.allow ? 'allow' : 'block';
          const items = (state.config.adblock_user_rules || []).filter((x) => Boolean(x.allow) === Boolean(r.allow));
          const activeCnt = items.filter((x) => x.enabled).length;
          const badgeEl = tabAdblockEl.querySelector(`[data-ab-rules-count="${kindKey}"]`);
          if (badgeEl) badgeEl.textContent = t('lists.enabledOfTotal', { active: activeCnt, total: items.length });
          await saveCurrentConfig(false);
          if (invoke && state.snapshot?.running && state.config.adblock_enabled) {
            try {
              state.snapshot = await invoke('get_engine_snapshot');
            } catch (_) {}
          }
          updateAdblockLiveBadges();
        }
        return;
      }
      const srcToggle = e.target.closest('[data-ab-toggle-src]');
      if (srcToggle) {
        const sid = srcToggle.dataset.abToggleSrc;
        const s = (state.config.adblock_sources || []).find((x) => x.id === sid);
        if (s) {
          s.enabled = srcToggle.checked;
          const card = tabAdblockEl.querySelector(`.site-card[data-ab-src-card="${sid}"]`);
          if (card) card.classList.toggle('is-disabled', !s.enabled);
          await saveCurrentConfig(false);
          if (invoke && state.snapshot?.running && state.config.adblock_enabled) {
            try {
              state.snapshot = await invoke('get_engine_snapshot');
            } catch (_) {}
          }
          updateAdblockLiveBadges();
        }
      }
    });

    document.getElementById('btn-add-ab-source')?.addEventListener('click', async () => {
      if (!invoke) return;
      const nameEl = document.getElementById('input-ab-source-name');
      const urlEl = document.getElementById('input-ab-source-url');
      const btn = document.getElementById('btn-add-ab-source');
      const url = (urlEl?.value || '').trim();
      if (!url) return;
      if (btn) btn.disabled = true;
      try {
        const res = await invoke('add_and_sync_adblock_source_cmd', {
          name: (nameEl?.value || '').trim(),
          url,
        });
        state.config = res.config;
        await refreshAdblockRuleCount();
        if (nameEl) nameEl.value = '';
        if (urlEl) urlEl.value = '';
        if (res.skipped_existing > 0) {
          showToast(
            t('toasts.adblockSourceAddedFiltered', {
              count: res.added_count,
              skipped: res.skipped_existing,
            }),
            'success'
          );
        } else {
          showToast(t('toasts.adblockSourceAdded', { count: res.added_count }), 'success');
        }
        renderAdblockTab();
      } catch (err) {
        showToast(String(err), 'error');
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    document.querySelectorAll('.foidy-link[data-external-url]').forEach((link) => {
      link.addEventListener('click', (e) => {
        e.preventDefault();
        invoke?.('open_external_url', { url: link.dataset.externalUrl });
      });
    });

    document.getElementById('btn-request-reset')?.addEventListener('click', () => {
      openModal('modal-confirm');
    });
    document.getElementById('btn-confirm-ok')?.addEventListener('click', async () => {
      if (!invoke) return;
      try {
        state.config = await invoke('reset_config_cmd');
        await refreshAdblockRuleCount();
        applyConfigAppearanceToUi(state.config, { animate: true, type: 'crossfade' });
        closeModal('modal-confirm');
        showToast(t('toasts.resetDone'), 'success');
        renderAll();
      } catch (err) {
        showToast(String(err), 'error');
      }
    });

    document.getElementById('site-meta-preset-tags')?.addEventListener('click', (e) => {
      const chip = e.target.closest('[data-meta-tag]');
      if (!chip) return;
      const tag = chip.dataset.metaTag;
      if (!tag) return;
      const idx = state.editingSiteMetaTags.indexOf(tag);
      if (idx >= 0) state.editingSiteMetaTags.splice(idx, 1);
      else state.editingSiteMetaTags.push(tag);
      renderSiteMetaModalTags();
    });

    const addCustomTagFromModal = () => {
      const input = document.getElementById('input-site-meta-tag');
      if (!input) return;
      const tag = input.value.trim();
      if (!tag) return;
      if (!canAddCustomTag(tag)) {
        showToast(t('toasts.customTagsLimit'), 'error');
        return;
      }
      if (!state.editingSiteMetaTags.includes(tag)) {
        state.editingSiteMetaTags.push(tag);
      }
      input.value = '';
      renderSiteMetaModalTags();
    };
    document.getElementById('btn-add-custom-tag')?.addEventListener('click', addCustomTagFromModal);
    document.getElementById('input-site-meta-tag')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        addCustomTagFromModal();
      }
    });
    document.getElementById('input-site-meta-note')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        document.getElementById('btn-site-meta-save')?.click();
      }
    });
    document.getElementById('btn-site-meta-save')?.addEventListener('click', async () => {
      if (!state.config || !state.editingSiteMetaId) return;
      const site = state.config.user_sites.find((s) => s.id === state.editingSiteMetaId);
      if (!site) return;
      const noteInput = document.getElementById('input-site-meta-note');
      const customInput = document.getElementById('input-site-meta-tag');
      const extraTag = customInput?.value.trim();
      if (extraTag && !state.editingSiteMetaTags.includes(extraTag)) {
        if (!canAddCustomTag(extraTag)) {
          showToast(t('toasts.customTagsLimit'), 'error');
          return;
        }
        state.editingSiteMetaTags.push(extraTag);
      }
      site.tags = [...state.editingSiteMetaTags];
      site.note = (noteInput?.value || '').trim();
      state.editingSiteMetaId = null;
      await saveCurrentConfig(false);
      closeModal('modal-site-meta');
      showToast(t('toasts.metaSaved'), 'success');
      renderListsTab();
    });

    bindStandardModal('modal-settings', ['btn-close-settings']);
    bindStandardModal('modal-confirm', ['btn-close-confirm', 'btn-confirm-cancel']);
    bindStandardModal('modal-site-meta', ['btn-close-site-meta', 'btn-site-meta-cancel']);
    bindStandardModal('modal-app-update', ['btn-close-update-modal', 'btn-update-later']);
  }

  async function init() {
    window.ThemeManager.init({ defaultTheme: 'monochrome', defaultMode: 'dark' });
    window.ThemeManager.subscribe(({ resolvedMode, highContrast }) => {
      invoke?.('update_window_theme', {
        isDark: resolvedMode === 'dark',
        highContrast: Boolean(highContrast),
      });
    });

    window.I18nManager.init({ locales: window.OPENWAY_LOCALES || {}, defaultLang: 'ru' });

    initRichTooltips();
    initDesktopHardening();
    setupSmartContextMenu();
    setupPortalDropdowns();
    bindEvents();

    if (invoke) {
      try {
        const win11 = await invoke('is_win11_cmd');
        document.documentElement.classList.add(win11 ? 'win11' : 'win10');

        state.appVersion = await invoke('get_app_version_cmd');
        state.hubInstalled = Boolean(await invoke('get_hub_installed_cmd'));
        state.config = await invoke('get_config');
        await refreshAdblockRuleCount();
        if (state.config.theme) window.ThemeManager.setTheme(state.config.theme, true);
        if (state.config.theme_mode) window.ThemeManager.setMode(state.config.theme_mode, true);
        window.ThemeManager.setHighContrast(Boolean(state.config.high_contrast), true);
        if (state.config.language) window.I18nManager.setLanguage(state.config.language, true);
        updateVersionBadges();

        state.driverStatus = await invoke('get_driver_status');
        state.driverInstalling = await invoke('is_driver_installing');
        state.snapshot = await invoke('get_engine_snapshot');
        state.tgProxy = await invoke('get_tg_proxy_snapshot_cmd');
        state.wasBypassRunning = Boolean(state.snapshot?.running);
        state.hostsStatus = await invoke('get_hosts_status_cmd');
        state.vpnStatus = await invoke('get_vpn_status_cmd');
      } catch (err) {
        console.error('Bootstrap error:', err);
      }

      if (listen) {
        listen('driver-install-state', async (event) => {
          const payload = event.payload;
          if (!payload) return;
          state.driverInstalling = Boolean(payload.installing);
          state.driverInstallError = payload.error || null;
          state.driverStatus = await invoke('get_driver_status');
          if (!payload.installing && payload.installed) {
            showToast(t('toasts.driverInstalled'), 'success');
          }
          renderAll();
        });

        listen('tray-state-changed', async () => {
          if (!invoke) return;
          try {
            state.config = await invoke('get_config');
            state.snapshot = await invoke('get_engine_snapshot');
            state.tgProxy = await invoke('get_tg_proxy_snapshot_cmd');
            state.wasBypassRunning = Boolean(state.snapshot?.running);
            renderAll();
          } catch (_) {}
        });

        listen('service-status-changed', async () => {
          try {
            state.driverStatus = await invoke('get_driver_status');
            state.snapshot = await invoke('get_engine_snapshot');
            state.wasBypassRunning = Boolean(state.snapshot?.running);
            renderHomeTab();
            if (state.activeTab === 'diagnostics') {
              refreshDiagnostics(false);
            }
          } catch (_) {}
        });

        listen('app-update-progress', (event) => {
          const p = event.payload;
          if (!p) return;
          const stageEl = document.getElementById('update-progress-stage');
          const statsEl = document.getElementById('update-progress-stats');
          const fillEl = document.getElementById('update-progress-fill');
          const startText = document.getElementById('btn-start-update-text');
          const pct = Math.max(0, Math.min(100, Number(p.percent) || 0));
          if (fillEl) fillEl.style.width = `${pct}%`;
          if (p.stage === 'installing') {
            if (stageEl) stageEl.textContent = t('update.stageInstalling');
            if (statsEl) statsEl.textContent = `${pct}%`;
            if (startText) startText.textContent = t('update.installingBtn');
          } else {
            if (stageEl) stageEl.textContent = t('update.stageDownloading');
            if (statsEl) statsEl.textContent = p.speed ? `${pct}% · ${p.speed}` : `${pct}%`;
            if (startText) startText.textContent = t('update.downloadingBtn');
          }
        });

        listen('benchmark-progress', (event) => {
          const p = event.payload;
          if (!p) return;
          const pct = Math.round((p.index / Math.max(1, p.total_strategies)) * 100);
          let ringPct;
          let key;
          if (p.phase === 'ttl_probe') {
            ringPct = Math.min(12, Math.max(4, Math.round((p.index / Math.max(1, p.total_strategies)) * 12)));
            key = 'strategies.benchmarkTtlProbe';
          } else if (p.phase === 'synth') {
            ringPct = Math.min(92, 66 + Math.round((p.index / Math.max(1, p.total_strategies)) * 26));
            key = 'strategies.benchmarkSynth';
          } else if (p.phase === 'sni_rotate') {
            ringPct = Math.min(98, 92 + Math.round((p.index / Math.max(1, p.total_strategies)) * 6));
            key = 'strategies.benchmarkSniRotate';
          } else {
            ringPct = Math.max(12, Math.min(66, 12 + Math.round((p.index / Math.max(1, p.total_strategies)) * 54)));
            key = 'strategies.benchmarkBase';
          }
          updatePowerBenchmarkRing(ringPct);
          const text = t(key, {
            name: getStrategyName(p.strategy_id, p.strategy_name),
            index: p.index,
            total: p.total_strategies,
          });
          ['home-benchmark-text', 'strat-benchmark-text'].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.textContent = text;
          });
          ['home-benchmark-fill', 'strat-benchmark-fill'].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.style.width = `${pct}%`;
          });
        });
      }
    }

    renderAll();
    updateVersionBadges();
    setupGridResizeFlip();
    await updateMaximizeState();

    const startMin = Boolean(state.config?.start_minimized);
    if (invoke) {
      await invoke('update_window_theme', {
        isDark: window.ThemeManager.getResolvedMode() === 'dark',
        highContrast: window.ThemeManager.getHighContrast(),
      });
      await invoke('window_show', { startMinimized: startMin });

      try {
        const justUpdated = await invoke('was_just_updated_cmd');
        if (justUpdated) {
          showToast(t('update.updatedToast', { version: state.appVersion }), 'success');
        }
      } catch (_) {}
    }

    window.addEventListener('focus', () => {
      syncThemeAndLangFromHub();
      pollRuntimeTelemetry();
      refreshHostsStatus();
      if (state.activeTab === 'home' || state.activeTab === 'diagnostics') {
        refreshVpnStatus();
      }
      if (state.activeTab === 'lists' && typeof state.checkClipboardSuggestion === 'function') {
        state.checkClipboardSuggestion();
      }
    });
    state.hubSyncTimer = setInterval(async () => {
      if (document.hidden || !state.hubInstalled || !state.config?.sync_with_hub) return;
      await syncThemeAndLangFromHub();
    }, 2000);

    state.pollTimer = setInterval(() => {
      if (document.hidden) return;
      pollRuntimeTelemetry();
    }, 1000);
    if (state.snapshot?.running && !state.benchmarkRunning) {
      setTimeout(() => runServiceProbes(), 350);
    }
    setTimeout(() => refreshVpnStatus(), 550);
    setTimeout(() => checkForAppUpdates(false), 750);
  }

  document.addEventListener('DOMContentLoaded', init);
})();
