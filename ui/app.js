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
    pendingDeleteSources: new Map(),
    pendingDeleteAdblockSources: new Map(),
    pendingUndoCommits: new Set(),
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
    benchmarkBaselineKey: null,
    probingSingleIds: new Set(),
    stratPingRefreshing: false,
    helpOpenIds: new Set(),
    helpCategory: 'all',
    powerToggling: false,
    lastPowerActive: false,
    clipboardSuggestion: null,
    dismissedClipboardRaw: null,
    editingSiteMetaId: null,
    editingSiteMetaTags: [],
    activeContextTriggerBtn: null,
    hubInstalled: false,
    appVersion: '1.0.3',
    settingsTab: 'appearance',
    pendingConfirmAction: null,
    updateInfo: null,
    updateBannerDismissed: false,
    updateInstalling: false,
    checkingUpdate: false,
    previewTimer: null,
    openDropdownId: null,
    welcomeOpen: false,
    welcomeStep: 1,
    welcomeMorphing: false,
    welcomeStepTimer: null,
    welcomeOpenTimer: null,
    welcomeCloseTimer: null,
    welcomeMorphTimers: [],
    welcomeFlightAnim: null,
  };

  const dropdownRegistry = new Map();

  const TRASH_SVG =
    '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"></polyline><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path><line x1="10" y1="11" x2="10" y2="17"></line><line x1="14" y1="11" x2="14" y2="17"></line></svg>';

  const CHEVRON_DOWN_SVG =
    '<svg class="expand-chevron" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>';

  const SVG_BRAND = {
    youtube:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z"/></svg>',
    discord:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M20.317 4.3698a19.7913 19.7913 0 00-4.8851-1.5152.0741.0741 0 00-.0785.0371c-.211.3753-.4447.8648-.6083 1.2495-1.8447-.2762-3.68-.2762-5.4868 0-.1636-.3933-.4058-.8742-.6177-1.2495a.077.077 0 00-.0785-.037 19.7363 19.7363 0 00-4.8852 1.515.0699.0699 0 00-.0321.0277C.5334 9.0458-.319 13.5799.0992 18.0578a.0824.0824 0 00.0312.0561c2.0528 1.5076 4.0413 2.4228 5.9929 3.0294a.0777.0777 0 00.0842-.0276c.4616-.6304.8731-1.2952 1.226-1.9942a.076.076 0 00-.0416-.1057c-.6528-.2476-1.2743-.5495-1.8722-.8923a.077.077 0 01-.0076-.1277c.1258-.0943.2517-.1923.3718-.2914a.0743.0743 0 01.0776-.0105c3.9278 1.7933 8.18 1.7933 12.0614 0a.0739.0739 0 01.0785.0095c.1202.099.246.1981.3728.2924a.077.077 0 01-.0066.1276 12.2986 12.2986 0 01-1.873.8914.0766.0766 0 00-.0407.1067c.3604.698.7719 1.3628 1.225 1.9932a.076.076 0 00.0842.0286c1.961-.6067 3.9495-1.5219 6.0023-3.0294a.077.077 0 00.0313-.0552c.5004-5.177-.8382-9.6739-3.5485-13.6604a.061.061 0 00-.0312-.0286zM8.02 15.3312c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9555-2.4189 2.157-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.9555 2.4189-2.1569 2.4189zm7.9748 0c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9554-2.4189 2.1569-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.946 2.4189-2.1568 2.4189Z"/></svg>',
    telegram:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/></svg>',
    google:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12.48 10.92v3.28h7.84c-.24 1.84-.853 3.187-1.787 4.133-1.147 1.147-2.933 2.4-6.053 2.4-4.827 0-8.6-3.893-8.6-8.72s3.773-8.72 8.6-8.72c2.6 0 4.507 1.027 5.907 2.347l2.307-2.307C18.747 1.44 16.133 0 12.48 0 5.867 0 .307 5.387.307 12s5.56 12 12.173 12c3.573 0 6.267-1.173 8.373-3.36 2.16-2.16 2.84-5.213 2.84-7.667 0-.76-.053-1.467-.173-2.053H12.48z"/></svg>',
    instagram:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M7.0301.084c-1.2768.0602-2.1487.264-2.911.5634-.7888.3075-1.4575.72-2.1228 1.3877-.6652.6677-1.075 1.3368-1.3802 2.127-.2954.7638-.4956 1.6365-.552 2.914-.0564 1.2775-.0689 1.6882-.0626 4.947.0062 3.2586.0206 3.6671.0825 4.9473.061 1.2765.264 2.1482.5635 2.9107.308.7889.72 1.4573 1.388 2.1228.6679.6655 1.3365 1.0743 2.1285 1.38.7632.295 1.6361.4961 2.9134.552 1.2773.056 1.6884.069 4.9462.0627 3.2578-.0062 3.668-.0207 4.9478-.0814 1.28-.0607 2.147-.2652 2.9098-.5633.7889-.3086 1.4578-.72 2.1228-1.3881.665-.6682 1.0745-1.3378 1.3795-2.1284.2957-.7632.4966-1.636.552-2.9124.056-1.2809.0692-1.6898.063-4.948-.0063-3.2583-.021-3.6668-.0817-4.9465-.0607-1.2797-.264-2.1487-.5633-2.9117-.3084-.7889-.72-1.4568-1.3876-2.1228C21.2982 1.33 20.628.9208 19.8378.6165 19.074.321 18.2017.1197 16.9244.0645 15.6471.0093 15.236-.005 11.977.0014 8.718.0076 8.31.0215 7.0301.0839m.1402 21.6932c-1.17-.0509-1.8053-.2453-2.2287-.408-.5606-.216-.96-.4771-1.3819-.895-.422-.4178-.6811-.8186-.9-1.378-.1644-.4234-.3624-1.058-.4171-2.228-.0595-1.2645-.072-1.6442-.079-4.848-.007-3.2037.0053-3.583.0607-4.848.05-1.169.2456-1.805.408-2.2282.216-.5613.4762-.96.895-1.3816.4188-.4217.8184-.6814 1.3783-.9003.423-.1651 1.0575-.3614 2.227-.4171 1.2655-.06 1.6447-.072 4.848-.079 3.2033-.007 3.5835.005 4.8495.0608 1.169.0508 1.8053.2445 2.228.408.5608.216.96.4754 1.3816.895.4217.4194.6816.8176.9005 1.3787.1653.4217.3617 1.056.4169 2.2263.0602 1.2655.0739 1.645.0796 4.848.0058 3.203-.0055 3.5834-.061 4.848-.051 1.17-.245 1.8055-.408 2.2294-.216.5604-.4763.96-.8954 1.3814-.419.4215-.8181.6811-1.3783.9-.4224.1649-1.0577.3617-2.2262.4174-1.2656.0595-1.6448.072-4.8493.079-3.2045.007-3.5825-.006-4.848-.0608M16.953 5.5864A1.44 1.44 0 1 0 18.39 4.144a1.44 1.44 0 0 0-1.437 1.4424M5.8385 12.012c.0067 3.4032 2.7706 6.1557 6.173 6.1493 3.4026-.0065 6.157-2.7701 6.1506-6.1733-.0065-3.4032-2.771-6.1565-6.174-6.1498-3.403.0067-6.156 2.771-6.1496 6.1738M8 12.0077a4 4 0 1 1 4.008 3.9921A3.9996 3.9996 0 0 1 8 12.0077"/></svg>',
    facebook:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M9.101 23.691v-7.98H6.627v-3.667h2.474v-1.58c0-4.085 1.848-5.978 5.858-5.978.401 0 .955.042 1.468.103a8.68 8.68 0 0 1 1.141.195v3.325a8.623 8.623 0 0 0-.653-.036 26.805 26.805 0 0 0-.733-.009c-.707 0-1.259.096-1.675.309a1.686 1.686 0 0 0-.679.622c-.258.42-.374.995-.374 1.752v1.297h3.919l-.386 2.103-.287 1.564h-3.246v8.245C19.396 23.238 24 18.179 24 12.044c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.628 3.874 10.35 9.101 11.647Z"/></svg>',
    pinterest:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12.017 0C5.396 0 .029 5.367.029 11.987c0 5.079 3.158 9.417 7.618 11.162-.105-.949-.199-2.403.041-3.439.219-.937 1.406-5.957 1.406-5.957s-.359-.72-.359-1.781c0-1.663.967-2.911 2.168-2.911 1.024 0 1.518.769 1.518 1.688 0 1.029-.653 2.567-.992 3.992-.285 1.193.6 2.165 1.775 2.165 2.128 0 3.768-2.245 3.768-5.487 0-2.861-2.063-4.869-5.008-4.869-3.41 0-5.409 2.562-5.409 5.199 0 1.033.394 2.143.889 2.741.099.12.112.225.085.345-.09.375-.293 1.199-.334 1.363-.053.225-.172.271-.401.165-1.495-.69-2.433-2.878-2.433-4.646 0-3.776 2.748-7.252 7.92-7.252 4.158 0 7.392 2.967 7.392 6.923 0 4.135-2.607 7.462-6.233 7.462-1.214 0-2.354-.629-2.758-1.379l-.749 2.848c-.269 1.045-1.004 2.352-1.498 3.146 1.123.345 2.306.535 3.55.535 6.607 0 11.985-5.365 11.985-11.987C23.97 5.39 18.592.026 11.985.026L12.017 0z"/></svg>',
    medium:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M4.21 0A4.201 4.201 0 0 0 0 4.21v15.58A4.201 4.201 0 0 0 4.21 24h15.58A4.201 4.201 0 0 0 24 19.79v-1.093c-.137.013-.278.02-.422.02-2.577 0-4.027-2.146-4.09-4.832a7.592 7.592 0 0 1 .022-.708c.093-1.186.475-2.241 1.105-3.022a3.885 3.885 0 0 1 1.395-1.1c.468-.237 1.127-.367 1.664-.367h.023c.101 0 .202.004.303.01V4.211A4.201 4.201 0 0 0 19.79 0Zm.198 5.583h4.165l3.588 8.435 3.59-8.435h3.864v.146l-.019.004c-.705.16-1.063.397-1.063 1.254h-.003l.003 10.274c.06.676.424.885 1.063 1.03l.02.004v.145h-4.923v-.145l.019-.005c.639-.144.994-.353 1.054-1.03V7.267l-4.745 11.15h-.261L6.15 7.569v9.445c0 .857.358 1.094 1.063 1.253l.02.004v.147H4.405v-.147l.019-.004c.705-.16 1.065-.397 1.065-1.253V6.987c0-.857-.358-1.094-1.064-1.254l-.018-.004zm19.25 3.668c-1.086.023-1.733 1.323-1.813 3.124H24V9.298a1.378 1.378 0 0 0-.342-.047Zm-1.862 3.632c-.1 1.756.86 3.239 2.204 3.634v-3.634z"/></svg>',
    twitch:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M11.571 4.714h1.715v5.143H11.57zm4.715 0H18v5.143h-1.714zM6 0L1.714 4.286v15.428h5.143V24l4.286-4.286h3.428L22.286 12V0zm14.571 11.143l-3.428 3.428h-3.429l-3 3v-3H6.857V1.714h13.714Z"/></svg>',
    spotify:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 0C5.4 0 0 5.4 0 12s5.4 12 12 12 12-5.4 12-12S18.66 0 12 0zm5.521 17.34c-.24.359-.66.48-1.021.24-2.82-1.74-6.36-2.101-10.561-1.141-.418.122-.779-.179-.899-.539-.12-.421.18-.78.54-.9 4.56-1.021 8.52-.6 11.64 1.32.42.18.479.659.301 1.02zm1.44-3.3c-.301.42-.841.6-1.262.3-3.239-1.98-8.159-2.58-11.939-1.38-.479.12-1.02-.12-1.14-.6-.12-.48.12-1.021.6-1.141C9.6 9.9 15 10.561 18.72 12.84c.361.181.54.78.241 1.2zm.12-3.36C15.24 8.4 8.82 8.16 5.16 9.301c-.6.179-1.2-.181-1.38-.721-.18-.601.18-1.2.72-1.381 4.26-1.26 11.28-1.02 15.721 1.621.539.3.719 1.02.419 1.56-.299.421-1.02.599-1.559.3z"/></svg>',
    soundcloud:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M23.999 14.165c-.052 1.796-1.612 3.169-3.4 3.169h-8.18a.68.68 0 0 1-.675-.683V7.862a.747.747 0 0 1 .452-.724s.75-.513 2.333-.513a5.364 5.364 0 0 1 2.763.755 5.433 5.433 0 0 1 2.57 3.54c.282-.08.574-.121.868-.12.884 0 1.73.358 2.347.992s.948 1.49.922 2.373ZM10.721 8.421c.247 2.98.427 5.697 0 8.672a.264.264 0 0 1-.53 0c-.395-2.946-.22-5.718 0-8.672a.264.264 0 0 1 .53 0ZM9.072 9.448c.285 2.659.37 4.986-.006 7.655a.277.277 0 0 1-.55 0c-.331-2.63-.256-5.02 0-7.655a.277.277 0 0 1 .556 0Zm-1.663-.257c.27 2.726.39 5.171 0 7.904a.266.266 0 0 1-.532 0c-.38-2.69-.257-5.21 0-7.904a.266.266 0 0 1 .532 0Zm-1.647.77a26.108 26.108 0 0 1-.008 7.147.272.272 0 0 1-.542 0 27.955 27.955 0 0 1 0-7.147.275.275 0 0 1 .55 0Zm-1.67 1.769c.421 1.865.228 3.5-.029 5.388a.257.257 0 0 1-.514 0c-.21-1.858-.398-3.549 0-5.389a.272.272 0 0 1 .543 0Zm-1.655-.273c.388 1.897.26 3.508-.01 5.412-.026.28-.514.283-.54 0-.244-1.878-.347-3.54-.01-5.412a.283.283 0 0 1 .56 0Zm-1.668.911c.4 1.268.257 2.292-.026 3.572a.257.257 0 0 1-.514 0c-.241-1.262-.354-2.312-.023-3.572a.283.283 0 0 1 .563 0Z"/></svg>',
    vimeo:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M23.9765 6.4168c-.105 2.338-1.739 5.5429-4.894 9.6088-3.2679 4.247-6.0258 6.3699-8.2898 6.3699-1.409 0-2.578-1.294-3.553-3.881l-1.9179-7.1138c-.719-2.584-1.488-3.878-2.312-3.878-.179 0-.806.378-1.8809 1.132l-1.129-1.457a315.06 315.06 0 003.501-3.1279c1.579-1.368 2.765-2.085 3.5539-2.159 1.867-.18 3.016 1.1 3.447 3.838.465 2.953.789 4.789.971 5.5069.5389 2.45 1.1309 3.674 1.7759 3.674.502 0 1.256-.796 2.265-2.385 1.004-1.589 1.54-2.797 1.612-3.628.144-1.371-.395-2.061-1.614-2.061-.574 0-1.167.121-1.777.391 1.186-3.8679 3.434-5.7568 6.7619-5.6368 2.4729.06 3.6279 1.664 3.4929 4.7969z"/></svg>',
    github:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>',
    cursor:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M11.503.131 1.891 5.678a.84.84 0 0 0-.42.726v11.188c0 .3.162.575.42.724l9.609 5.55a1 1 0 0 0 .998 0l9.61-5.55a.84.84 0 0 0 .42-.724V6.404a.84.84 0 0 0-.42-.726L12.497.131a1.01 1.01 0 0 0-.996 0M2.657 6.338h18.55c.263 0 .43.287.297.515L12.23 22.918c-.062.107-.229.064-.229-.06V12.335a.59.59 0 0 0-.295-.51l-9.11-5.257c-.109-.063-.064-.23.061-.23"/></svg>',
    gemini:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M11.04 19.32Q12 21.51 12 24q0-2.49.93-4.68.96-2.19 2.58-3.81t3.81-2.55Q21.51 12 24 12q-2.49 0-4.68-.93a12.3 12.3 0 0 1-3.81-2.58 12.3 12.3 0 0 1-2.58-3.81Q12 2.49 12 0q0 2.49-.96 4.68-.93 2.19-2.55 3.81a12.3 12.3 0 0 1-3.81 2.58Q2.49 12 0 12q2.49 0 4.68.96 2.19.93 3.81 2.55t2.55 3.81"/></svg>',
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
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M14.234 10.162 22.977 0h-2.072l-7.591 8.824L7.251 0H.258l9.168 13.343L.258 24H2.33l8.016-9.318L16.749 24h6.993zm-2.837 3.299-.929-1.329L3.076 1.56h3.182l5.965 8.532.929 1.329 7.754 11.09h-3.182z"/></svg>',
    cloudflare:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727"/></svg>',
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
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M11.979 0C5.678 0 .511 4.86.022 11.037l6.432 2.658c.545-.371 1.203-.59 1.912-.59.063 0 .125.004.188.006l2.861-4.142V8.91c0-2.495 2.028-4.524 4.524-4.524 2.494 0 4.524 2.031 4.524 4.527s-2.03 4.525-4.524 4.525h-.105l-4.076 2.911c0 .052.004.105.004.159 0 1.875-1.515 3.396-3.39 3.396-1.635 0-3.016-1.173-3.331-2.727L.436 15.27C1.862 20.307 6.486 24 11.979 24c6.627 0 11.999-5.373 11.999-12S18.605 0 11.979 0zM7.54 18.21l-1.473-.61c.262.543.714.999 1.314 1.25 1.297.539 2.793-.076 3.332-1.375.263-.63.264-1.319.005-1.949s-.75-1.121-1.377-1.383c-.624-.26-1.29-.249-1.878-.03l1.523.63c.956.4 1.409 1.5 1.009 2.455-.397.957-1.497 1.41-2.454 1.012H7.54zm11.415-9.303c0-1.662-1.353-3.015-3.015-3.015-1.665 0-3.015 1.353-3.015 3.015 0 1.665 1.35 3.015 3.015 3.015 1.663 0 3.015-1.35 3.015-3.015zm-5.273-.005c0-1.252 1.013-2.266 2.265-2.266 1.249 0 2.266 1.014 2.266 2.266 0 1.251-1.017 2.265-2.266 2.265-1.253 0-2.265-1.014-2.265-2.265z"/></svg>',
    riot:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M13.458.86 0 7.093l3.353 12.761 2.552-.313-.701-8.024.838-.373 1.447 8.202 4.361-.535-.775-8.857.83-.37 1.591 9.025 4.412-.542-.849-9.708.84-.374 1.74 9.87L24 17.318V3.5Zm.316 19.356.222 1.256L24 23.14v-4.18l-10.22 1.256Z"/></svg>',
    epic:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M3.537 0C2.165 0 1.66.506 1.66 1.879V18.44a4.262 4.262 0 00.02.433c.031.3.037.59.316.92.027.033.311.245.311.245.153.075.258.13.43.2l8.335 3.491c.433.199.614.276.928.27h.002c.314.006.495-.071.928-.27l8.335-3.492c.172-.07.277-.124.43-.2 0 0 .284-.211.311-.243.28-.33.285-.621.316-.92a4.261 4.261 0 00.02-.434V1.879c0-1.373-.506-1.88-1.878-1.88zm13.366 3.11h.68c1.138 0 1.688.553 1.688 1.696v1.88h-1.374v-1.8c0-.369-.17-.54-.523-.54h-.235c-.367 0-.537.17-.537.539v5.81c0 .369.17.54.537.54h.262c.353 0 .523-.171.523-.54V8.619h1.373v2.143c0 1.144-.562 1.71-1.7 1.71h-.694c-1.138 0-1.7-.566-1.7-1.71V4.82c0-1.144.562-1.709 1.7-1.709zm-12.186.08h3.114v1.274H6.117v2.603h1.648v1.275H6.117v2.774h1.74v1.275h-3.14zm3.816 0h2.198c1.138 0 1.7.564 1.7 1.708v2.445c0 1.144-.562 1.71-1.7 1.71h-.799v3.338h-1.4zm4.53 0h1.4v9.201h-1.4zm-3.13 1.235v3.392h.575c.354 0 .523-.171.523-.54V4.965c0-.368-.17-.54-.523-.54zm-3.74 10.147a1.708 1.708 0 01.591.108 1.745 1.745 0 01.49.299l-.452.546a1.247 1.247 0 00-.308-.195.91.91 0 00-.363-.068.658.658 0 00-.28.06.703.703 0 00-.224.163.783.783 0 00-.151.243.799.799 0 00-.056.299v.008a.852.852 0 00.056.31.7.7 0 00.157.245.736.736 0 00.238.16.774.774 0 00.303.058.79.79 0 00.445-.116v-.339h-.548v-.565H7.37v1.255a2.019 2.019 0 01-.524.307 1.789 1.789 0 01-.683.123 1.642 1.642 0 01-.602-.107 1.46 1.46 0 01-.478-.3 1.371 1.371 0 01-.318-.455 1.438 1.438 0 01-.115-.58v-.008a1.426 1.426 0 01.113-.57 1.449 1.449 0 01.312-.46 1.418 1.418 0 01.474-.309 1.58 1.58 0 01.598-.111 1.708 1.708 0 01.045 0zm11.963.008a2.006 2.006 0 01.612.094 1.61 1.61 0 01.507.277l-.386.546a1.562 1.562 0 00-.39-.205 1.178 1.178 0 00-.388-.07.347.347 0 00-.208.052.154.154 0 00-.07.127v.008a.158.158 0 00.022.084.198.198 0 00.076.066.831.831 0 00.147.06c.062.02.14.04.236.061a3.389 3.389 0 01.43.122 1.292 1.292 0 01.328.17.678.678 0 01.207.24.739.739 0 01.071.337v.008a.865.865 0 01-.081.382.82.82 0 01-.229.285 1.032 1.032 0 01-.353.18 1.606 1.606 0 01-.46.061 2.16 2.16 0 01-.71-.116 1.718 1.718 0 01-.593-.346l.43-.514c.277.223.578.335.9.335a.457.457 0 00.236-.05.157.157 0 00.082-.142v-.008a.15.15 0 00-.02-.077.204.204 0 00-.073-.066.753.753 0 00-.143-.062 2.45 2.45 0 00-.233-.062 5.036 5.036 0 01-.413-.113 1.26 1.26 0 01-.331-.16.72.72 0 01-.222-.243.73.73 0 01-.082-.36v-.008a.863.863 0 01.074-.359.794.794 0 01.214-.283 1.007 1.007 0 01.34-.185 1.423 1.423 0 01.448-.066 2.006 2.006 0 01.025 0zm-9.358.025h.742l1.183 2.81h-.825l-.203-.499H8.623l-.198.498h-.81zm2.197.02h.814l.663 1.08.663-1.08h.814v2.79h-.766v-1.602l-.711 1.091h-.016l-.707-1.083v1.593h-.754zm3.469 0h2.235v.658h-1.473v.422h1.334v.61h-1.334v.442h1.493v.658h-2.255zm-5.3.897l-.315.793h.624zm-1.145 5.19h8.014l-4.09 1.348z"/></svg>',
    ea:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M16.635 6.162l-5.928 9.377H4.24l1.508-2.3h4.024l1.474-2.335H2.264L.79 13.239h2.156L0 17.84h12.072l4.563-7.259 1.652 2.66h-1.401l-1.473 2.299h4.347l1.473 2.3H24zm-11.461.107L3.7 8.604l9.52-.035 1.474-2.3z"/></svg>',
    blizzard:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M18.94 8.296C15.9 6.892 11.534 6 7.426 6.332c.206-1.36.714-2.308 1.548-2.508 1.148-.275 2.4.48 3.594 1.854.782.102 1.71.28 2.355.429C12.747 2.013 9.828-.282 7.607.565c-1.688.644-2.553 2.97-2.448 6.094-2.2.468-3.915 1.3-5.013 2.495-.056.065-.181.227-.137.305.034.058.146-.008.194-.04 1.274-.89 2.904-1.373 5.027-1.676.303 3.333 1.713 7.56 4.055 10.952-1.28.502-2.356.536-2.946-.087-.812-.856-.784-2.318-.19-4.04a26.764 26.764 0 0 1-.807-2.254c-2.459 3.934-2.986 7.61-1.143 9.11 1.402 1.14 3.847.725 6.502-.926 1.505 1.672 3.083 2.74 4.667 3.094.084.015.287.043.332-.034.034-.06-.08-.124-.131-.149-1.408-.657-2.64-1.828-3.964-3.515 2.735-1.929 5.691-5.263 7.457-8.988 1.076.86 1.64 1.773 1.398 2.595-.336 1.131-1.615 1.84-3.403 2.185a27.697 27.697 0 0 1-1.548 1.826c4.634.16 8.08-1.22 8.458-3.565.286-1.786-1.295-3.696-4.053-5.17.696-2.139.832-4.04.346-5.588-.029-.08-.106-.27-.196-.27-.068 0-.067.13-.063.187.135 1.547-.263 3.2-1.062 5.19zm-8.533 9.869c-1.96-3.145-3.09-6.849-3.082-10.594 3.702-.124 7.474.748 10.714 2.627-1.743 3.269-4.385 6.1-7.633 7.966h.001z"/></svg>',
    faceit:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M23.999 2.705a.167.167 0 00-.312-.1 1141.27 1141.27 0 00-6.053 9.375H.218c-.221 0-.301.282-.11.352 7.227 2.73 17.667 6.836 23.5 9.134.15.06.39-.08.39-.18z"/></svg>',
    minecraft:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M4.5 3A1.5 1.5 0 0 0 3 4.5v15A1.5 1.5 0 0 0 4.5 21h15a1.5 1.5 0 0 0 1.5-1.5v-15A1.5 1.5 0 0 0 19.5 3h-15zm2.2 3.8h3.7v3.7H6.7V6.8zm6.9 0h3.7v3.7h-3.7V6.8zm-3.4 3.7h3.6v2.6h1.8v4.6h-1.9v-1.8h-3.4v1.8H8.4v-4.6h1.8v-2.6z"/></svg>',
    roblox:
      '<svg viewBox="0 0 24 24" preserveAspectRatio="xMidYMid meet" fill="currentColor" aria-hidden="true"><path d="M18.926 23.998 0 18.892 5.075.002 24 5.108ZM15.348 10.09l-5.282-1.453-1.414 5.273 5.282 1.453z"/></svg>',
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
    if (id === 'grp-cloudflare' || key === 'cloudflare') return { svg: SVG_BRAND.cloudflare, tone: 'tone-cloudflare' };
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
      case 'probe-soundcloud': return { svg: SVG_BRAND.soundcloud, tone: 'tone-cloudflare' };
      case 'probe-steam': return { svg: SVG_BRAND.steam, tone: 'tone-google' };
      case 'probe-roblox': return { svg: SVG_BRAND.roblox, tone: 'tone-roblox' };
      case 'probe-photon': return { svg: SVG_BRAND.photon, tone: 'tone-games' };
      case 'probe-riot': return { svg: SVG_BRAND.riot, tone: 'tone-youtube' };
      case 'probe-epic': return { svg: SVG_BRAND.epic, tone: '' };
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

  function getIpGroupName(g) {
    const cat = getCatalog();
    if (g?.id && cat.ipGroups?.[g.id]?.name) return cat.ipGroups[g.id].name;
    return g?.name || '';
  }

  function getIpGroupDesc(g) {
    const cat = getCatalog();
    if (g?.id && cat.ipGroups?.[g.id]?.desc) return cat.ipGroups[g.id].desc;
    return g?.description || '';
  }

  function getIpSubgroupName(sub) {
    const cat = getCatalog();
    if (sub?.id && cat.ipSubgroups?.[sub.id]) return cat.ipSubgroups[sub.id];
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

  function formatUserError(err) {
    const raw = String(err ?? '')
      .replace(/^Error:\s*/i, '')
      .split(/\r?\n/)[0]
      .trim();
    if (!raw) return t('toasts.genericError');
    if (
      /(\bos error\b|\bpipe\b|\bwindivert\b|hyper::|reqwest::|HRESULT|0x80[0-9a-f]{6}|panicked at|tcp connect|dns error|connection refused|connection reset|sending request for url)/i.test(
        raw
      ) ||
      raw.length > 180
    ) {
      return t('toasts.genericError');
    }
    return raw;
  }

  function formatProbeError(rawErr) {
    if (!rawErr) return t('home.serviceFail');
    const str = String(rawErr);
    if (str.startsWith('cdn:')) {
      return `CDN: ${formatProbeError(str.slice(4))}`;
    }
    switch (str) {
      case 'stream_interrupted':
      case 'stream_stalled_16kb':
        return t('home.probeStreamInterrupted');
      case 'timeout': return t('home.probeTimeout');
      case 'reset': return t('home.probeReset');
      case 'unreachable': return t('home.probeUnreachable');
      default: return t('home.serviceFail');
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
  const UNDO_TOAST_MS = 5000;

  function removeToastElement(item) {
    if (!item) return;
    if (item._dismissTimer) {
      clearTimeout(item._dismissTimer);
      item._dismissTimer = null;
    }
    if (item._removeTimer) {
      clearTimeout(item._removeTimer);
      item._removeTimer = null;
    }
    if (item.dataset.toastClosing === '1') return;
    item.dataset.toastClosing = '1';
    item.style.opacity = '0';
    item.style.transform = 'translateX(20px) scale(0.96)';
    item.style.transition = 'opacity 0.3s var(--ease-smooth), transform 0.3s var(--ease-smooth)';
    item._removeTimer = setTimeout(() => {
      if (item.parentElement) item.remove();
    }, 300);
  }

  function evictExcessToasts(shelf) {
    while (shelf && shelf.children.length >= MAX_TOASTS) {
      const oldest = shelf.firstElementChild;
      if (!oldest) break;
      if (typeof oldest._commitNow === 'function') {
        oldest._commitNow();
      }
      if (oldest._dismissTimer) clearTimeout(oldest._dismissTimer);
      if (oldest._removeTimer) clearTimeout(oldest._removeTimer);
      oldest.remove();
    }
  }

  function scheduleToastDismiss(item, durationMs = 3200) {
    if (item._dismissTimer) clearTimeout(item._dismissTimer);
    if (item._removeTimer) clearTimeout(item._removeTimer);
    item.style.opacity = '';
    item.style.transform = '';
    item.style.transition = '';
    item._dismissTimer = setTimeout(() => {
      removeToastElement(item);
    }, durationMs);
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
    evictExcessToasts(shelf);
    const item = document.createElement('div');
    item.className = `toast-msg${normType !== 'info' ? ` ${normType}` : ''}`;
    item.dataset.toastKey = key;
    item.textContent = message;
    shelf.appendChild(item);
    scheduleToastDismiss(item);
  }

  function showUndoToast({
    message,
    type = 'info',
    durationMs = UNDO_TOAST_MS,
    originTab = null,
    onUndo,
    onCommit,
  }) {
    const shelf = document.getElementById('toast-shelf');
    if (!shelf) {
      if (typeof onCommit === 'function') onCommit();
      return;
    }

    evictExcessToasts(shelf);

    const normType = type || 'info';
    const item = document.createElement('div');
    item.className = `toast-msg has-action${normType !== 'info' ? ` ${normType}` : ''}`;
    item.style.setProperty('--toast-duration', `${durationMs}ms`);

    const textSpan = document.createElement('span');
    textSpan.className = 'toast-text';
    textSpan.textContent = message;

    const actionBtn = document.createElement('button');
    actionBtn.type = 'button';
    actionBtn.className = 'toast-action-btn';
    actionBtn.textContent = t('toasts.undoAction');

    const progressEl = document.createElement('span');
    progressEl.className = 'toast-progress';
    progressEl.setAttribute('aria-hidden', 'true');

    item.appendChild(textSpan);
    item.appendChild(actionBtn);
    item.appendChild(progressEl);
    shelf.appendChild(item);

    let settled = false;
    let paused = false;
    let remainingMs = durationMs;
    let startedAt = Date.now();

    const commit = () => {
      if (settled) return Promise.resolve();
      settled = true;
      state.pendingUndoCommits.delete(commit);
      if (item._dismissTimer) {
        clearTimeout(item._dismissTimer);
        item._dismissTimer = null;
      }
      if (typeof onCommit === 'function') {
        try {
          return Promise.resolve(onCommit()).catch(() => {});
        } catch (_) {}
      }
      return Promise.resolve();
    };

    item._commitNow = commit;
    state.pendingUndoCommits.add(commit);

    const startCountdown = () => {
      if (settled) return;
      startedAt = Date.now();
      if (item._dismissTimer) clearTimeout(item._dismissTimer);
      item._dismissTimer = setTimeout(() => {
        commit();
        removeToastElement(item);
      }, Math.max(80, remainingMs));
    };

    item.addEventListener('pointerenter', () => {
      if (settled || paused) return;
      paused = true;
      const elapsed = Date.now() - startedAt;
      remainingMs = Math.max(150, remainingMs - elapsed);
      if (item._dismissTimer) {
        clearTimeout(item._dismissTimer);
        item._dismissTimer = null;
      }
      item.classList.add('is-paused');
    });

    item.addEventListener('pointerleave', () => {
      if (settled || !paused) return;
      paused = false;
      item.classList.remove('is-paused');
      startCountdown();
    });

    actionBtn.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (settled) return;
      settled = true;
      state.pendingUndoCommits.delete(commit);
      actionBtn.disabled = true;
      if (item._dismissTimer) {
        clearTimeout(item._dismissTimer);
        item._dismissTimer = null;
      }
      removeToastElement(item);
      if (typeof onUndo === 'function') {
        try {
          await onUndo();
          if (originTab && state.activeTab !== originTab) {
            showToast(t('toasts.undoRestored'), 'success');
          }
        } catch (err) {
          showToast(formatUserError(err), 'error');
        }
      }
    });

    startCountdown();

    return {
      commit,
      dismiss: () => {
        if (!settled) {
          settled = true;
          state.pendingUndoCommits.delete(commit);
        }
        removeToastElement(item);
      },
    };
  }

  function flushPendingUndoCommits() {
    const commits = [...state.pendingUndoCommits];
    return Promise.allSettled(
      commits.map((fn) => {
        try {
          return Promise.resolve(fn());
        } catch (_) {
          return Promise.resolve();
        }
      })
    );
  }

  async function syncAdblockSnapshotAfterChange() {
    await refreshAdblockRuleCount();
    if (invoke && state.snapshot?.running && state.config?.adblock_enabled) {
      try {
        state.snapshot = await invoke('get_engine_snapshot');
      } catch (_) {}
    }
  }

  function cloneJsonSafe(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  async function deleteUserSiteWithUndo(siteId) {
    if (!state.config) return;
    const idx = state.config.user_sites.findIndex((s) => s.id === siteId);
    if (idx < 0) return;
    const snapshot = cloneJsonSafe(state.config.user_sites[idx]);
    const wasExpanded = state.expandedSites.has(siteId);
    state.expandedSites.delete(siteId);
    state.config.user_sites.splice(idx, 1);
    await saveCurrentConfig();
    renderListsTab();
    renderHomeTab();

    const displayName = snapshot.label || snapshot.domain;
    showUndoToast({
      message: t('toasts.siteRemovedNamed', { name: displayName }),
      type: 'info',
      originTab: 'lists',
      onUndo: async () => {
        if (!state.config) return;
        if (!state.config.user_sites.some((s) => s.id === snapshot.id)) {
          const restoreIdx = Math.min(idx, state.config.user_sites.length);
          state.config.user_sites.splice(restoreIdx, 0, snapshot);
          if (wasExpanded) state.expandedSites.add(snapshot.id);
          await saveCurrentConfig();
          renderListsTab();
          renderHomeTab();
        }
      },
    });
  }

  async function deleteIpRuleWithUndo(ruleId) {
    if (!state.config) return;
    const idx = state.config.ip_rules.findIndex((r) => r.id === ruleId);
    if (idx < 0) return;
    const snapshot = cloneJsonSafe(state.config.ip_rules[idx]);
    state.config.ip_rules.splice(idx, 1);
    await saveCurrentConfig();
    renderListsTab();
    renderHomeTab();

    showUndoToast({
      message: t('toasts.ipRemovedNamed', { cidr: snapshot.cidr }),
      type: 'info',
      originTab: 'lists',
      onUndo: async () => {
        if (!state.config) return;
        if (!state.config.ip_rules.some((r) => r.id === snapshot.id)) {
          const restoreIdx = Math.min(idx, state.config.ip_rules.length);
          state.config.ip_rules.splice(restoreIdx, 0, snapshot);
          await saveCurrentConfig();
          renderListsTab();
          renderHomeTab();
        }
      },
    });
  }

  async function flushPendingDeleteExternalSourceByUrl(url) {
    if (!state.config || !url) return;
    const norm = url.trim().toLowerCase();
    for (const [sid, meta] of [...state.pendingDeleteSources.entries()]) {
      const src = state.config.sources.find((s) => s.id === sid);
      if (src && (src.url || '').trim().toLowerCase() === norm) {
        if (typeof meta.commitNow === 'function') {
          await meta.commitNow();
        }
      }
    }
  }

  async function deleteExternalSourceWithUndo(sourceId) {
    if (!state.config || state.pendingDeleteSources.has(sourceId)) return;
    const src = state.config.sources.find((s) => s.id === sourceId);
    if (!src) return;

    const prevEnabled = Boolean(src.enabled);
    const wasExpanded = state.expandedSources.has(sourceId);
    const displayName = src.name || src.url;
    state.expandedSources.delete(sourceId);
    src.enabled = false;

    let toastHandle = null;
    const commitNow = async () => {
      if (!state.pendingDeleteSources.has(sourceId)) return;
      state.pendingDeleteSources.delete(sourceId);
      toastHandle?.dismiss();
      state.sourcePreviewCache.delete(sourceId);
      if (!state.config) return;
      const beforeLen = state.config.sources.length;
      state.config.sources = state.config.sources.filter((s) => s.id !== sourceId);
      if (state.config.sources.length !== beforeLen) {
        await saveCurrentConfig();
      }
      renderSourcesTab();
      renderHomeTab();
    };

    state.pendingDeleteSources.set(sourceId, { prevEnabled, wasExpanded, commitNow });
    await saveCurrentConfig();
    renderSourcesTab();
    renderHomeTab();

    toastHandle = showUndoToast({
      message: t('toasts.sourceRemovedNamed', { name: displayName }),
      type: 'info',
      originTab: 'sources',
      onUndo: async () => {
        if (!state.pendingDeleteSources.has(sourceId)) return;
        state.pendingDeleteSources.delete(sourceId);
        const current = state.config?.sources?.find((s) => s.id === sourceId);
        if (current) {
          current.enabled = prevEnabled;
          if (wasExpanded) state.expandedSources.add(sourceId);
          await saveCurrentConfig();
          renderSourcesTab();
          renderHomeTab();
        }
      },
      onCommit: commitNow,
    });
  }

  async function deleteAdblockRuleWithUndo(ruleId) {
    if (!state.config) return;
    const rules = state.config.adblock_user_rules || [];
    const idx = rules.findIndex((r) => r.id === ruleId);
    if (idx < 0) return;
    const snapshot = cloneJsonSafe(rules[idx]);
    rules.splice(idx, 1);
    await saveCurrentConfig();
    await syncAdblockSnapshotAfterChange();
    renderAdblockTab();

    showUndoToast({
      message: t('toasts.adblockRuleRemovedNamed', { domain: snapshot.domain }),
      type: 'info',
      originTab: 'adblock',
      onUndo: async () => {
        if (!state.config) return;
        if (!Array.isArray(state.config.adblock_user_rules)) {
          state.config.adblock_user_rules = [];
        }
        if (!state.config.adblock_user_rules.some((r) => r.id === snapshot.id)) {
          const restoreIdx = Math.min(idx, state.config.adblock_user_rules.length);
          state.config.adblock_user_rules.splice(restoreIdx, 0, snapshot);
          await saveCurrentConfig();
          await syncAdblockSnapshotAfterChange();
          renderAdblockTab();
        }
      },
    });
  }

  async function flushPendingDeleteAdblockSourceByUrl(url) {
    if (!state.config || !url) return;
    const norm = url.trim().toLowerCase();
    for (const [sid, meta] of [...state.pendingDeleteAdblockSources.entries()]) {
      const src = (state.config.adblock_sources || []).find((s) => s.id === sid);
      if (src && (src.url || '').trim().toLowerCase() === norm) {
        if (typeof meta.commitNow === 'function') {
          await meta.commitNow();
        }
      }
    }
  }

  async function deleteAdblockSourceWithUndo(sourceId) {
    if (!state.config || state.pendingDeleteAdblockSources.has(sourceId)) return;
    const list = state.config.adblock_sources || [];
    const src = list.find((s) => s.id === sourceId);
    if (!src) return;

    const prevEnabled = Boolean(src.enabled);
    const displayName = src.name || src.url;
    src.enabled = false;

    let toastHandle = null;
    const commitNow = async () => {
      if (!state.pendingDeleteAdblockSources.has(sourceId)) return;
      state.pendingDeleteAdblockSources.delete(sourceId);
      toastHandle?.dismiss();
      if (invoke) {
        try {
          await invoke('remove_adblock_source_cmd', { sourceId });
        } catch (_) {}
      }
      if (state.config && Array.isArray(state.config.adblock_sources)) {
        state.config.adblock_sources = state.config.adblock_sources.filter((s) => s.id !== sourceId);
      }
      await syncAdblockSnapshotAfterChange();
      renderAdblockTab();
    };

    state.pendingDeleteAdblockSources.set(sourceId, { prevEnabled, commitNow });
    await saveCurrentConfig();
    await syncAdblockSnapshotAfterChange();
    renderAdblockTab();

    toastHandle = showUndoToast({
      message: t('toasts.adblockSourceRemovedNamed', { name: displayName }),
      type: 'info',
      originTab: 'adblock',
      onUndo: async () => {
        if (!state.pendingDeleteAdblockSources.has(sourceId)) return;
        state.pendingDeleteAdblockSources.delete(sourceId);
        const current = (state.config?.adblock_sources || []).find((s) => s.id === sourceId);
        if (current) {
          current.enabled = prevEnabled;
          await saveCurrentConfig();
          await syncAdblockSnapshotAfterChange();
          renderAdblockTab();
        }
      },
      onCommit: commitNow,
    });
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
  const activeHelpFlipAnims = new Set();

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
    await saveCurrentConfig();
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
          await saveCurrentConfig();
          renderListsTab();
          renderHomeTab();
        } else if (action === 'move_kind') {
          target.list_kind = target.list_kind === 'exclude' ? 'include' : 'exclude';
          await saveCurrentConfig();
          showToast(t('toasts.siteMoved', { domain: target.domain }), 'info');
          renderListsTab();
          renderHomeTab();
        } else if (action === 'copy_domain') {
          try {
            await navigator.clipboard.writeText(target.domain);
            showToast(t('toasts.domainCopied', { domain: target.domain }), 'success');
          } catch (_) {}
        } else if (action === 'delete_site') {
          await deleteUserSiteWithUndo(target.id);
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
            showToast(formatUserError(err), 'error');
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

  const MODAL_FOCUSABLE_SELECTOR = [
    'a[href]',
    'button:not([disabled])',
    'input:not([disabled]):not([type="hidden"])',
    'select:not([disabled])',
    'textarea:not([disabled])',
    'summary',
    '[tabindex]:not([tabindex="-1"])',
  ].join(', ');

  const modalReturnFocus = new Map();

  function getTopOpenModal() {
    const candidates = Array.from(
      document.querySelectorAll('.overlay-backdrop, .welcome-screen, [role="dialog"][aria-modal="true"]')
    ).filter((el) => {
      if (
        el.classList.contains('hidden') ||
        el.classList.contains('overlay-closing') ||
        el.classList.contains('welcome-closing')
      ) {
        return false;
      }
      const style = window.getComputedStyle(el);
      return style.display !== 'none' && style.visibility !== 'hidden';
    });
    if (!candidates.length) return null;
    let top = candidates[0];
    let topZ = parseInt(window.getComputedStyle(top).zIndex, 10) || 0;
    for (let i = 1; i < candidates.length; i++) {
      const z = parseInt(window.getComputedStyle(candidates[i]).zIndex, 10) || 0;
      if (z >= topZ) {
        top = candidates[i];
        topZ = z;
      }
    }
    return top;
  }

  function isModalElementFocusable(el) {
    if (!(el instanceof HTMLElement)) return false;
    if (el.hasAttribute('disabled') || el.tabIndex < 0) return false;
    if (el.closest('.hidden, [hidden], [aria-hidden="true"]')) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    const boxEl = el.closest('.toggle-switch') || el;
    const rect = boxEl.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function getOpenPortalMenu() {
    if (!state.openDropdownId) return null;
    return document.querySelector(`.portal-dropdown-menu[data-for-dropdown="${state.openDropdownId}"]`);
  }

  function getDropdownMenuItems(menuEl) {
    if (!menuEl) return [];
    return Array.from(menuEl.querySelectorAll('.dropdown-item:not(.disabled):not([disabled])'));
  }

  function clearDropdownHighlight(menuEl) {
    menuEl?.querySelectorAll('.dropdown-item.kb-active').forEach((el) => el.classList.remove('kb-active'));
  }

  function setDropdownHighlight(menuEl, index) {
    const items = getDropdownMenuItems(menuEl);
    if (!items.length) return null;
    const wrapped = ((index % items.length) + items.length) % items.length;
    items.forEach((item, i) => item.classList.toggle('kb-active', i === wrapped));
    items[wrapped].scrollIntoView({ block: 'nearest' });
    return items[wrapped];
  }

  function highlightInitialDropdownItem(menuEl, fallbackToLast = false) {
    const items = getDropdownMenuItems(menuEl);
    if (!items.length) return null;
    const selectedIdx = items.findIndex((item) => item.classList.contains('selected'));
    const targetIdx = selectedIdx >= 0 ? selectedIdx : fallbackToLast ? items.length - 1 : 0;
    return setDropdownHighlight(menuEl, targetIdx);
  }

  function moveDropdownHighlight(menuEl, delta) {
    const items = getDropdownMenuItems(menuEl);
    if (!items.length) return null;
    let currentIdx = items.findIndex((item) => item.classList.contains('kb-active'));
    if (currentIdx < 0) {
      currentIdx = items.findIndex((item) => item.classList.contains('selected'));
    }
    if (currentIdx < 0) {
      return setDropdownHighlight(menuEl, delta > 0 ? 0 : items.length - 1);
    }
    return setDropdownHighlight(menuEl, currentIdx + delta);
  }

  function initDesktopHardening() {
    document.addEventListener(
      'wheel',
      (e) => {
        if (e.ctrlKey) e.preventDefault();
      },
      { passive: false }
    );

    window.addEventListener(
      'keydown',
      (e) => {
        const openMenu = getOpenPortalMenu();
        const focusedTrigger =
          e.target instanceof Element ? e.target.closest('.dropdown-trigger') : null;
        const focusedDropdown = focusedTrigger?.closest('.custom-dropdown');

        if (openMenu) {
          if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            e.stopPropagation();
            moveDropdownHighlight(openMenu, e.key === 'ArrowDown' ? 1 : -1);
            return;
          }
          if (e.key === 'Home') {
            e.preventDefault();
            e.stopPropagation();
            setDropdownHighlight(openMenu, 0);
            return;
          }
          if (e.key === 'End') {
            e.preventDefault();
            e.stopPropagation();
            const items = getDropdownMenuItems(openMenu);
            if (items.length) setDropdownHighlight(openMenu, items.length - 1);
            return;
          }
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            e.stopPropagation();
            const trigger = state.openDropdownId
              ? document.querySelector(`#${state.openDropdownId} .dropdown-trigger`)
              : null;
            const activeItem =
              openMenu.querySelector('.dropdown-item.kb-active') ||
              openMenu.querySelector('.dropdown-item.selected') ||
              getDropdownMenuItems(openMenu)[0];
            if (activeItem) {
              activeItem.click();
              trigger?.focus();
            }
            return;
          }
          if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            closeAllDropdowns({ restoreFocus: true });
            return;
          }
          if (e.key === 'Tab') {
            closeAllDropdowns();
          }
        } else if (
          focusedTrigger &&
          focusedDropdown?.id &&
          !focusedTrigger.disabled &&
          (e.key === 'ArrowDown' || e.key === 'ArrowUp')
        ) {
          e.preventDefault();
          e.stopPropagation();
          openPortalDropdown(focusedDropdown.id, {
            keyboard: true,
            initialLast: e.key === 'ArrowUp',
          });
          return;
        }

        if (e.key === 'Tab') {
          const modal = getTopOpenModal();
          if (modal) {
            const focusables = Array.from(modal.querySelectorAll(MODAL_FOCUSABLE_SELECTOR)).filter(
              isModalElementFocusable
            );
            if (!focusables.length) {
              e.preventDefault();
              return;
            }
            const active = document.activeElement;
            const currentIndex = focusables.indexOf(active);
            if (currentIndex === -1) {
              e.preventDefault();
              focusables[e.shiftKey ? focusables.length - 1 : 0].focus();
              return;
            }
            if (e.shiftKey && currentIndex === 0) {
              e.preventDefault();
              focusables[focusables.length - 1].focus();
              return;
            }
            if (!e.shiftKey && currentIndex === focusables.length - 1) {
              e.preventDefault();
              focusables[0].focus();
              return;
            }
          }
        }

        if (e.key === 'Enter' && !e.ctrlKey && !e.altKey && !e.metaKey) {
          const target = e.target;
          if (target instanceof HTMLInputElement && target.type === 'checkbox' && !target.disabled) {
            e.preventDefault();
            e.stopPropagation();
            e.stopImmediatePropagation();
            target.click();
            return;
          }
        }
      },
      true
    );

    document.addEventListener('keydown', (e) => {
      if (e.key === 'F1' && !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey) {
        e.preventDefault();
        toggleHelpModal();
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
          closeAllDropdowns({ restoreFocus: true });
          return;
        }
        if (isModalVisible('modal-welcome')) {
          if (!state.welcomeMorphing) {
            closeWelcomeOnboarding({ save: true });
          }
          return;
        }
        if (isModalVisible('modal-probe-picker')) {
          closeModal('modal-probe-picker');
          return;
        }
        if (isModalVisible('modal-site-meta')) {
          closeModal('modal-site-meta');
          return;
        }
        if (isModalVisible('modal-app-update')) {
          closeModal('modal-app-update');
          return;
        }
        if (isModalVisible('modal-confirm')) {
          closeModal('modal-confirm');
          return;
        }
        if (isModalVisible('modal-help')) {
          closeModal('modal-help');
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
      isModalVisible('modal-welcome') ||
      isModalVisible('modal-settings') ||
      isModalVisible('modal-help') ||
      isModalVisible('modal-confirm') ||
      isModalVisible('modal-app-update') ||
      isModalVisible('modal-site-meta') ||
      isModalVisible('modal-probe-picker')
    );
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    closeAllDropdowns();
    hideContextMenu();
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (prevFocus && !el.contains(prevFocus)) {
      modalReturnFocus.set(id, prevFocus);
    }
    if (prevFocus && typeof prevFocus.blur === 'function') {
      prevFocus.blur();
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
    const returnTarget = modalReturnFocus.get(id) || null;
    modalReturnFocus.delete(id);
    el.classList.add('overlay-closing');
    setTimeout(() => {
      el.classList.add('hidden');
      el.classList.remove('overlay-closing');
      el.setAttribute('aria-hidden', 'true');
      if (id === 'modal-confirm') {
        state.pendingConfirmAction = null;
      }
      if (returnTarget && returnTarget.isConnected && isModalElementFocusable(returnTarget)) {
        const top = getTopOpenModal();
        if (!top || top.contains(returnTarget)) {
          returnTarget.focus({ preventScroll: true });
        }
      }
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

  function closeAllDropdowns({ restoreFocus = false } = {}) {
    const prevId = state.openDropdownId;
    state.openDropdownId = null;
    document.querySelectorAll('.custom-dropdown.open').forEach((dd) => dd.classList.remove('open'));
    const portal = document.getElementById('dropdown-portal');
    if (portal) portal.innerHTML = '';
    if (restoreFocus && prevId) {
      const trigger = document.querySelector(`#${prevId} .dropdown-trigger`);
      if (trigger && !trigger.disabled) {
        trigger.focus();
      }
    }
  }

  function registerDropdown(wrapperId, labelId, options, selectedValue, onSelect) {
    const labelEl = document.getElementById(labelId);
    const current = options.find((o) => o.value === selectedValue) || options[0];
    if (labelEl && current) {
      labelEl.textContent = current.label;
    }
    dropdownRegistry.set(wrapperId, { options, selectedValue, onSelect, labelId });
  }

  function openPortalDropdown(wrapperId, { keyboard = false, initialLast = false } = {}) {
    const dd = document.getElementById(wrapperId);
    const cfg = dropdownRegistry.get(wrapperId);
    const portal = document.getElementById('dropdown-portal');
    if (!dd || !cfg || !portal) return;

    const trigger = dd.querySelector('.dropdown-trigger');
    if (!trigger || trigger.disabled) return;

    closeAllDropdowns();
    dd.classList.add('open');
    state.openDropdownId = wrapperId;

    const menu = document.createElement('div');
    menu.className = 'portal-dropdown-menu';
    menu.dataset.forDropdown = wrapperId;
    menu.setAttribute('role', 'listbox');

    const scrollWrap = document.createElement('div');
    scrollWrap.className = 'portal-dropdown-scroll';

    cfg.options.forEach((opt) => {
      const isSelected = opt.value === cfg.selectedValue;
      const item = document.createElement('button');
      item.type = 'button';
      item.tabIndex = -1;
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', String(isSelected));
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
        cfg.selectedValue = opt.value;
        const lbl = document.getElementById(cfg.labelId);
        if (lbl) lbl.textContent = opt.label;
        closeAllDropdowns();
        cfg.onSelect(opt.value, e);
      });
      scrollWrap.appendChild(item);
    });

    menu.addEventListener('mouseover', (e) => {
      const item = e.target.closest('.dropdown-item');
      if (!item || !menu.contains(item)) return;
      clearDropdownHighlight(menu);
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

    if (keyboard) {
      highlightInitialDropdownItem(menu, initialLast);
    }
  }

  function setupPortalDropdowns() {
    document.addEventListener('click', (e) => {
      const trigger = e.target.closest('.dropdown-trigger');
      if (trigger) {
        if (e.button !== 0 || trigger.disabled) return;
        e.stopPropagation();
        const dd = trigger.closest('.custom-dropdown');
        if (!dd || !dd.id) return;
        if (state.openDropdownId === dd.id) {
          closeAllDropdowns();
        } else {
          openPortalDropdown(dd.id, { keyboard: e.detail === 0 });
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

    window.addEventListener('resize', () => closeAllDropdowns());
    document.getElementById('app-content')?.addEventListener('scroll', () => closeAllDropdowns(), { passive: true });
    document.getElementById('settings-content')?.addEventListener('scroll', () => closeAllDropdowns(), { passive: true });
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
        if (state.welcomeOpen) {
          syncWelcomeUiState();
        }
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

  let configSaveVersion = 0;
  let configSaveInFlight = false;

  async function saveCurrentConfig() {
    if (!invoke || !state.config) return;
    configSaveVersion += 1;
    if (configSaveInFlight) return;
    configSaveInFlight = true;
    try {
      let lastSavedVersion = 0;
      while (lastSavedVersion < configSaveVersion) {
        lastSavedVersion = configSaveVersion;
        const saved = await invoke('save_config_cmd', { newConfig: state.config });
        if (configSaveVersion === lastSavedVersion) {
          state.config = saved;
        }
        await refreshAdblockRuleCount();
      }
    } catch (err) {
      showToast(formatUserError(err), 'error');
    } finally {
      configSaveInFlight = false;
    }
  }

  function updateVersionBadges() {
    const ver = state.appVersion || '1.0.3';
    const tb = document.getElementById('titlebar-version-tag');
    const ab = document.getElementById('about-version-tag');
    if (tb) tb.textContent = `v${ver}`;
    if (ab) ab.textContent = t('settings.aboutVersion', { version: ver });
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

  function classifyReleaseNotesSection(title) {
    const lower = String(title || '').toLowerCase();
    if (
      lower.includes('добав') ||
      lower.includes('новое') ||
      lower.includes('added') ||
      lower.includes('new')
    ) {
      return 'is-added';
    }
    if (
      lower.includes('улучш') ||
      lower.includes('измен') ||
      lower.includes('оптим') ||
      lower.includes('improv') ||
      lower.includes('chang') ||
      lower.includes('optim')
    ) {
      return 'is-improved';
    }
    if (
      lower.includes('исправ') ||
      lower.includes('фикс') ||
      lower.includes('fix') ||
      lower.includes('bug')
    ) {
      return 'is-fixed';
    }
    return 'is-default';
  }

  function appendReleaseNotesInline(parent, text) {
    const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`|\[([^\]]+)\]\((https?:\/\/[^)\s]+)\))/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith('**') && tok.endsWith('**')) {
        const strong = document.createElement('strong');
        strong.textContent = tok.slice(2, -2);
        parent.appendChild(strong);
      } else if (tok.startsWith('`') && tok.endsWith('`')) {
        const code = document.createElement('code');
        code.className = 'update-notes-code';
        code.textContent = tok.slice(1, -1);
        parent.appendChild(code);
      } else if (match[2]) {
        parent.appendChild(document.createTextNode(match[2]));
      }
      lastIndex = tokenRe.lastIndex;
    }
    if (lastIndex < text.length) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
  }

  function parseReleaseNotes(markdown, latestVersion) {
    const raw = String(markdown || '').replace(/\r\n?/g, '\n').trim();
    if (!raw) return [];

    const normVer = String(latestVersion || '').replace(/^v/i, '').trim().toLowerCase();
    const sections = [];
    let current = null;

    const ensureSection = (title) => {
      current = { title, items: [], paragraphs: [] };
      sections.push(current);
    };

    for (const rawLine of raw.split('\n')) {
      const line = rawLine.trim();
      if (!line || /^(-{3,}|\*{3,}|_{3,})$/.test(line)) continue;

      const headingMatch = line.match(/^(#{1,4})\s+(.+)$/);
      if (headingMatch) {
        const level = headingMatch[1].length;
        const headingText = headingMatch[2].trim();
        const lowerHeading = headingText.toLowerCase();
        const strippedVer = lowerHeading.replace(/^v/i, '');
        const isDuplicateVersionHeading =
          level <= 2 &&
          normVer &&
          (strippedVer === normVer ||
            lowerHeading.endsWith(`v${normVer}`) ||
            lowerHeading.endsWith(` ${normVer}`));
        if (isDuplicateVersionHeading) {
          continue;
        }
        ensureSection(headingText);
        continue;
      }

      const bulletMatch = line.match(/^[-*•]\s+(.+)$/);
      if (bulletMatch) {
        if (!current) ensureSection('');
        current.items.push(bulletMatch[1].trim());
        continue;
      }

      if (!current) ensureSection('');
      current.paragraphs.push(line);
    }

    return sections.filter((s) => s.items.length > 0 || s.paragraphs.length > 0);
  }

  function syncUpdateNotesScrollFade() {
    const contentEl = document.getElementById('update-notes-content');
    if (!contentEl) return;
    const hasOverflow = contentEl.scrollHeight > contentEl.clientHeight + 2;
    const atBottom = contentEl.scrollTop + contentEl.clientHeight >= contentEl.scrollHeight - 4;
    contentEl.classList.toggle('has-scroll-fade', hasOverflow && !atBottom);
  }

  function renderUpdateReleaseNotes(markdown, latestVersion) {
    const wrapEl = document.getElementById('update-notes-wrap');
    const contentEl = document.getElementById('update-notes-content');
    if (!wrapEl || !contentEl) return;

    contentEl.replaceChildren();
    contentEl.scrollTop = 0;

    const sections = parseReleaseNotes(markdown, latestVersion);
    if (sections.length === 0) {
      wrapEl.classList.add('hidden');
      contentEl.classList.remove('has-scroll-fade');
      return;
    }

    for (const sec of sections) {
      const secEl = document.createElement('div');
      secEl.className = 'update-notes-section';

      if (sec.title) {
        const badge = document.createElement('span');
        badge.className = `update-notes-cat ${classifyReleaseNotesSection(sec.title)}`;
        const dot = document.createElement('span');
        dot.className = 'update-notes-cat-dot';
        badge.appendChild(dot);
        badge.appendChild(document.createTextNode(sec.title));
        secEl.appendChild(badge);
      }

      for (const paraText of sec.paragraphs) {
        const p = document.createElement('p');
        p.className = 'update-notes-para';
        appendReleaseNotesInline(p, paraText);
        secEl.appendChild(p);
      }

      if (sec.items.length > 0) {
        const ul = document.createElement('ul');
        ul.className = 'update-notes-list';
        for (const itemText of sec.items) {
          const li = document.createElement('li');
          li.className = 'update-notes-item';

          const bullet = document.createElement('span');
          bullet.className = 'update-notes-bullet';
          bullet.setAttribute('aria-hidden', 'true');

          const textSpan = document.createElement('span');
          textSpan.className = 'update-notes-item-text';
          appendReleaseNotesInline(textSpan, itemText);

          li.appendChild(bullet);
          li.appendChild(textSpan);
          ul.appendChild(li);
        }
        secEl.appendChild(ul);
      }

      contentEl.appendChild(secEl);
    }

    wrapEl.classList.remove('hidden');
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
    const startText = document.getElementById('btn-start-update-text');
    renderUpdateReleaseNotes(info.release_notes, info.latest_version);
    if (!state.updateInstalling) {
      errBox?.classList.add('hidden');
      progWrap?.classList.add('hidden');
      modalEl?.classList.remove('has-progress', 'has-error');
      if (startText) startText.textContent = t('update.updateBtn');
    }
    openModal('modal-app-update');
    requestAnimationFrame(syncUpdateNotesScrollFade);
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
        showToast(formatUserError(err), 'error');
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

    const modalEl = document.getElementById('modal-app-update');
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
    modalEl?.classList.add('has-progress');
    modalEl?.classList.remove('has-error');
    if (stageEl) stageEl.textContent = t('update.stageDownloading');
    if (statsEl) statsEl.textContent = '0%';
    if (fillEl) fillEl.style.width = '2%';
    requestAnimationFrame(syncUpdateNotesScrollFade);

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
      if (startText) startText.textContent = t('update.retryBtn');
      modalEl?.classList.remove('has-progress');
      modalEl?.classList.add('has-error');
      if (errBox) {
        errBox.textContent = String(err);
        errBox.classList.remove('hidden');
      }
      requestAnimationFrame(syncUpdateNotesScrollFade);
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

  function needsMandatoryRetune() {
    return Boolean(state.config && !state.config.isp_tuned);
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

    const retuneRequired = needsMandatoryRetune();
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
    } else if (retuneRequired) {
      nextTitle = t('home.statusStopped');
      nextSub = t('home.statusSubRetuneRequired');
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

    const bannerRetune = document.getElementById('banner-retune-required');
    if (bannerRetune) {
      bannerRetune.classList.toggle('hidden', !(retuneRequired && !state.benchmarkRunning));
    }
    const btnRetune = document.getElementById('btn-home-retune-required');
    if (btnRetune) {
      btnRetune.disabled = !driverReady || driverBusy || state.benchmarkRunning;
    }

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
        if (needsMandatoryRetune()) {
          showToast(t('home.retuneRequiredToast'), 'info');
          return;
        }
        state.config.active_strategy_id = val;
        await saveCurrentConfig();
        renderHomeTab();
        renderStrategiesTab();
      }
    );
    const stratTrigger = document.querySelector('#dd-home-strategy .dropdown-trigger');
    if (stratTrigger) {
      stratTrigger.disabled = retuneRequired || state.benchmarkRunning;
    }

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
      if (tgActive) {
        tgStatusEl.textContent = t('home.tgProxyRunning');
        tgStatusEl.dataset.tooltip = t('home.tgProxyRunningTooltip', { port: tgPort });
      } else {
        delete tgStatusEl.dataset.tooltip;
        tgStatusEl.textContent =
          tgEnabled && state.tgProxy?.last_error
            ? formatUserError(state.tgProxy.last_error)
            : t('home.tgProxyStopped');
      }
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
        await saveCurrentConfig();
        renderHomeTab();
      }
    );

    renderServiceProbes();
    if (state.welcomeOpen) {
      syncWelcomeUiState();
    }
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

    const animate = !document.hidden && !prefersReducedMotion() && el.offsetParent !== null;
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

  function isProbeTargetInLists(cfg, pt) {
    if (!cfg || !pt) return true;
    if (cfg.filter_mode === 'all_except_exclude') return true;
    if (!pt.list_group_id) return true;
    const grp = (cfg.site_groups || []).find((g) => g.id === pt.list_group_id);
    if (!grp) return true;
    if (!grp.enabled) return false;
    if (pt.list_subgroup_id) {
      const sub = (grp.subgroups || []).find((s) => s.id === pt.list_subgroup_id);
      if (sub) return Boolean(sub.enabled);
    }
    return true;
  }

  function getEffectiveBenchmarkKey(cfg) {
    if (!cfg || !Array.isArray(cfg.probe_targets)) return '';
    return cfg.probe_targets
      .filter((pt) => pt.enabled && isProbeTargetInLists(cfg, pt))
      .map((pt) => pt.id)
      .sort()
      .join(',');
  }

  function syncBenchmarkBaseline(cfg, force = false) {
    if (!cfg) return;
    if (!force && state.benchmarkBaselineKey !== null) return;
    if (Array.isArray(cfg.benchmark_targets_snapshot) && cfg.benchmark_targets_snapshot.length > 0) {
      state.benchmarkBaselineKey = [...cfg.benchmark_targets_snapshot].sort().join(',');
    } else {
      state.benchmarkBaselineKey = getEffectiveBenchmarkKey(cfg);
    }
  }

  function extractHostFromUrl(rawUrl) {
    try {
      return new URL(rawUrl).hostname;
    } catch (_) {
      return String(rawUrl || '').replace(/^https?:\/\//, '').split('/')[0];
    }
  }

  function renderProbeRetuneHint() {
    const hint = document.getElementById('probe-retune-hint');
    if (!hint || !state.config) return;
    syncBenchmarkBaseline(state.config, false);
    const currentKey = getEffectiveBenchmarkKey(state.config);
    const shouldShow =
      !needsMandatoryRetune() &&
      state.benchmarkBaselineKey !== null &&
      currentKey !== state.benchmarkBaselineKey &&
      !state.benchmarkRunning;
    hint.classList.toggle('hidden', !shouldShow);
    const btn = document.getElementById('btn-probe-retune');
    if (btn) {
      const driverReady = Boolean(state.driverStatus?.installed);
      const driverBusy = Boolean(state.driverInstalling);
      btn.disabled = !driverReady || driverBusy || state.benchmarkRunning;
    }
  }

  async function probeSingleService(targetId) {
    if (!invoke || !targetId || state.probingSingleIds.has(targetId)) return;
    state.probingSingleIds.add(targetId);
    state.lastProbesSig = null;
    renderServiceProbes();
    try {
      const res = await invoke('probe_single_service_cmd', { targetId });
      if (res) {
        state.serviceProbes.set(res.id, res);
      }
    } catch (err) {
      showToast(formatUserError(err), 'error');
    } finally {
      state.probingSingleIds.delete(targetId);
      state.lastProbesSig = null;
      renderServiceProbes();
    }
  }

  function navigateToServiceInLists(pt) {
    if (!pt?.list_group_id) return;
    const group = state.config?.site_groups?.find((g) => g.id === pt.list_group_id);
    const targetKind = group?.list_kind === 'exclude' ? 'exclude' : 'include';
    const hasSubgroups = Array.isArray(group?.subgroups) && group.subgroups.length > 0;

    state.activeTab = 'lists';
    document.querySelectorAll('#main-nav .nav-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === 'lists');
    });
    document.querySelectorAll('.tab-pane').forEach((p) => {
      p.classList.toggle('active', p.id === 'tab-lists');
    });

    state.listView = targetKind;
    document.querySelectorAll('#lists-kind-tabs .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.listView === targetKind);
    });

    if (state.listSearch) {
      state.listSearch = '';
      const searchInput = document.getElementById('input-lists-search');
      if (searchInput) searchInput.value = '';
      updateSearchClearVisibility();
    }
    state.selectedSiteTag = null;

    const grpSectionKey = `${targetKind}:groups`;
    if (state.collapsedListSections.delete(grpSectionKey)) {
      try {
        localStorage.setItem(
          'openway_collapsed_list_sections',
          JSON.stringify([...state.collapsedListSections])
        );
      } catch (_) {}
    }

    if (pt.list_subgroup_id || hasSubgroups) {
      state.expandedGroups.add(pt.list_group_id);
    }

    renderListsTab();

    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        const card = document.querySelector(
          `#lists-dynamic-body .site-card[data-group-card="${CSS.escape(pt.list_group_id)}"]`
        );
        if (!card) return;
        const subRow = pt.list_subgroup_id
          ? card.querySelector(
              `.subgroup-row[data-subgroup-id="${CSS.escape(pt.list_subgroup_id)}"]`
            )
          : null;
        const focusEl = subRow || card;

        document
          .querySelectorAll('#lists-dynamic-body .is-jump-highlight')
          .forEach((el) => el.classList.remove('is-jump-highlight'));

        focusEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
        void focusEl.offsetWidth;
        focusEl.classList.add('is-jump-highlight');
        clearTimeout(focusEl._jumpHighlightTimer);
        focusEl._jumpHighlightTimer = setTimeout(() => {
          focusEl.classList.remove('is-jump-highlight');
        }, 1900);
      });
    });
  }

  function showServiceProbeContextMenu(pt, x, y) {
    const menu = document.getElementById('app-context-menu');
    if (!menu || !pt || !state.config) return;
    hideContextMenu();

    const iconMeta = getProbeIconMeta(pt.id);
    const inLists = isProbeTargetInLists(state.config, pt);
    const hasLinkedList = Boolean(
      pt.list_group_id && state.config.filter_mode !== 'all_except_exclude'
    );
    const host = extractHostFromUrl(pt.url);
    const badgeText = !inLists
      ? t('ctx.probeOffListsBadge')
      : pt.required
      ? t('ctx.probeRequiredBadge')
      : t('ctx.probeInTuningBadge');

    let listActionsHtml = '';
    if (hasLinkedList) {
      if (!inLists) {
        listActionsHtml += `
          <button class="context-menu-item primary" type="button" data-action="enable_in_lists">
            <div class="context-menu-item-left">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M18.36 6.64a9 9 0 1 1-12.73 0"></path>
                <line x1="12" y1="2" x2="12" y2="12"></line>
              </svg>
              <span>${escapeHtml(t('ctx.probeEnableInLists'))}</span>
            </div>
          </button>
        `;
      } else {
        listActionsHtml += `
          <button class="context-menu-item" type="button" data-action="disable_in_lists">
            <div class="context-menu-item-left">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M18.36 6.64a9 9 0 1 1-12.73 0"></path>
                <line x1="12" y1="2" x2="12" y2="12"></line>
              </svg>
              <span>${escapeHtml(t('ctx.probeDisableInLists'))}</span>
            </div>
          </button>
        `;
      }
      listActionsHtml += `
        <button class="context-menu-item" type="button" data-action="goto_lists">
          <div class="context-menu-item-left">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="8" y1="6" x2="21" y2="6"></line>
              <line x1="8" y1="12" x2="21" y2="12"></line>
              <line x1="8" y1="18" x2="21" y2="18"></line>
              <line x1="3" y1="6" x2="3.01" y2="6"></line>
              <line x1="3" y1="12" x2="3.01" y2="12"></line>
              <line x1="3" y1="18" x2="3.01" y2="18"></line>
            </svg>
            <span>${escapeHtml(t('ctx.probeOpenInLists'))}</span>
          </div>
        </button>
      `;
    }

    const removeHtml = !pt.required
      ? `
        <div class="context-menu-divider"></div>
        <button class="context-menu-item danger" type="button" data-action="remove_probe">
          <div class="context-menu-item-left">
            ${TRASH_SVG}
            <span>${escapeHtml(t('ctx.probeRemove'))}</span>
          </div>
        </button>
      `
      : '';

    menu.innerHTML = `
      <div class="context-menu-header">
        <div class="context-menu-header-icon service-brand-icon ${iconMeta.tone}" aria-hidden="true">${iconMeta.svg}</div>
        <div class="context-menu-header-info">
          <span class="context-menu-header-name">${escapeHtml(pt.name)}</span>
          <div class="context-menu-header-meta">
            <span>${escapeHtml(host)}</span>
            <span class="context-menu-header-badge">${escapeHtml(badgeText)}</span>
          </div>
        </div>
      </div>
      <button class="context-menu-item" type="button" data-action="probe_one">
        <div class="context-menu-item-left">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="23 4 23 10 17 10"></polyline>
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
          </svg>
          <span>${escapeHtml(t('ctx.probeCheckNow'))}</span>
        </div>
      </button>
      ${listActionsHtml ? `<div class="context-menu-divider"></div>${listActionsHtml}` : ''}
      ${removeHtml}
    `;

    positionAndShowContextMenu(x, y, false, null);

    menu.querySelectorAll('.context-menu-item').forEach((item) => {
      item.addEventListener('click', async (e) => {
        e.stopPropagation();
        const action = item.dataset.action;
        hideContextMenu();
        if (!state.config) return;
        const target = state.config.probe_targets.find((p) => p.id === pt.id);
        if (!target) return;

        if (action === 'probe_one') {
          await probeSingleService(target.id);
        } else if (action === 'enable_in_lists') {
          const grp = state.config.site_groups.find((g) => g.id === target.list_group_id);
          if (grp) {
            grp.enabled = true;
            if (target.list_subgroup_id) {
              const sub = (grp.subgroups || []).find((s) => s.id === target.list_subgroup_id);
              if (sub) sub.enabled = true;
            }
            await saveCurrentConfig();
            state.lastProbesSig = null;
            renderHomeTab();
            renderListsTab();
            showToast(t('toasts.probeListEnabled', { name: target.name }), 'success');
            probeSingleService(target.id);
          }
        } else if (action === 'disable_in_lists') {
          const grp = state.config.site_groups.find((g) => g.id === target.list_group_id);
          if (grp) {
            if (target.list_subgroup_id && Array.isArray(grp.subgroups) && grp.subgroups.length > 1) {
              const sub = grp.subgroups.find((s) => s.id === target.list_subgroup_id);
              if (sub) sub.enabled = false;
            } else {
              grp.enabled = false;
            }
            await saveCurrentConfig();
            state.lastProbesSig = null;
            renderHomeTab();
            renderListsTab();
            showToast(t('toasts.probeListDisabled', { name: target.name }), 'info');
          }
        } else if (action === 'goto_lists') {
          navigateToServiceInLists(target);
        } else if (action === 'remove_probe' && !target.required) {
          const prevCustomized = Boolean(state.config.probe_targets_customized);
          const removedId = target.id;
          const removedName = target.name;
          target.enabled = false;
          state.config.probe_targets_customized = true;
          await saveCurrentConfig();
          state.lastProbesSig = null;
          renderServiceProbes();
          showUndoToast({
            message: t('toasts.probeRemoved', { name: removedName }),
            type: 'info',
            originTab: 'home',
            onUndo: async () => {
              const current = state.config?.probe_targets?.find((p) => p.id === removedId);
              if (!current) return;
              current.enabled = true;
              state.config.probe_targets_customized = prevCustomized;
              await saveCurrentConfig();
              state.lastProbesSig = null;
              renderServiceProbes();
            },
          });
        }
      });
    });
  }

  function updateProbePickerStates() {
    const grid = document.getElementById('probe-picker-grid');
    const countBadge = document.getElementById('probe-picker-count');
    if (!grid || !state.config) return;

    const optionals = state.config.probe_targets.filter((pt) => !pt.required);
    const activeExtra = optionals.filter((pt) => pt.enabled).length;
    if (countBadge) {
      countBadge.textContent =
        activeExtra > 0
          ? t('probePicker.addedCount', { count: activeExtra })
          : t('probePicker.noneAdded');
    }

    optionals.forEach((pt) => {
      const btn = grid.querySelector(`button[data-picker-id="${CSS.escape(pt.id)}"]`);
      if (!btn) return;
      const inLists = isProbeTargetInLists(state.config, pt);
      btn.classList.toggle('is-selected', Boolean(pt.enabled));
      btn.classList.toggle('is-list-off', !inLists);
      btn.setAttribute('aria-pressed', String(Boolean(pt.enabled)));
    });
  }

  function renderProbePickerModal() {
    const grid = document.getElementById('probe-picker-grid');
    const countBadge = document.getElementById('probe-picker-count');
    if (!grid || !state.config) return;

    const optionals = state.config.probe_targets.filter((pt) => !pt.required);
    const activeExtra = optionals.filter((pt) => pt.enabled).length;
    if (countBadge) {
      countBadge.textContent =
        activeExtra > 0
          ? t('probePicker.addedCount', { count: activeExtra })
          : t('probePicker.noneAdded');
    }

    grid.innerHTML = '';
    optionals.forEach((pt) => {
      const iconMeta = getProbeIconMeta(pt.id);
      const inLists = isProbeTargetInLists(state.config, pt);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.dataset.pickerId = pt.id;
      btn.className = `probe-picker-item${pt.enabled ? ' is-selected' : ''}${inLists ? '' : ' is-list-off'}`;
      btn.setAttribute('aria-pressed', String(Boolean(pt.enabled)));
      btn.innerHTML = `
        <span class="service-brand-icon ${iconMeta.tone}" aria-hidden="true">${iconMeta.svg}</span>
        <span class="probe-picker-item-info">
          <span class="probe-picker-item-name">${escapeHtml(pt.name)}</span>
          ${!inLists ? `<span class="probe-picker-item-sub">${escapeHtml(t('probePicker.offInLists'))}</span>` : ''}
        </span>
        <span class="probe-picker-check" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
        </span>
      `;
      btn.addEventListener('click', () => {
        if (!state.config) return;
        const target = state.config.probe_targets.find((p) => p.id === pt.id);
        if (!target || target.required) return;
        const nextEnabled = !target.enabled;
        target.enabled = nextEnabled;
        state.config.probe_targets_customized = true;
        updateProbePickerStates();
        state.lastProbesSig = null;
        renderServiceProbes();
        saveCurrentConfig();
        if (nextEnabled) {
          probeSingleService(target.id);
        }
      });
      grid.appendChild(btn);
    });
  }

  function openProbePickerModal() {
    if (!state.config) return;
    renderProbePickerModal();
    openModal('modal-probe-picker');
  }

  function renderServiceProbes() {
    const grid = document.getElementById('services-grid');
    if (!grid || !state.config) return;
    renderProbeRetuneHint();

    const enabledTargets = state.config.probe_targets.filter((pt) => pt.enabled);
    const hasAnyOptional = state.config.probe_targets.some((pt) => !pt.required);
    const hasAvailableOptional = state.config.probe_targets.some((pt) => !pt.required && !pt.enabled);
    const activeLang = window.I18nManager?.getLanguage() || 'ru';
    const sig =
      activeLang +
      '|' +
      (hasAnyOptional ? (hasAvailableOptional ? 'add' : 'manage') : 'none') +
      '|' +
      enabledTargets
        .map((pt) => {
          const res = state.serviceProbes.get(pt.id);
          const inLists = isProbeTargetInLists(state.config, pt) ? 1 : 0;
          const busy = state.probingSingleIds.has(pt.id) ? 1 : 0;
          return `${pt.id}:${pt.name}:${inLists}:${busy}:${res ? `${res.reachable ? 1 : 0}:${res.latency_ms ?? ''}:${res.error || ''}` : '-'}`;
        })
        .join('|');
    const expectedCount = enabledTargets.length + (hasAnyOptional ? 1 : 0);
    if (sig === state.lastProbesSig && grid.childElementCount === expectedCount) {
      return;
    }
    state.lastProbesSig = sig;
    grid.innerHTML = '';

    enabledTargets.forEach((pt) => {
      const res = state.serviceProbes.get(pt.id);
      const inLists = isProbeTargetInLists(state.config, pt);
      const isProbing = state.probingSingleIds.has(pt.id);
      const dotClass = !res || isProbing ? '' : res.reachable ? 'ok' : 'fail';
      const metaClass = !inLists ? 'off-lists' : !res || isProbing ? '' : res.reachable ? 'ok' : 'fail';

      const msUnit = t('home.msUnit');
      let metaText;
      if (isProbing) {
        metaText = t('home.serviceCheckingOne');
      } else if (!inLists) {
        metaText = res?.reachable
          ? `${t('home.serviceOffLists')} · ${res.latency_ms ?? 0} ${msUnit}`
          : t('home.serviceOffLists');
      } else if (!res) {
        metaText = t('home.serviceIdle');
      } else if (res.reachable) {
        metaText = `${res.latency_ms ?? 0} ${msUnit} · ${t('home.serviceOk')}`;
      } else {
        metaText = formatProbeError(res.error);
      }

      const iconMeta = getProbeIconMeta(pt.id);
      const chip = document.createElement('div');
      chip.className = `service-chip${inLists ? '' : ' is-list-disabled'}${isProbing ? ' is-probing' : ''}`;
      chip.dataset.probeId = pt.id;
      if (!inLists) {
        chip.dataset.tooltip = t('home.serviceOffListsTooltip');
      }
      const statusIndicatorHtml = !inLists
        ? `<span class="service-off-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="9"></circle>
              <line x1="5.6" y1="5.6" x2="18.4" y2="18.4"></line>
            </svg>
          </span>`
        : `<span class="service-dot ${dotClass}"></span>`;

      chip.innerHTML = `
        <div class="service-chip-top">
          <span class="service-brand-icon ${iconMeta.tone}" aria-hidden="true">${iconMeta.svg}</span>
          <span class="service-name">${escapeHtml(pt.name)}</span>
          ${statusIndicatorHtml}
        </div>
        <span class="service-meta ${metaClass}">${escapeHtml(metaText)}</span>
      `;
      chip.addEventListener('contextmenu', (e) => {
        e.preventDefault();
        e.stopPropagation();
        showServiceProbeContextMenu(pt, e.clientX, e.clientY);
      });
      grid.appendChild(chip);
    });

    if (hasAnyOptional) {
      const addCard = document.createElement('button');
      addCard.type = 'button';
      addCard.className = 'service-chip service-chip-add';
      addCard.dataset.tooltip = t(
        hasAvailableOptional ? 'home.addServiceTooltip' : 'home.manageServicesTooltip'
      );
      const iconSvg = hasAvailableOptional
        ? `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="12" y1="5" x2="12" y2="19"></line>
              <line x1="5" y1="12" x2="19" y2="12"></line>
            </svg>`
        : `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="4" y1="21" x2="4" y2="14"></line>
              <line x1="4" y1="10" x2="4" y2="3"></line>
              <line x1="12" y1="21" x2="12" y2="12"></line>
              <line x1="12" y1="8" x2="12" y2="3"></line>
              <line x1="20" y1="21" x2="20" y2="16"></line>
              <line x1="20" y1="12" x2="20" y2="3"></line>
              <line x1="1" y1="14" x2="7" y2="14"></line>
              <line x1="9" y1="8" x2="15" y2="8"></line>
              <line x1="17" y1="16" x2="23" y2="16"></line>
            </svg>`;
      const labelText = t(hasAvailableOptional ? 'home.addServiceCard' : 'home.manageServicesCard');
      addCard.innerHTML = `
        <span class="service-add-inner">
          <span class="service-add-icon" aria-hidden="true">${iconSvg}</span>
          <span class="service-add-label">${escapeHtml(labelText)}</span>
        </span>
      `;
      addCard.addEventListener('click', () => openProbePickerModal());
      grid.appendChild(addCard);
    }

    snapshotGridFlip(grid);
  }

  function renderStrategiesTab() {
    const container = document.getElementById('strategies-list');
    if (!container || !state.config) return;
    container.innerHTML = '';

    const retuneRequired = needsMandatoryRetune();
    const bannerStratRetune = document.getElementById('banner-strat-retune-required');
    if (bannerStratRetune) {
      bannerStratRetune.classList.toggle('hidden', !(retuneRequired && !state.benchmarkRunning));
    }
    const btnStratRetune = document.getElementById('btn-strat-retune-required');
    if (btnStratRetune) {
      btnStratRetune.disabled = !state.driverStatus?.installed || state.driverInstalling || state.benchmarkRunning;
    }

    const btnBench = document.getElementById('btn-strat-benchmark');
    if (btnBench) {
      btnBench.disabled = !state.driverStatus?.installed || state.driverInstalling || state.benchmarkRunning;
    }

    const btnPing = document.getElementById('btn-strat-refresh-ping');
    if (btnPing) {
      btnPing.disabled =
        state.stratPingRefreshing || state.benchmarkRunning || state.driverInstalling;
      btnPing.classList.toggle('is-spinning', state.stratPingRefreshing);
      const labelEl = btnPing.querySelector('span');
      if (labelEl) {
        labelEl.textContent = state.stratPingRefreshing
          ? t('strategies.refreshingPing')
          : t('strategies.refreshPing');
      }
    }

    state.config.strategies.forEach((s) => {
      const isSelected = s.id === state.config.active_strategy_id;
      const originBadge = s.auto_generated
        ? `<span class="badge badge-success">${escapeHtml(t('strategies.autoBadge'))}</span>`
        : '';

      const scoreBadge =
        s.last_score !== null && s.last_score !== undefined
          ? `<span class="badge ${s.last_score >= 70 ? 'badge-success' : s.last_score > 0 ? 'badge-warn' : 'badge-danger'}">${s.last_score}%${s.last_latency_ms ? ` · ${s.last_latency_ms} ${escapeHtml(t('home.msUnit'))}` : ''}</span>`
          : '';

      const routeBadges = Array.isArray(s.route_overrides) && s.route_overrides.length > 0
        ? `<div class="strategy-tags">${s.route_overrides
            .map((ov) => {
              const svc =
                ov.service_key === 'youtube'
                  ? 'YouTube'
                  : ov.service_key === 'discord'
                    ? 'Discord'
                    : ov.service_key === 'cloudflare'
                      ? 'Cloudflare'
                      : ov.service_key;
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
          ${!isSelected ? `<button class="btn-primary btn-sm" data-select-strat="${escapeHtml(s.id)}" type="button"${retuneRequired || state.benchmarkRunning ? ' disabled' : ''}>${escapeHtml(t('strategies.selectBtn'))}</button>` : ''}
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

    const reduceMotion = prefersReducedMotion();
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
      const allIpRules = state.config.ip_rules || [];
      const rules = allIpRules.filter(
        (r) => !q || r.cidr.toLowerCase().includes(q) || r.label.toLowerCase().includes(q)
      );
      const allIpGroups = state.config.ip_groups || [];
      const ipGroups = allIpGroups.filter((g) => {
        if (!q) return true;
        return (
          g.name.toLowerCase().includes(q) ||
          getIpGroupName(g).toLowerCase().includes(q) ||
          g.description.toLowerCase().includes(q) ||
          getIpGroupDesc(g).toLowerCase().includes(q) ||
          (g.subgroups || []).some(
            (sub) =>
              sub.name.toLowerCase().includes(q) ||
              getIpSubgroupName(sub).toLowerCase().includes(q) ||
              sub.cidr.toLowerCase().includes(q)
          )
        );
      });

      if (q && rules.length === 0 && ipGroups.length === 0) {
        body.innerHTML = `<div class="card empty-state"><div>${escapeHtml(
          t('lists.emptySearch', { query: state.listSearch.trim() })
        )}</div><button class="btn-secondary btn-sm empty-state-action" data-reset-lists-search="1" type="button">${escapeHtml(
          t('lists.resetSearch')
        )}</button></div>`;
        return;
      }

      if (!q || rules.length > 0) {
        const ipUserSecKey = 'ip:user';
        const ipUserCollapsed = !q && state.collapsedListSections.has(ipUserSecKey);
        const activeIpCount = allIpRules.filter((r) => r.enabled).length;
        const sec = document.createElement('div');
        sec.className = `lists-section${ipUserCollapsed ? ' is-collapsed' : ''}`;
        sec.dataset.listSection = ipUserSecKey;
        sec.innerHTML = `
          <div class="lists-section-head">
            <button class="lists-section-toggle" type="button" data-toggle-list-section="${escapeHtml(ipUserSecKey)}" aria-expanded="${String(!ipUserCollapsed)}">
              <div class="lists-section-title-group">
                <svg class="lists-section-chevron" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <polyline points="6 9 12 15 18 9"></polyline>
                </svg>
                <h3 class="lists-section-title">${escapeHtml(t('lists.sectionUserIpRules'))}</h3>
                <span class="badge">${rules.length}</span>
              </div>
              ${
                allIpRules.length > 0
                  ? `<span class="lists-section-meta" data-section-meta="ip">${escapeHtml(
                      t('lists.enabledOfTotal', { active: activeIpCount, total: allIpRules.length })
                    )}</span>`
                  : ''
              }
            </button>
          </div>
        `;

        const secBody = document.createElement('div');
        secBody.className = 'lists-section-body';
        const secInner = document.createElement('div');
        secInner.className = 'lists-section-inner';
        const wrap = document.createElement('div');
        wrap.className = 'sites-grid';
        if (rules.length === 0) {
          wrap.innerHTML = `<div class="card empty-state">${escapeHtml(t('lists.emptyIpRules'))}</div>`;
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
        secInner.appendChild(wrap);
        secBody.appendChild(secInner);
        sec.appendChild(secBody);
        body.appendChild(sec);
      }

      if (ipGroups.length > 0) {
        const ipGrpSecKey = 'ip:groups';
        const ipGrpCollapsed = !q && state.collapsedListSections.has(ipGrpSecKey);
        const activeIpGrpCount = allIpGroups.filter((g) => g.enabled).length;
        const grpSection = document.createElement('div');
        grpSection.className = `lists-section${ipGrpCollapsed ? ' is-collapsed' : ''}`;
        grpSection.dataset.listSection = ipGrpSecKey;
        grpSection.innerHTML = `
          <div class="lists-section-head">
            <button class="lists-section-toggle" type="button" data-toggle-list-section="${escapeHtml(ipGrpSecKey)}" aria-expanded="${String(!ipGrpCollapsed)}">
              <div class="lists-section-title-group">
                <svg class="lists-section-chevron" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <polyline points="6 9 12 15 18 9"></polyline>
                </svg>
                <h3 class="lists-section-title">${escapeHtml(t('lists.sectionBuiltinIpGroups'))}</h3>
                <span class="badge">${ipGroups.length}</span>
              </div>
              <span class="lists-section-meta" data-section-meta="ip-groups">${escapeHtml(
                t('lists.enabledOfTotal', { active: activeIpGrpCount, total: allIpGroups.length })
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

        ipGroups.forEach((g) => {
          const isExclude = g.list_kind === 'exclude';
          const subs = Array.isArray(g.subgroups) ? g.subgroups : [];
          const expanded = state.expandedGroups.has(g.id);
          const activeSubCount = subs.filter((s) => s.enabled).length;
          const expandLabel = expanded
            ? t('lists.collapseDomains')
            : t('lists.expandSubnets', { active: activeSubCount, total: subs.length });

          const innerDrawerHtml = `<div class="subgroups-drawer">${subs
            .map(
              (sub) => `
                <div class="subgroup-row${!g.enabled || !sub.enabled ? ' is-muted' : ''}" data-ip-subgroup-id="${escapeHtml(sub.id)}">
                  <div class="subgroup-left">
                    <span class="subgroup-icon-box" aria-hidden="true">${SVG_BRAND.ipNode}</span>
                    <div class="subgroup-info">
                      <div class="subgroup-name-row">
                        <span class="subgroup-name">${escapeHtml(getIpSubgroupName(sub))}</span>
                        <span class="site-domain-code">${escapeHtml(sub.cidr)}</span>
                      </div>
                    </div>
                  </div>
                  <label class="toggle-switch">
                    <input type="checkbox" data-toggle-ip-subgroup="${escapeHtml(g.id)}:${escapeHtml(sub.id)}" ${sub.enabled ? 'checked' : ''} ${!g.enabled ? 'disabled' : ''} />
                    <span class="toggle-slider"></span>
                  </label>
                </div>
              `
            )
            .join('')}</div>`;

          const card = document.createElement('div');
          card.className = `site-card${g.enabled ? '' : ' is-disabled'}${expanded ? ' is-expanded' : ''}`;
          card.dataset.ipGroupCard = g.id;
          card.innerHTML = `
            <div class="site-card-top">
              <div class="site-card-left is-clickable" data-expand-ip-group="${escapeHtml(g.id)}">
                <div class="site-icon-box ${isExclude ? 'is-exclude' : 'is-ip'}" aria-hidden="true">${isExclude ? SVG_BRAND.shield : SVG_BRAND.ipNode}</div>
                <div class="site-info">
                  <div class="site-title-row">
                    <span class="site-title">${escapeHtml(getIpGroupName(g))}</span>
                    <span class="badge ${isExclude ? 'badge-warn' : 'badge-primary'}">${escapeHtml(
                      isExclude ? t('lists.tabExclude') : t('lists.tabInclude')
                    )}</span>
                    <span class="badge" data-ip-group-count-badge="${escapeHtml(g.id)}">${escapeHtml(
                      t('lists.subnetsCount', { count: activeSubCount })
                    )}</span>
                  </div>
                  <div class="site-sub">${escapeHtml(getIpGroupDesc(g))}</div>
                </div>
              </div>
              <div class="site-card-controls">
                <button class="btn-secondary btn-sm expand-btn${expanded ? ' is-open' : ''}" data-expand-ip-group="${escapeHtml(g.id)}" type="button"><span data-ip-group-expand-label="${escapeHtml(g.id)}">${escapeHtml(expandLabel)}</span>${CHEVRON_DOWN_SVG}</button>
                <label class="toggle-switch">
                  <input type="checkbox" data-toggle-ip-group="${escapeHtml(g.id)}" ${g.enabled ? 'checked' : ''} />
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
                  <div class="subgroup-row${!g.enabled || !sub.enabled ? ' is-muted' : ''}" data-subgroup-id="${escapeHtml(sub.id)}">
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
      descKey: 'adblock.presetAdguardDesc',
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
    const abSources = (state.config.adblock_sources || []).filter(
      (s) => !state.pendingDeleteAdblockSources.has(s.id)
    );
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
            <div class="adblock-preset-desc">${escapeHtml(t(p.descKey))}</div>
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

    const visibleSources = (state.config.sources || []).filter(
      (s) => !state.pendingDeleteSources.has(s.id)
    );

    if (visibleSources.length === 0) {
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

    visibleSources.forEach((src) => {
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

  const activeDiagFlipAnims = new Set();

  function renderDiagnosticsTab(forceRebuild = false) {
    const checksGrid = document.getElementById('diag-checks-grid');
    const issuesSection = document.getElementById('diag-issues-section');
    const issuesGrid = document.getElementById('diag-issues-grid');
    const issuesCountEl = document.getElementById('diag-issues-count');
    const okHeading = document.getElementById('diag-ok-heading');

    if (checksGrid) {
      const checks = state.diagnostics?.checks || [];
      const checksSig = checks.length > 0
        ? checks.map((chk) => `${chk.id}|${chk.status}|${chk.title}|${chk.detail}`).join('||')
        : 'skeleton';

      if (forceRebuild || checksSig !== state.lastDiagChecksSig || (checksGrid.childElementCount === 0 && (!issuesGrid || issuesGrid.childElementCount === 0))) {
        const reduceMotion = prefersReducedMotion();
        const firstRects = new Map();
        const wasIssuesHidden = issuesSection ? issuesSection.classList.contains('hidden') : true;

        if (!reduceMotion && checks.length > 0) {
          for (const anim of activeDiagFlipAnims) {
            try {
              anim.cancel();
            } catch (_) {}
          }
          activeDiagFlipAnims.clear();

          [issuesGrid, checksGrid].forEach((g) => {
            if (!g || g.offsetParent === null) return;
            g.querySelectorAll('.diag-card[data-check-id]').forEach((card) => {
              const id = card.dataset.checkId;
              if (!id) return;
              const r = card.getBoundingClientRect();
              if (r.width > 0 && r.height > 0) {
                firstRects.set(id, r);
              }
            });
          });
        }

        state.lastDiagChecksSig = checksSig;
        checksGrid.innerHTML = '';
        if (issuesGrid) issuesGrid.innerHTML = '';

        if (checks.length > 0) {
          const statusRank = { error: 0, warn: 1 };
          const issueChecks = checks
            .filter((chk) => chk.status !== 'ok')
            .sort((a, b) => (statusRank[a.status] ?? 2) - (statusRank[b.status] ?? 2));
          const okChecks = checks.filter((chk) => chk.status === 'ok');

          const hasIssues = issueChecks.length > 0;
          if (issuesSection) {
            issuesSection.classList.toggle('hidden', !hasIssues);
            if (hasIssues && wasIssuesHidden && !reduceMotion) {
              issuesSection.classList.remove('is-revealing');
              void issuesSection.offsetWidth;
              issuesSection.classList.add('is-revealing');
            }
          }
          if (issuesCountEl) {
            issuesCountEl.textContent = String(issueChecks.length);
            const hasError = issueChecks.some((c) => c.status === 'error');
            issuesCountEl.className = `badge ${hasError ? 'badge-danger' : 'badge-warn'}`;
          }
          if (okHeading) {
            okHeading.classList.toggle('hidden', okChecks.length === 0);
          }

          issueChecks.forEach((chk) => {
            const card = document.createElement('div');
            card.className = `diag-card is-issue is-${escapeHtml(chk.status)}`;
            card.dataset.checkId = chk.id || chk.title;
            card.innerHTML = `
              <span class="diag-indicator ${escapeHtml(chk.status)}"></span>
              <div class="diag-card-body">
                <div class="diag-title">${escapeHtml(chk.title)}</div>
                <div class="diag-detail">${escapeHtml(chk.detail)}</div>
              </div>
            `;
            (issuesGrid || checksGrid).appendChild(card);
          });

          okChecks.forEach((chk) => {
            const card = document.createElement('div');
            card.className = 'diag-card is-ok-slim';
            card.dataset.checkId = chk.id || chk.title;
            card.innerHTML = `
              <span class="diag-indicator ok"></span>
              <div class="diag-card-body">
                <div class="diag-title">${escapeHtml(chk.title)}</div>
              </div>
            `;
            checksGrid.appendChild(card);
          });

          if (!reduceMotion && firstRects.size > 0) {
            [issuesGrid, checksGrid].forEach((g) => {
              if (!g || g.offsetParent === null) return;
              g.querySelectorAll('.diag-card[data-check-id]').forEach((card) => {
                const id = card.dataset.checkId;
                const first = id ? firstRects.get(id) : null;
                if (!first) return;
                const last = card.getBoundingClientRect();
                const dx = first.left - last.left;
                const dy = first.top - last.top;
                if (Math.abs(dx) < 1 && Math.abs(dy) < 1) return;
                const anim = card.animate(
                  [
                    { transform: `translate3d(${dx}px, ${dy}px, 0)` },
                    { transform: 'translate3d(0, 0, 0)' },
                  ],
                  {
                    duration: 360,
                    easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
                  }
                );
                activeDiagFlipAnims.add(anim);
                anim.onfinish = () => activeDiagFlipAnims.delete(anim);
                anim.oncancel = () => activeDiagFlipAnims.delete(anim);
              });
            });
          }
        } else {
          if (issuesSection) issuesSection.classList.add('hidden');
          if (okHeading) okHeading.classList.remove('hidden');
          for (let i = 0; i < 5; i++) {
            const skel = document.createElement('div');
            skel.className = 'diag-card is-ok-slim is-skeleton';
            skel.setAttribute('aria-hidden', 'true');
            skel.innerHTML = `
              <span class="skeleton-dot"></span>
              <div class="diag-card-body">
                <div class="skeleton-line w-title"></div>
              </div>
            `;
            checksGrid.appendChild(skel);
          }
        }
        snapshotGridFlip(checksGrid);
        if (issuesGrid) snapshotGridFlip(issuesGrid);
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
        await saveCurrentConfig();
      }
    );

    const setAutoUpdate = document.getElementById('set-auto-update');
    if (setAutoUpdate) setAutoUpdate.checked = state.config.auto_update !== false;

    const autostartOn = Boolean(state.config.autostart);
    const setAutostart = document.getElementById('set-autostart');
    if (setAutostart) setAutostart.checked = autostartOn;
    document.getElementById('set-auto-start-bypass').checked = Boolean(state.config.auto_start_bypass);
    const setAutoPauseVpn = document.getElementById('set-auto-pause-on-vpn');
    if (setAutoPauseVpn) setAutoPauseVpn.checked = Boolean(state.config.auto_pause_on_vpn);
    const minTrayOn = state.config.close_action !== 'quit';
    const setMinTray = document.getElementById('set-minimize-to-tray');
    if (setMinTray) setMinTray.checked = minTrayOn;
    const setTrayStatusIcon = document.getElementById('set-tray-status-icon');
    if (setTrayStatusIcon) setTrayStatusIcon.checked = Boolean(state.config.show_tray_status_icon);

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
    const setYoutubeWs = document.getElementById('set-youtube-ws');
    if (setYoutubeWs) setYoutubeWs.checked = Boolean(state.config.youtube_ws_enabled);
    const setDoh = document.getElementById('set-doh-enabled');
    const dohOn = state.config.doh_enabled !== false;
    if (setDoh) setDoh.checked = dohOn;
    const rowDoh = document.getElementById('row-doh-provider');
    rowDoh?.classList.toggle('is-row-muted', !dohOn);
    const dohTrigger = rowDoh?.querySelector('.dropdown-trigger');
    if (dohTrigger) dohTrigger.disabled = !dohOn;
    document.getElementById('set-game-ports').value = state.config.game_filter_ports || '1024-65535';
    const setTgPort = document.getElementById('set-tg-proxy-port');
    if (setTgPort) setTgPort.value = String(state.config.tg_proxy_port || 1080);

    syncSettingsPaneHeading();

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
        await saveCurrentConfig();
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
        await saveCurrentConfig();
      }
    );

    registerDropdown(
      'dd-auto-sync-sources',
      'dd-auto-sync-sources-label',
      [
        { value: 'manual', label: t('settings.autoSyncManual') },
        { value: 'on_startup', label: t('settings.autoSyncOnStartup') },
      ],
      state.config.auto_sync_sources || 'manual',
      async (val) => {
        state.config.auto_sync_sources = val;
        await saveCurrentConfig();
      }
    );

    updateVersionBadges();
    const aboutUpdateDot = document.getElementById('settings-about-update-dot');
    if (aboutUpdateDot) {
      aboutUpdateDot.classList.toggle('hidden', !Boolean(state.updateInfo?.has_update));
    }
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

  const SETTINGS_TAB_HEADING_KEYS = {
    appearance: 'settings.appearanceSection',
    startup: 'settings.startupSection',
    network: 'settings.engineSection',
    data: 'settings.dataSection',
    about: 'settings.tabAbout',
  };

  function syncSettingsPaneHeading() {
    const tab = state.settingsTab || 'appearance';
    const headerEl = document.getElementById('settings-main-header');
    const titleEl = document.getElementById('settings-pane-heading');
    const isAbout = tab === 'about';
    if (headerEl) headerEl.classList.toggle('is-about', isAbout);
    if (titleEl) {
      titleEl.classList.toggle('hidden', isAbout);
      const key = SETTINGS_TAB_HEADING_KEYS[tab] || 'settings.appearanceSection';
      titleEl.textContent = t(key);
    }
  }

  function renderAll() {
    renderHomeTab();
    renderStrategiesTab();
    renderListsTab();
    renderAdblockTab();
    renderSourcesTab();
    renderDiagnosticsTab(true);
    renderHelpTab();
    renderSettingsModal();
    if (state.welcomeOpen) {
      syncWelcomeUiState();
    }
  }

  const HELP_ITEM_META = {
    'youtube-slow': {
      cat: 'services',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="7.5 4.5 19.5 12 7.5 19.5 7.5 4.5"></polygon></svg>',
      actions: [
        { key: 'settings-network', labelKey: 'help.actionNetworkSettings' },
        { key: 'strategies', labelKey: 'help.actionStrategies' },
      ],
    },
    'discord-voice': {
      cat: 'services',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 18v-6a9 9 0 0 1 18 0v6"></path><path d="M21 19a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3z"></path><path d="M3 19a2 2 0 0 0 2 2h1a2 2 0 0 0 2-2v-3a2 2 0 0 0-2-2H3z"></path></svg>',
      actions: [{ key: 'strategies', labelKey: 'help.actionStrategies' }],
    },
    'mobile-tethering': {
      cat: 'network',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="3" width="12" height="18" rx="2" ry="2"></rect><line x1="12" y1="17.5" x2="12.01" y2="17.5"></line></svg>',
      actions: [{ key: 'strategies', labelKey: 'help.actionStrategies' }],
    },
    'site-not-opening': {
      cat: 'network',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path></svg>',
      actions: [{ key: 'lists-include', labelKey: 'help.actionLists' }],
    },
    'ru-sites-issue': {
      cat: 'network',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="m9 12 2 2 4-4"></path></svg>',
      actions: [{ key: 'lists-exclude', labelKey: 'help.actionExclusions' }],
    },
    'telegram-issue': {
      cat: 'services',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"></line><polygon points="22 2 15 22 11 13 2 9 22 2"></polygon></svg>',
      actions: [{ key: 'home', labelKey: 'help.actionHome' }],
    },
    'start-error-conflicts': {
      cat: 'issues',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>',
      actions: [{ key: 'diagnostics', labelKey: 'help.actionDiagnostics' }],
    },
    'vpn-compatibility': {
      cat: 'issues',
      icon: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>',
      actions: [],
    },
  };

  const HELP_DEFAULT_ICON =
    '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>';

  const HELP_ACTION_ARROW_SVG =
    '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="5" y1="12" x2="19" y2="12"></line><polyline points="12 5 19 12 12 19"></polyline></svg>';

  function getLocalizedHelpData() {
    const lang = window.I18nManager ? window.I18nManager.getLanguage() : 'ru';
    const root = window.OPENWAY_LOCALES || {};
    return root[lang]?.help || root.ru?.help || { items: [] };
  }

  function openHelpModal() {
    if (
      isModalVisible('modal-welcome') ||
      isModalVisible('modal-confirm') ||
      isModalVisible('modal-app-update') ||
      isModalVisible('modal-site-meta') ||
      isModalVisible('modal-probe-picker')
    ) {
      return;
    }
    if (isModalVisible('modal-settings')) {
      closeModal('modal-settings');
    }
    renderHelpTab();
    openModal('modal-help');
  }

  function toggleHelpModal() {
    if (isModalVisible('modal-help')) {
      closeModal('modal-help');
    } else {
      openHelpModal();
    }
  }

  function renderHelpTab(options = {}) {
    const listWrap = document.getElementById('help-faq-list');
    if (!listWrap) return;

    const help = getLocalizedHelpData();
    const allItems = help.items || [];
    const activeCat = state.helpCategory || 'all';

    const catCounts = { all: allItems.length, services: 0, network: 0, issues: 0 };
    allItems.forEach((item) => {
      const cat = (HELP_ITEM_META[item.id] || { cat: 'issues' }).cat;
      if (Object.prototype.hasOwnProperty.call(catCounts, cat)) {
        catCounts[cat] += 1;
      }
    });
    document.querySelectorAll('#help-filter-pills [data-help-cat-count]').forEach((el) => {
      const cat = el.dataset.helpCatCount;
      if (cat && Object.prototype.hasOwnProperty.call(catCounts, cat)) {
        el.textContent = String(catCounts[cat]);
      }
    });

    const reduceMotion = prefersReducedMotion();
    const shouldFlip = Boolean(options.flip && !reduceMotion);
    const firstSnapshots = new Map();

    if (shouldFlip) {
      for (const anim of activeHelpFlipAnims) {
        try {
          anim.cancel();
        } catch (_) {}
      }
      activeHelpFlipAnims.clear();

      listWrap.querySelectorAll('.help-faq-item[data-help-id]').forEach((card) => {
        const id = card.dataset.helpId;
        if (!id) return;
        const rect = card.getBoundingClientRect();
        firstSnapshots.set(id, {
          rect,
          width: rect.width,
          height: rect.height,
          clone: card.cloneNode(true),
        });
      });
    }

    const items = allItems.filter((item) => {
      const meta = HELP_ITEM_META[item.id] || { cat: 'issues' };
      return activeCat === 'all' || meta.cat === activeCat;
    });

    listWrap.innerHTML = '';

    items.forEach((item) => {
      const meta = HELP_ITEM_META[item.id] || { cat: 'issues', icon: HELP_DEFAULT_ICON, actions: [] };
      const isOpen = state.helpOpenIds.has(item.id);
      const card = document.createElement('div');
      card.className = `help-faq-item${isOpen ? ' is-open' : ''}`;
      card.dataset.helpId = item.id;

      const stepsHtml = (item.steps || [])
        .map((step) => `<li><span>${escapeHtml(step)}</span></li>`)
        .join('');

      const actionsHtml =
        meta.actions && meta.actions.length
          ? `<div class="help-faq-actions">${meta.actions
              .map(
                (act) =>
                  `<button type="button" class="btn-secondary btn-sm help-faq-action-btn" data-help-action="${escapeHtml(act.key)}"><span>${escapeHtml(t(act.labelKey))}</span>${HELP_ACTION_ARROW_SVG}</button>`
              )
              .join('')}</div>`
          : '';

      card.innerHTML = `
        <button class="help-faq-trigger" type="button" aria-expanded="${isOpen ? 'true' : 'false'}">
          <div class="help-faq-trigger-left">
            <span class="help-faq-icon" aria-hidden="true">${meta.icon || HELP_DEFAULT_ICON}</span>
            <div class="help-faq-head-text">
              <span class="help-faq-question">${escapeHtml(item.question)}</span>
              <span class="help-faq-summary">${escapeHtml(item.summary)}</span>
            </div>
          </div>
          ${CHEVRON_DOWN_SVG}
        </button>
        <div class="help-faq-collapse" aria-hidden="${isOpen ? 'false' : 'true'}">
          <div class="help-faq-body">
            <ol class="help-faq-steps">${stepsHtml}</ol>
            ${actionsHtml}
          </div>
        </div>
      `;
      listWrap.appendChild(card);
    });

    if (options.resetScroll) {
      const modalBody = document.getElementById('help-modal-body');
      if (modalBody) modalBody.scrollTop = 0;
    }

    if (shouldFlip && firstSnapshots.size > 0) {
      const FLIP_EASE = 'cubic-bezier(0.23, 1, 0.32, 1)';
      const ENTER_STAGGER_MS = [0, 20, 40, 60, 80, 100];
      const trackAnim = (anim) => {
        if (!anim) return;
        activeHelpFlipAnims.add(anim);
        const done = () => activeHelpFlipAnims.delete(anim);
        anim.onfinish = done;
        anim.oncancel = done;
      };

      const nextListRect = listWrap.getBoundingClientRect();
      const nextCards = Array.from(listWrap.querySelectorAll('.help-faq-item[data-help-id]'));
      const nextIds = new Set(nextCards.map((c) => c.dataset.helpId));

      firstSnapshots.forEach((snap, id) => {
        if (nextIds.has(id)) return;
        const ghost = snap.clone;
        ghost.classList.add('help-faq-flip-ghost');
        ghost.removeAttribute('data-help-id');
        ghost.style.left = `${Math.round(snap.rect.left - nextListRect.left)}px`;
        ghost.style.top = `${Math.round(snap.rect.top - nextListRect.top)}px`;
        ghost.style.width = `${Math.round(snap.width)}px`;
        ghost.style.height = `${Math.round(snap.height)}px`;
        listWrap.appendChild(ghost);
        if (typeof ghost.animate === 'function') {
          const anim = ghost.animate(
            [
              { opacity: 1, transform: 'translate3d(0, 0, 0) scale(1)' },
              { opacity: 0, transform: 'translate3d(0, 0, 0) scale(0.95)' },
            ],
            { duration: 150, easing: FLIP_EASE, fill: 'forwards' }
          );
          anim.onfinish = () => {
            ghost.remove();
            activeHelpFlipAnims.delete(anim);
          };
          anim.oncancel = () => {
            ghost.remove();
            activeHelpFlipAnims.delete(anim);
          };
          activeHelpFlipAnims.add(anim);
        } else {
          ghost.remove();
        }
      });

      let enterIdx = 0;
      nextCards.forEach((card) => {
        if (typeof card.animate !== 'function') return;
        const id = card.dataset.helpId;
        const first = firstSnapshots.get(id);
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
  }

  async function navigateToTab(tab) {
    if (!tab) return;
    closeAllDropdowns();
    hideContextMenu();
    state.activeTab = tab;
    document.querySelectorAll('#main-nav .nav-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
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
      snapshotGridFlip(document.getElementById('diag-issues-grid'));
      await refreshDiagnostics(false);
    }
  }

  async function refreshActiveStrategyPing() {
    if (!invoke || !state.config || state.stratPingRefreshing || state.benchmarkRunning) return;
    if (!state.snapshot?.running) {
      showToast(t('strategies.refreshPingNeedBypass'), 'info');
      return;
    }

    state.stratPingRefreshing = true;
    renderStrategiesTab();
    try {
      const results = await invoke('probe_services_cmd');
      if (Array.isArray(results) && results.length > 0) {
        state.serviceProbes.clear();
        results.forEach((r) => state.serviceProbes.set(r.id, r));
        renderServiceProbes();

        const total = results.length;
        const reachable = results.filter((r) => r.reachable).length;
        const score = Math.round((reachable * 100) / total);
        const lats = results
          .filter((r) => r.reachable)
          .map((r) => r.tcp_rtt_ms ?? r.latency_ms)
          .filter((v) => typeof v === 'number' && v > 0);
        const avgMs = lats.length > 0
          ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length)
          : null;

        const activeStrat = state.config.strategies.find(
          (s) => s.id === state.config.active_strategy_id
        );
        if (activeStrat) {
          activeStrat.last_score = score;
          activeStrat.last_latency_ms = avgMs;
          await saveCurrentConfig();
        }
        showToast(
          avgMs
            ? t('strategies.refreshPingDone', { score, ms: avgMs })
            : t('strategies.refreshPingDoneNoMs', { score }),
          score >= 70 ? 'success' : 'info'
        );
      }
    } catch (err) {
      showToast(formatUserError(err), 'error');
    } finally {
      state.stratPingRefreshing = false;
      renderStrategiesTab();
      renderHomeTab();
    }
  }

  function prefersReducedMotion() {
    return Boolean(
      typeof window !== 'undefined' &&
        window.matchMedia &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  }

  function shouldShowOnboardingOnStartup() {
    try {
      if (state.config?.start_minimized) return false;
      if (state.config?.onboarding_completed || state.config?.isp_tuned) return false;
      if (localStorage.getItem('openway_onboarding_seen') === 'true') return false;
      return true;
    } catch (_) {
      return false;
    }
  }

  function markOnboardingCompleted() {
    try {
      localStorage.setItem('openway_onboarding_seen', 'true');
    } catch (_) {}
    if (state.config && !state.config.onboarding_completed) {
      state.config.onboarding_completed = true;
      saveCurrentConfig();
    }
  }

  function clearWelcomeMorphTimers() {
    if (Array.isArray(state.welcomeMorphTimers) && state.welcomeMorphTimers.length) {
      state.welcomeMorphTimers.forEach((id) => clearTimeout(id));
      state.welcomeMorphTimers = [];
    }
    if (state.welcomeFlightAnim) {
      try {
        state.welcomeFlightAnim.cancel();
      } catch (_) {}
      state.welcomeFlightAnim = null;
    }
  }

  function syncWelcomeUiState() {
    const modal = document.getElementById('modal-welcome');
    if (!modal) return;

    const curLang = state.config?.language || window.I18nManager?.getLanguage() || 'ru';
    const curTheme = state.config?.theme || window.ThemeManager?.getTheme() || 'monochrome';
    const curMode = state.config?.theme_mode || window.ThemeManager?.getMode() || 'dark';

    modal.querySelectorAll('#welcome-lang-picker [data-welcome-lang]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.welcomeLang === curLang);
    });

    modal.querySelectorAll('#welcome-mode-picker [data-welcome-mode]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.welcomeMode === curMode);
    });

    modal.querySelectorAll('#welcome-theme-picker [data-welcome-theme]').forEach((card) => {
      const isMatch = card.dataset.welcomeTheme === curTheme;
      card.classList.toggle('active', isMatch);
      card.setAttribute('aria-checked', String(isMatch));
      card.tabIndex = isMatch ? 0 : -1;
    });

    const autoWin = document.getElementById('welcome-autostart');
    if (autoWin && state.config) {
      autoWin.checked = Boolean(state.config.autostart);
    }
    const autoBypass = document.getElementById('welcome-auto-start-bypass');
    if (autoBypass && state.config) {
      autoBypass.checked = Boolean(state.config.auto_start_bypass);
    }

    const isRetune = Boolean(state.config?.isp_tuned);
    const titleEl = document.getElementById('welcome-step2-title');
    const subEl = document.getElementById('welcome-step2-subtitle');
    if (titleEl) {
      titleEl.textContent = t(isRetune ? 'welcome.step2TitleRetune' : 'welcome.step2Title');
    }
    if (subEl) {
      subEl.textContent = t(isRetune ? 'welcome.step2SubtitleRetune' : 'welcome.step2Subtitle');
    }

    const driverReady = invoke ? Boolean(state.driverStatus?.installed) : true;
    const driverBusy = Boolean(state.driverInstalling);
    const powerBtn = document.getElementById('btn-welcome-power');
    const statusEl = document.getElementById('welcome-power-status');
    const metaEl = document.getElementById('welcome-power-meta');

    if (powerBtn && !state.welcomeMorphing) {
      powerBtn.disabled = driverBusy;
      powerBtn.classList.toggle('is-busy', driverBusy);
    }
    if (statusEl) {
      if (driverBusy) {
        statusEl.textContent = t('welcome.powerHintDriverBusy');
      } else if (!driverReady) {
        statusEl.textContent = t('welcome.powerHintDriverMissing');
      } else {
        statusEl.textContent = t('welcome.powerHintReady');
      }
    }
    if (metaEl) {
      metaEl.classList.toggle('hidden', !driverReady || driverBusy);
      metaEl.textContent = t('welcome.powerHintMeta');
    }
  }

  function updateWelcomeStepper(step) {
    const modal = document.getElementById('modal-welcome');
    if (!modal) return;
    modal.setAttribute('data-step', String(step));
    modal.querySelectorAll('[data-welcome-step-nav]').forEach((btn) => {
      const btnStep = Number(btn.dataset.welcomeStepNav);
      const isCurrent = btnStep === step;
      const isDone = btnStep < step;
      btn.classList.toggle('is-active', isCurrent);
      btn.classList.toggle('is-done', isDone);
      btn.setAttribute('aria-selected', String(isCurrent));
    });
  }

  function setWelcomeStep(nextStep, animate = true) {
    if (state.welcomeMorphing) return;
    const target = nextStep === 2 ? 2 : 1;
    const modal = document.getElementById('modal-welcome');
    const step1 = document.getElementById('welcome-step-1');
    const step2 = document.getElementById('welcome-step-2');
    if (!modal || !step1 || !step2) return;

    const prev = state.welcomeStep;
    const reduced = prefersReducedMotion();

    if (state.welcomeStepTimer) {
      clearTimeout(state.welcomeStepTimer);
      state.welcomeStepTimer = null;
    }

    const dirClasses = [
      'is-entering-from-right',
      'is-entering-from-left',
      'is-leaving-to-left',
      'is-leaving-to-right',
    ];
    step1.classList.remove(...dirClasses);
    step2.classList.remove(...dirClasses);
    modal.classList.remove('is-initial-open');

    state.welcomeStep = target;
    updateWelcomeStepper(target);
    syncWelcomeUiState();

    const incoming = target === 2 ? step2 : step1;
    const outgoing = target === 2 ? step1 : step2;

    if (!animate || prev === target) {
      outgoing.classList.remove('is-active');
      outgoing.setAttribute('aria-hidden', 'true');
      incoming.classList.add('is-active');
      incoming.setAttribute('aria-hidden', 'false');
      return;
    }

    const forward = target > prev;
    outgoing.classList.remove('is-active');
    outgoing.setAttribute('aria-hidden', 'true');
    incoming.setAttribute('aria-hidden', 'false');

    outgoing.classList.add(forward ? 'is-leaving-to-left' : 'is-leaving-to-right');
    incoming.classList.add(forward ? 'is-entering-from-right' : 'is-entering-from-left');

    const settleMs = reduced ? 160 : 310;
    state.welcomeStepTimer = setTimeout(() => {
      state.welcomeStepTimer = null;
      outgoing.classList.remove(...dirClasses);
      incoming.classList.remove(...dirClasses);
      incoming.classList.add('is-active');
    }, settleMs);
  }

  function openWelcomeOnboarding({ fromSettings = false } = {}) {
    const modal = document.getElementById('modal-welcome');
    if (!modal) return;

    if (state.welcomeOpenTimer) {
      clearTimeout(state.welcomeOpenTimer);
      state.welcomeOpenTimer = null;
    }
    if (state.welcomeCloseTimer) {
      clearTimeout(state.welcomeCloseTimer);
      state.welcomeCloseTimer = null;
    }
    if (state.welcomeStepTimer) {
      clearTimeout(state.welcomeStepTimer);
      state.welcomeStepTimer = null;
    }
    clearWelcomeMorphTimers();

    const showNow = () => {
      state.welcomeOpenTimer = null;
      state.welcomeOpen = true;
      state.welcomeMorphing = false;
      state.welcomeStep = 1;

      const realPowerBtn = document.getElementById('btn-power');
      const welcomePowerBtn = document.getElementById('btn-welcome-power');
      realPowerBtn?.classList.remove('is-morph-target-hidden');
      welcomePowerBtn?.classList.remove('is-igniting');
      document.body.classList.remove('app-morph-reveal');

      modal.classList.remove('welcome-closing', 'is-morphing', 'is-curtain-dissolving');
      setWelcomeStep(1, false);
      modal.classList.add('is-initial-open');
      modal.classList.add('hidden');
      void modal.offsetWidth;
      modal.classList.remove('hidden');
      modal.setAttribute('aria-hidden', 'false');
      syncWelcomeUiState();

      const stage = modal.querySelector('.welcome-stage');
      if (stage) stage.scrollTop = 0;
    };

    if (fromSettings && isModalVisible('modal-settings')) {
      closeModal('modal-settings');
      if (prefersReducedMotion()) {
        showNow();
      } else {
        state.welcomeOpenTimer = setTimeout(showNow, 150);
      }
    } else {
      showNow();
    }
  }

  function closeWelcomeOnboarding({ save = true, fast = false } = {}) {
    if (state.welcomeOpenTimer) {
      clearTimeout(state.welcomeOpenTimer);
      state.welcomeOpenTimer = null;
    }
    if (state.welcomeStepTimer) {
      clearTimeout(state.welcomeStepTimer);
      state.welcomeStepTimer = null;
    }
    const modal = document.getElementById('modal-welcome');
    if (!modal || modal.classList.contains('hidden')) {
      state.welcomeOpen = false;
      state.welcomeMorphing = false;
      return;
    }

    if (save) {
      markOnboardingCompleted();
    }

    const finalize = () => {
      state.welcomeCloseTimer = null;
      clearWelcomeMorphTimers();
      modal.classList.add('hidden');
      modal.setAttribute('aria-hidden', 'true');
      modal.classList.remove(
        'welcome-closing',
        'is-initial-open',
        'is-morphing',
        'is-curtain-dissolving'
      );
      document.getElementById('btn-power')?.classList.remove('is-morph-target-hidden');
      document.getElementById('btn-welcome-power')?.classList.remove('is-igniting');
      state.welcomeOpen = false;
      state.welcomeMorphing = false;
    };

    if (fast || prefersReducedMotion()) {
      modal.classList.remove('is-initial-open');
      modal.classList.add('welcome-closing');
      if (state.welcomeCloseTimer) clearTimeout(state.welcomeCloseTimer);
      state.welcomeCloseTimer = setTimeout(finalize, prefersReducedMotion() ? 20 : 160);
      return;
    }

    modal.classList.remove('is-initial-open');
    modal.classList.add('welcome-closing');
    if (state.welcomeCloseTimer) clearTimeout(state.welcomeCloseTimer);
    state.welcomeCloseTimer = setTimeout(finalize, 225);
  }

  function ensureHomeTabForMorph() {
    closeAllDropdowns();
    hideContextMenu();
    state.activeTab = 'home';
    document.querySelectorAll('#main-nav .nav-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === 'home');
    });
    document.querySelectorAll('.tab-pane').forEach((p) => {
      p.classList.toggle('active', p.id === 'tab-home');
    });
    const content = document.getElementById('app-content');
    if (content) content.scrollTop = 0;
  }

  function morphWelcomeIntoMainAndTune() {
    if (state.welcomeMorphing) return;
    const modal = document.getElementById('modal-welcome');
    const welcomePowerBtn = document.getElementById('btn-welcome-power');
    const realPowerBtn = document.getElementById('btn-power');
    if (!modal || !welcomePowerBtn || !realPowerBtn) {
      closeWelcomeOnboarding({ save: true });
      return;
    }

    state.welcomeMorphing = true;
    markOnboardingCompleted();
    ensureHomeTabForMorph();

    if (state.welcomeStepTimer) {
      clearTimeout(state.welcomeStepTimer);
      state.welcomeStepTimer = null;
    }
    const step2 = document.getElementById('welcome-step-2');
    step2?.classList.remove(
      'is-entering-from-right',
      'is-entering-from-left',
      'is-leaving-to-left',
      'is-leaving-to-right'
    );
    step2?.classList.add('is-active');

    const fromRect = welcomePowerBtn.getBoundingClientRect();

    const canBenchmark = Boolean(
      invoke &&
        state.driverStatus?.installed &&
        !state.driverInstalling &&
        !state.benchmarkRunning
    );
    if (canBenchmark) {
      runAutoBenchmark();
    }

    const toRect = realPowerBtn.getBoundingClientRect();

    if (prefersReducedMotion() || !fromRect.width || !toRect.width) {
      closeWelcomeOnboarding({ save: true, fast: true });
      return;
    }

    const dx = toRect.left + toRect.width / 2 - (fromRect.left + fromRect.width / 2);
    const dy = toRect.top + toRect.height / 2 - (fromRect.top + fromRect.height / 2);
    const startScale = fromRect.width / toRect.width;

    realPowerBtn.classList.add('is-morph-target-hidden');
    if (canBenchmark || state.benchmarkRunning) {
      welcomePowerBtn.classList.add('is-igniting');
    }
    modal.classList.remove('is-initial-open');
    modal.classList.add('is-morphing');

    clearWelcomeMorphTimers();

    const flight = welcomePowerBtn.animate(
      [
        {
          transform: `translate3d(0px, 0px, 0) scale(${startScale.toFixed(4)})`,
          offset: 0,
        },
        {
          transform: `translate3d(0px, 0px, 0) scale(${(startScale * 0.94).toFixed(4)})`,
          offset: 0.1,
        },
        {
          transform: `translate3d(${dx.toFixed(2)}px, ${dy.toFixed(2)}px, 0) scale(1)`,
          offset: 1,
        },
      ],
      {
        duration: 540,
        easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
        fill: 'forwards',
      }
    );
    state.welcomeFlightAnim = flight;

    const curtainTimer = setTimeout(() => {
      modal.classList.add('is-curtain-dissolving');
      document.body.classList.add('app-morph-reveal');
    }, 85);
    state.welcomeMorphTimers.push(curtainTimer);

    let finished = false;
    const completeHandoff = () => {
      if (finished) return;
      finished = true;
      realPowerBtn.classList.remove('is-morph-target-hidden');
      welcomePowerBtn.classList.remove('is-igniting');
      modal.classList.add('hidden');
      modal.setAttribute('aria-hidden', 'true');
      modal.classList.remove('is-morphing', 'is-curtain-dissolving', 'is-initial-open');
      clearWelcomeMorphTimers();
      state.welcomeOpen = false;
      state.welcomeMorphing = false;

      const revealCleanup = setTimeout(() => {
        document.body.classList.remove('app-morph-reveal');
      }, 140);
      state.welcomeMorphTimers.push(revealCleanup);
    };

    flight.onfinish = completeHandoff;
    const safetyTimer = setTimeout(completeHandoff, 660);
    state.welcomeMorphTimers.push(safetyTimer);
  }

  function bindWelcomeEvents() {
    const modal = document.getElementById('modal-welcome');
    if (!modal) return;

    document.getElementById('btn-about-welcome')?.addEventListener('click', () => {
      openWelcomeOnboarding({ fromSettings: true });
    });

    document.getElementById('btn-close-welcome')?.addEventListener('click', () => {
      closeWelcomeOnboarding({ save: true });
    });

    document.getElementById('btn-welcome-skip')?.addEventListener('click', () => {
      closeWelcomeOnboarding({ save: true });
    });

    document.getElementById('btn-welcome-next')?.addEventListener('click', () => {
      setWelcomeStep(2, true);
    });

    document.getElementById('btn-welcome-back')?.addEventListener('click', () => {
      setWelcomeStep(1, true);
    });

    modal.querySelectorAll('[data-welcome-step-nav]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = Number(btn.dataset.welcomeStepNav);
        if (target === 1 || target === 2) {
          setWelcomeStep(target, true);
        }
      });
    });

    document.getElementById('welcome-lang-picker')?.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-welcome-lang]');
      if (!btn) return;
      const lang = btn.dataset.welcomeLang;
      if (!lang) return;
      if (state.config) {
        if (state.config.sync_with_hub) state.config.sync_with_hub = false;
        if (lang === state.config.language) return;
        state.config.language = lang;
      }
      window.I18nManager.setLanguage(lang, true);
      await saveCurrentConfig();
      state.lastProbesSig = null;
      renderAll();
      syncWelcomeUiState();
      if (state.diagnostics) {
        refreshDiagnostics(false);
      }
      if (state.vpnStatus?.active) {
        refreshVpnStatus();
      }
    });

    document.getElementById('welcome-mode-picker')?.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-welcome-mode]');
      if (!btn) return;
      const mode = btn.dataset.welcomeMode;
      if (!mode) return;
      if (state.config) {
        if (state.config.sync_with_hub) state.config.sync_with_hub = false;
        if (mode === state.config.theme_mode) return;
        state.config.theme_mode = mode;
      }
      window.ThemeManager.setMode(mode, true, resolveThemeTransitionOptions(e));
      renderSettingsModal();
      syncWelcomeUiState();
      await saveCurrentConfig();
    });

    const themePicker = document.getElementById('welcome-theme-picker');
    if (themePicker) {
      const cards = Array.from(themePicker.querySelectorAll('[data-welcome-theme]'));
      const selectThemeCard = async (theme, source) => {
        if (!theme) return;
        if (state.config) {
          if (state.config.sync_with_hub) state.config.sync_with_hub = false;
          if (theme === state.config.theme) return;
          state.config.theme = theme;
        }
        window.ThemeManager.setTheme(theme, true, resolveThemeTransitionOptions(source));
        renderSettingsModal();
        syncWelcomeUiState();
        await saveCurrentConfig();
      };

      cards.forEach((card, index) => {
        card.addEventListener('click', (e) => {
          selectThemeCard(card.dataset.welcomeTheme, e);
        });
        card.addEventListener('keydown', (e) => {
          if (
            e.key !== 'ArrowRight' &&
            e.key !== 'ArrowDown' &&
            e.key !== 'ArrowLeft' &&
            e.key !== 'ArrowUp'
          ) {
            return;
          }
          e.preventDefault();
          const delta = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : -1;
          const nextCard = cards[(index + delta + cards.length) % cards.length];
          if (!nextCard) return;
          nextCard.focus();
          selectThemeCard(nextCard.dataset.welcomeTheme, nextCard);
        });
      });
    }

    document.getElementById('welcome-autostart')?.addEventListener('change', async (e) => {
      const target = e.target.checked;
      if (!invoke) {
        if (state.config) state.config.autostart = target;
        renderSettingsModal();
        return;
      }
      if (!state.config) return;
      e.target.disabled = true;
      try {
        const actual = await invoke('set_autostart_cmd', { enabled: target });
        state.config.autostart = Boolean(actual);
        e.target.checked = Boolean(actual);
        renderSettingsModal();
      } catch (err) {
        e.target.checked = Boolean(state.config.autostart);
        showToast(formatUserError(err), 'error');
      } finally {
        e.target.disabled = false;
      }
    });

    document.getElementById('welcome-auto-start-bypass')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_start_bypass = e.target.checked;
      renderSettingsModal();
      await saveCurrentConfig();
    });

    document.getElementById('btn-welcome-power')?.addEventListener('click', () => {
      morphWelcomeIntoMainAndTune();
    });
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
      } else if (needsMandatoryRetune()) {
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
      showToast(formatUserError(err), 'error');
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
      showToast(formatUserError(err), 'error');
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
      showToast(formatUserError(err), 'error');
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
      showToast(formatUserError(err), 'error');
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
    ['home-benchmark-text', 'strat-benchmark-text'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.textContent = t('home.statusBenchmarking');
    });
    ['home-benchmark-fill', 'strat-benchmark-fill'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.style.width = '4%';
    });
    ['home-benchmark-bar', 'strat-benchmark-bar'].forEach((id) => {
      document.getElementById(id)?.classList.remove('hidden');
    });
    renderHomeTab();
    renderStrategiesTab();

    try {
      const summary = await invoke('run_benchmark_cmd');
      updatePowerBenchmarkRing(100);
      state.config = await invoke('get_config');
      syncBenchmarkBaseline(state.config, true);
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
      showToast(formatUserError(err), 'error');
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
      if (showFeedback) showToast(formatUserError(err), 'error');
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
    const reduceMotion = prefersReducedMotion();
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
    const ids = ['services-grid', 'diag-checks-grid', 'diag-issues-grid'];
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
    document.getElementById('btn-win-close')?.addEventListener('click', async (e) => {
      e.stopPropagation();
      armStaleHoverReset();
      if (state.config?.close_action === 'quit' && state.pendingUndoCommits.size > 0) {
        await flushPendingUndoCommits();
      }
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
      btn.addEventListener('click', () => {
        navigateToTab(btn.dataset.tab);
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
        showToast(formatUserError(err), 'error');
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = t('home.restartAdminBtn');
        }
      }
    });
    document.getElementById('btn-home-retry-driver')?.addEventListener('click', installDriverFlow);
    document.getElementById('btn-home-reset-hosts')?.addEventListener('click', resetHostsFlow);
    document.getElementById('btn-home-retune-required')?.addEventListener('click', runAutoBenchmark);
    document.getElementById('btn-home-autopick')?.addEventListener('click', runAutoBenchmark);
    document.getElementById('btn-probe-services')?.addEventListener('click', runServiceProbes);

    document.getElementById('toggle-home-game-filter')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.game_filter_enabled = e.target.checked;
      await saveCurrentConfig();
    });

    document.getElementById('toggle-home-tg-proxy')?.addEventListener('change', async (e) => {
      if (!state.config || !invoke) return;
      state.config.tg_proxy_enabled = e.target.checked;
      await saveCurrentConfig();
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
        showToast(formatUserError(err), 'error');
      }
    });

    document.getElementById('btn-strat-refresh-ping')?.addEventListener('click', refreshActiveStrategyPing);
    document.getElementById('btn-strat-retune-required')?.addEventListener('click', runAutoBenchmark);
    document.getElementById('btn-strat-benchmark')?.addEventListener('click', runAutoBenchmark);
    document.getElementById('strategies-list')?.addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-select-strat]');
      if (!btn || !state.config) return;
      if (needsMandatoryRetune()) {
        showToast(t('home.retuneRequiredToast'), 'info');
        return;
      }
      state.config.active_strategy_id = btn.dataset.selectStrat;
      await saveCurrentConfig();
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
        showToast(formatUserError(err), 'error');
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
        showToast(formatUserError(err), 'error');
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
        showToast(formatUserError(err), 'error');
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
        await saveCurrentConfig();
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
          await saveCurrentConfig();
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
          await saveCurrentConfig();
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
          await saveCurrentConfig();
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
          await saveCurrentConfig();
        }
      } else if (input.dataset.toggleIpGroup) {
        const grp = (state.config.ip_groups || []).find((g) => g.id === input.dataset.toggleIpGroup);
        if (grp) {
          grp.enabled = input.checked;
          cardEl?.classList.toggle('is-disabled', !grp.enabled);
          cardEl?.querySelectorAll('.subgroup-row').forEach((rowEl) => {
            const subInput = rowEl.querySelector('input[data-toggle-ip-subgroup]');
            if (subInput) {
              subInput.disabled = !grp.enabled;
              rowEl.classList.toggle('is-muted', !grp.enabled || !subInput.checked);
            }
          });
          const allIpGrps = state.config.ip_groups || [];
          const metaEl = listsBody.querySelector('[data-section-meta="ip-groups"]');
          if (metaEl) {
            metaEl.textContent = t('lists.enabledOfTotal', {
              active: allIpGrps.filter((g) => g.enabled).length,
              total: allIpGrps.length,
            });
          }
          await saveCurrentConfig();
        }
      } else if (input.dataset.toggleIpSubgroup) {
        const [grpId, subId] = input.dataset.toggleIpSubgroup.split(':');
        const grp = (state.config.ip_groups || []).find((g) => g.id === grpId);
        const sub = grp?.subgroups?.find((s) => s.id === subId);
        if (grp && sub) {
          sub.enabled = input.checked;
          const rowEl = input.closest('.subgroup-row');
          rowEl?.classList.toggle('is-muted', !grp.enabled || !sub.enabled);
          const activeSubs = (grp.subgroups || []).filter((s) => s.enabled).length;
          const countBadge = cardEl?.querySelector(`[data-ip-group-count-badge="${CSS.escape(grp.id)}"]`);
          if (countBadge) {
            countBadge.textContent = t('lists.subnetsCount', { count: activeSubs });
          }
          await saveCurrentConfig();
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
      const expandIpGrpBtn = e.target.closest('[data-expand-ip-group]');
      if (expandIpGrpBtn) {
        const id = expandIpGrpBtn.dataset.expandIpGroup;
        const card = expandIpGrpBtn.closest('.site-card');
        const nextOpen = !state.expandedGroups.has(id);
        if (nextOpen) state.expandedGroups.add(id);
        else state.expandedGroups.delete(id);
        if (card) {
          card.classList.toggle('is-expanded', nextOpen);
          const btnEl = card.querySelector(`button.expand-btn[data-expand-ip-group="${CSS.escape(id)}"]`);
          btnEl?.classList.toggle('is-open', nextOpen);
          const lblEl = card.querySelector(`[data-ip-group-expand-label="${CSS.escape(id)}"]`);
          const grp = (state.config.ip_groups || []).find((g) => g.id === id);
          if (lblEl && grp) {
            const subs = Array.isArray(grp.subgroups) ? grp.subgroups : [];
            const activeSubCount = subs.filter((s) => s.enabled).length;
            lblEl.textContent = nextOpen
              ? t('lists.collapseDomains')
              : t('lists.expandSubnets', { active: activeSubCount, total: subs.length });
          }
        }
        return;
      }
      const delSiteBtn = e.target.closest('[data-del-site]');
      if (delSiteBtn) {
        await deleteUserSiteWithUndo(delSiteBtn.dataset.delSite);
        return;
      }
      const delIpBtn = e.target.closest('[data-del-ip]');
      if (delIpBtn) {
        await deleteIpRuleWithUndo(delIpBtn.dataset.delIp);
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
        await flushPendingDeleteExternalSourceByUrl(urlEl.value);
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
        showToast(formatUserError(err), 'error');
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('btn-sources-refresh-all')?.addEventListener('click', async () => {
      if (!invoke || !state.config?.sources.length) return;
      for (const src of state.config.sources) {
        if (state.pendingDeleteSources.has(src.id)) continue;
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
        await saveCurrentConfig();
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
          showToast(formatUserError(err), 'error');
        } finally {
          refBtn.disabled = false;
        }
        return;
      }
      const delBtn = e.target.closest('[data-del-src]');
      if (delBtn && state.config) {
        await deleteExternalSourceWithUndo(delBtn.dataset.delSrc);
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
        showToast(formatUserError(err), 'error');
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
        showToast(formatUserError(e), 'error');
      }
    });

    document.getElementById('btn-recent-save')?.addEventListener('click', async () => {
      if (!invoke) return;
      try {
        const savedPath = await invoke('save_network_report_cmd');
        const file = String(savedPath).split(/[\\/]/).pop() || savedPath;
        showToast(t('toasts.recentSaved', { file }), 'success');
      } catch (e) {
        showToast(formatUserError(e), 'error');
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

    document.getElementById('btn-toggle-diag-logs')?.addEventListener('click', () => {
      const panel = document.getElementById('diag-logs-panel');
      const btn = document.getElementById('btn-toggle-diag-logs');
      if (!panel) return;
      const collapsed = panel.classList.toggle('collapsed');
      if (btn) btn.setAttribute('aria-expanded', String(!collapsed));
    });

    document.getElementById('btn-logs-clear')?.addEventListener('click', async () => {
      if (!invoke) return;
      await invoke('clear_engine_logs');
      state.logs = [];
      renderDiagnosticsTab(true);
    });
    document.getElementById('btn-logs-copy')?.addEventListener('click', async () => {
      const rawText = state.logs.map((l) => `[${l.time}] [${l.level.toUpperCase()}] ${l.message}`).join('\n');
      const text = rawText.replace(
        /(^|[^a-zA-Z0-9])[A-Za-z]:([\\/])Users\2(?!(?:Public|Default|All Users)(?:[\\/]|$))[^\\/\r\n"')\]>|]+/gi,
        '$1%USERPROFILE%'
      );
      try {
        await navigator.clipboard.writeText(text);
        showToast(t('toasts.logsCopied'), 'success');
      } catch (_) {}
    });

    document.getElementById('btn-open-help')?.addEventListener('click', () => {
      openHelpModal();
    });

    document.getElementById('btn-open-settings')?.addEventListener('click', () => {
      if (isModalVisible('modal-help')) {
        closeModal('modal-help');
      }
      renderSettingsModal();
      openModal('modal-settings');
    });

    document.querySelectorAll('#help-filter-pills .tag-filter-pill').forEach((pill) => {
      pill.addEventListener('click', () => {
        const nextCat = pill.dataset.helpCat || 'all';
        if (nextCat === state.helpCategory) return;
        state.helpCategory = nextCat;
        document.querySelectorAll('#help-filter-pills .tag-filter-pill').forEach((p) => {
          const active = p === pill;
          p.classList.toggle('active', active);
          p.setAttribute('aria-selected', String(active));
        });
        renderHelpTab({ flip: true, resetScroll: true });
      });
    });

    document.getElementById('help-faq-list')?.addEventListener('click', (e) => {
      const actionBtn = e.target.closest('[data-help-action]');
      if (actionBtn) {
        const act = actionBtn.dataset.helpAction;
        closeModal('modal-help');
        if (act === 'strategies') {
          navigateToTab('strategies');
        } else if (act === 'home') {
          navigateToTab('home');
        } else if (act === 'diagnostics') {
          navigateToTab('diagnostics');
        } else if (act === 'lists-include' || act === 'lists-exclude') {
          state.listView = act === 'lists-exclude' ? 'exclude' : 'include';
          document.querySelectorAll('#lists-kind-tabs .seg-btn').forEach((b) => {
            b.classList.toggle('active', b.dataset.listView === state.listView);
          });
          navigateToTab('lists');
          renderListsTab();
        } else if (act === 'settings-network') {
          switchSettingsTab('network');
          renderSettingsModal();
          setTimeout(() => openModal('modal-settings'), 150);
        }
        return;
      }

      const trigger = e.target.closest('.help-faq-trigger');
      if (!trigger) return;
      const item = trigger.closest('.help-faq-item');
      const id = item?.dataset.helpId;
      if (!item || !id) return;
      const nowOpen = item.classList.toggle('is-open');
      trigger.setAttribute('aria-expanded', String(nowOpen));
      item.querySelector('.help-faq-collapse')?.setAttribute('aria-hidden', String(!nowOpen));
      if (nowOpen) {
        state.helpOpenIds.add(id);
      } else {
        state.helpOpenIds.delete(id);
      }
    });

    document.getElementById('btn-help-telegram')?.addEventListener('click', (e) => {
      e.preventDefault();
      const url = e.currentTarget.dataset.externalUrl;
      if (url) invoke?.('open_external_url', { url });
    });

    const switchSettingsTab = (target) => {
      if (!target) return;
      closeAllDropdowns();
      state.settingsTab = target;
      document.querySelectorAll('.settings-nav-btn').forEach((b) => {
        const isActive = b.dataset.settingsTab === target;
        b.classList.toggle('active', isActive);
        b.setAttribute('aria-selected', String(isActive));
      });
      document.querySelectorAll('#modal-settings .settings-pane').forEach((p) => {
        p.classList.toggle('active', p.id === `settings-pane-${target}`);
      });
      syncSettingsPaneHeading();
      const contentEl = document.getElementById('settings-content');
      if (contentEl) contentEl.scrollTop = 0;
    };

    const settingsNavBtns = Array.from(document.querySelectorAll('.settings-nav-btn'));
    settingsNavBtns.forEach((btn, idx) => {
      btn.addEventListener('click', () => {
        switchSettingsTab(btn.dataset.settingsTab);
      });
      btn.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
          e.preventDefault();
          let nextIdx = idx;
          if (e.key === 'ArrowDown') nextIdx = (idx + 1) % settingsNavBtns.length;
          else if (e.key === 'ArrowUp') nextIdx = (idx - 1 + settingsNavBtns.length) % settingsNavBtns.length;
          else if (e.key === 'Home') nextIdx = 0;
          else if (e.key === 'End') nextIdx = settingsNavBtns.length - 1;
          const nextBtn = settingsNavBtns[nextIdx];
          if (nextBtn) {
            switchSettingsTab(nextBtn.dataset.settingsTab);
            nextBtn.focus();
          }
        }
      });
    });

    const advCard = document.getElementById('settings-advanced-card');
    const advBtn = document.getElementById('btn-toggle-settings-advanced');
    const advBody = document.getElementById('settings-advanced-body');
    advBtn?.addEventListener('click', () => {
      if (!advCard) return;
      closeAllDropdowns();
      const collapsed = advCard.classList.toggle('collapsed');
      advBtn.setAttribute('aria-expanded', String(!collapsed));
      advBody?.setAttribute('aria-hidden', String(collapsed));
    });

    document.getElementById('set-sync-with-hub')?.addEventListener('change', async (e) => {
      if (!state.config || !state.hubInstalled) return;
      state.config.sync_with_hub = e.target.checked;
      await saveCurrentConfig();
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
      await saveCurrentConfig();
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
      await saveCurrentConfig();
    });

    document.getElementById('set-high-contrast')?.addEventListener('change', async (e) => {
      if (!state.config || (state.hubInstalled && state.config.sync_with_hub)) return;
      const hc = e.target.checked;
      state.config.high_contrast = hc;
      window.ThemeManager.setHighContrast(hc, true, resolveThemeTransitionOptions(false));
      await saveCurrentConfig();
    });

    document.getElementById('set-auto-update')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_update = e.target.checked;
      await saveCurrentConfig();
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
      } catch (err) {
        e.target.checked = Boolean(state.config.autostart);
        showToast(formatUserError(err), 'error');
      } finally {
        e.target.disabled = false;
      }
    });

    document.getElementById('set-auto-start-bypass')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_start_bypass = e.target.checked;
      await saveCurrentConfig();
    });
    document.getElementById('set-auto-pause-on-vpn')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_pause_on_vpn = e.target.checked;
      await saveCurrentConfig();
    });
    document.getElementById('set-start-minimized')?.addEventListener('change', async (e) => {
      if (!state.config || state.config.close_action === 'quit') return;
      state.config.start_minimized = e.target.checked;
      await saveCurrentConfig();
    });
    document.getElementById('set-minimize-to-tray')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.close_action = e.target.checked ? 'minimize_to_tray' : 'quit';
      renderSettingsModal();
      await saveCurrentConfig();
    });
    document.getElementById('set-tray-status-icon')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.show_tray_status_icon = e.target.checked;
      await saveCurrentConfig();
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
    document.getElementById('update-notes-content')?.addEventListener('scroll', syncUpdateNotesScrollFade, {
      passive: true,
    });
    document.getElementById('set-auto-hostlist')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.auto_hostlist_enabled = e.target.checked;
      await saveCurrentConfig();
    });
    document.getElementById('set-youtube-ws')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.youtube_ws_enabled = e.target.checked;
      await saveCurrentConfig();
    });
    document.getElementById('set-doh-enabled')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.doh_enabled = e.target.checked;
      const rowDoh = document.getElementById('row-doh-provider');
      rowDoh?.classList.toggle('is-row-muted', !e.target.checked);
      const dohTrigger = rowDoh?.querySelector('.dropdown-trigger');
      if (dohTrigger) dohTrigger.disabled = !e.target.checked;
      if (!e.target.checked && state.openDropdownId === 'dd-doh-provider') {
        closeAllDropdowns();
      }
      await saveCurrentConfig();
    });
    document.getElementById('set-game-ports')?.addEventListener('change', async (e) => {
      if (!state.config) return;
      state.config.game_filter_ports = e.target.value.trim() || '1024-65535';
      await saveCurrentConfig();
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
        await saveCurrentConfig();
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
        showToast(formatUserError(err), 'error');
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
      await saveCurrentConfig();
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
        showToast(formatUserError(err), 'error');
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
        await deleteAdblockRuleWithUndo(delRuleBtn.dataset.abDelRule);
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
          await flushPendingDeleteAdblockSourceByUrl(preset.url);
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
          showToast(formatUserError(err), 'error');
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
          showToast(formatUserError(err), 'error');
        } finally {
          renderAdblockTab();
        }
        return;
      }

      const delSrcBtn = e.target.closest('[data-ab-del-src]');
      if (delSrcBtn && state.config) {
        await deleteAdblockSourceWithUndo(delSrcBtn.dataset.abDelSrc);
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
          await saveCurrentConfig();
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
          await saveCurrentConfig();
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
          await saveCurrentConfig();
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
        await flushPendingDeleteAdblockSourceByUrl(url);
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
        showToast(formatUserError(err), 'error');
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

    const CONFIRM_ICON_RESET_SVG =
      '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" /><path d="M3 3v5h5" /></svg>';
    const CONFIRM_ICON_IMPORT_SVG =
      '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="17 8 12 3 7 8" /><line x1="12" y1="3" x2="12" y2="15" /></svg>';

    const openConfirmDialog = ({
      title,
      message,
      detailHtml = '',
      confirmText,
      variant = 'danger',
      wide = false,
      onConfirm,
    }) => {
      const container = document.querySelector('#modal-confirm .modal-confirm-container');
      const titleEl = document.getElementById('confirm-title');
      const msgEl = document.getElementById('confirm-message');
      const detailEl = document.getElementById('confirm-detail');
      const iconBox = document.getElementById('confirm-icon-box');
      const okBtn = document.getElementById('btn-confirm-ok');

      if (container) container.classList.toggle('is-wide', Boolean(wide));
      if (titleEl) titleEl.textContent = title;
      if (msgEl) msgEl.textContent = message;
      if (detailEl) {
        if (detailHtml) {
          detailEl.innerHTML = detailHtml;
          detailEl.classList.remove('hidden');
        } else {
          detailEl.innerHTML = '';
          detailEl.classList.add('hidden');
        }
      }
      if (iconBox) {
        iconBox.classList.toggle('is-primary', variant === 'primary');
        iconBox.innerHTML = variant === 'primary' ? CONFIRM_ICON_IMPORT_SVG : CONFIRM_ICON_RESET_SVG;
      }
      if (okBtn) {
        okBtn.classList.toggle('is-primary', variant === 'primary');
        okBtn.textContent = confirmText;
      }
      state.pendingConfirmAction = onConfirm;
      openModal('modal-confirm');
    };

    document.getElementById('btn-request-reset')?.addEventListener('click', () => {
      openConfirmDialog({
        title: t('confirm.resetTitle'),
        message: t('confirm.resetQuestion'),
        confirmText: t('confirm.confirmReset'),
        variant: 'danger',
        wide: false,
        onConfirm: async () => {
          state.config = await invoke('reset_config_cmd');
          await refreshAdblockRuleCount();
          applyConfigAppearanceToUi(state.config, { animate: true, type: 'crossfade' });
          closeModal('modal-confirm');
          showToast(t('toasts.resetDone'), 'success');
          renderAll();
        },
      });
    });

    document.getElementById('btn-export-profile')?.addEventListener('click', async () => {
      if (!invoke) return;
      const btn = document.getElementById('btn-export-profile');
      if (btn) btn.disabled = true;
      try {
        const res = await invoke('export_profile_cmd');
        if (res && res.filename) {
          showToast(t('toasts.profileExported', { file: res.filename }), 'success');
        }
      } catch (err) {
        showToast(formatUserError(err), 'error');
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    document.getElementById('btn-import-profile')?.addEventListener('click', async () => {
      if (!invoke) return;
      const btn = document.getElementById('btn-import-profile');
      if (btn) btn.disabled = true;
      try {
        const picked = await invoke('pick_import_profile_cmd');
        if (!picked) return;
        const sum = picked.summary || {};
        const totalSources = (sum.sources || 0) + (sum.adblock_sources || 0);
        const verTag = picked.app_version ? `v${escapeHtml(picked.app_version)}` : '';
        const detailHtml = `
          <div class="confirm-file-row">
            <span class="confirm-file-name" data-auto-ellipsis-tooltip>${escapeHtml(picked.filename)}</span>
            ${verTag ? `<span class="confirm-file-ver">${verTag}</span>` : ''}
          </div>
          <div class="confirm-meta-pills">
            <span class="confirm-meta-pill">${escapeHtml(t('confirm.importMetaSites', { count: sum.user_sites || 0 }))}</span>
            <span class="confirm-meta-pill">${escapeHtml(t('confirm.importMetaIp', { count: sum.ip_rules || 0 }))}</span>
            <span class="confirm-meta-pill">${escapeHtml(t('confirm.importMetaSources', { count: totalSources }))}</span>
            <span class="confirm-meta-pill">${escapeHtml(t('confirm.importMetaAdblock', { count: sum.adblock_rules || 0 }))}</span>
          </div>
        `;
        openConfirmDialog({
          title: t('confirm.importTitle'),
          message: t('confirm.importQuestion'),
          detailHtml,
          confirmText: t('confirm.confirmImport'),
          variant: 'primary',
          wide: true,
          onConfirm: async () => {
            const res = await invoke('apply_import_profile_cmd', { path: picked.path });
            state.config = res.config;
            state.lastProbesSig = null;
            await refreshAdblockRuleCount();
            applyConfigAppearanceToUi(state.config, { animate: true, type: 'crossfade' });
            closeModal('modal-confirm');
            showToast(t('toasts.profileImported', { file: picked.filename }), 'success');
            renderAll();
            if (state.diagnostics) {
              refreshDiagnostics(false);
            }
          },
        });
      } catch (err) {
        showToast(formatUserError(err), 'error');
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    document.getElementById('btn-confirm-ok')?.addEventListener('click', async () => {
      if (!invoke || typeof state.pendingConfirmAction !== 'function') return;
      const okBtn = document.getElementById('btn-confirm-ok');
      if (okBtn) okBtn.disabled = true;
      try {
        await state.pendingConfirmAction();
      } catch (err) {
        showToast(formatUserError(err), 'error');
      } finally {
        if (okBtn) okBtn.disabled = false;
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
      await saveCurrentConfig();
      closeModal('modal-site-meta');
      showToast(t('toasts.metaSaved'), 'success');
      renderListsTab();
    });

    document.getElementById('btn-probe-retune')?.addEventListener('click', () => runAutoBenchmark());

    bindStandardModal('modal-settings', ['btn-close-settings']);
    bindStandardModal('modal-help', ['btn-close-help']);
    bindStandardModal('modal-confirm', ['btn-close-confirm', 'btn-confirm-cancel']);
    bindStandardModal('modal-site-meta', ['btn-close-site-meta', 'btn-site-meta-cancel']);
    bindStandardModal('modal-probe-picker', ['btn-close-probe-picker', 'btn-probe-picker-done']);
    bindStandardModal('modal-app-update', ['btn-close-update-modal', 'btn-update-later']);
    bindWelcomeEvents();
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
        syncBenchmarkBaseline(state.config, true);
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

        listen('retune-required', () => {
          ensureHomeTabForMorph();
          renderAll();
          showToast(t('home.retuneRequiredToast'), 'info');
        });

        listen('vpn-status-changed', (event) => {
          if (!event.payload) return;
          const prevActive = Boolean(state.vpnStatus?.active);
          state.vpnStatus = event.payload;
          if (!state.vpnStatus.active && prevActive) {
            state.vpnBannerDismissed = false;
          }
          renderHomeTab();
        });

        listen('vpn-auto-pause-changed', async (event) => {
          if (!invoke) return;
          try {
            state.snapshot = await invoke('get_engine_snapshot');
            state.vpnStatus = await invoke('get_vpn_status_cmd');
            state.wasBypassRunning = Boolean(state.snapshot?.running);
            renderHomeTab();
            if (event.payload?.paused) {
              showToast(t('toasts.vpnAutoPaused'), 'info');
            } else {
              showToast(t('toasts.vpnAutoResumed'), 'success');
            }
          } catch (_) {}
        });

        listen('sources-auto-synced', async () => {
          if (!invoke) return;
          try {
            state.config = await invoke('get_config');
            await refreshAdblockRuleCount();
            renderSourcesTab();
            renderAdblockTab();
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
            ringPct = Math.min(94, 88 + Math.round((p.index / Math.max(1, p.total_strategies)) * 6));
            key = 'strategies.benchmarkSniRotate';
          } else if (p.phase === 'verify') {
            ringPct = Math.min(99, 94 + Math.round((p.index / Math.max(1, p.total_strategies)) * 5));
            key = 'strategies.benchmarkVerify';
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

    if (shouldShowOnboardingOnStartup()) {
      openWelcomeOnboarding({ fromSettings: false });
    }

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

    window.addEventListener('beforeunload', () => {
      flushPendingUndoCommits();
    });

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
    setInterval(async () => {
      if (document.hidden || !state.hubInstalled || !state.config?.sync_with_hub) return;
      await syncThemeAndLangFromHub();
    }, 2000);

    setInterval(() => {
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
