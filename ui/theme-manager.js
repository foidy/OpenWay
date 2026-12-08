(function (global) {
  'use strict';

  const STORAGE_KEYS = {
    THEME: 'foidy_theme_preset',
    MODE: 'foidy_theme_mode',
    HIGH_CONTRAST: 'foidy_high_contrast',
  };

  function normalizeThemePreset(id) {
    if (!id) return 'monochrome';
    const lower = String(id).trim().toLowerCase();
    if (lower === 'monochrome') return 'monochrome';
    if (lower === 'foidy' || lower === 'purple') return 'purple';
    if (lower === 'midnight' || lower === 'oled') return 'oled';
    return lower;
  }

  const THEMES = [
    {
      id: 'monochrome',
      name: 'Монохром',
      description: 'Чистая минималистичная палитра',
      badge: 'По умолчанию',
      accentColor: '#333333',
    },
    {
      id: 'purple',
      name: 'Фиолетовая',
      description: 'Мягкий фиолетовый акцент',
      badge: 'Цветная',
      accentColor: '#8a5cf5',
    },
    {
      id: 'oled',
      name: 'Контрастная (OLED)',
      description: 'Глубокий чёрный и чистый белый',
      badge: 'Контраст',
      accentColor: '#000000',
    },
  ];

  const MODES = [
    { id: 'dark', name: 'Тёмная', icon: '🌙' },
    { id: 'light', name: 'Светлая', icon: '☀️' },
    { id: 'system', name: 'Системная', icon: '💻' },
  ];

  class ThemeEngine {
    constructor() {
      this.currentTheme = 'monochrome';
      this.currentMode = 'dark';
      this.resolvedMode = 'dark';
      this.highContrast = false;
      this.listeners = new Set();
      this.systemMediaQuery = null;
      this._boundSystemListener = null;
      this._activeTransition = null;
      this._fallbackTimer = null;
      this.isInitialized = false;
    }

    _prefersReducedMotion() {
      return Boolean(
        typeof window !== 'undefined' &&
          window.matchMedia &&
          window.matchMedia('(prefers-reduced-motion: reduce)').matches
      );
    }

    _resolveModeFor(mode) {
      if (mode === 'system') {
        if (this.systemMediaQuery) {
          return this.systemMediaQuery.matches ? 'dark' : 'light';
        }
        return 'dark';
      }
      return mode;
    }

    _runWithTransition(applyFn, transitionOpts) {
      if (
        !transitionOpts ||
        !transitionOpts.animate ||
        typeof document === 'undefined' ||
        this._prefersReducedMotion()
      ) {
        applyFn();
        return;
      }

      const root = document.documentElement;
      const type = transitionOpts.type || 'radial';
      const x = transitionOpts.x;
      const y = transitionOpts.y;
      const hasOrigin =
        typeof x === 'number' &&
        typeof y === 'number' &&
        Number.isFinite(x) &&
        Number.isFinite(y);

      if (typeof document.startViewTransition === 'function') {
        if (this._activeTransition) {
          const prev = this._activeTransition;
          this._activeTransition = null;
          try {
            prev.skipTransition();
          } catch (_) {}
          root.classList.remove('theme-transitioning');
          applyFn();
          return;
        }

        root.classList.add('theme-transitioning');
        let transition;
        try {
          transition = document.startViewTransition(() => {
            applyFn();
          });
        } catch (_) {
          root.classList.remove('theme-transitioning');
          applyFn();
          return;
        }

        this._activeTransition = transition;

        transition.ready
          .then(() => {
            if (this._activeTransition !== transition) return;
            if (type === 'radial' && hasOrigin) {
              const maxRadius = Math.hypot(
                Math.max(x, window.innerWidth - x),
                Math.max(y, window.innerHeight - y)
              );
              root.animate(
                {
                  clipPath: [
                    `circle(0px at ${x}px ${y}px)`,
                    `circle(${Math.ceil(maxRadius)}px at ${x}px ${y}px)`,
                  ],
                },
                {
                  duration: 280,
                  easing: 'cubic-bezier(0.23, 1, 0.32, 1)',
                  pseudoElement: '::view-transition-new(root)',
                }
              );
            } else {
              root.animate(
                {
                  opacity: [0, 1],
                },
                {
                  duration: 220,
                  easing: 'cubic-bezier(0.23, 1, 0.32, 1)',
                  pseudoElement: '::view-transition-new(root)',
                }
              );
            }
          })
          .catch(() => {});

        transition.finished
          .catch(() => {})
          .finally(() => {
            if (this._activeTransition === transition) {
              this._activeTransition = null;
              root.classList.remove('theme-transitioning');
            }
          });
        return;
      }

      if (this._fallbackTimer) {
        clearTimeout(this._fallbackTimer);
      }
      root.classList.add('theme-crossfade-fallback');
      applyFn();
      this._fallbackTimer = setTimeout(() => {
        root.classList.remove('theme-crossfade-fallback');
        this._fallbackTimer = null;
      }, 240);
    }

    getAvailableThemes() {
      return [...THEMES];
    }

    getAvailableModes() {
      return [...MODES];
    }

    init(options = {}) {
      if (this.isInitialized) return this;

      const savedTheme = normalizeThemePreset(localStorage.getItem(STORAGE_KEYS.THEME));
      const savedMode = localStorage.getItem(STORAGE_KEYS.MODE);
      const savedHighContrast = localStorage.getItem(STORAGE_KEYS.HIGH_CONTRAST);

      this.currentTheme = normalizeThemePreset(options.theme || savedTheme || options.defaultTheme || 'monochrome');
      this.currentMode = options.mode || savedMode || options.defaultMode || 'dark';
      if (typeof options.highContrast === 'boolean') {
        this.highContrast = options.highContrast;
      } else if (savedHighContrast !== null) {
        this.highContrast = savedHighContrast === 'true';
      } else {
        this.highContrast = Boolean(options.defaultHighContrast);
      }

      if (window.matchMedia) {
        this.systemMediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
        this._boundSystemListener = (e) => {
          if (this.currentMode === 'system') {
            const nextResolved = e.matches ? 'dark' : 'light';
            if (nextResolved !== this.resolvedMode) {
              this._runWithTransition(
                () => {
                  this.resolvedMode = nextResolved;
                  this.applyToDOM();
                  this._notify();
                },
                { animate: true, type: 'crossfade' }
              );
            }
          }
        };
        this.systemMediaQuery.addEventListener('change', this._boundSystemListener);
      }

      this._resolveMode();
      this.applyToDOM();

      if (typeof document !== 'undefined' && !document.body) {
        document.addEventListener(
          'DOMContentLoaded',
          () => {
            this.applyToDOM();
          },
          { once: true }
        );
      }

      if (typeof options.onThemeChange === 'function') {
        this.listeners.add(options.onThemeChange);
      }

      this.isInitialized = true;
      return this;
    }

    setTheme(themeId, persist = true, transitionOpts = null) {
      const normalized = normalizeThemePreset(themeId);
      const valid = THEMES.some((t) => t.id === normalized);
      const targetTheme = valid ? normalized : 'monochrome';
      const didVisualChange = targetTheme !== this.currentTheme;

      this.currentTheme = targetTheme;
      if (persist) {
        try {
          localStorage.setItem(STORAGE_KEYS.THEME, targetTheme);
        } catch (_) {}
      }

      const paint = () => {
        this.applyToDOM();
        this._notify();
      };

      if (didVisualChange && transitionOpts) {
        this._runWithTransition(paint, transitionOpts);
      } else {
        paint();
      }
      return this;
    }

    setMode(mode, persist = true, transitionOpts = null) {
      const valid = MODES.some((m) => m.id === mode);
      const targetMode = valid ? mode : 'dark';
      const nextResolved = this._resolveModeFor(targetMode);
      const didVisualChange = nextResolved !== this.resolvedMode;

      this.currentMode = targetMode;
      if (persist) {
        try {
          localStorage.setItem(STORAGE_KEYS.MODE, targetMode);
        } catch (_) {}
      }
      this._resolveMode();

      const paint = () => {
        this.applyToDOM();
        this._notify();
      };

      if (didVisualChange && transitionOpts) {
        this._runWithTransition(paint, transitionOpts);
      } else {
        paint();
      }
      return this;
    }

    setHighContrast(enabled, persist = true, transitionOpts = null) {
      const target = Boolean(enabled);
      const didVisualChange = target !== this.highContrast;

      this.highContrast = target;
      if (persist) {
        try {
          localStorage.setItem(STORAGE_KEYS.HIGH_CONTRAST, target ? 'true' : 'false');
        } catch (_) {}
      }

      const paint = () => {
        this.applyToDOM();
        this._notify();
      };

      if (didVisualChange && transitionOpts) {
        this._runWithTransition(paint, transitionOpts);
      } else {
        paint();
      }
      return this;
    }

    setThemeAndMode(themeId, mode, persist = true, transitionOpts = null, highContrast = undefined) {
      const normalized = normalizeThemePreset(themeId);
      const validTheme = THEMES.some((t) => t.id === normalized);
      const targetTheme = validTheme ? normalized : 'monochrome';
      const validMode = MODES.some((m) => m.id === mode);
      const targetMode = validMode ? mode : 'dark';
      const targetHighContrast =
        typeof highContrast === 'boolean' ? highContrast : this.highContrast;
      const nextResolved = this._resolveModeFor(targetMode);
      const didVisualChange =
        targetTheme !== this.currentTheme ||
        nextResolved !== this.resolvedMode ||
        targetHighContrast !== this.highContrast;

      this.currentTheme = targetTheme;
      this.currentMode = targetMode;
      this.highContrast = targetHighContrast;
      if (persist) {
        try {
          localStorage.setItem(STORAGE_KEYS.THEME, targetTheme);
          localStorage.setItem(STORAGE_KEYS.MODE, targetMode);
          if (typeof highContrast === 'boolean') {
            localStorage.setItem(STORAGE_KEYS.HIGH_CONTRAST, targetHighContrast ? 'true' : 'false');
          }
        } catch (_) {}
      }
      this._resolveMode();

      const paint = () => {
        this.applyToDOM();
        this._notify();
      };

      if (didVisualChange && transitionOpts) {
        this._runWithTransition(paint, transitionOpts);
      } else {
        paint();
      }
      return this;
    }

    applyToDOM() {
      const root = document.documentElement;
      const body = document.body;
      const isDark = this.resolvedMode === 'dark';
      const contrastVal = this.highContrast ? 'high' : 'normal';

      root.setAttribute('data-theme', this.currentTheme);
      root.setAttribute('data-mode', this.currentMode);
      root.setAttribute('data-resolved-mode', this.resolvedMode);
      root.setAttribute('data-contrast', contrastVal);
      root.style.colorScheme = isDark ? 'dark' : 'light';
      if (root.style.backgroundColor) root.style.backgroundColor = '';
      if (root.style.color) root.style.color = '';

      const csMeta = document.querySelector('meta[name="color-scheme"]');
      if (csMeta) {
        csMeta.setAttribute('content', isDark ? 'dark' : 'light');
      }

      if (body) {
        body.setAttribute('data-theme', this.currentTheme);
        body.setAttribute('data-mode', this.currentMode);
        body.setAttribute('data-contrast', contrastVal);
        if (body.style.backgroundColor) body.style.backgroundColor = '';
        if (body.style.color) body.style.color = '';
      }

      root.classList.toggle('dark', isDark);
      root.classList.toggle('high-contrast', this.highContrast);
      if (body) {
        body.classList.toggle('dark', isDark);
        body.classList.toggle('high-contrast', this.highContrast);
      }
    }

    _resolveMode() {
      if (this.currentMode === 'system') {
        if (this.systemMediaQuery) {
          this.resolvedMode = this.systemMediaQuery.matches ? 'dark' : 'light';
        } else {
          this.resolvedMode = 'dark';
        }
      } else {
        this.resolvedMode = this.currentMode;
      }
    }

    subscribe(callback) {
      if (typeof callback === 'function') {
        this.listeners.add(callback);
        return () => this.listeners.delete(callback);
      }
      return () => {};
    }

    _notify() {
      const detail = {
        theme: this.currentTheme,
        mode: this.currentMode,
        resolvedMode: this.resolvedMode,
        highContrast: this.highContrast,
      };

      this.listeners.forEach((fn) => {
        try {
          fn(detail);
        } catch (e) {
          console.error('[ThemeManager] listener error:', e);
        }
      });

      window.dispatchEvent(new CustomEvent('foidy-theme-changed', { detail }));
    }

    getTheme() {
      return this.currentTheme;
    }

    getMode() {
      return this.currentMode;
    }

    getResolvedMode() {
      return this.resolvedMode;
    }

    getHighContrast() {
      return this.highContrast;
    }
  }

  const instance = new ThemeEngine();

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = instance;
  }
  global.ThemeManager = instance;

})(typeof window !== 'undefined' ? window : this);
