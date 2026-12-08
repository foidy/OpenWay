(function (global) {
  'use strict';

  const STORAGE_KEY = 'foidy_language';
  const LOCALE_TAGS = {
    ru: 'ru-RU',
    en: 'en-US',
  };
  const DEFAULT_UNITS = {
    ru: {
      b: 'Б',
      kb: 'КБ',
      mb: 'МБ',
      gb: 'ГБ',
      speed_b: 'Б/с',
      speed_kb: 'КБ/с',
      speed_mb: 'МБ/с',
      speed_gb: 'ГБ/с',
    },
    en: {
      b: 'B',
      kb: 'KB',
      mb: 'MB',
      gb: 'GB',
      speed_b: 'B/s',
      speed_kb: 'KB/s',
      speed_mb: 'MB/s',
      speed_gb: 'GB/s',
    },
  };

  function isPluralMap(val) {
    return Boolean(
      val &&
        typeof val === 'object' &&
        !Array.isArray(val) &&
        ('one' in val || 'other' in val || 'few' in val || 'many' in val || 'zero' in val)
    );
  }

  function fallbackPluralCategory(absNum, lang) {
    if (lang === 'ru') {
      if (!Number.isInteger(absNum)) return 'other';
      const mod10 = absNum % 10;
      const mod100 = absNum % 100;
      if (mod10 === 1 && mod100 !== 11) return 'one';
      if (mod10 >= 2 && mod10 <= 4 && !(mod100 >= 12 && mod100 <= 14)) return 'few';
      return 'many';
    }
    return absNum === 1 ? 'one' : 'other';
  }

  function detectSystemLanguage() {
    try {
      const navLang = (typeof navigator !== 'undefined' && (navigator.language || navigator.userLanguage)) || '';
      if (String(navLang).trim().toLowerCase().startsWith('ru')) {
        return 'ru';
      }
      if (navLang) {
        return 'en';
      }
    } catch (_) {}
    return 'en';
  }

  function normalizeLanguage(lang) {
    if (!lang) return detectSystemLanguage();
    const lower = String(lang).trim().toLowerCase();
    if (lower === 'en' || lower === 'english' || lower.startsWith('en-') || lower.startsWith('en_')) return 'en';
    if (lower === 'ru' || lower === 'russian' || lower.startsWith('ru-') || lower.startsWith('ru_')) return 'ru';
    return detectSystemLanguage();
  }

  class I18nEngine {
    constructor() {
      this.currentLang = detectSystemLanguage();
      this.locales = {};
      this.listeners = new Set();
      this.isInitialized = false;
      this._pluralRulesCache = new Map();
      this._numberFormatCache = new Map();
      this._dateFormatCache = new Map();
      this._relativeTimeCache = new Map();
    }

    init(options = {}) {
      if (options.locales) {
        this.locales = options.locales;
      }

      let savedLang = null;
      try {
        savedLang = localStorage.getItem(STORAGE_KEY);
      } catch (_) {}

      this.currentLang = normalizeLanguage(options.lang || savedLang || options.defaultLang || detectSystemLanguage());

      if (typeof options.onLangChange === 'function') {
        this.listeners.add(options.onLangChange);
      }

      this.applyToDOM();
      this.isInitialized = true;
      return this;
    }

    registerLocales(locales) {
      if (locales && typeof locales === 'object') {
        this.locales = Object.assign(this.locales, locales);
        if (this.isInitialized) {
          this.applyToDOM();
        }
      }
      return this;
    }

    setLanguage(lang, persist = true) {
      const normalized = normalizeLanguage(lang);
      this.currentLang = normalized;

      if (persist) {
        try {
          localStorage.setItem(STORAGE_KEY, normalized);
        } catch (_) {}
      }

      this.applyToDOM();
      this._notify();
      return this;
    }

    getLanguage() {
      return this.currentLang;
    }

    getLocaleTag(lang = this.currentLang) {
      const normalized = normalizeLanguage(lang);
      return LOCALE_TAGS[normalized] || 'en-US';
    }

    pluralCategory(count, lang = this.currentLang) {
      const num = Math.abs(Number(count));
      if (!Number.isFinite(num)) return 'other';

      const normalized = normalizeLanguage(lang);
      const tag = this.getLocaleTag(normalized);
      if (typeof Intl !== 'undefined' && typeof Intl.PluralRules === 'function') {
        try {
          let pr = this._pluralRulesCache.get(tag);
          if (!pr) {
            pr = new Intl.PluralRules(tag);
            this._pluralRulesCache.set(tag, pr);
          }
          return pr.select(num);
        } catch (_) {}
      }
      return fallbackPluralCategory(num, normalized);
    }

    formatNumber(value, options = {}) {
      const num = typeof value === 'number' ? value : Number(value);
      if (!Number.isFinite(num)) {
        return value !== undefined && value !== null ? String(value) : '';
      }

      const tag = this.getLocaleTag();
      if (typeof Intl !== 'undefined' && typeof Intl.NumberFormat === 'function') {
        try {
          const cacheKey = `${tag}|${JSON.stringify(options || {})}`;
          let nf = this._numberFormatCache.get(cacheKey);
          if (!nf) {
            nf = new Intl.NumberFormat(tag, options);
            this._numberFormatCache.set(cacheKey, nf);
          }
          return nf.format(num);
        } catch (_) {}
      }
      if (typeof options.maximumFractionDigits === 'number') {
        return num.toFixed(options.maximumFractionDigits);
      }
      return String(num);
    }

    formatPercent(value, options = {}) {
      const num = typeof value === 'number' ? value : Number(value);
      if (!Number.isFinite(num)) return '';
      const { fromFraction = false, ...intlOpts } = options || {};
      const fraction = fromFraction ? num : num / 100;
      return this.formatNumber(fraction, Object.assign({ style: 'percent', maximumFractionDigits: 0 }, intlOpts));
    }

    formatDate(value, options = {}) {
      if (value === null || value === undefined || value === '') return '';
      const date = value instanceof Date ? value : new Date(value);
      if (Number.isNaN(date.getTime())) return '';

      const effectiveOpts =
        options && Object.keys(options).length > 0
          ? options
          : { year: 'numeric', month: 'short', day: 'numeric' };
      const tag = this.getLocaleTag();
      if (typeof Intl !== 'undefined' && typeof Intl.DateTimeFormat === 'function') {
        try {
          const cacheKey = `${tag}|${JSON.stringify(effectiveOpts)}`;
          let dtf = this._dateFormatCache.get(cacheKey);
          if (!dtf) {
            dtf = new Intl.DateTimeFormat(tag, effectiveOpts);
            this._dateFormatCache.set(cacheKey, dtf);
          }
          return dtf.format(date);
        } catch (_) {}
      }
      return date.toLocaleDateString();
    }

    formatRelativeTime(value, unit = 'auto', options = {}) {
      let amount = value;
      let targetUnit = unit;

      if (unit === 'auto') {
        let diffSec;
        if (value instanceof Date) {
          diffSec = Math.round((value.getTime() - Date.now()) / 1000);
        } else {
          diffSec = Number(value);
        }
        if (!Number.isFinite(diffSec)) return '';

        const absSec = Math.abs(diffSec);
        if (absSec < 60) {
          amount = Math.round(diffSec);
          targetUnit = 'second';
        } else if (absSec < 3600) {
          amount = Math.round(diffSec / 60);
          targetUnit = 'minute';
        } else if (absSec < 86400) {
          amount = Math.round(diffSec / 3600);
          targetUnit = 'hour';
        } else if (absSec < 604800) {
          amount = Math.round(diffSec / 86400);
          targetUnit = 'day';
        } else if (absSec < 2592000) {
          amount = Math.round(diffSec / 604800);
          targetUnit = 'week';
        } else if (absSec < 31536000) {
          amount = Math.round(diffSec / 2592000);
          targetUnit = 'month';
        } else {
          amount = Math.round(diffSec / 31536000);
          targetUnit = 'year';
        }
      } else {
        amount = Number(value);
        if (!Number.isFinite(amount)) return '';
      }

      const tag = this.getLocaleTag();
      const effectiveOpts = Object.assign({ numeric: 'auto' }, options || {});
      if (typeof Intl !== 'undefined' && typeof Intl.RelativeTimeFormat === 'function') {
        try {
          const cacheKey = `${tag}|${JSON.stringify(effectiveOpts)}`;
          let rtf = this._relativeTimeCache.get(cacheKey);
          if (!rtf) {
            rtf = new Intl.RelativeTimeFormat(tag, effectiveOpts);
            this._relativeTimeCache.set(cacheKey, rtf);
          }
          return rtf.format(amount, targetUnit);
        } catch (_) {}
      }
      return `${amount} ${targetUnit}`;
    }

    _getUnitLabel(unitKey) {
      const translated = this.t(`units.${unitKey}`);
      if (translated && translated !== `units.${unitKey}`) {
        return translated;
      }
      const fallbackTable = DEFAULT_UNITS[this.currentLang] || DEFAULT_UNITS.en;
      return fallbackTable[unitKey] || unitKey;
    }

    formatBytes(bytes, options = {}) {
      const num = typeof bytes === 'number' ? bytes : Number(bytes);
      if (!Number.isFinite(num) || num < 0) return '';

      const KB = 1024;
      const MB = 1024 * 1024;
      const GB = 1024 * 1024 * 1024;

      if (num >= GB) {
        const formatted = this.formatNumber(
          num / GB,
          Object.assign({ minimumFractionDigits: 2, maximumFractionDigits: 2 }, options)
        );
        return `${formatted} ${this._getUnitLabel('gb')}`;
      }
      if (num >= MB) {
        const formatted = this.formatNumber(
          num / MB,
          Object.assign({ minimumFractionDigits: 1, maximumFractionDigits: 1 }, options)
        );
        return `${formatted} ${this._getUnitLabel('mb')}`;
      }
      if (num >= KB) {
        const formatted = this.formatNumber(
          num / KB,
          Object.assign({ maximumFractionDigits: 0 }, options)
        );
        return `${formatted} ${this._getUnitLabel('kb')}`;
      }
      const formatted = this.formatNumber(
        num,
        Object.assign({ maximumFractionDigits: 0 }, options)
      );
      return `${formatted} ${this._getUnitLabel('b')}`;
    }

    formatSpeed(bytesPerSec) {
      if (bytesPerSec === null || bytesPerSec === undefined || bytesPerSec === '') {
        return '';
      }
      if (typeof bytesPerSec === 'string' && Number.isNaN(Number(bytesPerSec))) {
        return bytesPerSec;
      }
      const bps = Number(bytesPerSec);
      if (!Number.isFinite(bps) || bps < 0) return '';

      const KB = 1024;
      const MB = 1024 * 1024;
      const GB = 1024 * 1024 * 1024;

      if (bps >= GB) {
        const formatted = this.formatNumber(bps / GB, {
          minimumFractionDigits: 2,
          maximumFractionDigits: 2,
        });
        return `${formatted} ${this._getUnitLabel('speed_gb')}`;
      }
      if (bps >= MB) {
        const formatted = this.formatNumber(bps / MB, {
          minimumFractionDigits: 1,
          maximumFractionDigits: 1,
        });
        return `${formatted} ${this._getUnitLabel('speed_mb')}`;
      }
      if (bps >= KB) {
        const formatted = this.formatNumber(bps / KB, {
          maximumFractionDigits: 0,
        });
        return `${formatted} ${this._getUnitLabel('speed_kb')}`;
      }
      const formatted = this.formatNumber(bps, {
        maximumFractionDigits: 0,
      });
      return `${formatted} ${this._getUnitLabel('speed_b')}`;
    }

    tp(keyPath, count, params = {}) {
      return this.t(keyPath, Object.assign({}, params, { count }));
    }

    _resolvePluralEntry(val, count, lang) {
      if (count !== undefined && count !== null && Number.isFinite(Number(count))) {
        const num = Number(count);
        if (num === 0 && val.zero !== undefined) {
          return val.zero;
        }
        const cat = this.pluralCategory(num, lang);
        if (val[cat] !== undefined) return val[cat];
        if (val.other !== undefined) return val.other;
        if (val.many !== undefined) return val.many;
        if (val.one !== undefined) return val.one;
        if (val.few !== undefined) return val.few;
        if (val.zero !== undefined) return val.zero;
        return '';
      }
      if (val.default !== undefined) return val.default;
      if (val.other !== undefined) return val.other;
      if (val.many !== undefined) return val.many;
      if (val.one !== undefined) return val.one;
      return '';
    }

    t(keyPath, params = {}) {
      if (!keyPath || typeof keyPath !== 'string') return '';

      const dict = this.locales[this.currentLang] || {};
      const fallback = this.locales['ru'] || {};

      let resolvedLang = this.currentLang;
      let val = keyPath.split('.').reduce((obj, key) => (obj && obj[key] !== undefined ? obj[key] : undefined), dict);

      if (val === undefined) {
        resolvedLang = 'ru';
        val = keyPath.split('.').reduce((obj, key) => (obj && obj[key] !== undefined ? obj[key] : undefined), fallback);
      }

      if (val === undefined) {
        return keyPath;
      }

      const safeParams = params && typeof params === 'object' ? params : {};
      let template = val;
      let isPlural = false;

      if (isPluralMap(val)) {
        isPlural = true;
        template = this._resolvePluralEntry(val, safeParams.count, resolvedLang);
      }

      return String(template).replace(/\{(\w+)\}/g, (_, key) => {
        if (safeParams[key] === undefined) {
          return `{${key}}`;
        }
        if (
          isPlural &&
          key === 'count' &&
          typeof safeParams[key] === 'number' &&
          Number.isFinite(safeParams[key])
        ) {
          return this.formatNumber(safeParams[key]);
        }
        return safeParams[key];
      });
    }

    applyToDOM(root = typeof document !== 'undefined' ? document : null) {
      if (!root || !root.querySelectorAll) return;

      const textEls = root.querySelectorAll('[data-i18n]');
      textEls.forEach((el) => {
        const key = el.getAttribute('data-i18n');
        if (key) {
          el.textContent = this.t(key);
        }
      });

      const tooltipEls = root.querySelectorAll('[data-i18n-tooltip]');
      tooltipEls.forEach((el) => {
        const key = el.getAttribute('data-i18n-tooltip');
        if (key) {
          el.setAttribute('data-tooltip', this.t(key));
        }
      });

      const placeholderEls = root.querySelectorAll('[data-i18n-placeholder]');
      placeholderEls.forEach((el) => {
        const key = el.getAttribute('data-i18n-placeholder');
        if (key) {
          el.setAttribute('placeholder', this.t(key));
        }
      });

      const ariaEls = root.querySelectorAll('[data-i18n-aria]');
      ariaEls.forEach((el) => {
        const key = el.getAttribute('data-i18n-aria');
        if (key) {
          el.setAttribute('aria-label', this.t(key));
        }
      });

      if (typeof document !== 'undefined' && document.documentElement) {
        document.documentElement.setAttribute('lang', this.currentLang);
        document.documentElement.setAttribute('data-lang', this.currentLang);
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
      const detail = { lang: this.currentLang };
      this.listeners.forEach((fn) => {
        try {
          fn(detail);
        } catch (e) {
          console.error('[I18nManager] listener error:', e);
        }
      });

      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('foidy-language-changed', { detail }));
      }
    }
  }

  const instance = new I18nEngine();

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = instance;
  }
  global.I18nManager = instance;

})(typeof window !== 'undefined' ? window : this);
