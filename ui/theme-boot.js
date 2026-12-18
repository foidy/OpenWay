(function () {
  try {
    var m = localStorage.getItem('foidy_theme_mode') || 'dark';
    var t = localStorage.getItem('foidy_theme_preset') || 'monochrome';
    if (t === 'foidy') t = 'purple';
    else if (t === 'midnight') t = 'oled';

    var resolved = m;
    if (m === 'system') {
      resolved = (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches)
        ? 'dark'
        : 'light';
    } else if (m !== 'light') {
      resolved = 'dark';
    }

    var hc = localStorage.getItem('foidy_high_contrast') === 'true';
    var rm = localStorage.getItem('foidy_reduce_motion') === 'true';
    if (resolved === 'dark') {
      document.documentElement.classList.add('dark');
    } else {
      document.documentElement.classList.remove('dark');
    }
    document.documentElement.classList.toggle('high-contrast', hc);
    document.documentElement.classList.toggle('reduce-motion', rm);
    document.documentElement.setAttribute('data-mode', m);
    document.documentElement.setAttribute('data-resolved-mode', resolved);
    document.documentElement.setAttribute('data-theme', t);
    document.documentElement.setAttribute('data-contrast', hc ? 'high' : 'normal');
    document.documentElement.setAttribute('data-reduce-motion', rm ? 'true' : 'false');
  } catch (e) { }
})();
