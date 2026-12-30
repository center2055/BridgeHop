// Apply the saved theme before first paint so the app doesn't flash the
// light/white default while the JS bundle loads (mirrors initTheme in
// theme.svelte.ts). External file so the strict CSP needs no unsafe-inline.
(function () {
  try {
    var t = localStorage.getItem('bridgehop-theme');
    if (t !== 'light' && t !== 'dark') {
      t =
        window.matchMedia && !window.matchMedia('(prefers-color-scheme: dark)').matches
          ? 'light'
          : 'dark';
    }
    document.documentElement.setAttribute('data-theme', t);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
})();
