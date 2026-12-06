// Applies the saved theme before first paint (loaded as a classic script so
// there is no flash of the wrong theme). app.js handles changes later.
(function () {
  var pref = 'system';
  try { pref = localStorage.getItem('hw-theme') || 'system'; } catch (e) { /* storage blocked */ }
  var dark = pref === 'dark' || (pref === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  try { if (localStorage.getItem('hw-sidebar') === 'collapsed') document.documentElement.setAttribute('data-sidebar', 'collapsed'); } catch (e) { /* ignore */ }
})();
