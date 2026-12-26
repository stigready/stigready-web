/* SPDX-FileCopyrightText: 2026 StigReady */
/* SPDX-License-Identifier: LicenseRef-StigReady-Proprietary */
/* Progressive enhancement for the native mobile navigation disclosure. */
(function () {
  'use strict';
  var menu = document.querySelector('details.mobile-nav');
  if (!menu) return;
  var summary = menu.querySelector('summary');
  var path = window.location.pathname.replace(/index\.html$/, '');
  menu.querySelectorAll('a').forEach(function (link) {
    if (link.getAttribute('href') === path) link.setAttribute('aria-current', 'page');
    link.addEventListener('click', function () {
      menu.open = false;
    });
  });
  function sync() {
    summary.setAttribute('aria-expanded', menu.open ? 'true' : 'false');
  }
  menu.addEventListener('toggle', sync);
  sync();
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && menu.open) {
      menu.open = false;
      summary.focus();
    }
  });
  document.addEventListener('click', function (event) {
    if (menu.open && !menu.contains(event.target)) menu.open = false;
  });
  if (typeof window.matchMedia === 'function') {
    var desktop = window.matchMedia('(min-width: 768px)');
    var onResize = function (event) {
      if (event.matches) menu.open = false;
    };
    if (desktop.addEventListener) desktop.addEventListener('change', onResize);
  }
  window.addEventListener('pageshow', sync);
})();
