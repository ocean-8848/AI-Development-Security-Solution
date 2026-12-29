// The only code that opens a link to a chapter (../content/solution/…/….md) from an interactive tool. build.mjs copies it into every published page.
// Inside the handbook the page around the tool opens the chapter. On its own the tool leads to the same chapter of the published handbook, because the .md file is not next to it.
// The link back to the list of tools (build.mjs makes it ../index.html#labs) goes to the list in the handbook around the tool in the same way.
// A tool that was opened from a disk goes to the public address. A tool on a server goes to the handbook on that server.
(function () {
  var PUBLISHED = 'https://ocean-8848.github.io/AI-Development-Security-Solution/index.html';
  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a[href]'), h = a && a.getAttribute('href');
    if (h === '../index.html#labs' && window.parent !== window) { e.preventDefault(); window.parent.postMessage({ cexNav: 'labs' }, '*'); return; }
    if (!h || /^[a-z][a-z0-9+.-]*:/i.test(h) || !/^[^#]+\.md(#|$)/.test(h)) return;
    if (window.parent !== window) { e.preventDefault(); window.parent.postMessage({ cexNavMd: h }, '*'); return; }
    a.href = (/^https?:$/.test(window.location.protocol) ? '../index.html' : PUBLISHED) + '#md:' + h;
    a.target = '_blank'; a.rel = 'noopener';
  });
})();
