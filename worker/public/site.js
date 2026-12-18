(function () {
  var links = [["/", "Checker"], ["/learn", "What is PQC?"], ["/methodology", "Methodology"], ["/risk", "Risk calculator"], ["/adoption", "Adoption"], ["/fleet", "Fleet"]];
  var p = location.pathname.replace(/\.html$/, "").replace(/\/index$/, "").replace(/(.)\/$/, "$1") || "/";
  var logo = '<svg viewBox="0 0 32 32" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5b5bf0"/><stop offset=".5" stop-color="#7c3aed"/><stop offset="1" stop-color="#06b6d4"/></linearGradient></defs><path d="M16 2l11 4v9c0 7-4.7 12.4-11 15C9.700 27.400 5 22 5 15V6z" fill="url(#g)"/><path d="M11 16l3.500 3.500L21.500 12" fill="none" stroke="#fff" stroke-width="2.600" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  var header = document.createElement("header");
  header.className = "top";
  header.innerHTML = '<div class="wrap"><a class="brand" href="/">' + logo + 'PQC Checker</a><a class="by" href="https://writeaheadlabs.com" target="_blank" rel="noopener">by Write Ahead Labs</a><nav>' +
    links.map(function (l) { return '<a href="' + l[0] + '"' + (l[0] === p ? ' class="on"' : "") + ">" + l[1] + "</a>"; }).join("") +
    '<a href="https://github.com/gsarmaonline/pqc-checker">GitHub</a></nav></div>';
  document.body.insertBefore(header, document.body.firstChild);
  var footer = document.createElement("footer");
  footer.innerHTML = '<div class="wrap foot"><div class="foot-brand"><span class="foot-name">PQC Checker</span><span>A <a href="https://writeaheadlabs.com" target="_blank" rel="noopener"><b>Write Ahead Labs</b></a> project.</span><span class="foot-note">A black-box post-quantum readiness check. Only test systems you are authorized to test.</span></div><div class="foot-links"><a href="/">Checker</a><a href="/learn">What is PQC?</a><a href="/methodology">Methodology</a><a href="/risk">Risk calculator</a><a href="/adoption">Adoption</a><a href="/fleet">Fleet</a><a href="https://github.com/gsarmaonline/pqc-checker">Source</a></div><div class="foot-copy">© ' + new Date().getFullYear() + ' <a href="https://writeaheadlabs.com" target="_blank" rel="noopener">Write Ahead Labs</a></div></div>';
  document.body.appendChild(footer);
})();
