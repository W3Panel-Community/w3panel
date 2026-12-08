// Aide à la saisie d'un domaine (création de site), chargée à la demande :
// <div data-domain-helper data-domain="id du domaine" data-admin-email="id (facultatif)">.
// Le compte du site n'est plus déduit du domaine : il est choisi librement (G-341).
import psl from 'psl';

// adminEmailFromDomain : « admin@ » suivi du domaine enregistrable, ou null.
export function adminEmailFromDomain(domain, parse = psl.parse) {
  const p = parse(domain);
  return p.domain ? `admin@${p.domain}` : null;
}

export function installDomainHelpers(doc) {
  for (const el of doc.querySelectorAll('[data-domain-helper]')) {
    const domain = doc.getElementById(el.dataset.domain);
    const email = doc.getElementById(el.dataset.adminEmail || '');
    domain?.addEventListener('input', () => {
      const v = domain.value.trim();
      const m = adminEmailFromDomain(v);
      if (email && m) email.value = m;
    });
  }
}
