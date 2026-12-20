const EXPLANATIONS = {
  "posture-score": {
    title: "Passive Posture Score (0–100) — Cos'è e perché conta?",
    body: "È un indicatore didattico trasparente che valuta alcune misure di sicurezza osservabili dall'esterno (record email SPF/DMARC e header HTTP). Un punteggio alto non garantisce l'assenza totale di problemi, ma mostra attenzione alle buone pratiche."
  },
  "dns": {
    title: "Record DNS (A, AAAA, MX, NS) — Cos'è e perché conta?",
    body: "Il DNS traduce i nomi di dominio in indirizzi IP (A per IPv4, AAAA per IPv6), indica i server di posta (MX) e i name server autorevoli (NS). Analizzarli in modo passivo aiuta a capire come un dominio è instradato su Internet."
  },
  "spf": {
    title: "SPF (Sender Policy Framework) — Cos'è e perché conta?",
    body: "È un record TXT nel DNS che elenca quali server sono autorizzati a inviare email per conto del dominio. Riduce il rischio che malintenzionati inviino messaggi falsificati a nome dell'organizzazione."
  },
  "dmarc": {
    title: "DMARC — Cos'è e perché conta?",
    body: "Lavora insieme a SPF e DKIM e indica ai server email cosa fare se un messaggio non supera i controlli (es. monitorare, mettere in quarantena o rifiutare). È fondamentale contro il phishing basato su spoofing."
  },
  "hsts": {
    title: "Strict-Transport-Security (HSTS) — Cos'è e perché conta?",
    body: "Dice al browser di collegarsi al sito esclusivamente tramite HTTPS, evitando che un utente finisca su una connessione HTTP non cifrata durante il primo passaggio o un downgrade."
  },
  "csp": {
    title: "Content-Security-Policy (CSP) — Cos'è e perché conta?",
    body: "È una regola inviata dal server che limita da dove possono essere caricati script, fogli di stile o risorse. Aiuta a bloccare o contenere attacchi di tipo Cross-Site Scripting (XSS)."
  },
  "ct": {
    title: "Certificate Transparency (CT) — Cos'è e perché conta?",
    body: "I log CT registrano pubblicamente i certificati TLS/SSL emessi dalle Certification Authority. Per un analista OSINT passivo sono una fonte legittima per scoprire nomi host associati a un dominio senza fare scansioni attive."
  }
};

function showExplanation(key) {
  const item = EXPLANATIONS[key];
  const box = document.getElementById("explain-box");
  const titleEl = document.getElementById("explain-title");
  const bodyEl = document.getElementById("explain-body");
  if (!item || !box || !titleEl || !bodyEl) return;

  titleEl.textContent = item.title;
  bodyEl.textContent = item.body;
  box.classList.remove("hidden");
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".explain-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-explain");
      if (key) showExplanation(key);
    });
  });

  const closeBtn = document.getElementById("explain-close");
  if (closeBtn) {
    closeBtn.addEventListener("click", () => {
      document.getElementById("explain-box")?.classList.add("hidden");
    });
  }
});
