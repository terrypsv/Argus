// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Essais de l'affichage de la console, sans fenêtre ni dépendance.
//
//   node --test cmd/argus-console/frontend/essais/
//
// Un rapport hostile remplit chaque champ d'un texte qui sort d'un attribut et
// ouvre une balise. Aucun écran ne doit le laisser passer.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../dist/app.js", import.meta.url), "utf8");
const page = readFileSync(new URL("../dist/index.html", import.meta.url), "utf8");

const HOSTILE = `"><img src=x onerror=alert(1)>'\``;

function ouvrir(){
  const elements = {};
  const element = id => elements[id] ??= {
    innerHTML: "", textContent: "", className: "", dataset: {},
    classList: { add(){}, remove(){}, toggle(){} },
    addEventListener(){}, querySelector: () => null, appendChild(){},
  };
  const contexte = vm.createContext({
    document: {
      getElementById: element, querySelectorAll: () => [],
      querySelector: () => element("entree"), createElement: () => element("neuf"),
    },
    window: { addEventListener(){} },
    setInterval(){}, console,
  });
  vm.runInContext(source, contexte);
  return { elements, faire: code => vm.runInContext(code, contexte) };
}

function rapport(id){
  const axe = { score: 50, grade: HOSTILE, accepted: 1, raw_score: 40, controls: 3, evaluated: 2 };
  const constat = (severity, plus) => ({
    id, severity, title: HOSTILE, detail: HOSTILE, remediation: HOSTILE,
    evidence: [HOSTILE, HOSTILE], superseded: HOSTILE, passed: false, ...plus,
  });
  return {
    verdict: HOSTILE, host: { hostname: HOSTILE }, finished_at: "2026-12-28T10:00:00Z", duration_ms: 1000,
    hardening: axe, integrity: axe, counts: { passed: HOSTILE, accepted: HOSTILE },
    findings: [
      constat("HIGH"), constat(HOSTILE), constat("LOW", { accepted: HOSTILE }),
      constat("INFO", { state: "unevaluated", error: HOSTILE }),
    ],
  };
}

function etatHostile(id){
  const date = "2026-12-28T10:00:00Z";
  return `
    etat = ${JSON.stringify({ argusTrouve: true, version: HOSTILE, dateVersion: HOSTILE, probleme: HOSTILE,
      dossierDonnees: HOSTILE, cheminArgus: HOSTILE, elevationDisponible: true, analyseRapideUtile: true, verificationPaquets: true })};
    bulletin = ${JSON.stringify(rapport(id))};
    constatOuvert = ${JSON.stringify(id)};
    exceptionOuverte = constatOuvert;
    messageConstat = { titre: ${JSON.stringify(HOSTILE)}, texte: ${JSON.stringify(HOSTILE)} };
    destinations = registre(); destinations[constatOuvert] = { libelle: ${JSON.stringify(HOSTILE)} };
    chemins = registre(); chemins[constatOuvert] = ${JSON.stringify(HOSTILE)};
    navigateurs = registre(); navigateurs[constatOuvert] = ${JSON.stringify(HOSTILE)};
    historique = [1, 2].map(() => (${JSON.stringify({ chemin: HOSTILE, date, durcissement: 50, integrite: 90,
      mentionD: HOSTILE, mentionI: HOSTILE, ecarts: HOSTILE, acceptes: HOSTILE })}));
    exceptions = [${JSON.stringify({ id, titre: HOSTILE, reason: HOSTILE, accepted_by: HOSTILE, accepted_at: HOSTILE,
      expires: HOSTILE, joursRestants: 5 })}];
    comparaison = { before: "${date}", after: "${date}", hardening_before: 1, hardening_after: 2,
      integrity_before: 3, integrity_after: 2, alarming: 1,
      warnings: [${JSON.stringify(HOSTILE)}],
      changes: FAMILLES.map(([kind]) => ({ kind, id: constatOuvert, title: ${JSON.stringify(HOSTILE)}, line: ${JSON.stringify(HOSTILE)} })) };
    reference = { existe: true, priseLe: "${date}", algorithme: ${JSON.stringify(HOSTILE)}, fichiers: 9, compare: true,
      alteres: ${JSON.stringify(HOSTILE)}, misAJour: 1, changes: 1, manquants: 1, liste: [${JSON.stringify(HOSTILE)}] };
    listeFichiers = true;
    reglages = { profil: ${JSON.stringify(HOSTILE)} };
  `;
}

test("aucun écran ne laisse passer un texte hostile", () => {
  const p = ouvrir();
  const vues = p.faire("Object.keys(VUES).join()").split(",");
  assert.ok(vues.length >= 7);
  for (const preparation of [
    "", "formulaireOuvert = constatOuvert; prolongationOuverte = constatOuvert; confirmerReference = true;",
    "analyseEnCours = true; eleveEffectif = true; progression = { enCours: true, etape: messageConstat.titre, secondes: 2 };",
  ]){
    p.faire(etatHostile(HOSTILE) + preparation);
    for (const vue of vues){
      p.faire(`vueActive = "${vue}"; dessiner();`);
      const rendu = p.elements.vue.innerHTML;
      assert.ok(rendu.includes("<h2>"), `${vue}: l'écran est vide`);
      for (const interdit of ["<img", `"&gt;`, `=""><`, "[object", "&lt;div", "&lt;button", "undefined"]){
        assert.ok(!rendu.includes(interdit), `${vue}: ${interdit} dans ${rendu.slice(Math.max(0, rendu.indexOf(interdit) - 80), rendu.indexOf(interdit) + 80)}`);
      }
      assert.ok(!p.elements.pied.innerHTML.includes("<img"));
    }
  }
});

test("assumer un indice d'altération demande une confirmation et montre ses preuves", async () => {
  const p = ouvrir();
  p.faire(etatHostile("RUN-SUSP") + `
    bulletin.findings = [{ id: "RUN-SUSP", severity: "HIGH", title: "t", passed: false,
      evidence: ["connue", "ajoutée"], uncovered: ["ajoutée"] }];
    bulletin.started_at = "2026-12-28T10:00:00Z";
    formulaireOuvert = "RUN-SUSP"; vueActive = "constats"; dessiner();
    recu = []; window.go = { main: { App: { Accepter: async (...a) => { recu.push(a); } } } };`);
  const rendu = p.elements.vue.innerHTML;
  assert.match(rendu, /NOUVEAU<\/b> ajoutée/);
  assert.ok(!rendu.includes("sans échéance (déconseillé)"));
  Object.assign(p.elements, {
    motif: { value: "essai", style: {}, focus(){} }, par: { value: "" }, jours: { value: "30" },
    alteration: { checked: false, focus(){} },
  });
  await p.faire(`validerAcceptation("RUN-SUSP")`);
  assert.equal(p.faire("recu.length"), 0, "accepté sans confirmation");
  p.elements.alteration.checked = true;
  await p.faire(`validerAcceptation("RUN-SUSP")`);
  assert.deepEqual(JSON.parse(p.faire("JSON.stringify(recu)")),
    [["RUN-SUSP", "essai", "", 30, "2026-12-28T10:00:00Z", true]]);
});

test("la progression ne remplace pas le bouton d'arrêt", () => {
  const p = ouvrir();
  p.faire(etatHostile("A") + "analyseEnCours = true; vueActive = 'bulletin'; dessiner();");
  const avant = p.elements.vue.innerHTML;
  assert.ok(avant.includes('id="annuler"'));
  p.elements.vue.innerHTML = "témoin";
  p.faire(`avancer({ enCours: true, etape: ${JSON.stringify(HOSTILE)}, secondes: 7 })`);
  assert.equal(p.elements.vue.innerHTML, "témoin", "l'écran a été redessiné");
  assert.equal(p.elements.chrono.innerHTML, "7 SECONDES");
  assert.ok(p.elements.etape.innerHTML.includes("&lt;img") && !p.elements.etape.innerHTML.includes("<img"));
});

test("un constat nommé comme une propriété de JavaScript s'affiche", () => {
  const p = ouvrir();
  for (const id of ["constructor", "__proto__", "toString"]){
    p.faire(etatHostile(id) + "destinations = registre(); chemins = registre(); navigateurs = registre();");
    for (const vue of ["constats", "changements", "exceptions"]) p.faire(`vueActive = "${vue}"; dessiner();`);
  }
});

test("un échec d'analyse affiche son message sans l'interpréter", async () => {
  const p = ouvrir();
  p.faire(etatHostile("A") + `window.go = { main: { App: { Analyser: async () => { throw messageConstat.titre; } } } };`);
  await p.faire("lancer()");
  assert.ok(p.elements.vue.innerHTML.includes("n'a pas abouti"));
  assert.ok(!p.elements.vue.innerHTML.includes("<img"));
});

test("le HTML ne s'écrit qu'à un endroit, et chaque gabarit est échappé", () => {
  assert.equal(source.match(/innerHTML\s*=/g).length, 1);
  assert.ok(!/insertAdjacentHTML|outerHTML|document\.write|\beval\(|new Function/.test(source));
  const nus = source.match(/(?<!html)`\s*<[a-z]/g) || [];
  assert.deepEqual(nus, []);
});

test("la page n'accepte que ses propres scripts", () => {
  const csp = page.match(/Content-Security-Policy" content="([^"]+)"/)[1];
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self';/);
  assert.ok(!/<script>|\son[a-z]+=/.test(page));
});
