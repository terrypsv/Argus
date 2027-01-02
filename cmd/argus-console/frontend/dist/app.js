// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

let etat = null;
let bulletin = null;
let analyseEnCours = false;
let progression = { enCours: false, etape: "", secondes: 0 };
// Le mode retenu au lancement, fige pour la duree de l'analyse: changer la
// bascule pendant qu'elle tourne ne doit pas reecrire ce qui est affiche.
let eleveEffectif = false;
let resultatPret = false;
let constatOuvert = null;
let formulaireOuvert = null;
let filtreConstats = "tous";
let messageConstat = null;
let confirmerReference = false;
let historique = null;
// undefined tant que la comparaison n'a pas ete demandee, null quand il n'y a
// pas assez d'analyses: les deux cas s'affichent differemment.
let comparaison = undefined;
let reference = undefined;
let listeFichiers = false;
let reglages = null;
let exceptions = undefined;
let exceptionOuverte = null;
let prolongationOuverte = null;
// Les ecrans et les fichiers associes aux constats sont resolus une fois, par
// le backend, plutot qu'a chaque redessin: la verification d'existence d'un
// fichier touche le disque, et la faire soixante fois par seconde pour afficher
// un bouton serait absurde.
let destinations = Object.create(null);
let chemins = Object.create(null);
let navigateurs = Object.create(null);
const options = { rapide: false, eleve: true, profil: "workstation", verifierPaquets: false };

// appliquerReglages reporte les preferences conservees sur les options de la
// prochaine analyse. Sans cela, un reglage change dans l'ecran dedie n'aurait
// aucun effet sur ce que fait le bouton du bulletin, ce qui est le genre de
// silence qui detruit la confiance dans une interface.
function appliquerReglages(){
  if (!reglages) return;
  options.rapide = !!reglages.analyseRapide;
  options.eleve = !!reglages.elevation;
  options.profil = reglages.profil || "workstation";
  options.verifierPaquets = !!reglages.verifierPaquets;
}

const go = () => window.go?.main?.App;

// ecoule rend un age en clair. "il y a 3 minutes" se comprend d'un coup d'oeil
// la ou une date seule demande un calcul mental.
function ecoule(iso){
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90)     return "il y a moins d'une minute";
  if (s < 5400)   return "il y a " + Math.round(s / 60) + " minutes";
  if (s < 172800) return "il y a " + Math.round(s / 3600) + " heures";
  return "il y a " + Math.round(s / 86400) + " jours";
}

// --- rendu -----------------------------------------------------------------

// Tout ce que la page affiche vient de la machine analysee, donc peut-etre de
// celui qui l'a compromise. Un script glisse ici pourrait accepter un constat ou
// reprendre la reference a la place de l'utilisateur.
//
// La regle est inversee: une valeur est echappee sans qu'on y pense, attributs
// compris, et seul ce que html a construit passe tel quel. Aucun autre endroit
// n'ecrit dans innerHTML que poser, et un essai le verifie.
class Balisage { constructor(texte){ this.texte = texte; } }

const ENTITES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" };

function rendre(v){
  if (v instanceof Balisage) return v.texte;
  if (Array.isArray(v)) return v.map(rendre).join("");
  if (v === undefined || v === null || v === false) return "";
  return String(v).replace(/[&<>"'\x60]/g, c => ENTITES[c]);
}

function html(morceaux, ...valeurs){
  return new Balisage(morceaux.reduce((s, m, i) => s + rendre(valeurs[i - 1]) + m));
}

function poser(id, balisage){
  document.getElementById(id).innerHTML = rendre(balisage);
}

// registre est une table sans heritage: un constat nomme "constructor" y
// trouverait sinon une fonction, et l'ecran ne se dessinerait plus.
const registre = () => Object.create(null);


function couleurNote(n){ return n < 60 ? "crit" : n < 80 ? "med" : "ok"; }

function jauge(titre, explication, axe){
  const c = couleurNote(axe.score);
  return html`<div class="jauge">
    <div class="lbl">${titre}</div>
    <div class="expl">${explication}</div>
    <div class="val c-${c}">${axe.score} <small>/ 100</small>
      <span class="mention">${axe.grade}</span></div>
    <div class="bar"><i class="bg-${c}" style="width:${axe.score}%"></i></div>
    <div class="perte">${axe.accepted > 0
      ? axe.accepted + " constat(s) assumé(s), la note sans eux serait " + axe.raw_score
      : ""}</div>
    ${axe.controls ? html`<div class="couvre">${axe.evaluated} contrôle(s) sur ${axe.controls} mené(s) en entier</div>` : ""}
  </div>`;
}

function vueBulletin(){
  if (!etat) return html`<p class="attente">Chargement...</p>`;
  if (analyseEnCours) return vueAnalyse();

  if (!etat.argusTrouve){
    return html`<h2>Argus est introuvable</h2>
      <p class="sub">La console ne refait pas le moteur d'analyse, elle appelle la ligne
         de commande. Sans elle, il n'y a rien à afficher.</p>
      <div class="err"><b>Ce qui a été cherché.</b> Le programme a été cherché à côté de
         cette application, puis dans le PATH du système. ${etat.probleme || ""}</div>
      <p class="sub">Réinstallez Argus, ou placez le programme à côté de cette
         application.</p>`;
  }

  if (!bulletin){
    return html`<h2>Aucune analyse</h2>
      <p class="sub">Cette machine n'a encore jamais été analysée depuis la console.</p>
      <div class="vide">
        <h3>Commencer</h3>
        <p>Une première analyse dresse l'état de la machine. Elle ne modifie rien:
           elle lit des réglages, des fichiers et des processus, et vous rend deux notes.</p>
        ${boutons()}
      </div>`;
  }

  const b = bulletin;
  const ouverts = b.findings.filter(f => !f.passed && f.severity !== "INFO" && !f.accepted).length;
  return html`
    <h2>Bulletin de posture</h2>
    <p class="sub">Deux notes, parce qu'il y a deux questions différentes. La première:
       cette machine est-elle bien fermée ? La seconde: quelqu'un y est-il déjà entré ?</p>
    <p class="quand">Analyse du ${new Date(b.finished_at).toLocaleString("fr-FR")},
       <b>${ecoule(b.finished_at)}</b>. L'état de la machine a pu changer depuis.</p>

    <div class="jauges">
      ${jauge("DURCISSEMENT",
        "Les portes que vous n'avez pas fermées: un disque non chiffré, un pare-feu éteint, un service ouvert sur le réseau.",
        b.hardening)}
      ${jauge("INTÉGRITÉ",
        "Les traces que quelqu'un est déjà passé: un fichier du système remplacé, un programme qui se lance tout seul sans être signé.",
        b.integrity)}
    </div>

    <div class="verdict">${b.verdict}</div>

    <table>
      <tr><th>RÉPARTITION</th><th>NOMBRE</th></tr>
      <tr><td>Contrôles réussis</td><td class="v">${b.counts.passed || 0}</td></tr>
      <tr><td>Écarts ouverts</td><td class="v">${ouverts}</td></tr>
      <tr><td>Assumés sciemment</td><td class="v">${b.counts.accepted || 0}</td></tr>
      <tr><td>Contrôles non évalués</td><td class="v">${b.findings.filter(aveugle).length}</td></tr>
      <tr><td>Durée de l'analyse</td><td class="v">${(b.duration_ms/1000).toFixed(1)} s</td></tr>
    </table>

    ${boutons()}`;
}

function boutons(){
  // Une option sans effet sur cette plateforme n'est pas affichee. Sous
  // Windows, l'analyse rapide ne saute rien: les parcours de disque qu'elle
  // evite n'existent que sous Linux et macOS. La proposer quand meme promet un
  // gain que l'utilisateur ne constatera jamais, et il finira par douter du
  // reste.
  const opts = [];
  if (etat?.analyseRapideUtile){
    opts.push(html`<label class="coche ${options.rapide ? "on" : ""}" data-opt="rapide">
      <b></b>Analyse rapide</label>`);
  }
  if (etat?.elevationDisponible){
    opts.push(html`<label class="coche ${options.eleve ? "on" : ""}" data-opt="eleve">
      <b></b>Avec les privilèges administrateur</label>`);
  }
  return html`<div class="actions">
      <button class="btn p" id="lancer" ${analyseEnCours ? "disabled" : ""}>
        ${analyseEnCours ? "ANALYSE EN COURS" : "LANCER UNE ANALYSE"}</button>
    </div>
    ${opts.length ? html`<div class="reglages">${opts}</div>` : ""}`;
}

const etapeEnClair = () => progression.etape
  ? html`Argus examine <em>${progression.etape}</em>`
  : "Préparation";

function dureeEnClair(){
  const s = progression.secondes || 0;
  return `${s} SECONDE${s > 1 ? "S" : ""}`;
}

// avancer met a jour l'etape et la duree, et rien d'autre. Redessiner l'ecran
// deux fois par seconde remplacait le bouton d'arret entre l'appui et le
// relachement de la souris: le clic se perdait et l'analyse allait au bout. Sur
// les autres ecrans, un motif en cours de saisie disparaissait.
function avancer(p){
  progression = p;
  if (!analyseEnCours) return;
  if (document.getElementById("etape")){
    poser("etape", etapeEnClair());
    poser("chrono", dureeEnClair());
  }
  const pastille = document.querySelector(".pastille");
  if (pastille) pastille.title = `Analyse en cours - ${progression.etape || "préparation"}`;
}

function vueAnalyse(){
  // Le texte dépend du mode, parce que les deux situations n'ont rien à voir.
  // Avec élévation, l'utilisateur attend peut-être une fenêtre d'autorisation;
  // sans, il doit savoir ce qu'il ne verra pas dans le résultat.
  const explication = eleveEffectif
    ? "L'analyse dispose des privilèges administrateur et voit l'ensemble des réglages."
    : "L'analyse tourne sans privilèges administrateur. Le chiffrement du disque, l'état de l'antivirus et une partie du registre ne pourront pas être lus, et le rapport le signalera.";
  return html`<h2>Analyse en cours</h2>
    <p class="sub">Argus lit les réglages, les fichiers et les processus de cette
       machine. Il ne modifie rien.</p>
    <div class="encours">
      <h3>En cours d'examen</h3>
      <div class="etape" id="etape">${etapeEnClair()}</div>
      <div class="pouls"><i></i></div>
      <div class="chrono" id="chrono">${dureeEnClair()}</div>
      <p style="margin-top:16px">${explication}</p>
      <div class="actions"><button class="btn" id="annuler">ARRÊTER L'ANALYSE</button></div>
      <p class="chrono" id="arret" style="margin-top:10px;letter-spacing:0;text-transform:none;font-size:10.5px"></p>
      ${eleveEffectif ? html`<p class="chrono" style="margin-top:10px;letter-spacing:0;
         text-transform:none;font-size:10.5px">Windows redemandera votre autorisation:
         arrêter un programme administrateur exige les mêmes droits que le lancer.</p>` : ""}
    </div>`;
}


// --- ecran des constats ----------------------------------------------------

const GRAVITES = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low", INFO: "" };
const ORDRE = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

// Un contrôle aveugle n'a rien établi. Les analyses conservées d'avant ce champ
// n'en portent pas: seule l'erreur les distingue alors.
function aveugle(f){ return f.state ? f.state === "unevaluated" : !!f.error; }

function constatsAffichables(){
  if (!bulletin) return [];
  return bulletin.findings
    .filter(f => !f.passed && (f.severity !== "INFO" || aveugle(f)))
    .sort((a, b) => {
      // Les constats assumés passent en dernier: ce sont des décisions prises,
      // pas des points à traiter aujourd'hui.
      if (!!a.accepted !== !!b.accepted) return a.accepted ? 1 : -1;
      return ORDRE.indexOf(a.severity) - ORDRE.indexOf(b.severity);
    });
}

function vueConstats(){
  if (!bulletin){
    return html`<h2>Constats</h2>
      <p class="sub">Aucune analyse n'a encore été faite sur cette machine.</p>
      <div class="vide"><h3>Rien à montrer</h3>
        <p>Lancez une analyse depuis le bulletin: les points relevés apparaîtront ici,
           avec ce qu'ils signifient et ce qu'il est possible d'en faire.</p></div>`;
  }

  const tous = constatsAffichables();
  const visibles = filtreConstats === "tous"
    ? tous
    : filtreConstats === "assumes"
      ? tous.filter(f => f.accepted)
      : filtreConstats === "aveugles"
        ? tous.filter(aveugle)
        : tous.filter(f => f.severity === filtreConstats && !f.accepted);

  const compte = g => tous.filter(f => f.severity === g && !f.accepted).length;
  const boutonFiltre = (cle, texte, n) =>
    html`<span class="puce ${filtreConstats === cle ? "on" : ""}" data-filtre="${cle}">
       ${texte}${n !== undefined ? " " + n : ""}</span>`;

  let liste = visibles.map(f => carteConstat(f));
  if (!visibles.length){
    liste = html`<div class="vide"><h3>Rien dans cette catégorie</h3>
      <p>Aucun constat ne correspond au filtre choisi.</p></div>`;
  }

  // Les constats auxquels aucune action n'est associee sont comptes et nommes.
  // Sans cela, l'ajout d'un controle a l'outil passerait inapercu ici: le
  // bouton manquerait sans que rien ne le signale, et la console paraitrait
  // simplement moins utile sur ce point precis.
  const sansAction = tous.filter(f =>
    !f.accepted && !aveugle(f) && !destinations[f.id] && !chemins[f.id] && !navigateurs[f.id]
    && !f.id.startsWith("INTEG-"));

  return html`<h2>Constats</h2>
    <p class="sub">Chaque ligne est un point à traiter. Cliquez pour lire ce que ça veut
       dire, ce qui a été observé, et décider quoi en faire.</p>
    ${messageConstat ? html`<div class="avis"><b>${messageConstat.titre}</b>
       ${messageConstat.texte}</div>` : ""}
    ${confirmerReference ? html`<div class="form">
      <h4>Reprendre la référence d'intégrité</h4>
      <p class="pourquoi">La référence fige l'état actuel des fichiers critiques, et tout
         ce qui s'en écartera ensuite sera signalé. La reprendre efface donc les écarts
         constatés aujourd'hui: si l'un d'eux venait d'une altération et non d'une mise à
         jour, elle serait enregistrée comme légitime et le contrôle ne la reverrait
         jamais.</p>
      <p class="pourquoi">Ne la reprenez qu'après avoir vérifié que les fichiers modifiés
         portent une signature d'éditeur valide, ce que le rapport indique.</p>
      <div class="actions">
        <button class="btn p" data-refconfirme="1">JE CONFIRME, REPRENDRE</button>
        <button class="btn" data-refannule="1">ANNULER</button>
      </div></div>` : ""}
    <div class="filtres">
      ${boutonFiltre("tous", "TOUS", tous.length)}
      ${compte("CRITICAL") ? boutonFiltre("CRITICAL", "CRITICAL", compte("CRITICAL")) : ""}
      ${compte("HIGH") ? boutonFiltre("HIGH", "HIGH", compte("HIGH")) : ""}
      ${compte("MEDIUM") ? boutonFiltre("MEDIUM", "MEDIUM", compte("MEDIUM")) : ""}
      ${compte("LOW") ? boutonFiltre("LOW", "LOW", compte("LOW")) : ""}
      ${tous.some(f => f.accepted)
        ? boutonFiltre("assumes", "ASSUMÉS", tous.filter(f => f.accepted).length) : ""}
      ${tous.some(aveugle)
        ? boutonFiltre("aveugles", "NON ÉVALUÉS", tous.filter(aveugle).length) : ""}
    </div>
    ${liste}
    ${sansAction.length ? html`<div class="couverture">
      <b>${sansAction.length} constat${sansAction.length > 1 ? "s" : ""} sans écran associé:</b>
      ${sansAction.map(f => f.id).join(", ")}.
      La console sait où mènent la plupart des constats, pas tous. Pour ceux-ci, la
      remédiation décrite dans le détail reste la marche à suivre.
    </div>` : ""}`;
}

function carteConstat(f){
  const ouvert = constatOuvert === f.id;
  const c = GRAVITES[f.severity] || "";
  const etiquette = f.accepted ? "ASSUMÉ" : aveugle(f) ? "NON ÉVALUÉ" : f.severity;
  return html`<div class="cst" data-id="${f.id}">
    <div class="tete">
      <span class="grav ${f.accepted ? "c-assume" : "c-" + c}">${etiquette}</span>
      <span class="titre">${f.title}</span>
      <span class="ref">${f.id}</span>
    </div>
    ${ouvert ? corpsConstat(f) : ""}
  </div>`;
}

function corpsConstat(f){
  const preuves = (f.evidence || []).slice(0, 40)
    .map(e => html`<div>${e}</div>`);
  const reste = (f.evidence || []).length - 40;

  return html`<div class="corps">
    ${f.accepted ? html`<div class="assume"><b>Vous avez choisi d'assumer ce constat.</b>
       Motif: ${f.accepted}. Il reste compté à part et n'entre pas dans
       la note, mais il n'a pas disparu.</div>` : ""}
    ${f.detail ? html`<div class="desc">${f.detail}</div>` : ""}
    ${aveugle(f) ? html`<div class="desc">${f.error || ""} Ce contrôle n'a rien établi: il ne
       compte ni comme une réussite, ni comme un écart, et la note n'en tient pas compte.</div>` : ""}
    ${preuves.length ? html`<div class="preuves">${preuves}
       ${reste > 0 ? html`<div style="color:var(--dim)">et ${reste} de plus</div>` : ""}</div>` : ""}
    ${f.remediation ? html`<div class="fix">${f.remediation}</div>` : ""}
    ${f.superseded ? html`<div class="refs">Compté une seule fois, via ${f.superseded}.</div>` : ""}
    ${formulaireOuvert === f.id ? formulaireAcceptation(f) : html`
      <div class="actions">
        ${f.accepted
          ? html`<button class="btn" data-revoquer="${f.id}">NE PLUS ASSUMER</button>`
          : aveugle(f) ? "" : html`<button class="btn" data-assumer="${f.id}">ASSUMER CE CONSTAT</button>`}
        ${destinations[f.id]
          ? html`<button class="btn" data-reglage="${f.id}">${destinations[f.id].libelle.toUpperCase()}</button>`
          : ""}
        ${chemins[f.id]
          ? html`<button class="btn" data-emplacement="${f.id}">OUVRIR L'EMPLACEMENT</button>`
          : ""}
        ${navigateurs[f.id]
          ? html`<button class="btn" data-extensions="${navigateurs[f.id]}">OUVRIR LES EXTENSIONS ${navigateurs[f.id].toUpperCase()}</button>`
          : ""}
        ${f.id.startsWith("INTEG-") && f.id !== "INTEG-NOBASE"
          ? html`<button class="btn" data-reference="1">REPRENDRE LA RÉFÉRENCE</button>`
          : ""}
      </div>
      <p class="refs">Argus ne modifie rien. Ces boutons ouvrent l'écran concerné;
         la décision et le réglage restent les vôtres.</p>`}
  </div>`;
}

// Meme liste que integrityPrefixes, dans le moteur. S'il manque un prefixe ici,
// le moteur refuse la decision et dit pourquoi: rien ne passe en silence.
const ALTERATION = /^(PROC|INTEG|RUN|TASK|CRON|SVC|LA|ACC|SUID|KEXT|PKG)-|^KRN-(TAINT|LDPRELOAD|ENVPRELOAD)/;

// ceQuiSeraCouvert montre les preuves sur lesquelles porte la decision. Celles
// qu'une decision precedente ne couvrait pas sont marquees: prolonger sans les
// voir reviendrait a les accepter.
function ceQuiSeraCouvert(id){
  const f = (bulletin?.findings || []).find(x => x.id === id);
  if (!f) return html`<p class="pourquoi">L'analyse affichée ne signale pas ce constat.
     Relancez une analyse pour décider sur ce qu'elle montre.</p>`;
  const preuves = f.evidence || [];
  const neuves = new Set(f.uncovered || []);
  const triees = [...preuves.filter(p => neuves.has(p)), ...preuves.filter(p => !neuves.has(p))];
  return html`<p class="pourquoi">${preuves.length
      ? html`La décision couvre ce que l'analyse affichée montre, et rien de plus. Tout
         élément qui s'ajoutera rouvrira le constat.`
      : "Ce constat ne porte aucune preuve. S'il en montre une plus tard, il se rouvrira."}</p>
    ${preuves.length ? html`<div class="preuves">
      ${triees.slice(0, 40).map(p => html`<div>${neuves.has(p) ? html`<b class="c-crit">NOUVEAU</b> ` : ""}${p}</div>`)}
      ${triees.length > 40 ? html`<div style="color:var(--dim)">et ${triees.length - 40} de plus</div>` : ""}
    </div>` : ""}`;
}

// choixEcheance retire la duree sans limite a un indice d'alteration, que le
// moteur refuserait.
function choixEcheance(id){
  const altere = ALTERATION.test(id);
  return html`<div class="champ"><label>REVOIR DANS</label>
      <select id="jours">
        <option value="90">90 jours</option>
        <option value="30">30 jours</option>
        ${altere ? "" : html`<option value="180">180 jours</option>
        <option value="0">sans échéance (déconseillé)</option>`}
      </select></div>
    ${altere ? html`<div class="champ"><label><input type="checkbox" id="alteration">
      J'ai vérifié que ce n'est pas une intrusion <span class="oblig">obligatoire</span></label></div>` : ""}`;
}

function formulaireAcceptation(f){
  return html`<div class="form">
    <h4>Assumer ce constat</h4>
    <p class="pourquoi">Il restera visible dans chaque rapport, avec sa gravité d'origine
       et votre motif. Une machine où l'on assume des constats ne peut pas se présenter
       comme irréprochable: la note sans exception reste affichée à côté de l'autre.</p>
    ${ceQuiSeraCouvert(f.id)}
    <div class="champ"><label>MOTIF <span class="oblig">obligatoire</span></label>
      <input id="motif" placeholder="Pourquoi ce constat est-il acceptable ?"></div>
    <div class="champ"><label>DÉCIDÉ PAR</label>
      <input id="par" placeholder="votre nom"></div>
    ${choixEcheance(f.id)}
    <div class="actions">
      <button class="btn p" data-valider="${f.id}">ENREGISTRER</button>
      <button class="btn" data-annulerform="1">ANNULER</button>
    </div>
  </div>`;
}

// --- ecran de l'historique -------------------------------------------------

function vueHistorique(){
  if (!historique){
    return html`<h2>Historique</h2><p class="attente">Lecture des analyses conservées...</p>`;
  }
  if (!historique.length){
    return html`<h2>Historique</h2>
      <p class="sub">Aucune analyse conservée pour l'instant.</p>
      <div class="vide"><h3>Rien à retracer</h3>
        <p>Chaque analyse lancée depuis la console est conservée. À partir de la deuxième,
           l'évolution des deux notes apparaîtra ici.</p></div>`;
  }

  return html`<h2>Historique</h2>
    <p class="sub">L'évolution de vos deux notes dans le temps. Une note qui descend
       doucement signale un relâchement; une chute brutale signale qu'il s'est passé
       quelque chose ce jour-là.</p>
    ${historique.length > 1 ? grapheHistorique() : html`<div class="couverture">
       Une seule analyse pour l'instant: la courbe apparaîtra dès la deuxième.</div>`}
    <table class="lignes">
      <tr><th>DATE</th><th>DURCISSEMENT</th><th>INTÉGRITÉ</th><th>ÉCARTS</th><th>ASSUMÉS</th></tr>
      ${historique.map(a => html`
        <tr data-analyse="${a.chemin}" class="${bulletin && bulletin.finished_at === a.date ? "ouverte" : ""}">
          <td class="v">${new Date(a.date).toLocaleString("fr-FR")}</td>
          <td class="v c-${couleurNote(a.durcissement)}">${a.durcissement} ${a.mentionD}</td>
          <td class="v c-${couleurNote(a.integrite)}">${a.integrite} ${a.mentionI}</td>
          <td>${a.ecarts}</td>
          <td>${a.acceptes || ""}</td>
        </tr>`)}
    </table>
    <div class="couverture">Cliquez une ligne pour ouvrir cette analyse dans le bulletin.
      Les rapports sont conservés dans ${etat?.dossierDonnees || "le dossier de données"}.</div>`;
}

// grapheHistorique trace les deux notes dans l'ordre chronologique.
//
// Les points sont espacés régulièrement plutôt que placés selon la date réelle:
// des analyses lancées à la main tombent à des intervalles très inégaux, et une
// échelle de temps exacte écraserait tout un mois d'observations contre le bord
// à cause d'une analyse isolée faite un an plus tôt.
function grapheHistorique(){
  const pts = historique.slice(0, 24).reverse();
  const L = 620, H = 170, marge = 34;
  const x = i => marge + (pts.length === 1 ? 0 : i * (L - marge - 14) / (pts.length - 1));
  const y = n => 24 + (100 - n) * (H - 48) / 100;

  const ligne = (champ, couleur) =>
    html`<polyline fill="none" stroke="${couleur}" stroke-width="2"
       points="${pts.map((a, i) => x(i) + "," + y(a[champ])).join(" ")}"/>
     ${pts.map((a, i) => html`<circle cx="${x(i)}" cy="${y(a[champ])}" r="2.5" fill="${couleur}"/>`)}`;

  const graduation = n => html`
    <line x1="${marge}" y1="${y(n)}" x2="${L}" y2="${y(n)}" stroke="#171A1F"/>
    <text x="4" y="${y(n) + 3}" fill="#39414C" font-size="9">${n}</text>`;

  return html`<div class="graphe">
    <div class="legende">
      <span><i class="cle" style="background:var(--med)"></i> DURCISSEMENT</span>
      <span><i class="cle" style="background:var(--crit)"></i> INTÉGRITÉ</span>
    </div>
    <svg viewBox="0 0 ${L} ${H}" style="width:100%;height:${H}px">
      ${graduation(100)}${graduation(75)}${graduation(50)}${graduation(25)}
      ${ligne("durcissement", "#C5A33F")}
      ${ligne("integrite", "#C4705E")}
      <text x="${marge}" y="${H - 4}" fill="#39414C" font-size="9">
        ${new Date(pts[0].date).toLocaleDateString("fr-FR")}</text>
      <text x="${L - 62}" y="${H - 4}" fill="#39414C" font-size="9">
        ${new Date(pts[pts.length - 1].date).toLocaleDateString("fr-FR")}</text>
    </svg>
  </div>`;
}


// --- ecran des changements -------------------------------------------------

// FAMILLES ordonne les differences de la plus urgente a la plus rassurante, et
// leur donne un nom qui se lit. Les cles viennent de la ligne de commande.
const FAMILLES = [
  ["new",         "NOUVEAU - absent de l'analyse précédente", "crit"],
  ["worse",       "AGGRAVÉ - la gravité a monté",             "crit"],
  ["unevaluated", "NON ÉVALUÉ - contrôle qui ne répond plus",    "med"],
  ["appeared",    "APPARU - entré dans un inventaire surveillé", "med"],
  ["disappeared", "DISPARU - sorti d'un inventaire surveillé",   ""],
  ["better",      "AMÉLIORÉ - la gravité a baissé",           "ok"],
  ["resolved",    "RÉSOLU - corrigé ou assumé",               "ok"],
];

function vueChangements(){
  if (comparaison === undefined){
    return html`<h2>Changements</h2><p class="attente">Comparaison en cours...</p>`;
  }
  if (comparaison === null){
    return html`<h2>Changements</h2>
      <p class="sub">Il faut deux analyses pour voir ce qui a bougé.</p>
      <div class="vide"><h3>Pas encore de comparaison</h3>
        <p>Une analyse dit l'état de la machine à un instant. C'est en confrontant deux
           analyses qu'apparaît le signal utile: un port qui s'ouvre, une entrée de
           démarrage qui apparaît, une empreinte qui bouge.</p></div>`;
  }

  const c = comparaison;
  let corps = FAMILLES.map(([genre, titre, teinte]) => {
    const g = c.changes.filter(x => x.kind === genre);
    if (!g.length) return "";
    return html`<div class="fam ${teinte ? "c-" + teinte : ""}" style="${teinte ? "" : "color:var(--dim)"}">
        ${titre}</div>${g.map(ligneChangement)}`;
  });

  if (!c.changes.length){
    corps = html`<div class="vide"><h3>Rien n'a changé</h3>
      <p>Les deux analyses décrivent la même machine dans le même état. C'est le
         résultat qu'on espère, et le seul qui ne demande rien.</p></div>`;
  }

  return html`<h2>Changements</h2>
    <p class="sub">Ce qui a bougé entre l'analyse du
       ${new Date(c.before).toLocaleString("fr-FR")} et celle du
       ${new Date(c.after).toLocaleString("fr-FR")}. C'est souvent plus parlant que
       l'état lui-même: une machine imparfaite mais stable inquiète moins qu'une machine
       correcte où quelque chose vient d'apparaître.</p>
    ${messageConstat ? html`<div class="avis"><b>${messageConstat.titre}</b>
       ${messageConstat.texte}</div>` : ""}
    ${(c.warnings || []).length ? html`<div class="avis"><b>Comparaison à lire avec prudence.</b>
       ${c.warnings.join(". ")}.</div>` : ""}
    <div class="ecart">
      ${blocEcart("DURCISSEMENT", c.hardening_before, c.hardening_after)}
      ${blocEcart("INTÉGRITÉ", c.integrity_before, c.integrity_after)}
    </div>
    ${corps}`;
}

function blocEcart(titre, avant, apres){
  const d = apres - avant;
  const teinte = d > 0 ? "ok" : d < 0 ? "crit" : "";
  const signe = d > 0 ? "+" + d : d < 0 ? String(d) : "inchangé";
  return html`<div class="bloc">
    <div class="lbl">${titre}</div>
    <div class="chiffres">
      <span class="c-${couleurNote(apres)}">${apres}</span>
      <span class="delta ${teinte ? "c-" + teinte : "stable"}">${signe}</span>
    </div>
    <div class="lbl" style="margin-top:6px;letter-spacing:0;text-transform:none">
      était à ${avant}</div>
  </div>`;
}

function ligneChangement(x){
  const agir = destinations[x.id]
    ? html`<button class="btn" data-reglage="${x.id}">${destinations[x.id].libelle.toUpperCase()}</button>`
    : "";
  return html`<div class="chg">
    <span class="ident">${x.id}</span>
    <span class="quoi">${x.title}
      ${x.line ? html`<small>${x.line}</small>` : ""}</span>
    <span class="agir">${agir}</span>
  </div>`;
}


// --- ecran de la reference -------------------------------------------------

function vueReference(){
  if (reference === undefined){
    return html`<h2>Référence d'intégrité</h2><p class="attente">Lecture...</p>`;
  }

  const r = reference;
  if (!r.existe){
    return html`<h2>Référence d'intégrité</h2>
      <p class="sub">Aucune référence n'a encore été prise sur cette machine.</p>
      <div class="vide"><h3>Rien à comparer</h3>
        <p>La référence est une photographie des fichiers les plus sensibles du système.
           Chaque analyse compare à cette photographie, et signale ce qui s'en écarte.
           Sans elle, le contrôle d'intégrité n'a rien à confronter.</p>
        <div class="actions"><button class="btn p" data-reference="1">
          PRENDRE LA RÉFÉRENCE</button></div></div>`;
  }

  return html`<h2>Référence d'intégrité</h2>
    <p class="sub">Une photographie des fichiers les plus sensibles du système, prise un
       jour où vous jugiez la machine saine. Elle ne vaut que ce que valait la machine
       ce jour-là.</p>
    ${messageConstat ? html`<div class="avis"><b>${messageConstat.titre}</b>
       ${messageConstat.texte}</div>` : ""}
    ${confirmerReference ? confirmationReference() : ""}

    <div class="sect">
      <div class="sh">ÉTAT</div>
      <div class="opt"><div class="oi">Prise le
        <small>${new Date(r.priseLe).toLocaleString("fr-FR")}, ${ecoule(r.priseLe)}</small></div>
        <div class="oc"></div></div>
      <div class="opt"><div class="oi">Fichiers suivis
        <small>Empreintes ${r.algorithme || "SHA-256"}</small></div>
        <div class="oc">${r.fichiers}</div></div>
      ${r.compare ? html`
      <div class="opt"><div class="oi">Intacts</div>
        <div class="oc c-ok">${Math.max(0, r.fichiers - r.alteres - r.misAJour - r.changes - r.manquants)}</div></div>
      ${r.misAJour ? html`<div class="opt"><div class="oi">Modifiés par une mise à jour signée
        <small>Leur éditeur les a signés: la référence est simplement périmée.</small></div>
        <div class="oc c-med">${r.misAJour}</div></div>` : ""}
      ${r.changes ? html`<div class="opt"><div class="oi">Modifiés, signature non applicable
        <small>Des fichiers de configuration, qui ne portent jamais de signature.</small></div>
        <div class="oc c-high">${r.changes}</div></div>` : ""}
      ${r.alteres ? html`<div class="opt"><div class="oi">Modifiés et non signés
        <small>Un binaire système modifié sans signature n'a pas été remplacé par une mise à jour.</small></div>
        <div class="oc c-crit">${r.alteres}</div></div>` : ""}
      ${r.manquants ? html`<div class="opt"><div class="oi">Disparus</div>
        <div class="oc c-med">${r.manquants}</div></div>` : ""}
      ` : html`<div class="opt"><div class="oi">Écarts
        <small>Aucune analyse n'a encore comparé la machine à cette référence.</small></div>
        <div class="oc"></div></div>`}
    </div>

    <div class="actions">
      <button class="btn p" data-reference="1">REPRENDRE LA RÉFÉRENCE</button>
      <button class="btn" data-listefichiers="1">
        ${listeFichiers ? "MASQUER" : "VOIR"} LES FICHIERS SUIVIS</button>
    </div>
    ${listeFichiers ? html`<div class="fichiers">
      ${r.liste.map(f => html`<div>${f}</div>`)}</div>` : ""}`;
}

function confirmationReference(){
  return html`<div class="form">
    <h4>Reprendre la référence d'intégrité</h4>
    <p class="pourquoi">La référence fige l'état actuel des fichiers critiques, et tout ce
       qui s'en écartera ensuite sera signalé. La reprendre efface donc les écarts
       constatés aujourd'hui: si l'un d'eux venait d'une altération et non d'une mise à
       jour, elle serait enregistrée comme légitime et le contrôle ne la reverrait jamais.</p>
    <p class="pourquoi">Ne la reprenez qu'après avoir vérifié que les fichiers modifiés
       portent une signature d'éditeur valide, ce que le rapport indique.</p>
    <div class="actions">
      <button class="btn p" data-refconfirme="1">JE CONFIRME, REPRENDRE</button>
      <button class="btn" data-refannule="1">ANNULER</button>
    </div></div>`;
}


// --- ecran des parametres --------------------------------------------------

function vueParametres(){
  if (!reglages) return html`<h2>Paramètres</h2><p class="attente">Lecture...</p>`;
  const r = reglages;

  const segment = (cle, choix) => html`<span class="seg">${choix.map(([v, t]) =>
    html`<span class="${r[cle] === v ? "on" : ""}" data-reglage-cle="${cle}"
       data-reglage-valeur="${v}">${t}</span>`)}</span>`;

  const bascule = cle => html`<span class="seg">
    <span class="${r[cle] ? "" : "on"}" data-reglage-cle="${cle}" data-reglage-valeur="non">NON</span>
    <span class="${r[cle] ? "on" : ""}" data-reglage-cle="${cle}" data-reglage-valeur="oui">OUI</span></span>`;

  const age = etat?.dateVersion
    ? `, ${ecoule(etat.dateVersion + "T12:00:00")}`
    : "";

  return html`<h2>Paramètres</h2>
    <p class="sub">Tout ce que la console fait, et où elle le range. Rien ici n'est
       irréversible.</p>
    ${messageConstat ? html`<div class="avis"><b>${messageConstat.titre}</b>
       ${messageConstat.texte}</div>` : ""}

    <div class="sect">
      <div class="sh">ANALYSE</div>
      <div class="opt"><div class="oi">Type de machine
        <small>Une station d'analyse ou un conteneur n'ont pas les mêmes exigences qu'un
        poste ordinaire. Le type choisi écarte les contrôles qui n'ont pas de sens ici,
        sans jamais masquer un constat d'intégrité.</small></div>
        <div class="oc">${segment("profil", [["workstation","POSTE"],["audit","AUDIT"],["container","CONTENEUR"]])}</div></div>
      ${etat?.elevationDisponible ? html`
      <div class="opt"><div class="oi">Demander les privilèges administrateur
        <small>Sans eux, le chiffrement du disque, l'état de l'antivirus et une partie du
        registre ne peuvent pas être lus. L'analyse tourne quand même, et le rapport
        signale ce qu'elle n'a pas vu.</small></div>
        <div class="oc">${bascule("elevation")}</div></div>` : ""}
      ${etat?.analyseRapideUtile ? html`
      <div class="opt"><div class="oi">Analyse rapide par défaut
        <small>Saute le parcours complet des disques. Gagne plusieurs minutes, mais ne
        cherche plus les fichiers modifiables par tous.</small></div>
        <div class="oc">${bascule("analyseRapide")}</div></div>` : ""}
      ${etat?.verificationPaquets ? html`
      <div class="opt"><div class="oi">Comparer aux empreintes de la distribution
        <small>Plus fiable qu'une référence prise localement, qui suppose la machine saine
        au moment où on la prend. Compte deux à trois minutes par analyse.</small></div>
        <div class="oc">${bascule("verifierPaquets")}</div></div>` : ""}
    </div>

    <div class="sect">
      <div class="sh">DONNÉES</div>
      <div class="opt"><div class="oi">Emplacement
        <div class="chemin">${etat?.dossierDonnees || ""}</div></div>
        <div class="oc"><button class="btn" data-ouvrirdonnees="1">OUVRIR</button></div></div>
      <div class="opt"><div class="oi">Analyses conservées
        <small>L'historique et les comparaisons s'appuient dessus.</small></div>
        <div class="oc">${historique ? historique.length : "?"}</div></div>
      <div class="opt"><div class="oi">Effacer l'historique
        <small>Les analyses conservées seulement. La référence d'intégrité et les constats
        assumés ne sont pas touchés: l'un fige un jugement porté un jour précis, les autres
        sont des décisions motivées.</small></div>
        <div class="oc"><button class="btn" data-effacer="1">EFFACER</button></div></div>
    </div>

    <div class="sect">
      <div class="sh">VERSION</div>
      <div class="opt"><div class="oi">Console Argus ${etat?.version || ""}
        <small>${etat?.dateVersion ? "Compilée le " + etat.dateVersion + age
                                   : "Date de compilation inconnue"}</small></div>
        <div class="oc"></div></div>
      <div class="opt"><div class="oi">Ligne de commande
        <div class="chemin">${etat?.cheminArgus || "introuvable"}</div></div>
        <div class="oc"></div></div>
      <div class="opt"><div class="oi">Aucune connexion sans votre accord
        <small>La console ne contacte jamais le réseau d'elle-même, et rien de ce qu'elle
        analyse ne quitte cette machine.</small></div>
        <div class="oc c-ok" style="font-size:9.5px;letter-spacing:.12em">GARANTI</div></div>
    </div>`;
}


// --- ecran des exceptions --------------------------------------------------

function vueExceptions(){
  if (exceptions === undefined){
    return html`<h2>Exceptions</h2><p class="attente">Lecture...</p>`;
  }
  if (!exceptions.length){
    return html`<h2>Exceptions</h2>
      <p class="sub">Vous n'avez encore rien assumé sur cette machine.</p>
      <div class="vide"><h3>Aucune exception</h3>
        <p>Assumer un constat, c'est décider de ne pas le corriger en sachant pourquoi.
           Le constat reste visible et daté, et la note sans exception reste affichée à
           côté de l'autre: une machine dérogée ne peut pas se présenter comme
           irréprochable.</p></div>`;
  }

  return html`<h2>Exceptions</h2>
    <p class="sub">Les points que vous avez choisi de ne pas corriger, en sachant pourquoi.
       Un outil qui signale toujours la même chose finit par ne plus être lu, et une
       exception qu'on ne peut plus expliquer est pire que le problème qu'elle recouvre.</p>
    ${messageConstat ? html`<div class="avis"><b>${messageConstat.titre}</b>
       ${messageConstat.texte}</div>` : ""}
    ${exceptions.map(carteException)}
    <div class="couverture">Ces décisions sont conservées dans
      ${etat?.dossierDonnees || ""}\\argus-exceptions.json, au format JSON.
      Versionné, ce fichier rend l'historique des dérogations relisible en revue.</div>`;
}

function carteException(e){
  const ouvert = exceptionOuverte === e.id;
  let etat, teinte;
  if (e.illisible){ etat = "NON APPLIQUÉE"; teinte = "crit"; }
  else if (e.sansEcheance){ etat = "SANS ÉCHÉANCE"; teinte = "high"; }
  else if (e.expiree){ etat = "EXPIRÉE"; teinte = "crit"; }
  else if (e.joursRestants <= 15){ etat = e.joursRestants + " JOURS"; teinte = "med"; }
  else { etat = e.joursRestants + " JOURS"; teinte = "assume"; }

  return html`<div class="cst" data-exception="${e.id}">
    <div class="tete">
      <span class="grav c-${teinte}">${etat}</span>
      <span class="titre">${e.titre || e.id}</span>
      <span class="ref">${e.id}</span>
    </div>
    ${ouvert ? html`<div class="corps">
      ${e.expiree ? html`<div class="assume"><b>Cette exception a expiré.</b>
         Le constat est redevenu un écart ouvert et compte de nouveau dans la note.
         Prolongez-la si la décision tient toujours, révoquez-la sinon.</div>` : ""}
      ${e.illisible ? html`<div class="assume"><b>L'échéance ne se lit pas.</b>
         Argus n'applique pas cette exception. Prolongez-la pour lui donner une date.</div>` : ""}
      ${e.ancienne ? html`<div class="assume"><b>Cette décision couvre tout ce qui s'ajoutera.</b>
         Elle date d'avant la prise en compte des preuves. Prolongez-la pour la limiter à ce
         que l'analyse montre aujourd'hui.</div>` : ""}
      ${e.sansEcheance ? html`<div class="assume"><b>Cette exception n'expire jamais.</b>
         Sans échéance, "temporaire" devient "permanent" en silence, et plus personne ne
         revient sur la décision. Une échéance force une revue.</div>` : ""}
      <table>
        <tr><td style="width:150px">MOTIF</td><td class="v">${e.reason}</td></tr>
        <tr><td>DÉCIDÉ PAR</td><td class="v">${e.accepted_by || "non précisé"}</td></tr>
        <tr><td>LE</td><td class="v">${e.accepted_at || ""}</td></tr>
        <tr><td>EXPIRE</td><td class="v">${e.sansEcheance ? "jamais" : e.expires}</td></tr>
        ${e.ancienne ? "" : html`<tr><td>PORTÉE</td><td class="v">${e.whole_id ? "tout l'identifiant"
          : (e.evidence || []).length ? (e.evidence.length + " élément(s) examiné(s)") : "ce constat, sans preuve"}</td></tr>`}
        ${!e.connu ? html`<tr><td>CONSTAT</td><td>Absent de la dernière analyse: il ne se
          déclenche plus, ou le contrôle n'a pas tourné.</td></tr>` : ""}
      </table>
      ${prolongationOuverte === e.id ? formulaireProlongation(e) : html`
      <div class="actions">
        <button class="btn" data-prolonger="${e.id}">PROLONGER</button>
        <button class="btn" data-revoquer="${e.id}">RÉVOQUER</button>
        ${destinations[e.id]
          ? html`<button class="btn" data-reglage="${e.id}">${destinations[e.id].libelle.toUpperCase()}</button>`
          : ""}
      </div>`}
    </div>` : ""}
  </div>`;
}

function formulaireProlongation(e){
  return html`<div class="form">
    <h4>Prolonger cette exception</h4>
    <p class="pourquoi">Le motif reste celui d'origine, sauf si vous le changez. Une
       prolongation est une décision nouvelle: si la raison d'il y a trois mois ne tient
       plus, c'est le moment de le dire plutôt que de repousser l'échéance.</p>
    ${ceQuiSeraCouvert(e.id)}
    <div class="champ"><label>MOTIF <span class="oblig">obligatoire</span></label>
      <input id="motif" value="${e.reason}"></div>
    <div class="champ"><label>DÉCIDÉ PAR</label>
      <input id="par" value="${e.accepted_by || ""}"></div>
    ${choixEcheance(e.id)}
    <div class="actions">
      <button class="btn p" data-valider="${e.id}">ENREGISTRER</button>
      <button class="btn" data-annulerform="1">ANNULER</button>
    </div></div>`;
}

function vueAVenir(nom){
  return html`<h2>${nom}</h2>
    <p class="sub">Cet écran n'est pas encore construit.</p>
    <div class="vide"><h3>À venir</h3>
      <p>Le bulletin est la première tranche de la console: elle prouve que
         l'application sait lancer une analyse, lire son rapport et l'afficher.
         Les autres écrans viendront ensuite, un par un.</p></div>`;
}

const VUES = {
  bulletin: vueBulletin,
  constats: vueConstats,
  changements: vueChangements,
  historique: vueHistorique,
  exceptions: vueExceptions,
  reference: vueReference,
  parametres: vueParametres,
};

let vueActive = "bulletin";

function dessiner(){
  document.querySelectorAll(".nav .item").forEach(i =>
    i.classList.toggle("on", i.dataset.v === vueActive));
  poser("vue", VUES[vueActive]());

  // Une exception qui arrive a echeance est la seule chose de cet ecran qui
  // appelle une action: elle est signalee, le reste non.
  const be = document.getElementById("bExceptions");
  if (be){
    const urgentes = (exceptions || []).filter(x => x.expiree || (!x.sansEcheance && x.joursRestants <= 15));
    if (urgentes.length){
      be.textContent = urgentes.length;
      be.classList.add("alerte");
    } else { be.textContent = ""; be.classList.remove("alerte"); }
  }

  const bc = document.getElementById("bChangements");
  if (comparaison && comparaison.alarming > 0){
    bc.textContent = comparaison.alarming;
    bc.classList.add("alerte");
  } else { bc.textContent = ""; bc.classList.remove("alerte"); }

  const b = document.getElementById("bConstats");
  if (bulletin){
    const n = bulletin.findings.filter(f => !f.passed && f.severity !== "INFO" && !f.accepted).length;
    b.textContent = n;
    b.classList.toggle("alerte", n > 0);
  } else { b.textContent = ""; }

  document.getElementById("entete").textContent = bulletin
    ? `${bulletin.host.hostname} - analysée le ${new Date(bulletin.finished_at).toLocaleString("fr-FR")}`
    : (etat?.argusTrouve ? "aucune analyse" : "");

  // La pastille se pose sur l'entree BULLETIN, parce que c'est la qu'il faut
  // revenir: elle indique ou regarder autant que ce qui se passe.
  const entree = document.querySelector('.nav .item[data-v="bulletin"]');
  entree.querySelector(".pastille")?.remove();
  if (progression.enCours){
    const p = document.createElement("span");
    p.className = "pastille";
    p.title = `Analyse en cours - ${progression.etape || "préparation"}`;
    entree.appendChild(p);
  } else if (resultatPret && vueActive !== "bulletin"){
    const p = document.createElement("span");
    p.className = "pastille pret";
    p.title = "Analyse terminée, le bulletin est prêt";
    entree.appendChild(p);
  }

  poser("pied", html`ARGUS ${etat?.version || ""}<br>TERRY PASSAVE`);
}

// --- actions ---------------------------------------------------------------

async function lancer(){
  if (analyseEnCours) return;
  analyseEnCours = true;
  resultatPret = false;
  eleveEffectif = !!(etat?.elevationDisponible && options.eleve);
  progression = { enCours: true, etape: "", secondes: 0 };
  dessiner();
  try {
    bulletin = await go().Analyser(options);
  } catch (e) {
    analyseEnCours = false;
    progression = { enCours: false, etape: "", secondes: 0 };
    const message = String(e);
    const abandon = message.includes("abandonn");
    poser("vue", abandon
      ? html`<h2>Analyse abandonnée</h2>
         <p class="sub">Rien n'a été conservé: le rapport en cours d'écriture a été
            supprimé, et l'historique reste inchangé.</p>
         ${eleveEffectif ? html`<div class="err"><b>Une précision.</b> L'analyse tournait
            avec les privilèges administrateur, et la console n'en dispose pas. Elle a
            donc demandé à Windows de l'arrêter, ce qui explique la seconde demande
            d'autorisation.</div>` : ""}
         ${boutons()}`
      : html`<h2>L'analyse n'a pas abouti</h2>
         <div class="err"><b>Ce que le système a répondu.</b> ${message}</div>
         <p class="sub">Si vous avez refusé l'autorisation, désactivez les privilèges
            administrateur: l'analyse tournera avec une couverture réduite.</p>
         ${boutons()}`);
    dessiner_temoin_seul();
    return;
  }
  analyseEnCours = false;
  progression = { enCours: false, etape: "", secondes: 0 };
  resultatPret = true;
  dessiner();
  await resoudreActions();
  await chargerHistorique();
  comparaison = undefined;
  dessiner();
}

// arreter dit si l'arret a ete refuse. L'analyse va alors au bout, et l'ecran ne
// doit pas laisser croire le contraire.
async function arreter(){
  const note = document.getElementById("arret");
  try { await go()?.Annuler(); }
  catch (e) { if (note) note.textContent = String(e) + ". L'analyse continue, son résultat sera gardé."; }
}

async function validerAcceptation(id){
  const motif = document.getElementById("motif")?.value?.trim() || "";
  const par = document.getElementById("par")?.value?.trim() || "";
  const jours = parseInt(document.getElementById("jours")?.value || "0", 10);
  const altere = ALTERATION.test(id);
  const confirmation = document.getElementById("alteration");

  if (!motif){
    // Le motif est refuse ici plutot que par le moteur: l'utilisateur voit
    // immediatement ce qui manque, a l'endroit ou il doit le corriger.
    const champ = document.getElementById("motif");
    champ.style.borderColor = "var(--med)";
    champ.focus();
    return;
  }

  if (altere && !confirmation?.checked){
    confirmation?.focus();
    return;
  }

  try {
    await go().Accepter(id, motif, par, jours, bulletin?.started_at || "0001-01-01T00:00:00Z", altere);
  } catch (e) {
    messageConstat = { titre: "L'enregistrement a échoué.", texte: String(e) };
    dessiner(); return;
  }

  formulaireOuvert = null;
  prolongationOuverte = null;
  if (vueActive === "exceptions") await chargerExceptions();
  messageConstat = {
    titre: "Constat assumé.",
    texte: "La décision est enregistrée. Les notes ne la prendront en compte qu'à la "
         + "prochaine analyse: elles décrivent l'état constaté, pas les décisions prises depuis."
  };
  dessiner();
}

async function validerReference(){
  confirmerReference = false;
  messageConstat = { titre: "Enregistrement en cours.",
    texte: "Les empreintes des fichiers critiques sont recalculées. Windows peut demander votre autorisation." };
  dessiner();
  try {
    await go().PrendreReference(!!(etat?.elevationDisponible && options.eleve));
  } catch (e) {
    messageConstat = { titre: "La référence n'a pas pu être enregistrée.", texte: String(e) };
    dessiner(); return;
  }
  messageConstat = { titre: "Référence enregistrée.",
    texte: "Les écarts d'intégrité disparaîtront à la prochaine analyse, et tout changement ultérieur sera comparé à cet état." };
  dessiner();
}

async function validerRevocation(id){
  try {
    await go().Revoquer(id);
  } catch (e) {
    messageConstat = { titre: "La révocation a échoué.", texte: String(e) };
    dessiner(); return;
  }
  if (vueActive === "exceptions") await chargerExceptions();
  messageConstat = {
    titre: "Le constat redevient un écart ouvert.",
    texte: "Il sera de nouveau compté dans la note à la prochaine analyse, et celle-ci "
         + "baissera d'autant."
  };
  dessiner();
}

// resoudreActions demande au backend, pour chaque constat ouvert, l'ecran qui
// le gouverne et le fichier que ses preuves designent.
// chargerHistorique relit la liste des analyses conservees. Elle est relue
// plutot que mise a jour a la main: une analyse ecrite par la tache planifiee
// pendant que la console est ouverte apparaitrait sinon jamais.
// chargerComparaison confronte les deux analyses les plus recentes. Elle est
// relancee a chaque visite plutot que gardee en memoire: une analyse peut avoir
// eu lieu entre-temps, et une comparaison perimee serait pire qu'absente.
async function chargerExceptions(){
  exceptions = undefined;
  try { exceptions = await go().LesExceptions() || []; }
  catch (e) {
    exceptions = [];
    messageConstat = { titre: "Les exceptions n'ont pas pu être lues.", texte: String(e) };
  }
}

async function chargerReference(){
  reference = undefined;
  try { reference = await go().LaReference(); }
  catch (e) { reference = { existe: false }; }
}

async function chargerReglages(){
  try { reglages = await go().LesReglages(); }
  catch (e) { reglages = null; }
}

async function chargerComparaison(){
  comparaison = undefined;
  try { comparaison = await go().Changements(); }
  catch (e) {
    comparaison = null;
    messageConstat = { titre: "La comparaison a échoué.", texte: String(e) };
  }
}

async function chargerHistorique(){
  try { historique = await go().Historique() || []; }
  catch (e) { historique = []; }
}

async function resoudreActions(){
  destinations = registre(); chemins = registre(); navigateurs = registre();
  if (!bulletin) return;
  for (const f of bulletin.findings){
    if (f.passed || (f.severity === "INFO" && !aveugle(f))) continue;
    try {
      const d = await go().DestinationDuConstat(f.id);
      if (d) destinations[f.id] = d;
    } catch (e) { /* un constat sans ecran connu n'est pas une erreur */ }
    for (const preuve of (f.evidence || []).slice(0, 5)){
      try {
        const c = await go().CheminDeLaPreuve(preuve);
        if (c){ chemins[f.id] = c; break; }
      } catch (e) { /* idem */ }
    }
    // Les extensions n'ont pas d'ecran Windows: elles se gerent dans le
    // navigateur qui les heberge, et le bouton n'apparait que si ce navigateur
    // est effectivement installe ici.
    if (f.id.startsWith("EXT-")){
      for (const preuve of (f.evidence || []).slice(0, 3)){
        try {
          const n = await go().NavigateurDeLaPreuve(preuve);
          if (n){ navigateurs[f.id] = n; break; }
        } catch (e) { /* idem */ }
      }
    }
  }
}

// dessiner_temoin_seul rafraichit le bandeau sans toucher a la vue, qui vient
// d'etre remplacee par un message d'erreur qu'on ne veut pas ecraser.
function dessiner_temoin_seul(){
  const t = document.getElementById("temoin");
  t.className = ""; t.textContent = "";
}

document.getElementById("nav").addEventListener("click", e => {
  const it = e.target.closest(".item");
  if (it){
    vueActive = it.dataset.v;
    if (vueActive === "bulletin") resultatPret = false;
    messageConstat = null;
    dessiner();
    if (vueActive === "historique"){ chargerHistorique().then(dessiner); }
    if (vueActive === "changements"){ chargerComparaison().then(dessiner); }
    if (vueActive === "reference"){ chargerReference().then(dessiner); }
    if (vueActive === "exceptions"){ chargerExceptions().then(dessiner); }
    if (vueActive === "parametres"){
      Promise.all([chargerReglages(), chargerHistorique()]).then(dessiner);
    }
  }
});

document.getElementById("vue").addEventListener("click", async e => {
  if (e.target.closest("#lancer")) { lancer(); return; }
  if (e.target.closest("#annuler")){ await arreter(); return; }

  const prolonger = e.target.closest("[data-prolonger]");
  if (prolonger){ prolongationOuverte = prolonger.dataset.prolonger; dessiner(); return; }

  const carte = e.target.closest("[data-exception] .tete");
  if (carte){
    const id = carte.closest("[data-exception]").dataset.exception;
    exceptionOuverte = exceptionOuverte === id ? null : id;
    prolongationOuverte = null;
    dessiner(); return;
  }

  if (e.target.closest("[data-listefichiers]")){ listeFichiers = !listeFichiers; dessiner(); return; }

  if (e.target.closest("[data-ouvrirdonnees]")){
    try { await go().OuvrirDossierDonnees(); }
    catch (err) { messageConstat = { titre: "Impossible d'ouvrir le dossier.", texte: String(err) }; dessiner(); }
    return;
  }

  if (e.target.closest("[data-effacer]")){
    try {
      const n = await go().EffacerHistorique();
      historique = []; comparaison = undefined;
      messageConstat = { titre: "Historique effacé.",
        texte: n + " analyse(s) supprimée(s). La référence et les constats assumés sont conservés." };
    } catch (err) {
      messageConstat = { titre: "L'effacement a échoué.", texte: String(err) };
    }
    dessiner(); return;
  }

  const seg = e.target.closest("[data-reglage-cle]");
  if (seg){
    const cle = seg.dataset.reglageCle;
    const brut = seg.dataset.reglageValeur;
    reglages[cle] = brut === "oui" ? true : brut === "non" ? false : brut;
    // Les reglages sont ecrits des qu'ils changent, sans bouton "enregistrer":
    // un reglage qu'on croit pose et qui ne l'est pas est pire que pas de
    // reglage du tout.
    try { await go().EnregistrerReglages(reglages); }
    catch (err) { messageConstat = { titre: "Le réglage n'a pas pu être conservé.", texte: String(err) }; }
    appliquerReglages();
    dessiner(); return;
  }

  const ligne = e.target.closest("[data-analyse]");
  if (ligne){
    try {
      bulletin = await go().ChargerAnalyse(ligne.dataset.analyse);
      await resoudreActions();
      vueActive = "bulletin";
      constatOuvert = null; formulaireOuvert = null; filtreConstats = "tous";
      dessiner();
    } catch (err) {
      messageConstat = { titre: "Cette analyse n'a pas pu être ouverte.", texte: String(err) };
      dessiner();
    }
    return;
  }

  const filtre = e.target.closest("[data-filtre]");
  if (filtre){
    filtreConstats = filtre.dataset.filtre;
    constatOuvert = null; formulaireOuvert = null;
    dessiner(); return;
  }

  const assumer = e.target.closest("[data-assumer]");
  if (assumer){ formulaireOuvert = assumer.dataset.assumer; dessiner(); return; }

  if (e.target.closest("[data-annulerform]")){ formulaireOuvert = null; dessiner(); return; }

  const valider = e.target.closest("[data-valider]");
  if (valider){ await validerAcceptation(valider.dataset.valider); return; }

  const revoquer = e.target.closest("[data-revoquer]");
  if (revoquer){ await validerRevocation(revoquer.dataset.revoquer); return; }

  const reglage = e.target.closest("[data-reglage]");
  if (reglage){
    try { await go().OuvrirReglage(reglage.dataset.reglage); }
    catch (err) { messageConstat = { titre: "Impossible d'ouvrir cet écran.", texte: String(err) }; dessiner(); }
    return;
  }

  const ext = e.target.closest("[data-extensions]");
  if (ext){
    try { await go().OuvrirExtensions(ext.dataset.extensions); }
    catch (err) { messageConstat = { titre: "Impossible d'ouvrir le navigateur.", texte: String(err) }; dessiner(); }
    return;
  }

  if (e.target.closest("[data-reference]")){ confirmerReference = true; dessiner(); return; }
  if (e.target.closest("[data-refconfirme]")){ await validerReference(); return; }
  if (e.target.closest("[data-refannule]")){ confirmerReference = false; dessiner(); return; }

  const emplacement = e.target.closest("[data-emplacement]");
  if (emplacement){
    try { await go().OuvrirEmplacement(chemins[emplacement.dataset.emplacement]); }
    catch (err) { messageConstat = { titre: "Impossible d'ouvrir cet emplacement.", texte: String(err) }; dessiner(); }
    return;
  }

  // Le depliage vient en dernier: un clic sur un bouton interne ne doit pas
  // refermer la carte sous les doigts de celui qui vient de cliquer.
  const tete = e.target.closest(".cst .tete");
  if (tete){
    const id = tete.closest(".cst").dataset.id;
    constatOuvert = constatOuvert === id ? null : id;
    formulaireOuvert = null;
    dessiner(); return;
  }
  const c = e.target.closest(".coche");
  if (c){ options[c.dataset.opt] = !options[c.dataset.opt]; dessiner(); }
});

// --- demarrage -------------------------------------------------------------

window.addEventListener("DOMContentLoaded", async () => {
  // Wails injecte ses liaisons apres le chargement du document: appeler le
  // backend immediatement echouerait une fois sur deux, et de facon
  // intermittente, ce qui est le pire genre de defaut.
  const attendre = setInterval(async () => {
    if (!go()) return;
    clearInterval(attendre);
    etat = await go().EtatInitial();
    await chargerReglages();
    appliquerReglages();
    bulletin = await go().DernierBulletin();
    await resoudreActions();
    await chargerExceptions();
    // Le backend pousse l'avancement plutot que l'interface ne l'interroge:
    // une analyse qui dure passe ainsi son etape en cours sans qu'on ait a
    // choisir un rythme d'interrogation, toujours soit trop lent soit inutile.
    window.runtime?.EventsOn("progression", avancer);
    dessiner();
  }, 30);
  dessiner();
});
