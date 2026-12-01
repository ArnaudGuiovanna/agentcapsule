# Plan : Pi outillé, fichiers produits, chat, visibilité A2A, espace manager (v0.1.22)

Plan convenu avec le propriétaire le 2026-12-01, lancé le même jour. Branche
d'intégration `pi-outille`. Les agents ne modifient pas ce fichier :
l'orchestrateur le tient à jour.

## Pourquoi

Dans Espace Astutia (l'app web locale du propriétaire, construite sur le SDK
TypeScript), les agents Pi ne savent pas produire de vrais fichiers : l'image
Pi ne contient que bash et Node, et aucun mécanisme ne permet à un agent de
rendre un fichier (les pièces jointes vont seulement de la personne vers
l'agent, 8 Mio). « Télécharger le résultat » donne le JSON de l'invocation. Le
texte n'arrive pas mot à mot dans l'app, et le Markdown s'affiche brut.

## Décisions du propriétaire (ne pas rouvrir)

| Sujet | Décision |
|---|---|
| Fichier produit | 1 Gio au plus, téléchargeable |
| Pi outillé | 2 Gio de RAM, 10 Gio de disque, 2 vCPU (proposition par défaut) |
| Durée d'une tâche | 1 h au plus (aujourd'hui 900 s dans l'adaptateur Pi) |
| Conversations | plusieurs par agent ; liste côté serveur (label `conversation_id` filtrable), recommandation retenue |
| Visibilité A2A | le destinataire voit un **résumé que le demandeur partage explicitement**, pas le texte complet |
| Espace manager | (a) vues en lecture de son équipe + (b) gestion d'équipe déjà permise par le serveur ; **pas** (c) rôles et permissions |

## Faits vérifiés

- Image Pi (`examples/pi-agent/Dockerfile`) : ubuntu:26.04 + bash + Node. Les
  VM n'ont pas internet : les outils doivent être préinstallés. Paquet
  officiel ≤ 2 Gio (`scripts/pi_release.py`, `--max-mib 2048`) ; taille de
  l'image adaptée : 640 Mio (`.dagger/pi_agent.go`).
- `capsule-adapter` est livré dans le paquet du harness, pas dans l'invité.
  Les pièces jointes passent de la plateforme vers l'invité en segments de
  256 Kio (`internal/capsuleprotocol/wire/attachment.go`). Le sens inverse
  n'existe pas (`docs/adapter.md` : « files as results » non couvert).
- Pi reprend UNE session par fournisseur + alias entre invocations.
- `stream.mjs` transmet déjà les `text_delta` ; une vérification réelle n'a
  montré que 7 événements : la chaîne mot à mot n'est pas prouvée. Pi n'émet
  aucun événement `step`.
- Le profil d'installation `max_active=2` ne se change pas sur place.
- Les liens de téléchargement (`internal/controlplane/download_links.go`)
  chargent le contenu en mémoire (`Download.Body []byte`).

## Lots

| Lot | Chantier | Branche | Dépend de | État |
|---|---|---|---|---|
| 0 | Diagnostic du streaming de bout en bout, correction | `po-0` | — | vague 1 |
| 1 | Image Pi outillée (pi-agent 0.1.22) | `po-1` | — | vague 1 |
| 2a | Fichiers produits : canal invité → plateforme, stockage, ADR | `po-2a` | — | vague 1 |
| 4 | Plusieurs conversations (session Pi + `conversation_id`) | `po-4` | — | vague 1 |
| 2b | Fichiers produits : API, liens, téléchargement en flux, SDK | `po-2b` | 2a | vague 2 |
| 3 | Durée et ressources (1 h, 2 Gio/10 Gio, `max_active` modifiable) | `po-3` | 1 | vague 2 |
| 8a | Visibilité A2A côté plateforme (résumé partagé, étapes, journal) | `po-8a` | 0 | vague 2 |
| 9a | Espace manager côté plateforme (portées d'app limitées à l'équipe) | `po-9a` | — | vague 2 |
| 5 | App : chat, mot à mot, Markdown sûr | app `app-5` | 0, 4 | vague 3 |
| 6 | App : fichiers produits, export JSON renommé | app `app-6` | 2b, 5 | vague 3 |
| 8b, 9b | App : demandes A2A, espace manager | app `app-8-9` | 8a, 9a, 5 | vague 3 |
| R | Revue de la branche d'intégration (lecture seule) | — | tout | avant 7 |
| 7 | Livraison v0.1.22, mise à jour de l'installation, tests réels | — | R | vague 4 (propriétaire) |

Au plus quatre agents en même temps. Chaque lot travaille dans son propre
worktree (`/home/arnaud/acpaas/agentcapsule-po-<lot>`) ; l'orchestrateur
fusionne avec `--no-ff` dans `pi-outille`. L'app vit dans son dépôt local
`espace-astutia/` (jamais poussé) ; ses lots partent d'une branche
`pi-outille` de ce dépôt, fusionnée dans son `main` seulement à la livraison.

## Contenu attendu par lot

**0. Streaming.** Suivre un jeton de bout en bout : fournisseur (SSE) →
passerelle LLM (relais natif, ADR 022) → adaptateur → Pi → `stream.output` →
plateforme → SSE `delta` de l'API → `follow` du SDK. Mesurer où le texte
s'accumule, corriger, et prouver par un test qui échoue avant.

**1. Image Pi outillée.** Python 3 et bibliothèques préinstallées
(python-docx, python-pptx, openpyxl, reportlab, pypdf, matplotlib, pandas,
pillow), LibreOffice sans affichage, pandoc, ffmpeg, ImageMagick,
poppler-utils, polices (DejaVu, Liberation, Noto). Consignes de Pi listant
les outils et la convention `/outputs` (définie avec le lot 2a). Construite
et signée par `runtime-images.yml`. Nouveaux constats d'analyse attendus
(LibreOffice, ffmpeg) à examiner pour la liste d'exceptions.

**2a/2b. Fichiers produits.** Les fichiers déposés par l'agent dans son
dossier de sortie sont récupérés à la fin d'une invocation par le canal de la
plateforme, stockés chiffrés et segmentés comme les pièces jointes, jusqu'à
1 Gio, en flux. Quota d'organisation, rétention et purge.
`GET /v1/invocations/{id}/files`, lien → `/v1/downloads/{token}` avec le bon
nom et le bon Content-Type, Range pour les gros fichiers. Droits : le
demandeur et `read_content` (D-02). Méthodes SDK, OpenAPI (`x-since`
0.1.22), tests, documentation, migration.

**3. Durée et ressources.** Délai de l'adaptateur Pi à 3600 s et
`work_timeout` assorti ; gabarit Pi 2 Gio / 10 Gio / 2 vCPU (options de
ressources de `pi template` si elles manquent) ; quotas d'organisation ;
agents existants via `agent resize` et `agent grow` sans perte d'espace de
travail ; `max_active` modifiable sur une installation existante.

**4. Conversations.** Le harness Pi accepte un identifiant de session (un
fichier de session par conversation, sa propre compaction). Label
d'invocation `conversation_id` côté serveur, filtrable dans la liste des
invocations (plusieurs appareils), méthodes SDK.

**5. Chat dans l'app.** Liste des conversations par agent, « Nouvelle
conversation », bulles, rendu mot à mot, Markdown sûr (HTML brut désactivé,
tableaux GFM, blocs de code, CSP stricte conservée, rendu limité pendant le
flux) ; même Markdown dans les résultats de tâches.

**6. Fichiers dans l'app.** Sous chaque réponse ou tâche : nom, taille,
« Télécharger ». L'export JSON devient « Exporter la réponse (JSON) ».

**8. Visibilité A2A.** Avant : un résumé que le demandeur partage
explicitement avec le propriétaire du destinataire, montré dans « Demandes en
attente » (change D-02 pour l'A2A : ADR). Pendant : le propriétaire du
destinataire voit l'activité en direct de SON agent (étapes d'outils,
fichiers touchés), ce qui demande des événements `step` à Pi. Après : un
journal des fichiers créés, modifiés, supprimés dans l'espace de travail du
destinataire, et l'issue. Côté demandeur : demandes envoyées, état,
progression, réponse.

**9. Espace manager.** Revient sur la décision du 2026-11-30 (« on ne touche
pas à ce que l'app peut administrer ») dans les limites (a)+(b) : nouvelles
portées d'app en lecture (`team:read`, `member:read`) limitées côté serveur
aux équipes que la personne gère ; actions d'équipe que le serveur permet
déjà (transfert, départ, invitations). Pas de gestion des rôles ni des
permissions depuis l'app.

**7. Livraison.** Release v0.1.22 (plateforme + image Pi + SDK). Mise à jour
en ligne `update plan --to v0.1.22 --local-backup` ; `host pi enable` +
`pi import` ; passage de pi-arnaud-1 et pi-melvin-1 au nouveau harness,
agrandissement sans perte d'espace de travail ; tests réels (PDF, PPTX,
courte vidéo, téléchargement de 1 Gio, chat mot à mot).

## Blocage avant toute release

Les exceptions de la liste d'autorisation expirent le 2026-12-16 (OpenSSL,
zlib… : reconstruire les images) et l'exception dtls d'AGNTCY le 2026-12-31.
