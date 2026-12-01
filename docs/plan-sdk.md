# Plan d’implémentation du SDK APP (TypeScript)

Ce plan est la **partie 2** du [plan du CLI](plan-cli.md). La partie 1 a livré le CLI du sysadmin, le contrat HTTP des applications et un client de recette en Python ([MonApp](api/applications.md), [`examples/monapp/verify.py`](../examples/monapp/verify.py)). La partie 2 livre le **SDK APP** : la bibliothèque qu’un développeur intègre à son application pour que les collaborateurs utilisent leurs agents. Le [SDK Python de harness](../sdk/python/README.md) reste distinct : il sert au programme exécuté *dans* une microVM.

## Décisions

| Décision | Conséquence |
|---|---|
| Langage : **TypeScript** | Une seule bibliothèque pour le navigateur et pour le serveur de l’application (Node.js). |
| **Deux clients** | Le client de la personne connectée utilise son jeton OIDC. Le client du serveur de l’application utilise le jeton de provisionnement (`application:sync`) et refuse de fonctionner dans un navigateur. |
| **L’administration reste au CLI** | Un jeton obtenu par une application garde six permissions : `org:read`, `agent:read`, `agent:invoke`, `agent:content:read`, `member:accept`, `member:invite`. Le SDK n’étend pas ce périmètre. Rôles, équipes, affectations directes, agents, pools, modèles et audit restent au CLI. |
| **Échanges entre agents** | Pour l’application, c’est une invocation ordinaire. Le SDK fournit en plus les demandes en attente d’un agent (lister, accepter, refuser), pour que la personne assignée valide depuis l’application. |
| **Accès depuis le navigateur** | L’API accepte les appels inter-origines (CORS) des seules origines des adresses de retour des applications enregistrées et actives. Aucun cookie : le jeton porteur suffit. |
| **Nom et emplacement** | Code dans `sdk/typescript`, paquet npm `@agentcapsule/sdk`, versionné comme le PaaS. La réservation de l’organisation `agentcapsule` sur npm revient au mainteneur. |

## Ce que le SDK couvre

| Client | Fonctions |
|---|---|
| Personne connectée | Connexion OIDC (code et PKCE S256), organisation courante, agents, invocations, suivi en direct, résultats et liens temporaires, pièces jointes, invitation (si la personne est désignée manager), acceptation d’une invitation, demandes en attente entre agents |
| Serveur de l’application | Lecture d’une activation, changement d’équipe parmi les équipes autorisées, départ |

Le PaaS reste l’autorité : il vérifie l’identité, l’appartenance, les affectations et les permissions à chaque appel. Le SDK ne décide d’aucun droit.

## Chantiers

| # | Chantier | Contenu | Critère de sortie |
|---|---|---|---|
| 1 | Audit de compatibilité SDK | Passer le contrat et l’API en revue du point de vue d’un développeur TypeScript : noms d’opérations, routes héritées, versions, erreurs, pagination, idempotence, suivi en direct, CORS, jetons, demandes en attente. | Liste des écarts classés bloquant, gênant ou confort, avec une correction pour chacun. |
| 2 | Keycloak et clé dans le CLI | `agentcapsule host oidc client create`, `host oidc user create`, et `app register` qui lit la clé de signature chez l’émetteur et affiche son empreinte avant confirmation. | Une application est reliée sans console Keycloak ni copier-coller de clé. |
| 3 | Corrections du PaaS | Écarts bloquants de l’audit : `operationId` sur chaque opération, routes héritées marquées, règle de version, CORS des applications enregistrées. | Un contrat dont on génère des types propres, testé par la suite de conventions OpenAPI. |
| 4 | Socle TypeScript | Types générés depuis `openapi/openapi.yaml`, transport `fetch`, clés d’idempotence et réessais, erreurs typées, pagination, contrôle de version, annulation. | Bibliothèque sans dépendance d’exécution, testée sous Node.js, utilisable dans un navigateur. |
| 5 | Client « personne connectée » | Fonctions de la personne connectée ci-dessus. | Alice utilise ses agents, Bob valide une demande en attente. |
| 6 | Client « serveur de l’application » | Activations, changement d’équipe, départ. | L’application tient les accès à jour ; le client refuse le navigateur. |
| 7 | Recette | Portage TypeScript de `examples/monapp/verify.py` sur le SDK, exécuté sur une installation v0.1.18 réelle avec Keycloak. | Mêmes assertions que le client Python : isolation entre membres et organisations, rejeux idempotents, transfert d’équipe, départ. |
| 8 | Publication | CI du SDK, archive npm reproductible et signée dans la release, publication npm avec provenance lorsque le mainteneur l’a configurée, documentation. | Le workflow de release produit le paquet vérifiable ; la documentation explique l’installation et la vérification. |

Les chantiers 1, 2 et 4 démarrent ensemble. L’audit fixe le chantier 3. Les chantiers 5, 6 et 8 suivent le socle. La recette vient en dernier.

## Résultat de l’audit (chantier 1)

L’audit du 30 novembre 2026 relève 19 écarts, dont 5 bloquants. Chaque écart a sa preuve (fichier et ligne, ou requête HTTP réelle contre une base PostgreSQL jetable) et son chantier.

| Écart | Gravité | Correction | Chantier |
|---|---|---|---|
| SDK-01 Pas de CORS : un navigateur ne peut pas appeler l’API | Bloquant | CORS limité aux origines des adresses de retour des applications actives, chargées en mémoire | 3 |
| SDK-02 Le client Keycloak livré n’a ni origines web, ni rotation des jetons de rafraîchissement, ni retour après déconnexion | Bloquant | Réglages du royaume et de `host oidc client create` | 2 |
| SDK-03 66 opérations sur 173 sans `operationId` | Bloquant | Noms ajoutés, test d’unicité | 3 |
| SDK-04 Déclarations de sécurité du contrat différentes du code | Bloquant | Sécurité par opération, extension `x-agentcapsule-clients`, deux appelants de plus dans la matrice des droits | 3 |
| SDK-05 Routes héritées non marquées | Bloquant | `deprecated`, étiquette `legacy`, test | 3 |
| SDK-06 Pas de règle de version | Majeur | `info.version` = version de release, `release` et `api_version` dans `/v1/version`, `x-since` | 3, 4, 8 |
| SDK-07 Suivi en direct : `EventSource` inutilisable, flux coupé à l’expiration du jeton | Majeur | Lecteur `fetch`, renouvellement du jeton, raison du `revoked` | 3, 4, 5 |
| SDK-08 Le serveur de l’application ne peut pas lister ses activations | Majeur | `GET /v1/applications/{id}/activations` | 3, 6 |
| SDK-09 Modèle d’erreur non décrit | Majeur | Schéma `Problem`, catalogue des codes, `X-Request-ID` | 3, 4 |
| SDK-10 Échecs d’authentification comptés par adresse ; personne non activée indiscernable | Majeur | 403 `activation_required`, renouvellement anticipé du jeton | 3, 4, 5 |
| SDK-11 à SDK-19 | Mineurs | Pagination, idempotence, schémas, demandes en attente, CA privée sous Node, limites, formats, fournisseurs d’identité d’entreprise, fichier remis au développeur | 2 à 5 |

Décisions prises sur les options de l’audit :
- `revoked` porte une raison (`credential_expired` ou `access_changed`).
- Une personne jamais activée reçoit 403 `activation_required`, sans compter comme un échec d’authentification. Un départ garde son 401.
- Pas de curseur `next` : le SDK repart du dernier identifiant reçu.
- L’API accepte la revendication `scp` et tolère 30 s d’écart d’horloge sur `iat` et `nbf`. La règle `typ` ne change pas : les jetons Microsoft Entra ID v2 restent refusés.
- Aucune commande ne permettait de réémettre une inscription d’opérateur plateforme sur une installation portable : `agentcapsule host enrollment issue` est ajoutée au chantier 2.

## Hors périmètre et actions du mainteneur

- Fusion dans `main`, publication d’un tag et répétition de release : sur demande explicite du mainteneur ([procédure](release.md#cut-a-release)).
- Organisation npm `agentcapsule` et éditeur de confiance npm pour ce dépôt : à créer par le mainteneur avant la première publication npm.
- Opérations en root sur l’hôte de recette (nouvelle inscription de l’opérateur plateforme, commandes `host oidc`) : exécutées par le mainteneur.

## Suivi

| # | État |
|---|---|
| 1 | Terminé le 30 novembre 2026 |
| 2 | Terminé le 1er décembre 2026 : `host oidc client create`/`client list`/`realm update`, `host oidc user create`/`user disable`, `host enrollment issue`, `app register` qui affiche l’empreinte de chaque clé de l’émetteur et exige sa confirmation, fichier remis au développeur décrit par [`app-connection.schema.json`](api/app-connection.schema.json). Vérifié contre Keycloak 26.8.2. |
| 3 | Terminé le 1er décembre 2026 : `operationId` partout, sécurité par opération, routes héritées marquées, schéma `Problem`, `info.version` 0.1.19 et `x-since`, `release` et `api_version` dans `/v1/version`, CORS des applications enregistrées, liste des activations, raison du `revoked`, 403 `activation_required`, revendication `scp`. Migration 0087. |
| 4 | Terminé le 30 novembre 2026 : `sdk/typescript`, sans dépendance d’exécution. |
| 5 | Terminé le 30 novembre 2026 : client de la personne connectée, connexion OIDC avec PKCE, suivi en direct, demandes en attente entre agents. |
| 6 | Terminé le 1er décembre 2026 : client du serveur de l’application (`@agentcapsule/sdk/server`), activations, changement d’équipe, départ, réconciliation. |
| 7 | Terminé le 1er décembre 2026 : [`examples/monapp-ts`](../examples/monapp-ts/README.md) exécuté sur l’installation v0.1.18 réelle avec Keycloak. Toutes les assertions du client Python passent : expiration des invitations, rejeux idempotents, isolation entre membres et entre organisations, refus du pool, transfert d’équipe, départ, révocation de l’application (4 révocations confirmées). Non couverts, faute de montage chez le fournisseur d’identité : mauvaise audience, adresse réattribuée. Prérequis découvert : une image système approuvée (`ubuntu@1`). |
| 8 | Terminé le 30 novembre 2026 : CI du SDK, archive npm reproductible et signée dans la release, publication npm avec provenance derrière la variable `NPM_PUBLISH`, documentation. |

Vérification de la branche `sdk` (d4fb300, avant la fusion du client de recette) : 198 tests TypeScript, campagne PostgreSQL complète (2284 tests réussis, aucun ignoré, aucun échec, reprise après crash comprise), hygiène du dépôt, exemples OpenAPI, tests des scripts de release et de Keycloak.
