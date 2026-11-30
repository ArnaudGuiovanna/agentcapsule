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

## Hors périmètre et actions du mainteneur

- Fusion dans `main`, publication d’un tag et répétition de release : sur demande explicite du mainteneur ([procédure](release.md#cut-a-release)).
- Organisation npm `agentcapsule` et éditeur de confiance npm pour ce dépôt : à créer par le mainteneur avant la première publication npm.
- Opérations en root sur l’hôte de recette (nouvelle inscription de l’opérateur plateforme, commandes `host oidc`) : exécutées par le mainteneur.

## Suivi

| # | État |
|---|---|
| 1 | À faire |
| 2 | À faire |
| 3 | À faire |
| 4 | À faire |
| 5 | À faire |
| 6 | À faire |
| 7 | À faire |
| 8 | À faire |
