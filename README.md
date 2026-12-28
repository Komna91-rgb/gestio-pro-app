# GESTIO PRO — noyau fonctionnel (v0.1)

## Lancer
Prérequis : Node.js 22.5 ou plus récent (aucune dépendance à installer).
    ADMIN_EMAIL=vous@exemple.com ADMIN_PASSWORD='un-mot-de-passe-solide' npm start
Ouvrir http://localhost:3000. Le compte admin est créé au premier démarrage (onglet « Admin »).

## Interventions techniques nécessaires pour la mise en production
1. Hébergement : un serveur Node (VPS, Render, Railway…) avec un disque persistant pour le dossier `data/`.
2. HTTPS obligatoire (via l'hébergeur, Caddy ou Nginx) : indispensable pour la PWA et la sécurité.
3. Variables : ADMIN_EMAIL, ADMIN_PASSWORD, PORT, DB_PATH (chemin du fichier SQLite sur le disque persistant).
4. Sauvegardes : `npm run backup` copie la base ; planifier une tâche cron nocturne et copier hors du serveur.
5. Mot de passe oublié : le lien est pour l'instant écrit dans les logs serveur. Brancher un service e-mail ou SMS.
6. Paiements : Mixx by Yas et Flooz ne sont pas branchés. Le commerçant déclare son paiement, l'admin le valide (onglet Admin).
   Paiement automatique = contrat avec un agrégateur (ex. PayDunya, CinetPay, FedaPay) puis webhook de confirmation.

## Sécurité en place
Mots de passe hachés (scrypt) · sessions à jeton aléatoire · limitation des tentatives de connexion ·
chaque requête filtrée par propriétaire côté serveur · prix et stock recalculés côté serveur · rôle admin vérifié côté serveur ·
écriture bloquée si l'abonnement est expiré (lecture et exports toujours possibles).
