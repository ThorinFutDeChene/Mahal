# Mahal V2 — Cahier des charges : rapports et journaux

## Exigences prioritaires validées

- Création automatique des dossiers `Mahal/Rapports` et `Mahal/Journaux` dans le dossier Documents de la session Ubuntu (`xdg-user-dir DOCUMENTS`, repli `~/Documents`).
- Enregistrement systématique : aucun dialogue de destination pour les rapports ou les journaux.
- Nommage automatique avec date, heure, type d'opération, modèle du support, nom de l'ISO si applicable, sinon `sans-ISO`, et un identifiant unique. Les noms sont assainis et bornés pour le système de fichiers ; les informations détaillées restent dans le rapport.
- Bouton « Ouvrir le dossier Mahal » dans l'interface.
- Conservation des rapports des opérations réussies, échouées, annulées et interrompues. Pas de suppression automatique de ces documents.
- Journalisation au cours de l'opération, et non uniquement à sa fin. Les rapports texte et JSON sont actualisés pendant le traitement.
- Rapports et journaux lisibles par l'utilisateur séparés des fichiers internes. État de l'interface et index des rapports dans `$XDG_STATE_HOME/mahal` (par défaut `~/.local/state/mahal`).
- **Aucun choix de chemin pour enregistrer un rapport ou un journal.**

## Contrainte de sécurité du moteur privilégié

Les checkpoints qui autorisent la reprise d'un service système doivent rester sous contrôle de root. Le magasin existant `/var/lib/thorinux-cle-usb-v2` est conservé afin de préserver les anciennes tâches et le verrou commun. Les documents utilisateur sont des exports non privilégiés, jamais une source d'instructions pour les opérations de disque. Les états historiques sont préservés.

## Critères de recette

1. Premier lancement : dossiers créés automatiquement et bouton d'ouverture opérationnel.
2. Création/reprise/vérification : journal et rapport visibles avant la fin ; état final cohérent avec le service, sans sélection de destination.
3. Fermeture de l'interface pendant une création : le service et son export indépendant continuent. Arrêt brutal du système : rattrapage des états au prochain lancement ; aucune réussite déclarée en l'absence de résultat final.
4. Diagnostic, test de port et benchmark : rapport et journal automatiques, y compris si un test échoue ou est interrompu. Cartographie nommée distincte du rapport automatique.
5. Vérifier la lisibilité et la séparation des états internes, la conservation des anciens journaux et l'absence de modification des données du support par l'export lui-même.
6. Si le dossier Documents est inaccessible, signaler l'erreur ; conserver le journal système pour rattrapage. Une erreur d'export n'est pas une preuve d'échec du moteur USB.

Validation matérielle et GTK à effectuer avant promotion STABLE.
