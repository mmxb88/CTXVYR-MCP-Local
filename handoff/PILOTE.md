# Pilote gratuit de CTXVYR Handoff

Votre équipe passe d’un assistant à l’autre sur des pull requests GitHub ? Nous cherchons trois équipes pour mesurer le temps nécessaire à une personne pour reprendre une PR et décider ce qui reste à vérifier. Vous pouvez commencer immédiatement et garder toutes les observations détaillées sur votre machine.

[Participer ou signaler un blocage](https://github.com/mmxb88/CTXVYR-MCP-Local/issues/new?template=handoff-pilot.yml) · [Installer le serveur MCP local](README.md)

## Préparer deux passations

Choisissez deux PR de difficulté comparable et deux collègues. Pour chaque PR, le premier collègue note en privé le commit initial et ses contrôles CI, puis appelle CTXVYR pour créer la première observation. Après un nouveau commit, il prépare la réponse de référence à partir de GitHub : le commit actuel, les contrôles qui ont réussi sur ce commit et ceux qui restent à vérifier. Conservez les résultats des deux révisions pour établir cette référence. Effectuez les essais pendant que la branche et les contrôles restent stables.

## Chronométrer la reprise

Le second collègue reprend la première PR avec les outils habituels de son équipe. Sur la seconde PR, il utilise CTXVYR avec le même journal local que le premier collègue. Utilisez le même poste et un répertoire privé. La préversion ne synchronise pas le journal entre machines.

Pour chaque PR, démarrez le chronomètre à la remise du numéro de PR. Arrêtez-le quand la personne identifie le commit actuel, les preuves disponibles et sa prochaine vérification. Comptez le temps d’installation séparément. Le premier collègue compare la réponse à la référence. Une validation est erronée si la personne affirme qu’un contrôle a réussi sur le nouveau commit sans résultat correspondant. Comptez séparément les demandes de revérification de contrôles déjà réussis sur ce commit.

| Méthode | Secondes | Décision correcte | Validations erronées | Alertes inutiles |
| --- | ---: | --- | ---: | ---: |
| Habituelle | | | | |
| CTXVYR | | | | |

Si vous répétez l’essai, inversez l’ordre des méthodes sur deux autres PR. Incluez les abandons et les réponses incorrectes dans le bilan. Deux PR constituent un premier signal, et leur difficulté peut expliquer une partie de l’écart.

## Partager le résultat

[Envoyer un retour public agrégé](https://github.com/mmxb88/CTXVYR-MCP-Local/issues/new?template=handoff-pilot.yml). Précisez si vous utiliseriez le produit la semaine prochaine, quelle fonction vous manque et quel budget mensuel votre équipe envisagerait. Participer est gratuit et ne déclenche aucun abonnement.

[English pilot guide](PILOT.md)
