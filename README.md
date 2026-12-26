# Templates proposés — cabinet_medical

Copiez les dossiers `assets/`, `src/` et `templates/` à la racine du projet (les chemins sont identiques).
Interface en français ; les classes CSS restent compatibles avec celles déjà présentes (`.table`, `.btn`, `.alert`),
donc les templates non touchés (`new`, `edit`, `ordonnance/index`…) profitent aussi du nouveau style.

## Contenu

| Fichier | Rôle |
|---|---|
| `templates/base.html.twig` | Layout : navbar selon le rôle, messages flash, pied de page, `viewport`, `lang="fr"` |
| `assets/styles/app.css` | Thème (remplace le fond `skyblue`), responsive, styles d'impression |
| `src/Controller/HomeController.php` + `templates/home/index.html.twig` | Page d'accueil (route `app_home`, absente aujourd'hui) |
| `templates/service/{index,show,_card}` | Services en cartes, bouton « Prendre rendez-vous » |
| `templates/praticien/{index,_card}` | Équipe en cartes (initiales si pas de photo) |
| `templates/rendez_vous/index` | Tableau daté `d/m/Y`, badge de statut, rendez-vous passés grisés |
| `templates/ordonnance/show` | Ordonnance imprimable (bouton Imprimer, navigation masquée à l'impression) |
| `templates/security/login`, `registration/register` | Écrans de connexion / inscription |
| `templates/_partials/_delete_form`, `_statut_badge` | Partials réutilisables (remplacent les 4 `_delete_form` dupliqués) |

## Réglages optionnels

- Devise : les prix utilisent `{{ currency|default('€') }}`. Pour changer, ajoutez dans `config/packages/twig.yaml` :
  `twig: { globals: { currency: 'DT' } }`.
- Après connexion, `AppAuthenticator` redirige vers `app_service_index` ; `app_home` est probablement plus naturel.

## À corriger côté PHP (hors templates)

1. **Contrôle d'accès** : `OrdonnanceController` et `RendezVousController` n'ont aucun `#[IsGranted]` et
   `access_control` est vide dans `security.yaml`. Masquer les liens dans la navbar ne protège rien :
   les URLs `/ordonnance` et `/rendez/vous` restent atteignables, et `findAll()` renvoie les données de tous les patients.
   Minimum : `access_control: [{ path: ^/(ordonnance|rendez/vous), roles: ROLE_USER }]`, puis filtrer par patient connecté
   (sauf `ROLE_ADMIN`) dans les `index`/`show`/`edit`/`delete`.
2. `RendezVousType` : `patient` s'affiche par `id`, `dateHeure` en 5 listes déroulantes et `statut` en texte libre.
   Suggestion : `DateTimeType` avec `'widget' => 'single_text'`, `ChoiceType` pour `statut`, et le patient = utilisateur connecté.
