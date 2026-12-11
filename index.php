<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

function e(?string $val): string
{
    return htmlspecialchars($val ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* ============================================================================
 * 1. CONNEXION BDD (PDO Singleton)
 * ========================================================================== */
class ConnexionBDD
{
    private static ?PDO $instance = null;

    private function __construct() {}
    private function __clone() {}

    public static function getInstance(): PDO
    {
        if (self::$instance === null) {
            $host = '127.0.0.1';
            $db   = 'gestion_stock_db';
            $user = 'root';
            $pass = '';
            $dsn  = "mysql:host={$host};dbname={$db};charset=utf8mb4";

            $options = [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ];

            self::$instance = new PDO($dsn, $user, $pass, $options);
        }

        return self::$instance;
    }
}

/* ============================================================================
 * 2. MODÉLISATION POO (Personne, Utilisateur, Produit)
 * ========================================================================== */
abstract class Personne
{
    protected string $nom;
    protected string $prenom;
    protected string $email;

    public function __construct(string $nom, string $prenom, string $email)
    {
        $this->setNom($nom);
        $this->setPrenom($prenom);
        $this->setEmail($email);
    }

    public function getNom(): string { return $this->nom; }
    public function getPrenom(): string { return $this->prenom; }
    public function getEmail(): string { return $this->email; }

    public function setNom(string $nom): void { $this->nom = trim($nom); }
    public function setPrenom(string $prenom): void { $this->prenom = trim($prenom); }
    public function setEmail(string $email): void { $this->email = trim($email); }
}

class Utilisateur extends Personne
{
    private string $motDePasse;
    private string $role;

    public function __construct(
        string $nom,
        string $prenom,
        string $email,
        string $motDePasse,
        string $role = 'GESTIONNAIRE'
    ) {
        parent::__construct($nom, $prenom, $email);
        $this->setMotDePasse($motDePasse);
        $this->setRole($role);
    }

    public function getMotDePasse(): string { return $this->motDePasse; }
    public function getRole(): string { return $this->role; }

    public function setMotDePasse(string $motDePasse): void
    {
        $info = password_get_info($motDePasse);
        $this->motDePasse = ($info['algo'] !== null)
            ? $motDePasse
            : password_hash($motDePasse, PASSWORD_DEFAULT);
    }

    public function setRole(string $role): void
    {
        $role = strtoupper(trim($role));
        $this->role = in_array($role, ['ADMIN', 'GESTIONNAIRE'], true) ? $role : 'GESTIONNAIRE';
    }

    public function verifierMotDePasse(string $motDePasseClair): bool
    {
        return password_verify($motDePasseClair, $this->motDePasse);
    }

    public function estAdmin(): bool
    {
        return $this->role === 'ADMIN';
    }
}

class Produit
{
    private ?int $id;
    private string $libelle;
    private float $prix;
    private int $quantite;
    private int $seuilAlerte;
    private ?int $categorieId;
    private ?string $categorieLibelle;

    public function __construct(
        string $libelle,
        float $prix,
        int $quantite,
        int $seuilAlerte = 5,
        ?int $categorieId = null,
        ?int $id = null,
        ?string $categorieLibelle = null
    ) {
        $this->id = $id;
        $this->setLibelle($libelle);
        $this->setPrix($prix);
        $this->setQuantite($quantite);
        $this->setSeuilAlerte($seuilAlerte);
        $this->categorieId = $categorieId;
        $this->categorieLibelle = $categorieLibelle;
    }

    public function getId(): ?int { return $this->id; }
    public function getLibelle(): string { return $this->libelle; }
    public function getPrix(): float { return $this->prix; }
    public function getQuantite(): int { return $this->quantite; }
    public function getSeuilAlerte(): int { return $this->seuilAlerte; }
    public function getCategorieId(): ?int { return $this->categorieId; }
    public function getCategorieLibelle(): ?string { return $this->categorieLibelle; }

    public function setId(?int $id): void { $this->id = $id; }

    public function setLibelle(string $libelle): void
    {
        $libelle = trim($libelle);
        if ($libelle === '') {
            throw new InvalidArgumentException("Le libellé du produit est obligatoire.");
        }
        $this->libelle = $libelle;
    }

    public function setPrix(float $prix): void
    {
        if ($prix < 0) {
            throw new InvalidArgumentException("Le prix doit être supérieur ou égal à 0.");
        }
        $this->prix = $prix;
    }

    public function setQuantite(int $quantite): void
    {
        if ($quantite < 0) {
            throw new InvalidArgumentException("La quantité doit être supérieure ou égale à 0.");
        }
        $this->quantite = $quantite;
    }

    public function setSeuilAlerte(int $seuilAlerte): void
    {
        if ($seuilAlerte < 0) {
            throw new InvalidArgumentException("Le seuil d'alerte doit être supérieur ou égal à 0.");
        }
        $this->seuilAlerte = $seuilAlerte;
    }

    public function setCategorieId(?int $categorieId): void
    {
        $this->categorieId = $categorieId;
    }

    public function estEnAlerte(): bool
    {
        return $this->quantite <= $this->seuilAlerte;
    }

    public function __toString(): string
    {
        $statut = $this->estEnAlerte() ? 'ALERTE STOCK' : 'EN STOCK';
        return sprintf(
            "[#%s] %s — %.2f DH | Qté: %d (Seuil: %d) | %s",
            $this->id ?? 'NEW',
            $this->libelle,
            $this->prix,
            $this->quantite,
            $this->seuilAlerte,
            $statut
        );
    }
}

/* ============================================================================
 * 3. STOCK MANAGER (DAO + EXPORT CSV)
 * ========================================================================== */
class StockManager
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    public function authentifier(string $email, string $motDePasse): ?array
    {
        $stmt = $this->pdo->prepare(
            "SELECT id, nom, prenom, email, mot_de_passe, role
             FROM utilisateurs
             WHERE email = :email
             LIMIT 1"
        );
        $stmt->execute([':email' => $email]);
        $row = $stmt->fetch();

        if (!$row || !password_verify($motDePasse, $row['mot_de_passe'])) {
            return null;
        }

        $userObj = new Utilisateur(
            $row['nom'],
            $row['prenom'],
            $row['email'],
            $row['mot_de_passe'],
            $row['role']
        );

        return [
            'id'     => (int)$row['id'],
            'nom'    => $userObj->getNom(),
            'prenom' => $userObj->getPrenom(),
            'email'  => $userObj->getEmail(),
            'role'   => $userObj->getRole(),
        ];
    }

    public function getCategories(): array
    {
        $stmt = $this->pdo->query("SELECT id, libelle FROM categories ORDER BY libelle ASC");
        return $stmt->fetchAll();
    }

    public function getAllProduits(?int $categorieId = null, ?string $recherche = null): array
    {
        $sql = "SELECT p.id, p.libelle, p.prix, p.quantite, p.seuil_alerte, p.categorie_id, c.libelle AS categorie_libelle
                FROM produits p
                LEFT JOIN categories c ON p.categorie_id = c.id
                WHERE 1=1";
        $params = [];

        if ($categorieId !== null && $categorieId > 0) {
            $sql .= " AND p.categorie_id = :categorie_id";
            $params[':categorie_id'] = $categorieId;
        }

        if ($recherche !== null && trim($recherche) !== '') {
            $sql .= " AND p.libelle LIKE :recherche";
            $params[':recherche'] = '%' . trim($recherche) . '%';
        }

        $sql .= " ORDER BY p.id DESC";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);

        $produits = [];
        while ($row = $stmt->fetch()) {
            $produits[] = new Produit(
                $row['libelle'],
                (float)$row['prix'],
                (int)$row['quantite'],
                (int)$row['seuil_alerte'],
                $row['categorie_id'] !== null ? (int)$row['categorie_id'] : null,
                (int)$row['id'],
                $row['categorie_libelle'] ?? 'Non catégorisé'
            );
        }

        return $produits;
    }

    public function getProduitById(int $id): ?Produit
    {
        $stmt = $this->pdo->prepare(
            "SELECT p.id, p.libelle, p.prix, p.quantite, p.seuil_alerte, p.categorie_id, c.libelle AS categorie_libelle
             FROM produits p
             LEFT JOIN categories c ON p.categorie_id = c.id
             WHERE p.id = :id"
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch();

        if (!$row) {
            return null;
        }

        return new Produit(
            $row['libelle'],
            (float)$row['prix'],
            (int)$row['quantite'],
            (int)$row['seuil_alerte'],
            $row['categorie_id'] !== null ? (int)$row['categorie_id'] : null,
            (int)$row['id'],
            $row['categorie_libelle'] ?? 'Non catégorisé'
        );
    }

    public function getStatistiques(): array
    {
        $sql = "SELECT
                    COALESCE(SUM(prix * quantite), 0) AS valeur_totale,
                    COUNT(*) AS nb_references,
                    COALESCE(SUM(CASE WHEN quantite <= seuil_alerte THEN 1 ELSE 0 END), 0) AS nb_alertes
                FROM produits";
        $stmt = $this->pdo->query($sql);
        $stats = $stmt->fetch();

        return [
            'valeur_totale' => (float)($stats['valeur_totale'] ?? 0),
            'nb_references' => (int)($stats['nb_references'] ?? 0),
            'nb_alertes'    => (int)($stats['nb_alertes'] ?? 0),
        ];
    }

    public function ajouterProduit(Produit $p): bool
    {
        $stmt = $this->pdo->prepare(
            "INSERT INTO produits (libelle, prix, quantite, seuil_alerte, categorie_id)
             VALUES (:libelle, :prix, :quantite, :seuil_alerte, :categorie_id)"
        );

        return $stmt->execute([
            ':libelle'      => $p->getLibelle(),
            ':prix'         => $p->getPrix(),
            ':quantite'     => $p->getQuantite(),
            ':seuil_alerte' => $p->getSeuilAlerte(),
            ':categorie_id' => $p->getCategorieId(),
        ]);
    }

    public function modifierProduit(Produit $p): bool
    {
        if ($p->getId() === null) {
            return false;
        }

        $stmt = $this->pdo->prepare(
            "UPDATE produits
             SET libelle = :libelle,
                 prix = :prix,
                 quantite = :quantite,
                 seuil_alerte = :seuil_alerte,
                 categorie_id = :categorie_id
             WHERE id = :id"
        );

        return $stmt->execute([
            ':id'           => $p->getId(),
            ':libelle'      => $p->getLibelle(),
            ':prix'         => $p->getPrix(),
            ':quantite'     => $p->getQuantite(),
            ':seuil_alerte' => $p->getSeuilAlerte(),
            ':categorie_id' => $p->getCategorieId(),
        ]);
    }

    public function modifierQuantite(int $idProduit, int $delta): bool
    {
        $stmt = $this->pdo->prepare(
            "UPDATE produits
             SET quantite = GREATEST(0, quantite + :delta)
             WHERE id = :id"
        );

        return $stmt->execute([
            ':delta' => $delta,
            ':id'    => $idProduit,
        ]);
    }

    public function supprimerProduit(int $idProduit): bool
    {
        $stmt = $this->pdo->prepare("DELETE FROM produits WHERE id = :id");
        return $stmt->execute([':id' => $idProduit]);
    }

    public function exporterStockCSV(string $filename): void
    {
        if (!headers_sent()) {
            header('Content-Type: text/csv; charset=utf-8');
            header('Content-Disposition: attachment; filename="' . basename($filename) . '"');
        }

        $out = fopen('php://output', 'w');
        if ($out === false) {
            return;
        }

        fputcsv($out, ['ID', 'Libelle', 'Prix', 'Quantite', 'Statut', 'Categorie'], ';');

        foreach ($this->getAllProduits() as $p) {
            fputcsv($out, [
                $p->getId(),
                $p->getLibelle(),
                number_format($p->getPrix(), 2, '.', ''),
                $p->getQuantite(),
                $p->estEnAlerte() ? 'ALERTE STOCK' : 'EN STOCK',
                $p->getCategorieLibelle() ?? 'Non catégorisé',
            ], ';');
        }

        fclose($out);
    }
}

/* ============================================================================
 * 4. TRAITEMENT DES ACTIONS (Logout, Export CSV, Login, CRUD, Quantité)
 * ========================================================================== */
$erreurs = [];
$page = (string)($_GET['page'] ?? 'dashboard');

if (isset($_GET['logout'])) {
    $_SESSION = [];
    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params["path"],
            $params["domain"],
            $params["secure"],
            $params["httponly"]
        );
    }
    session_destroy();
    header('Location: index.php');
    exit;
}

if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    if (empty($_SESSION['user'])) {
        header('Location: index.php');
        exit;
    }
    $manager = new StockManager(ConnexionBDD::getInstance());
    $manager->exporterStockCSV('inventaire_' . date('Y-m-d') . '.csv');
    exit;
}

try {
    $manager = new StockManager(ConnexionBDD::getInstance());

    // Connexion
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'login') {
        $email = trim((string)($_POST['email'] ?? ''));
        $motDePasse = (string)($_POST['mot_de_passe'] ?? '');

        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $erreurs[] = "Veuillez saisir une adresse email valide.";
        }
        if ($motDePasse === '') {
            $erreurs[] = "Veuillez saisir votre mot de passe.";
        }

        if (empty($erreurs)) {
            $authUser = $manager->authentifier($email, $motDePasse);
            if ($authUser !== null) {
                session_regenerate_id(true);
                $_SESSION['user'] = $authUser;
                header('Location: index.php');
                exit;
            }
            $erreurs[] = "Email ou mot de passe incorrect.";
        }
    }

    $user = $_SESSION['user'] ?? null;

    if ($user !== null && $_SERVER['REQUEST_METHOD'] === 'POST') {
        $action = (string)($_POST['action'] ?? '');

        if ($action === 'qte') {
            $idProduit = filter_var($_POST['id_produit'] ?? null, FILTER_VALIDATE_INT);
            $delta = (($_POST['sens'] ?? '') === 'plus') ? 1 : (((($_POST['sens'] ?? '') === 'moins')) ? -1 : 0);
            if ($idProduit && $idProduit > 0 && $delta !== 0) {
                $manager->modifierQuantite($idProduit, $delta);
            }
            $qCat = (int)($_GET['categorie'] ?? 0);
            $qSearch = urlencode((string)($_GET['recherche'] ?? ''));
            header("Location: index.php?categorie={$qCat}&recherche={$qSearch}");
            exit;
        }

        if (in_array($action, ['ajouter', 'modifier', 'supprimer'], true) && $user['role'] !== 'ADMIN') {
            http_response_code(403);
            exit("Accès refusé : action réservée à l'administrateur.");
        }

        if ($action === 'ajouter') {
            $libelle = trim((string)($_POST['libelle'] ?? ''));
            $prixRaw = (string)($_POST['prix'] ?? '');
            $qteRaw  = (string)($_POST['quantite'] ?? '');
            $seuilRaw = (string)($_POST['seuil_alerte'] ?? '5');
            $catRaw  = (string)($_POST['categorie_id'] ?? '');

            if ($libelle === '') { $erreurs[] = "Le libellé est obligatoire."; }
            if (!is_numeric($prixRaw) || (float)$prixRaw < 0) { $erreurs[] = "Le prix doit être positif."; }
            if (filter_var($qteRaw, FILTER_VALIDATE_INT) === false || (int)$qteRaw < 0) { $erreurs[] = "La quantité doit être un entier positif ou nul."; }
            if (filter_var($seuilRaw, FILTER_VALIDATE_INT) === false || (int)$seuilRaw < 0) { $erreurs[] = "Le seuil d'alerte doit être un entier positif ou nul."; }

            if (empty($erreurs)) {
                $catId = ($catRaw !== '' && (int)$catRaw > 0) ? (int)$catRaw : null;
                $produit = new Produit($libelle, (float)$prixRaw, (int)$qteRaw, (int)$seuilRaw, $catId);
                $manager->ajouterProduit($produit);
                header('Location: index.php');
                exit;
            }
            $page = 'ajouter';
        }

        if ($action === 'modifier') {
            $idMod = filter_var($_POST['id'] ?? null, FILTER_VALIDATE_INT);
            $libelle = trim((string)($_POST['libelle'] ?? ''));
            $prixRaw = (string)($_POST['prix'] ?? '');
            $qteRaw  = (string)($_POST['quantite'] ?? '');
            $seuilRaw = (string)($_POST['seuil_alerte'] ?? '5');
            $catRaw  = (string)($_POST['categorie_id'] ?? '');

            if (!$idMod || $idMod <= 0) { $erreurs[] = "Produit invalide."; }
            if ($libelle === '') { $erreurs[] = "Le libellé est obligatoire."; }
            if (!is_numeric($prixRaw) || (float)$prixRaw < 0) { $erreurs[] = "Le prix doit être positif."; }
            if (filter_var($qteRaw, FILTER_VALIDATE_INT) === false || (int)$qteRaw < 0) { $erreurs[] = "La quantité doit être un entier positif ou nul."; }
            if (filter_var($seuilRaw, FILTER_VALIDATE_INT) === false || (int)$seuilRaw < 0) { $erreurs[] = "Le seuil d'alerte doit être un entier positif ou nul."; }

            if (empty($erreurs)) {
                $existing = $manager->getProduitById((int)$idMod);
                if ($existing) {
                    $catId = ($catRaw !== '' && (int)$catRaw > 0) ? (int)$catRaw : null;
                    $existing->setLibelle($libelle);
                    $existing->setPrix((float)$prixRaw);
                    $existing->setQuantite((int)$qteRaw);
                    $existing->setSeuilAlerte((int)$seuilRaw);
                    $existing->setCategorieId($catId);
                    $manager->modifierProduit($existing);
                }
                header('Location: index.php');
                exit;
            }
            $page = 'modifier';
            $_GET['id'] = (string)$idMod;
        }

        if ($action === 'supprimer') {
            $idSup = filter_var($_POST['id'] ?? null, FILTER_VALIDATE_INT);
            if ($idSup && $idSup > 0) {
                $manager->supprimerProduit((int)$idSup);
            }
            header('Location: index.php');
            exit;
        }
    }

    $categorieId = (isset($_GET['categorie']) && (int)$_GET['categorie'] > 0) ? (int)$_GET['categorie'] : null;
    $recherche   = isset($_GET['recherche']) ? trim((string)$_GET['recherche']) : null;

    $stats      = ($user !== null) ? $manager->getStatistiques() : ['valeur_totale' => 0, 'nb_references' => 0, 'nb_alertes' => 0];
    $categories = ($user !== null) ? $manager->getCategories() : [];
    $produits   = ($user !== null) ? $manager->getAllProduits($categorieId, $recherche) : [];

    $produitAEditer = null;
    if ($user !== null && $user['role'] === 'ADMIN' && $page === 'modifier') {
        $idEdit = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT);
        if ($idEdit && $idEdit > 0) {
            $produitAEditer = $manager->getProduitById((int)$idEdit);
        }
        if (!$produitAEditer && empty($erreurs)) {
            header('Location: index.php');
            exit;
        }
    }
} catch (InvalidArgumentException $e) {
    $erreurs[] = $e->getMessage();
} catch (PDOException $e) {
    $erreurs[] = ($e->errorInfo[1] ?? null) === 1062
        ? "Doublon détecté en base de données (contrainte unique)."
        : "Erreur base de données : " . $e->getMessage();
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>E-Stock Pro</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: Arial, sans-serif; }
        body { background: #f4f6f9; color: #222; }
        .navbar { background: #1e293b; color: #fff; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }
        .navbar a { color: #e2e8f0; text-decoration: none; margin-left: 14px; font-size: 14px; }
        .navbar a:hover { color: #fff; }
        .container { max-width: 1120px; margin: 24px auto; padding: 0 16px; }
        .kpis { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }
        .kpi-card { background: #fff; padding: 18px; border-radius: 8px; box-shadow: 0 1px 4px rgba(0,0,0,.08); }
        .kpi-card h3 { font-size: 13px; color: #64748b; margin-bottom: 8px; }
        .kpi-card p { font-size: 24px; font-weight: bold; color: #0f172a; }
        .filters { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 18px; align-items: center; }
        input, select { padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 6px; background: #fff; }
        .btn { display: inline-block; padding: 8px 14px; border: none; border-radius: 6px; background: #2563eb; color: #fff; text-decoration: none; cursor: pointer; font-size: 14px; }
        .btn:hover { background: #1d4ed8; }
        .btn-success { background: #16a34a; }
        .btn-warning { background: #d97706; }
        .btn-danger { background: #dc2626; }
        .btn-sm { padding: 4px 9px; font-size: 12px; }
        table { width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 4px rgba(0,0,0,.08); }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #e2e8f0; }
        th { background: #f8fafc; font-size: 13px; color: #475569; }
        tr.alerte-row { background: #fef2f2; color: #991b1b; }
        .badge-alerte { background: #dc2626; color: #fff; padding: 3px 8px; border-radius: 4px; font-size: 11px; }
        .badge-ok { background: #16a34a; color: #fff; padding: 3px 8px; border-radius: 4px; font-size: 11px; }
        .alert-box { padding: 12px 16px; border-radius: 6px; margin-bottom: 16px; }
        .alert-error { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
        .form-card { background: #fff; padding: 24px; border-radius: 8px; max-width: 520px; margin: 20px auto; box-shadow: 0 1px 4px rgba(0,0,0,.08); }
        .form-group { margin-bottom: 14px; }
        .form-group label { display: block; margin-bottom: 6px; font-weight: bold; font-size: 14px; }
        .form-group input, .form-group select { width: 100%; }
        .footer { text-align: center; color: #64748b; font-size: 13px; margin: 36px 0 18px; }
    </style>
</head>
<body>
<nav class="navbar">
    <div>
        <strong>E-Stock Pro</strong>
        <?php if ($user !== null): ?>
            <a href="index.php">Tableau de bord</a>
            <?php if ($user['role'] === 'ADMIN'): ?>
                <a href="index.php?page=ajouter">+ Ajouter produit</a>
            <?php endif; ?>
            <a href="index.php?export=csv">Exporter CSV</a>
        <?php endif; ?>
    </div>
    <div>
        <?php if ($user !== null): ?>
            <span><?= e($user['prenom'] . ' ' . $user['nom']) ?> (<?= e($user['role']) ?>)</span>
            <a href="index.php?logout=1">Déconnexion</a>
        <?php endif; ?>
    </div>
</nav>

<div class="container">
    <?php if (!empty($erreurs)): ?>
        <div class="alert-box alert-error">
            <?php foreach ($erreurs as $err): ?>
                <div><?= e($err) ?></div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <?php if ($user === null): ?>
        <div class="form-card">
            <h2 style="margin-bottom: 16px;">Connexion</h2>
            <form method="post" action="index.php">
                <input type="hidden" name="action" value="login">
                <div class="form-group">
                    <label for="email">Email</label>
                    <input type="email" id="email" name="email" value="<?= e((string)($_POST['email'] ?? '')) ?>" required>
                </div>
                <div class="form-group">
                    <label for="mot_de_passe">Mot de passe</label>
                    <input type="password" id="mot_de_passe" name="mot_de_passe" required>
                </div>
                <button type="submit" class="btn" style="width: 100%;">Se connecter</button>
            </form>
        </div>

    <?php elseif ($page === 'ajouter' && $user['role'] === 'ADMIN'): ?>
        <div class="form-card">
            <h2 style="margin-bottom: 16px;">Ajouter un produit</h2>
            <form method="post" action="index.php?page=ajouter">
                <input type="hidden" name="action" value="ajouter">
                <div class="form-group">
                    <label for="libelle">Libellé</label>
                    <input type="text" id="libelle" name="libelle" value="<?= e((string)($_POST['libelle'] ?? '')) ?>" required>
                </div>
                <div class="form-group">
                    <label for="prix">Prix (DH)</label>
                    <input type="number" step="0.01" min="0" id="prix" name="prix" value="<?= e((string)($_POST['prix'] ?? '')) ?>" required>
                </div>
                <div class="form-group">
                    <label for="quantite">Quantité</label>
                    <input type="number" min="0" id="quantite" name="quantite" value="<?= e((string)($_POST['quantite'] ?? '0')) ?>" required>
                </div>
                <div class="form-group">
                    <label for="seuil_alerte">Seuil d'alerte</label>
                    <input type="number" min="0" id="seuil_alerte" name="seuil_alerte" value="<?= e((string)($_POST['seuil_alerte'] ?? '5')) ?>" required>
                </div>
                <div class="form-group">
                    <label for="categorie_id">Catégorie</label>
                    <select id="categorie_id" name="categorie_id">
                        <option value="">-- Aucune --</option>
                        <?php foreach ($categories as $cat): ?>
                            <option value="<?= e((string)$cat['id']) ?>" <?= (((int)($_POST['categorie_id'] ?? 0)) === (int)$cat['id']) ? 'selected' : '' ?>>
                                <?= e($cat['libelle']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <button type="submit" class="btn btn-success">Enregistrer</button>
                <a href="index.php" class="btn btn-warning">Annuler</a>
            </form>
        </div>

    <?php elseif ($page === 'modifier' && $user['role'] === 'ADMIN' && $produitAEditer !== null): ?>
        <?php
        $vLib   = $_POST['libelle'] ?? $produitAEditer->getLibelle();
        $vPrix  = $_POST['prix'] ?? (string)$produitAEditer->getPrix();
        $vQte   = $_POST['quantite'] ?? (string)$produitAEditer->getQuantite();
        $vSeuil = $_POST['seuil_alerte'] ?? (string)$produitAEditer->getSeuilAlerte();
        $vCat   = isset($_POST['categorie_id']) ? (int)$_POST['categorie_id'] : (int)($produitAEditer->getCategorieId() ?? 0);
        ?>
        <div class="form-card">
            <h2 style="margin-bottom: 16px;">Modifier le produit #<?= e((string)$produitAEditer->getId()) ?></h2>
            <form method="post" action="index.php?page=modifier&id=<?= e((string)$produitAEditer->getId()) ?>">
                <input type="hidden" name="action" value="modifier">
                <input type="hidden" name="id" value="<?= e((string)$produitAEditer->getId()) ?>">
                <div class="form-group">
                    <label for="libelle">Libellé</label>
                    <input type="text" id="libelle" name="libelle" value="<?= e((string)$vLib) ?>" required>
                </div>
                <div class="form-group">
                    <label for="prix">Prix (DH)</label>
                    <input type="number" step="0.01" min="0" id="prix" name="prix" value="<?= e((string)$vPrix) ?>" required>
                </div>
                <div class="form-group">
                    <label for="quantite">Quantité</label>
                    <input type="number" min="0" id="quantite" name="quantite" value="<?= e((string)$vQte) ?>" required>
                </div>
                <div class="form-group">
                    <label for="seuil_alerte">Seuil d'alerte</label>
                    <input type="number" min="0" id="seuil_alerte" name="seuil_alerte" value="<?= e((string)$vSeuil) ?>" required>
                </div>
                <div class="form-group">
                    <label for="categorie_id">Catégorie</label>
                    <select id="categorie_id" name="categorie_id">
                        <option value="">-- Aucune --</option>
                        <?php foreach ($categories as $cat): ?>
                            <option value="<?= e((string)$cat['id']) ?>" <?= ($vCat === (int)$cat['id']) ? 'selected' : '' ?>>
                                <?= e($cat['libelle']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <button type="submit" class="btn">Mettre à jour</button>
                <a href="index.php" class="btn btn-warning">Annuler</a>
            </form>
        </div>

    <?php else: ?>
        <div class="kpis">
            <div class="kpi-card">
                <h3>Valeur financière totale du stock</h3>
                <p><?= e(number_format($stats['valeur_totale'], 2, ',', ' ')) ?> DH</p>
            </div>
            <div class="kpi-card">
                <h3>Nombre total de références</h3>
                <p><?= e((string)$stats['nb_references']) ?></p>
            </div>
            <div class="kpi-card">
                <h3>Produits en alerte critique</h3>
                <p><?= e((string)$stats['nb_alertes']) ?></p>
            </div>
        </div>

        <form method="get" action="index.php" class="filters">
            <input type="text" name="recherche" placeholder="Rechercher par nom..." value="<?= e($recherche ?? '') ?>">
            <select name="categorie">
                <option value="0">Toutes les catégories</option>
                <?php foreach ($categories as $cat): ?>
                    <option value="<?= e((string)$cat['id']) ?>" <?= ($categorieId === (int)$cat['id']) ? 'selected' : '' ?>>
                        <?= e($cat['libelle']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
            <button type="submit" class="btn">Filtrer</button>
            <a href="index.php" class="btn btn-warning">Réinitialiser</a>
            <a href="index.php?export=csv" class="btn btn-success">Exporter l'inventaire en CSV</a>
            <?php if ($user['role'] === 'ADMIN'): ?>
                <a href="index.php?page=ajouter" class="btn">+ Ajouter un produit</a>
            <?php endif; ?>
        </form>

        <table>
            <thead>
            <tr>
                <th>ID</th>
                <th>Libellé</th>
                <th>Catégorie</th>
                <th>Prix (DH)</th>
                <th>Quantité</th>
                <th>Seuil</th>
                <th>Statut</th>
                <th>Actions</th>
            </tr>
            </thead>
            <tbody>
            <?php if (empty($produits)): ?>
                <tr>
                    <td colspan="8" style="text-align:center;">Aucun produit trouvé.</td>
                </tr>
            <?php else: ?>
                <?php foreach ($produits as $p): ?>
                    <tr class="<?= $p->estEnAlerte() ? 'alerte-row' : '' ?>">
                        <td><?= e((string)$p->getId()) ?></td>
                        <td><?= e($p->getLibelle()) ?></td>
                        <td><?= e($p->getCategorieLibelle() ?? 'Non catégorisé') ?></td>
                        <td><?= e(number_format($p->getPrix(), 2, '.', '')) ?></td>
                        <td><strong><?= e((string)$p->getQuantite()) ?></strong></td>
                        <td><?= e((string)$p->getSeuilAlerte()) ?></td>
                        <td>
                            <?php if ($p->estEnAlerte()): ?>
                                <span class="badge-alerte">ALERTE STOCK</span>
                            <?php else: ?>
                                <span class="badge-ok">EN STOCK</span>
                            <?php endif; ?>
                        </td>
                        <td style="white-space: nowrap;">
                            <form method="post" action="index.php?categorie=<?= (int)($categorieId ?? 0) ?>&recherche=<?= urlencode((string)($recherche ?? '')) ?>" style="display:inline;">
                                <input type="hidden" name="action" value="qte">
                                <input type="hidden" name="id_produit" value="<?= e((string)$p->getId()) ?>">
                                <button type="submit" name="sens" value="plus" class="btn btn-sm btn-success">+</button>
                                <button type="submit" name="sens" value="moins" class="btn btn-sm btn-warning">-</button>
                            </form>

                            <?php if ($user['role'] === 'ADMIN'): ?>
                                <a href="index.php?page=modifier&id=<?= e((string)$p->getId()) ?>" class="btn btn-sm">Modifier</a>
                                <form method="post" action="index.php" style="display:inline;" onsubmit="return confirm('Supprimer ce produit ?');">
                                    <input type="hidden" name="action" value="supprimer">
                                    <input type="hidden" name="id" value="<?= e((string)$p->getId()) ?>">
                                    <button type="submit" class="btn btn-sm btn-danger">Supprimer</button>
                                </form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    <?php endif; ?>
</div>

<footer class="footer">
    E-Stock Pro — Gestion de Stock POO &amp; MySQL
</footer>
</body>
</html>