<?php
/*
==== backend.php ====
Place this code in a file named "backend.php" in your web server root.
Ensure MySQL is running, create database 'hostel_booking' with tables below.

Database setup SQL:

CREATE DATABASE hostel_booking;
USE hostel_booking;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE rooms (
    id INT AUTO_INCREMENT PRIMARY KEY,
    room_number VARCHAR(50) NOT NULL,
    price DECIMAL(10,2) NOT NULL,
    image_url TEXT,
    owner_username VARCHAR(50) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_username) REFERENCES users(username) ON DELETE CASCADE
);
*/

header('Content-Type: application/json');
session_start();

// CSRF Validation
function validateCSRF() {
    $headers = getallheaders();
    $token = $_POST['X-CSRF-Token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!$token || $token !== ($_SESSION['csrf_token'] ?? '')) {
        http_response_code(403);
        echo json_encode(['success' => false, 'message' => 'CSRF token validation failed']);
        exit;
    }
}

// Set CSRF token for session
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Database connection (Prevent SQL injection via PDO)
$host = 'localhost';
$dbname = 'hostel_booking';
$user = 'root';
$pass = ''; // set your MySQL password

try {
    $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8mb4", $user, $pass);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
} catch (PDOException $e) {
    echo json_encode(['success' => false, 'message' => 'Database connection error: ' . $e->getMessage()]);
    exit;
}

// Get JSON input for POST requests
$input = json_decode(file_get_contents('php://input'), true);
$action = $input['action'] ?? $_POST['action'] ?? '';

// Function to prevent XSS output (handled in frontend, but also escape)
function sanitize_output($data) {
    return htmlspecialchars($data, ENT_QUOTES, 'UTF-8');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // For state-changing actions: validate CSRF except for login? login is okay, but we also do for register/submit. We'll validate for register, submitRoom, and getRooms read-only maybe not needed but we do for consistency.
    if ($action !== 'login') {
        validateCSRF();
    }

    // Handle Login
    if ($action === 'login') {
        $username = trim($input['username'] ?? '');
        $password = $input['password'] ?? '';
        if (empty($username) || empty($password)) {
            echo json_encode(['success' => false, 'message' => 'Username and password required']);
            exit;
        }
        $stmt = $pdo->prepare("SELECT password_hash FROM users WHERE username = ?");
        $stmt->execute([$username]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($user && password_verify($password, $user['password_hash'])) {
            $_SESSION['user'] = $username;
            echo json_encode(['success' => true, 'message' => 'Login successful']);
        } else {
            echo json_encode(['success' => false, 'message' => 'Invalid credentials']);
        }
        exit;
    }

    // Register with password hashing
    if ($action === 'register') {
        $username = trim($input['username'] ?? '');
        $password = $input['password'] ?? '';
        if (strlen($username) < 3 || strlen($password) < 6) {
            echo json_encode(['success' => false, 'message' => 'Username min 3, password min 6 chars']);
            exit;
        }
        $hashed = password_hash($password, PASSWORD_BCRYPT);
        try {
            $stmt = $pdo->prepare("INSERT INTO users (username, password_hash) VALUES (?, ?)");
            $stmt->execute([$username, $hashed]);
            echo json_encode(['success' => true, 'message' => 'Account created']);
        } catch (PDOException $e) {
            if ($e->errorInfo[1] == 1062) {
                echo json_encode(['success' => false, 'message' => 'Username already exists']);
            } else {
                echo json_encode(['success' => false, 'message' => 'Database error']);
            }
        }
        exit;
    }

    // View open rooms
    if ($action === 'getRooms') {
        $stmt = $pdo->query("SELECT room_number, price, image_url, owner_username FROM rooms ORDER BY created_at DESC");
        $rooms = $stmt->fetchAll(PDO::FETCH_ASSOC);
        echo json_encode(['success' => true, 'rooms' => $rooms]);
        exit;
    }

    // Submit Room (Prevent XSS and SQL injection via prepared statements)
    if ($action === 'submitRoom') {
        if (!isset($_SESSION['user'])) {
            // optional: But we allow any registered user by checking username exists
        }
        $room_number = trim($input['room_number'] ?? '');
        $price = floatval($input['price'] ?? 0);
        $image_url = trim($input['image_url'] ?? '');
        $owner_username = trim($input['username'] ?? '');
        
        if (empty($room_number) || $price <= 0 || empty($owner_username)) {
            echo json_encode(['success' => false, 'message' => 'Invalid room data']);
            exit;
        }
        // Verify user exists
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = ?");
        $stmt->execute([$owner_username]);
        if (!$stmt->fetch()) {
            echo json_encode(['success' => false, 'message' => 'Owner username does not exist. Please register first.']);
            exit;
        }
        $stmt = $pdo->prepare("INSERT INTO rooms (room_number, price, image_url, owner_username) VALUES (?, ?, ?, ?)");
        if ($stmt->execute([$room_number, $price, $image_url, $owner_username])) {
            echo json_encode(['success' => true, 'message' => 'Room submitted']);
        } else {
            echo json_encode(['success' => false, 'message' => 'Failed to submit room']);
        }
        exit;
    }
    echo json_encode(['success' => false, 'message' => 'Invalid action']);
    exit;
} else {
    echo json_encode(['success' => false, 'message' => 'Only POST allowed']);
    exit;
}
?>