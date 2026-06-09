// CSRF Protection
let csrfToken = '';

function generateCSRFToken() {
    csrfToken = Math.random().toString(36).substring(2, 18) + Date.now().toString(36);
    sessionStorage.setItem('csrf_token', csrfToken);
    return csrfToken;
}

function getCSRFToken() {
    let token = sessionStorage.getItem('csrf_token');
    if (!token) token = generateCSRFToken();
    return token;
}

// XSS Sanitization
function sanitizeInput(str) {
    if (!str) return '';
    return str.replace(/[&<>]/g, function(m) {
        if (m === '&') return '&amp;';
        if (m === '<') return '&lt;';
        if (m === '>') return '&gt;';
        return m;
    });
}

// Display messages
function showMessage(element, message, isError = false) {
    if (element) {
        element.innerHTML = sanitizeInput(message);
        element.className = 'message-area ' + (isError ? 'error' : 'success');
        setTimeout(() => {
            if (element.innerHTML === sanitizeInput(message)) {
                element.innerHTML = '';
                element.className = 'message-area';
            }
        }, 4000);
    }
}

// TAB MANAGEMENT SYSTEM - Each menu option opens its own tab
function switchTab(tabId) {
    // Hide all tabs
    const allTabs = document.querySelectorAll('.tab-panel');
    allTabs.forEach(tab => {
        tab.classList.remove('active');
    });
    
    // Show selected tab
    const selectedTab = document.getElementById(tabId);
    if (selectedTab) {
        selectedTab.classList.add('active');
    }
    
    // Update active state on menu buttons
    const allButtons = document.querySelectorAll('.menu-btn');
    allButtons.forEach(btn => {
        btn.classList.remove('active');
    });
    
    // Find and activate the button that corresponds to this tab
    let buttonId = '';
    if (tabId === 'loginPanel') buttonId = 'loginBtn';
    else if (tabId === 'createAccountPanel') buttonId = 'createAccountBtn';
    else if (tabId === 'viewRoomsPanel') buttonId = 'viewRoomsBtn';
    else if (tabId === 'submitRoomPanel') buttonId = 'submitRoomBtn';
    
    if (buttonId) {
        const activeButton = document.getElementById(buttonId);
        if (activeButton) activeButton.classList.add('active');
    }
}

// API Request Function
async function apiRequest(endpoint, method, data) {
    const token = getCSRFToken();
    const headers = {
        'Content-Type': 'application/json',
        'X-CSRF-Token': token
    };
    const options = {
        method: method,
        headers: headers,
        credentials: 'same-origin'
    };
    if (data) options.body = JSON.stringify(data);
    try {
        const response = await fetch(endpoint, options);
        const result = await response.json();
        return result;
    } catch (error) {
        return { success: false, message: 'Network/Server error: ' + error.message };
    }
}

// Input Validation
function validateLogin() {
    let valid = true;
    const username = document.getElementById('loginUsername').value.trim();
    const pwd = document.getElementById('loginPassword').value.trim();
    if (username === '') {
        document.getElementById('loginUsernameError').innerText = 'Username required';
        valid = false;
    } else document.getElementById('loginUsernameError').innerText = '';
    if (pwd === '') {
        document.getElementById('loginPasswordError').innerText = 'Password required';
        valid = false;
    } else document.getElementById('loginPasswordError').innerText = '';
    return valid;
}

function validateSignup() {
    let valid = true;
    const uname = document.getElementById('signupUsername').value.trim();
    const pwd = document.getElementById('signupPassword').value.trim();
    const confirm = document.getElementById('signupConfirm').value.trim();
    if (uname.length < 3) {
        document.getElementById('signupUsernameError').innerText = 'Username must be at least 3 characters';
        valid = false;
    } else document.getElementById('signupUsernameError').innerText = '';
    if (pwd.length < 6) {
        document.getElementById('signupPasswordError').innerText = 'Password must be at least 6 characters';
        valid = false;
    } else document.getElementById('signupPasswordError').innerText = '';
    if (pwd !== confirm) {
        document.getElementById('signupConfirmError').innerText = 'Passwords do not match';
        valid = false;
    } else document.getElementById('signupConfirmError').innerText = '';
    return valid;
}

function validateRoomSubmit() {
    let valid = true;
    const roomNum = document.getElementById('roomNumber').value.trim();
    const price = document.getElementById('roomPrice').value.trim();
    const owner = document.getElementById('ownerUsername').value.trim();
    if (roomNum === '') {
        document.getElementById('roomNumberError').innerText = 'Room number required';
        valid = false;
    } else document.getElementById('roomNumberError').innerText = '';
    if (price === '' || isNaN(price) || Number(price) <= 0) {
        document.getElementById('roomPriceError').innerText = 'Valid positive price required';
        valid = false;
    } else document.getElementById('roomPriceError').innerText = '';
    if (owner === '') {
        document.getElementById('ownerError').innerText = 'Your username required';
        valid = false;
    } else document.getElementById('ownerError').innerText = '';
    return valid;
}

// Load Rooms Function
async function loadRooms() {
    const container = document.getElementById('roomsContainer');
    container.innerHTML = '<p>Loading rooms...</p>';
    const res = await apiRequest('backend.php', 'POST', { action: 'getRooms' });
    if (res.success && res.rooms) {
        if (res.rooms.length === 0) {
            container.innerHTML = '<p>No open rooms available at the moment.</p>';
            return;
        }
        let html = '';
        res.rooms.forEach(room => {
            let imgUrl = room.image_url && room.image_url !== '' ? room.image_url : 'https://via.placeholder.com/300x180?text=Room+Image';
            html += `
                <div class="room-card">
                    <img class="room-img" src="${sanitizeInput(imgUrl)}" alt="Room ${sanitizeInput(room.room_number)}" onerror="this.src='https://via.placeholder.com/300x180?text=Image+Not+Found'">
                    <div class="room-info">
                        <div class="room-number">Room: ${sanitizeInput(room.room_number)}</div>
                        <div class="room-price">Rs. ${sanitizeInput(room.price)} / month</div>
                        <small>Posted by: ${sanitizeInput(room.owner_username)}</small>
                    </div>
                </div>
            `;
        });
        container.innerHTML = html;
    } else {
        container.innerHTML = '<p>Failed to load rooms: ' + sanitizeInput(res.message || 'error') + '</p>';
    }
}

// Event Listeners for Forms
document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!validateLogin()) return;
    const username = document.getElementById('loginUsername').value.trim();
    const password = document.getElementById('loginPassword').value.trim();
    const msgDiv = document.getElementById('loginMessage');
    const res = await apiRequest('backend.php', 'POST', { action: 'login', username, password });
    if (res.success) {
        showMessage(msgDiv, 'Login successful! Welcome ' + sanitizeInput(username), false);
        sessionStorage.setItem('loggedUser', username);
        setTimeout(() => {
            switchTab('viewRoomsPanel');
            loadRooms();
        }, 1200);
    } else {
        showMessage(msgDiv, res.message || 'Login failed', true);
    }
});

document.getElementById('signupForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!validateSignup()) return;
    const username = document.getElementById('signupUsername').value.trim();
    const password = document.getElementById('signupPassword').value.trim();
    const msgDiv = document.getElementById('signupMessage');
    const res = await apiRequest('backend.php', 'POST', { action: 'register', username, password });
    if (res.success) {
        showMessage(msgDiv, 'Account created! Please login.', false);
        document.getElementById('signupForm').reset();
        setTimeout(() => switchTab('loginPanel'), 1500);
    } else {
        showMessage(msgDiv, res.message || 'Registration failed', true);
    }
});

document.getElementById('submitRoomForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!validateRoomSubmit()) return;
    const roomNumber = document.getElementById('roomNumber').value.trim();
    const price = document.getElementById('roomPrice').value.trim();
    const imageUrl = document.getElementById('roomImage').value.trim();
    const owner = document.getElementById('ownerUsername').value.trim();
    const msgDiv = document.getElementById('submitMessage');
    const res = await apiRequest('backend.php', 'POST', { 
        action: 'submitRoom', 
        room_number: roomNumber, 
        price: price, 
        image_url: imageUrl, 
        username: owner 
    });
    if (res.success) {
        showMessage(msgDiv, 'Room submitted successfully!', false);
        document.getElementById('submitRoomForm').reset();
        setTimeout(() => {
            switchTab('viewRoomsPanel');
            loadRooms();
        }, 1000);
    } else {
        showMessage(msgDiv, res.message || 'Failed to submit room', true);
    }
});

// Sidebar listeners
document.getElementById('loginBtn').addEventListener('click', () => switchTab('loginPanel'));
document.getElementById('createAccountBtn').addEventListener('click', () => switchTab('createAccountPanel'));
document.getElementById('viewRoomsBtn').addEventListener('click', () => { 
    switchTab('viewRoomsPanel'); 
    loadRooms(); 
});
document.getElementById('submitRoomBtn').addEventListener('click', () => switchTab('submitRoomPanel'));

// initial load: set CSRF and default tab
generateCSRFToken();
switchTab('loginPanel');t
