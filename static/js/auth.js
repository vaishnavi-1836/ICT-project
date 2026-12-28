(() => {
  const TOKEN_KEY = "satd_jwt_token";
  const USER_KEY = "satd_user";

  const tabLogin = document.getElementById("tab-login");
  const tabRegister = document.getElementById("tab-register");
  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  const msgBox = document.getElementById("auth-message");
  const sessionView = document.getElementById("user-session-view");

  function showMessage(text, type = "error") {
    msgBox.textContent = text;
    msgBox.className = `alert-banner ${type}`;
    msgBox.classList.remove("hidden");
  }

  function clearMessage() {
    msgBox.classList.add("hidden");
    msgBox.textContent = "";
  }

  function setMode(mode) {
    clearMessage();
    sessionView.classList.add("hidden");
    if (mode === "login") {
      tabLogin.classList.add("active");
      tabRegister.classList.remove("active");
      loginForm.classList.remove("hidden");
      registerForm.classList.add("hidden");
    } else {
      tabRegister.classList.add("active");
      tabLogin.classList.remove("active");
      registerForm.classList.remove("hidden");
      loginForm.classList.add("hidden");
    }
  }

  tabLogin.addEventListener("click", () => setMode("login"));
  tabRegister.addEventListener("click", () => setMode("register"));

  document.querySelectorAll(".pw-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.target);
      if (!input) return;
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      btn.textContent = reveal ? "Hide" : "Show";
    });
  });

  function renderStandardUserView(token, user) {
    loginForm.classList.add("hidden");
    registerForm.classList.add("hidden");
    sessionView.classList.remove("hidden");
    document.getElementById("session-user-name").textContent = user.full_name;
    document.getElementById("session-user-meta").textContent = `${user.email} · @${user.username}`;
    document.getElementById("session-token-box").textContent = token;
  }

  function handleAuthSuccess(data) {
    localStorage.setItem(TOKEN_KEY, data.access_token);
    localStorage.setItem(USER_KEY, JSON.stringify(data.user));
    if (data.user.role === "admin" || data.user.role === "analyst") {
      showMessage("Authentication verified. Redirecting to security dashboard...", "success");
      setTimeout(() => {
        window.location.href = "/dashboard";
      }, 350);
    } else {
      showMessage("Signed in successfully with standard user role.", "success");
      window.location.href = "/notes";
    }
  }

  // If valid admin/analyst token already exists, redirect automatically
  (async () => {
    const existing = localStorage.getItem(TOKEN_KEY);
    if (!existing) return;
    try {
      const res = await fetch("/api/auth/me", {
        headers: { Authorization: `Bearer ${existing}` },
      });
      if (!res.ok) {
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem(USER_KEY);
        return;
      }
      const data = await res.json();
      localStorage.setItem(USER_KEY, JSON.stringify(data.user));
      if (data.user.role === "admin" || data.user.role === "analyst") {
        window.location.href = "/dashboard";
      } else {
        window.location.href = "/notes";
      }
    } catch {
      // Ignore network hiccup on initial check
    }
  })();

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearMessage();
    const identifier = document.getElementById("login-identifier").value.trim();
    const password = document.getElementById("login-password").value;
    if (!identifier || !password) {
      showMessage("Please enter your email/username and password.");
      return;
    }

    const btn = document.getElementById("login-submit");
    btn.disabled = true;
    btn.textContent = "Verifying...";
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        let msg = data.error || "Login failed.";
        if (data.threat_detected) {
          msg += ` Security alert triggered: ${data.threat_detected}.`;
        }
        if (data.failed_attempts) {
          msg += ` (Failed attempts: ${data.failed_attempts})`;
        }
        showMessage(msg, "error");
        return;
      }
      handleAuthSuccess(data);
    } catch {
      showMessage("Unable to connect to the server. Make sure Flask is running.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign In Securely";
    }
  });

  registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearMessage();
    const payload = {
      full_name: document.getElementById("reg-fullname").value.trim(),
      email: document.getElementById("reg-email").value.trim(),
      username: document.getElementById("reg-username").value.trim(),
      password: document.getElementById("reg-password").value,
    };
    const btn = document.getElementById("register-submit");
    btn.disabled = true;
    btn.textContent = "Creating account...";
    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        showMessage(data.error || "Registration failed.");
        return;
      }
      handleAuthSuccess(data);
    } catch {
      showMessage("Unable to connect to the server.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Register & Generate JWT";
    }
  });

  document.getElementById("btn-copy-jwt")?.addEventListener("click", async () => {
    const token = localStorage.getItem(TOKEN_KEY) || "";
    try {
      await navigator.clipboard.writeText(token);
      showMessage("JWT token copied to clipboard!", "success");
    } catch {
      showMessage("Select and copy the token manually from the box above.", "info");
    }
  });

  document.getElementById("btn-test-protected")?.addEventListener("click", async () => {
    const out = document.getElementById("user-test-output");
    out.classList.remove("hidden");
    out.textContent = "Sending GET /api/protected/items ...";
    const token = localStorage.getItem(TOKEN_KEY);
    const res = await fetch("/api/protected/items", {
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await res.json();
    out.textContent = `HTTP ${res.status}\n${JSON.stringify(data, null, 2)}`;
  });

  document.getElementById("btn-user-logout")?.addEventListener("click", async () => {
    const token = localStorage.getItem(TOKEN_KEY);
    if (token) {
      await fetch("/api/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => {});
    }
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    setMode("login");
    showMessage("You have been securely logged out and your JWT token was revoked.", "info");
  });
})();
