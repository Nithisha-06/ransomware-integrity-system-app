import React, { useState } from "react";
import { Shield, Lock, Mail, Eye, EyeOff, AlertCircle, CheckCircle, UserPlus, LogIn, KeyRound } from "lucide-react";
import { loginUser, signUpUser, isValidEmail } from "../services/authService";

export function LoginPage({ onLoginSuccess }) {
  const [mode, setMode] = useState("signin"); // "signin" | "signup"
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  
  const [errorMessage, setErrorMessage] = useState("");
  const [successMessage, setSuccessMessage] = useState("");
  const [isLoading, setIsLoading] = useState(false);

  const toggleMode = (newMode) => {
    setMode(newMode);
    setErrorMessage("");
    setSuccessMessage("");
    setEmail("");
    setPassword("");
    setConfirmPassword("");
    setShowPassword(false);
    setShowConfirmPassword(false);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setErrorMessage("");
    setSuccessMessage("");

    // Client-side validations
    if (!email.trim()) {
      setErrorMessage("Please enter your email address.");
      return;
    }
    if (!isValidEmail(email)) {
      setErrorMessage("Please enter a valid email address (e.g. user@gmail.com).");
      return;
    }
    if (!password) {
      setErrorMessage("Please enter your password.");
      return;
    }

    if (mode === "signup") {
      if (password.length < 6) {
        setErrorMessage("Password must be at least 6 characters long.");
        return;
      }
      if (password !== confirmPassword) {
        setErrorMessage("Passwords do not match. Please verify your entries.");
        return;
      }
    }

    try {
      setIsLoading(true);
      if (mode === "signup") {
        const result = await signUpUser(email, password, confirmPassword);
        setIsLoading(false);
        if (result.user && !result.requiresEmailConfirmation) {
          onLoginSuccess(result.user);
        } else {
          setSuccessMessage(result.message || "Account created successfully! Please sign in.");
          toggleMode("signin");
        }
      } else {
        const user = await loginUser(email, password);
        setIsLoading(false);
        onLoginSuccess(user);
      }
    } catch (err) {
      setIsLoading(false);
      setErrorMessage(err.message || "Operation failed. Please try again.");
    }
  };

  return (
    <div style={{
      minHeight: "100vh",
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      padding: "20px",
      background: "radial-gradient(circle at 50% 20%, rgba(0, 240, 255, 0.08) 0%, transparent 50%), radial-gradient(circle at 80% 80%, rgba(139, 92, 246, 0.06) 0%, transparent 50%), #060911"
    }}>
      <div style={{
        width: "100%",
        maxWidth: "460px",
        display: "flex",
        flexDirection: "column",
        gap: "24px"
      }}>
        {/* Header Branding */}
        <div style={{ textAlign: "center" }}>
          <div style={{
            width: "56px",
            height: "56px",
            margin: "0 auto 16px auto",
            borderRadius: "14px",
            background: "linear-gradient(135deg, rgba(0, 240, 255, 0.25), rgba(139, 92, 246, 0.35))",
            border: "1px solid var(--cyan-primary)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            boxShadow: "0 0 30px var(--cyan-glow)"
          }}>
            <Shield size={30} color="var(--cyan-primary)" />
          </div>

          <h1 style={{
            fontSize: "1.35rem",
            fontWeight: "800",
            letterSpacing: "-0.02em",
            color: "#fff",
            lineHeight: 1.25
          }}>
            RANSOMWARE EVIDENCE VERIFICATION SYSTEM
          </h1>
          <p style={{
            fontSize: "0.8rem",
            color: "var(--text-muted)",
            marginTop: "6px"
          }}>
            Digital Forensics Integrity & Zero-Knowledge Verification
          </p>
        </div>

        {/* Auth Mode Toggle Tabs */}
        <div style={{
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "8px",
          background: "rgba(10, 15, 29, 0.8)",
          padding: "4px",
          borderRadius: "10px",
          border: "1px solid var(--border-subtle)"
        }}>
          <button
            type="button"
            onClick={() => toggleMode("signin")}
            id="tabSignIn"
            style={{
              padding: "10px",
              borderRadius: "8px",
              border: "none",
              cursor: "pointer",
              fontSize: "0.88rem",
              fontWeight: "700",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "8px",
              transition: "all 0.2s",
              background: mode === "signin" ? "linear-gradient(135deg, rgba(0, 240, 255, 0.2), rgba(139, 92, 246, 0.2))" : "transparent",
              color: mode === "signin" ? "#fff" : "var(--text-muted)",
              borderBottom: mode === "signin" ? "2px solid var(--cyan-primary)" : "2px solid transparent"
            }}
          >
            <LogIn size={16} color={mode === "signin" ? "var(--cyan-primary)" : "currentColor"} />
            <span>Sign In</span>
          </button>

          <button
            type="button"
            onClick={() => toggleMode("signup")}
            id="tabSignUp"
            style={{
              padding: "10px",
              borderRadius: "8px",
              border: "none",
              cursor: "pointer",
              fontSize: "0.88rem",
              fontWeight: "700",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "8px",
              transition: "all 0.2s",
              background: mode === "signup" ? "linear-gradient(135deg, rgba(0, 240, 255, 0.2), rgba(139, 92, 246, 0.2))" : "transparent",
              color: mode === "signup" ? "#fff" : "var(--text-muted)",
              borderBottom: mode === "signup" ? "2px solid var(--cyan-primary)" : "2px solid transparent"
            }}
          >
            <UserPlus size={16} color={mode === "signup" ? "var(--cyan-primary)" : "currentColor"} />
            <span>Create Account</span>
          </button>
        </div>

        {/* Form Card */}
        <div className="cyber-card" style={{ padding: "30px 28px" }}>
          <div style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            marginBottom: "20px",
            paddingBottom: "14px",
            borderBottom: "1px solid var(--border-subtle)"
          }}>
            {mode === "signin" ? (
              <>
                <Lock size={16} color="var(--cyan-primary)" />
                <span style={{ fontSize: "0.95rem", fontWeight: "700", color: "#fff" }}>
                  Sign In to Access Dashboard
                </span>
              </>
            ) : (
              <>
                <UserPlus size={16} color="var(--cyan-primary)" />
                <span style={{ fontSize: "0.95rem", fontWeight: "700", color: "#fff" }}>
                  Create New Forensic Account
                </span>
              </>
            )}
          </div>

          {/* Validation Error Alert */}
          {errorMessage && (
            <div style={{
              background: "rgba(255, 51, 102, 0.12)",
              border: "1px solid var(--crimson-tampered)",
              borderRadius: "var(--radius-sm)",
              padding: "12px 14px",
              marginBottom: "18px",
              display: "flex",
              alignItems: "center",
              gap: "10px"
            }}>
              <AlertCircle size= {18} color="var(--crimson-tampered)" style={{ flexShrink: 0 }} />
              <span style={{ fontSize: "0.8rem", color: "var(--crimson-tampered)" }}>
                {errorMessage}
              </span>
            </div>
          )}

          {/* Success Notice Alert */}
          {successMessage && (
            <div style={{
              background: "rgba(0, 255, 157, 0.12)",
              border: "1px solid var(--emerald-verified)",
              borderRadius: "var(--radius-sm)",
              padding: "12px 14px",
              marginBottom: "18px",
              display: "flex",
              alignItems: "center",
              gap: "10px"
            }}>
              <CheckCircle size={18} color="var(--emerald-verified)" style={{ flexShrink: 0 }} />
              <span style={{ fontSize: "0.8rem", color: "var(--emerald-verified)" }}>
                {successMessage}
              </span>
            </div>
          )}

          <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
            {/* Email Address Input */}
            <div>
              <label style={{
                fontSize: "0.78rem",
                fontWeight: "600",
                color: "var(--text-muted)",
                display: "block",
                marginBottom: "6px"
              }}>
                Email Address
              </label>
              <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                <Mail size={16} color="var(--text-dim)" style={{ position: "absolute", left: "14px" }} />
                <input
                  type="email"
                  placeholder="name@example.com"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (errorMessage) setErrorMessage("");
                  }}
                  autoFocus
                  required
                  style={{
                    width: "100%",
                    background: "rgba(6, 9, 17, 0.8)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: "var(--radius-sm)",
                    padding: "11px 14px 11px 40px",
                    color: "#fff",
                    fontSize: "0.85rem",
                    outline: "none"
                  }}
                />
              </div>
            </div>

            {/* Password Input with Show/Hide Toggle */}
            <div>
              <label style={{
                fontSize: "0.78rem",
                fontWeight: "600",
                color: "var(--text-muted)",
                display: "block",
                marginBottom: "6px"
              }}>
                Password {mode === "signup" && <span style={{ fontSize: "0.7rem", color: "var(--text-dim)" }}>(min 6 characters)</span>}
              </label>
              <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                <KeyRound size={16} color="var(--text-dim)" style={{ position: "absolute", left: "14px" }} />
                <input
                  type={showPassword ? "text" : "password"}
                  placeholder={mode === "signup" ? "Create a secure password" : "Enter your password"}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (errorMessage) setErrorMessage("");
                  }}
                  required
                  style={{
                    width: "100%",
                    background: "rgba(6, 9, 17, 0.8)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: "var(--radius-sm)",
                    padding: "11px 42px 11px 40px",
                    color: "#fff",
                    fontSize: "0.85rem",
                    outline: "none"
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  title={showPassword ? "Hide password" : "Show password"}
                  style={{
                    position: "absolute",
                    right: "12px",
                    background: "transparent",
                    border: "none",
                    color: "var(--text-dim)",
                    cursor: "pointer",
                    display: "flex",
                    alignItems: "center"
                  }}
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {/* Confirm Password Input (Only for Sign Up mode) */}
            {mode === "signup" && (
              <div>
                <label style={{
                  fontSize: "0.78rem",
                  fontWeight: "600",
                  color: "var(--text-muted)",
                  display: "block",
                  marginBottom: "6px"
                }}>
                  Confirm Password
                </label>
                <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
                  <KeyRound size={16} color="var(--text-dim)" style={{ position: "absolute", left: "14px" }} />
                  <input
                    type={showConfirmPassword ? "text" : "password"}
                    placeholder="Confirm your password"
                    value={confirmPassword}
                    onChange={(e) => {
                      setConfirmPassword(e.target.value);
                      if (errorMessage) setErrorMessage("");
                    }}
                    required
                    style={{
                      width: "100%",
                      background: "rgba(6, 9, 17, 0.8)",
                      border: "1px solid var(--border-subtle)",
                      borderRadius: "var(--radius-sm)",
                      padding: "11px 42px 11px 40px",
                      color: "#fff",
                      fontSize: "0.85rem",
                      outline: "none"
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                    title={showConfirmPassword ? "Hide confirm password" : "Show confirm password"}
                    style={{
                      position: "absolute",
                      right: "12px",
                      background: "transparent",
                      border: "none",
                      color: "var(--text-dim)",
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center"
                    }}
                  >
                    {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>
            )}

            {/* Submit Button */}
            <button
              type="submit"
              disabled={isLoading}
              className="cyber-btn cyber-btn-primary"
              style={{
                width: "100%",
                padding: "12px",
                fontSize: "0.92rem",
                fontWeight: "700",
                marginTop: "6px"
              }}
            >
              {mode === "signin" ? (
                <>
                  <LogIn size={16} />
                  <span>{isLoading ? "Authenticating..." : "Login"}</span>
                </>
              ) : (
                <>
                  <UserPlus size={16} />
                  <span>{isLoading ? "Creating Account..." : "Create Account"}</span>
                </>
              )}
            </button>
          </form>

          {/* Footer switch prompt */}
          <div style={{
            textAlign: "center",
            marginTop: "20px",
            paddingTop: "14px",
            borderTop: "1px solid var(--border-subtle)",
            fontSize: "0.8rem",
            color: "var(--text-muted)"
          }}>
            {mode === "signin" ? (
              <span>
                Don't have an account?{" "}
                <button
                  type="button"
                  onClick={() => toggleMode("signup")}
                  style={{
                    background: "none",
                    border: "none",
                    color: "var(--cyan-primary)",
                    fontWeight: "700",
                    cursor: "pointer",
                    textDecoration: "underline",
                    marginLeft: "4px"
                  }}
                >
                  Create Account
                </button>
              </span>
            ) : (
              <span>
                Already registered?{" "}
                <button
                  type="button"
                  onClick={() => toggleMode("signin")}
                  style={{
                    background: "none",
                    border: "none",
                    color: "var(--cyan-primary)",
                    fontWeight: "700",
                    cursor: "pointer",
                    textDecoration: "underline",
                    marginLeft: "4px"
                  }}
                >
                  Sign In
                </button>
              </span>
            )}
          </div>
        </div>

        {/* Footer info */}
        <div style={{
          textAlign: "center",
          fontSize: "0.72rem",
          color: "var(--text-dim)"
        }}>
          Protected by decentralized cryptographic integrity protocols.
        </div>
      </div>
    </div>
  );
}

