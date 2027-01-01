require("dotenv").config();

const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const cors = require("cors");
const helmet = require("helmet");
const { Issuer, generators } = require("openid-client");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(cors({
  origin: new URL(process.env.FRONTEND_URL).origin,
  credentials: true
}));

const required = [
  "BASE_URL",
  "FRONTEND_URL",
  "SESSION_SECRET",
  "GOOGLE_CLIENT_ID",
  "GOOGLE_CLIENT_SECRET",
  "MICROSOFT_CLIENT_ID",
  "MICROSOFT_CLIENT_SECRET"
];
const missing = required.filter(name => !process.env[name]);
if (missing.length) {
  throw new Error("Missing required environment variables: " + missing.join(", "));
}

const GOOGLE_DOMAIN = (process.env.DEPED_GOOGLE_DOMAIN || "deped.gov.ph").toLowerCase();
const MICROSOFT_DOMAIN = (process.env.MICROSOFT_TENANT_DOMAIN || "r10.deped.gov.ph").toLowerCase();
const MICROSOFT_TENANT_ID = process.env.MICROSOFT_TENANT_ID || "10acd7cc-8b0e-43e4-9c0a-e836d6406084";
const FRONTEND_URL = process.env.FRONTEND_URL.replace(/\/$/, "");
const BASE_URL = process.env.BASE_URL.replace(/\/$/, "");

app.use(session({
  name: "kisandi_portal_session",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "none",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

let googleClient;
let microsoftClient;

async function createClients() {
  const googleIssuer = await Issuer.discover("https://accounts.google.com");
  googleClient = new googleIssuer.Client({
    client_id: process.env.GOOGLE_CLIENT_ID,
    client_secret: process.env.GOOGLE_CLIENT_SECRET,
    redirect_uris: [BASE_URL + "/auth/google/callback"],
    response_types: ["code"]
  });

  const microsoftIssuer = await Issuer.discover(
    "https://login.microsoftonline.com/" + MICROSOFT_TENANT_ID + "/v2.0/.well-known/openid-configuration"
  );
  microsoftClient = new microsoftIssuer.Client({
    client_id: process.env.MICROSOFT_CLIENT_ID,
    client_secret: process.env.MICROSOFT_CLIENT_SECRET,
    redirect_uris: [BASE_URL + "/auth/microsoft/callback"],
    response_types: ["code"]
  });
}

function beginOAuth(req, provider) {
  req.session.oauth = {
    provider,
    state: generators.state(),
    nonce: generators.nonce()
  };
  req.session.save(error => {
    if (error) throw error;
  });
  return req.session.oauth;
}

function endOAuth(req, provider, expectedState) {
  const oauth = req.session.oauth;
  if (!oauth || oauth.provider !== provider || oauth.state !== expectedState) {
    throw new Error("OAuth state did not match. Please restart sign-in.");
  }
  return oauth;
}

function safeRedirect(req, role) {
  const url = new URL(FRONTEND_URL + "/");
  url.searchParams.set("auth", "success");
  url.searchParams.set("role", role);
  return url.toString();
}

function authFailure(req, res, error) {
  const url = new URL(FRONTEND_URL + "/");
  url.searchParams.set("auth", "error");
  url.searchParams.set("message", error.message || "Sign-in failed.");
  res.redirect(url.toString());
}

app.get("/health", (req, res) => res.json({ ok: true }));

app.get("/auth/google/start", (req, res, next) => {
  try {
    const oauth = beginOAuth(req, "google");
    res.redirect(googleClient.authorizationUrl({
      scope: "openid email profile",
      state: oauth.state,
      nonce: oauth.nonce,
      hd: GOOGLE_DOMAIN,
      prompt: "select_account"
    }));
  } catch (error) {
    next(error);
  }
});

app.get("/auth/google/callback", async (req, res, next) => {
  try {
    const oauth = endOAuth(req, "google", req.query.state);
    const tokenSet = await googleClient.callback(
      BASE_URL + "/auth/google/callback",
      req.query,
      { state: oauth.state, nonce: oauth.nonce }
    );
    const claims = tokenSet.claims();
    const email = String(claims.email || "").toLowerCase();
    if (!claims.email_verified || claims.hd !== GOOGLE_DOMAIN || !email.endsWith("@" + GOOGLE_DOMAIN)) {
      throw new Error("Only verified @" + GOOGLE_DOMAIN + " DepEd Google accounts may use administrator sign-in.");
    }
    req.session.user = {
      role: "admin",
      provider: "google",
      email,
      name: claims.name || email
    };
    delete req.session.oauth;
    req.session.save(error => {
      if (error) throw error;
      res.redirect(safeRedirect(req, "admin"));
    });
  } catch (error) {
    next(error);
  }
});

app.get("/auth/microsoft/start", (req, res, next) => {
  try {
    const oauth = beginOAuth(req, "microsoft");
    res.redirect(microsoftClient.authorizationUrl({
      scope: "openid profile email",
      state: oauth.state,
      nonce: oauth.nonce,
      prompt: "select_account",
      domain_hint: MICROSOFT_DOMAIN
    }));
  } catch (error) {
    next(error);
  }
});

app.get("/auth/microsoft/callback", async (req, res, next) => {
  try {
    const oauth = endOAuth(req, "microsoft", req.query.state);
    const tokenSet = await microsoftClient.callback(
      BASE_URL + "/auth/microsoft/callback",
      req.query,
      { state: oauth.state, nonce: oauth.nonce }
    );
    const claims = tokenSet.claims();
    const email = String(claims.email || claims.preferred_username || "").toLowerCase();
    if (claims.tid !== MICROSOFT_TENANT_ID) {
      throw new Error("The Microsoft account is not from the approved Kisandi student tenant.");
    }
    if (!email.endsWith("@" + MICROSOFT_DOMAIN)) {
      throw new Error("Only @" + MICROSOFT_DOMAIN + " Microsoft accounts may use student sign-in.");
    }
    req.session.user = {
      role: "student",
      provider: "microsoft",
      email,
      name: claims.name || email
    };
    delete req.session.oauth;
    req.session.save(error => {
      if (error) throw error;
      res.redirect(safeRedirect(req, "student"));
    });
  } catch (error) {
    next(error);
  }
});

app.get("/auth/session", (req, res) => {
  if (!req.session.user) return res.status(401).json({ authenticated: false });
  res.json({ authenticated: true, ...req.session.user });
});

app.post("/auth/logout", (req, res) => {
  req.session.destroy(error => {
    if (error) return res.status(500).json({ error: "Could not sign out." });
    res.clearCookie("kisandi_portal_session");
    res.json({ ok: true });
  });
});

app.use((error, req, res, next) => {
  if (req.path.startsWith("/auth/google/callback") || req.path.startsWith("/auth/microsoft/callback")) {
    return authFailure(req, res, error);
  }
  console.error(error);
  res.status(500).json({ error: "Authentication service error." });
});

createClients()
  .then(() => {
    app.listen(process.env.PORT || 3000, () => {
      console.log("Kisandi portal auth service listening.");
    });
  })
  .catch(error => {
    console.error("Could not initialize authentication clients.", error);
    process.exit(1);
  });
