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
app.use(express.json({ limit: "2mb" }));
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
const ADMIN_GOOGLE_EMAIL = (process.env.ADMIN_GOOGLE_EMAIL || "315506@deped.gov.ph").toLowerCase();
const ADMIN_GOOGLE_ALIASES = new Set([
  ADMIN_GOOGLE_EMAIL,
  "315506@o365.deped.gov.ph"
]);
const MICROSOFT_DOMAIN = (process.env.MICROSOFT_TENANT_DOMAIN || "r10.deped.gov.ph").toLowerCase();
const MICROSOFT_TENANT_ID = process.env.MICROSOFT_TENANT_ID || "10acd7cc-8b0e-43e4-9c0a-e836d6406084";
const FRONTEND_URL = process.env.FRONTEND_URL.replace(/\/$/, "");
const BASE_URL = process.env.BASE_URL.replace(/\/$/, "");
const FORMS_BODY_SCOPE = "https://www.googleapis.com/auth/forms.body";
const FORMS_RESPONSES_SCOPE = "https://www.googleapis.com/auth/forms.responses.readonly";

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


const GOOGLE_SHEETS_ID = process.env.GOOGLE_SHEETS_ID || "";
const GOOGLE_SERVICE_ACCOUNT_JSON = process.env.GOOGLE_SERVICE_ACCOUNT_JSON || "";
let googleAccessToken = "";
let googleAccessTokenExpiresAt = 0;

async function getGoogleSheetsAccessToken() {
  if (googleAccessToken && Date.now() < googleAccessTokenExpiresAt - 60000) return googleAccessToken;
  if (!GOOGLE_SHEETS_ID || !GOOGLE_SERVICE_ACCOUNT_JSON) throw new Error("Google Sheets is not configured on the backend yet.");
  let credentials;
  try { credentials = JSON.parse(GOOGLE_SERVICE_ACCOUNT_JSON); }
  catch { throw new Error("GOOGLE_SERVICE_ACCOUNT_JSON must contain the service-account JSON."); }
  if (!credentials.client_email || !credentials.private_key) {
    throw new Error("The service-account JSON is missing client_email or private_key.");
  }
  const now = Math.floor(Date.now() / 1000);
  const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  const unsigned = encode({ alg: "RS256", typ: "JWT" }) + "." + encode({
    iss: credentials.client_email,
    scope: "https://www.googleapis.com/auth/spreadsheets",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  });
  const signature = crypto.sign("RSA-SHA256", Buffer.from(unsigned), credentials.private_key).toString("base64url");
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: unsigned + "." + signature
    })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok || !result.access_token) throw new Error("Google rejected the service-account credentials.");
  googleAccessToken = result.access_token;
  googleAccessTokenExpiresAt = Date.now() + Number(result.expires_in || 3600) * 1000;
  return googleAccessToken;
}

function googleSheetRangeUrl(range) {
  return "https://sheets.googleapis.com/v4/spreadsheets/" +
    encodeURIComponent(GOOGLE_SHEETS_ID) + "/values/" + encodeURIComponent(range);
}

async function googleSheetsRequest(url, method = "GET", body) {
  const token = await getGoogleSheetsAccessToken();
  const response = await fetch(url, {
    method,
    headers: { authorization: "Bearer " + token, "content-type": "application/json" },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error((result.error && result.error.message) || "Google Sheets request failed.");
  return result;
}

const GOOGLE_SHEET_READ_CACHE_TTL_MS = 20000;
const googleSheetReadCache = new Map();

async function readGoogleSheet(range) {
  const now = Date.now();
  const cached = googleSheetReadCache.get(range);
  if (cached && cached.expiresAt > now) return cached.promise;
  const entry = { expiresAt: now + GOOGLE_SHEET_READ_CACHE_TTL_MS, promise: null };
  entry.promise = googleSheetsRequest(googleSheetRangeUrl(range))
    .then(result => result.values || [])
    .catch(error => {
      if (googleSheetReadCache.get(range) === entry) googleSheetReadCache.delete(range);
      throw error;
    });
  googleSheetReadCache.set(range, entry);
  return entry.promise;
}

function invalidateGoogleSheetReadCache(range) {
  if (range) googleSheetReadCache.delete(range);
  else googleSheetReadCache.clear();
}

function normalizeStudentId(value) {
  return String(value ?? "").trim().toLowerCase();
}

function gradeRecordKey(row) {
  return [
    normalizeStudentId(row.studentId),
    String(row.subject || "").trim().toLowerCase(),
    String(row.period || "").trim().toLowerCase(),
    String(row.schoolYear || "").trim().toLowerCase()
  ].join("|");
}

function gradeFromSheetRow(values) {
  const row = {
    studentId: String(values[0] ?? "").trim(),
    studentName: String(values[1] ?? "").trim(),
    gradeLevel: String(values[2] ?? "").trim(),
    subject: String(values[3] ?? "").trim(),
    period: String(values[4] ?? "").trim(),
    grade: Number(values[5]),
    schoolYear: String(values[6] ?? "").trim()
  };
  row.id = crypto.createHash("sha256").update(gradeRecordKey(row)).digest("hex").slice(0, 24);
  return row;
}

function requireGradeAdmin(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "Sign in to continue." });
  if (req.session.user.role !== "admin") return res.status(403).json({ error: "Administrator access is required." });
  next();
}

app.get("/grades", async (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: "Sign in to view grades." });
  try {
    const values = await readGoogleSheet("Grades!A:G");
    const rows = values.slice(1).map(gradeFromSheetRow).filter(row => row.studentId && row.subject);
    if (req.session.user.role === "admin") return res.json(rows);
    if (req.session.user.role !== "student") return res.status(403).json({ error: "This account cannot view grades." });

    const email = String(req.session.user.email || "").trim().toLowerCase();
    const roster = await readGoogleSheet("Students!A:G");
    const account = roster.slice(1).find(row =>
      String(row[0] || "").trim().toLowerCase() === email &&
      String(row[2] || "").trim().toLowerCase() === "student" &&
      String(row[6] || "").trim().toLowerCase() === "active"
    );
    if (!account || !String(account[3] || "").trim()) {
      return res.status(403).json({ error: "Your active student account is not linked in the Students sheet." });
    }
    const studentId = normalizeStudentId(account[3]);
    return res.json(rows.filter(row => normalizeStudentId(row.studentId) === studentId));
  } catch (error) {
    console.error("Grade read failed:", error.message);
    return res.status(503).json({ error: error.message || "Could not load grades from Google Sheets." });
  }
});

app.post("/grades/import", requireGradeAdmin, async (req, res) => {
  try {
    const inputRows = req.body && req.body.rows;
    if (!Array.isArray(inputRows) || inputRows.length === 0 || inputRows.length > 5000) {
      return res.status(400).json({ error: "Send between 1 and 5,000 grade rows." });
    }
    const roster = await readGoogleSheet("Students!A:G");
    const activeStudentIds = new Set(roster.slice(1)
      .filter(row =>
        String(row[2] || "").trim().toLowerCase() === "student" &&
        String(row[6] || "").trim().toLowerCase() === "active"
      )
      .map(row => normalizeStudentId(row[3]))
      .filter(Boolean));

    const rows = [];
    for (let index = 0; index < inputRows.length; index += 1) {
      const input = inputRows[index] || {};
      const row = {
        studentId: String(input.studentId || "").trim(),
        studentName: String(input.studentName || "").trim(),
        gradeLevel: String(input.gradeLevel || "").trim(),
        subject: String(input.subject || "").trim(),
        period: String(input.period || "").trim(),
        grade: Number(input.grade),
        schoolYear: String(input.schoolYear || "").trim()
      };
      if (!row.studentId || !row.studentName || !row.gradeLevel || !row.subject ||
          !row.period || !row.schoolYear || String(input.grade ?? "").trim() === "" ||
          !Number.isFinite(row.grade) || row.grade < 0 || row.grade > 100) {
        return res.status(400).json({ error: "Row " + (index + 2) + " is missing a required value or has a grade outside 0ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“100." });
      }
      if (!activeStudentIds.has(normalizeStudentId(row.studentId))) {
        return res.status(400).json({ error: "Row " + (index + 2) + " has a Student ID that is not active in the Students sheet." });
      }
      rows.push(row);
    }

    const existingValues = await readGoogleSheet("Grades!A:G");
    const existingKeys = new Set(existingValues.slice(1)
      .map(gradeFromSheetRow)
      .filter(row => row.studentId && row.subject)
      .map(gradeRecordKey));
    const newRows = [];
    let duplicates = 0;
    for (const row of rows) {
      const key = gradeRecordKey(row);
      if (existingKeys.has(key)) duplicates += 1;
      else { existingKeys.add(key); newRows.push(row); }
    }
    if (newRows.length) {
      await googleSheetsRequest(
        googleSheetRangeUrl("Grades!A:G") + ":append?valueInputOption=RAW&insertDataOption=INSERT_ROWS",
        "POST",
        { values: newRows.map(row => [
          row.studentId, row.studentName, row.gradeLevel, row.subject,
          row.period, row.grade, row.schoolYear
        ]) }
      );
      invalidateGoogleSheetReadCache("Grades!A:G");
    }
    return res.json({ inserted: newRows.length, duplicates });
  } catch (error) {
    console.error("Grade import failed:", error.message);
    return res.status(503).json({ error: error.message || "Could not save grades to Google Sheets." });
  }
});

app.delete("/grades/:id", requireGradeAdmin, async (req, res) => {
  try {
    const values = await readGoogleSheet("Grades!A:G");
    const index = values.slice(1).findIndex(row => gradeFromSheetRow(row).id === req.params.id);
    if (index < 0) return res.status(404).json({ error: "Grade record not found." });
    const sheetRow = index + 2;
    await googleSheetsRequest(
      googleSheetRangeUrl("Grades!A" + sheetRow + ":G" + sheetRow) + ":clear",
      "POST",
      {}
    );
    invalidateGoogleSheetReadCache("Grades!A:G");
    return res.json({ ok: true });
  } catch (error) {
    console.error("Grade delete failed:", error.message);
    return res.status(503).json({ error: error.message || "Could not delete the grade from Google Sheets." });
  }
});

app.post("/support/messages", async (req, res) => {
  const user = req.session.user;
  if (!user) return res.status(401).json({ error: "Sign in with your school account to send a message." });
  const name = String(req.body && req.body.name || "").trim();
  const subject = String(req.body && req.body.subject || "").trim();
  const message = String(req.body && req.body.message || "").trim();
  if (!name || name.length > 120 || !subject || subject.length > 160 || !message || message.length > 5000) {
    return res.status(400).json({ error: "Enter your name, a subject, and a message of up to 5,000 characters." });
  }
  try {
    const values = [
      new Date().toISOString(),
      String(user.email || "").trim(),
      String(user.role || "").trim(),
      name,
      subject,
      message,
      "New"
    ];
    await googleSheetsRequest(
      googleSheetRangeUrl("Messages!A:G") + ":append?valueInputOption=RAW&insertDataOption=INSERT_ROWS",
      "POST",
      { values: [values] }
    );
    return res.status(201).json({ ok: true });
  } catch (error) {
    console.error("Support message save failed:", error.message);
    return res.status(503).json({ error: error.message || "Could not save the message to Google Sheets." });
  }
});
let googleClient;
let microsoftClient;

async function createClients() {
  const googleIssuer = await Issuer.discover("https://accounts.google.com");
  googleClient = new googleIssuer.Client({
    client_id: process.env.GOOGLE_CLIENT_ID,
    client_secret: process.env.GOOGLE_CLIENT_SECRET,
    redirect_uris: [BASE_URL + "/auth/google/callback", BASE_URL + "/auth/google/forms/callback"],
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
  const url = new URL(FRONTEND_URL);
  url.searchParams.set("auth", "success");
  url.searchParams.set("role", role);
  return url.toString();
}

function formsRedirect(req, formUrl, editUrl) {
  const url = new URL(FRONTEND_URL);
  url.searchParams.set("forms", "success");
  url.searchParams.set("form_url", formUrl);
  url.searchParams.set("edit_url", editUrl);
  return url.toString();
}

function authFailure(req, res, error) {
  const url = new URL(FRONTEND_URL);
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
      prompt: "select_account",
      login_hint: ADMIN_GOOGLE_EMAIL,
      redirect_uri: BASE_URL + "/auth/google/callback"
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
    if (!claims.email_verified || claims.hd !== GOOGLE_DOMAIN || !ADMIN_GOOGLE_ALIASES.has(email)) {
      throw new Error("Administrator sign-in is restricted to " + ADMIN_GOOGLE_EMAIL + ".");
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

app.get("/auth/google/forms/start", (req, res, next) => {
  try {
    const oauth = beginOAuth(req, "google_forms");
    const params = new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID,
      redirect_uri: BASE_URL + "/auth/google/forms/callback",
      response_type: "code",
      scope: "openid email profile " + FORMS_BODY_SCOPE + " " + FORMS_RESPONSES_SCOPE,
      state: oauth.state,
      nonce: oauth.nonce,
      hd: GOOGLE_DOMAIN,
      prompt: "consent",
      login_hint: ADMIN_GOOGLE_EMAIL,
      access_type: "offline"
    });
    res.redirect("https://accounts.google.com/o/oauth2/v2/auth?" + params.toString());
  } catch (error) {
    next(error);
  }
});

async function createEnrollmentForm(refreshToken) {
  const tokenSet = await googleClient.refresh(refreshToken);
  const accessToken = tokenSet.access_token;
  if (!accessToken) throw new Error("Google did not return a Forms API access token.");

  const createResponse = await fetch("https://forms.googleapis.com/v1/forms", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + accessToken,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      info: {
        title: "Kisandi NHS Student Enrollment/Application",
        documentTitle: "Kisandi NHS Student Enrollment/Application",
        description: "For authorized Kisandi NHS administrators to complete on behalf of a student. Only verified DepEd Google accounts should access this form."
      }
    })
  });
  if (!createResponse.ok) throw new Error("Google Forms API could not create the form.");
  const form = await createResponse.json();

  const questions = [
    ["Full name of student", "text", true],
    ["LRN / Student ID", "text", true],
    ["Grade level", "dropdown", true, ["Grade 7","Grade 8","Grade 9","Grade 10","Grade 11","Grade 12"]],
    ["Section", "text", false],
    ["Date of birth", "date", true],
    ["Sex", "dropdown", true, ["Female","Male","Prefer not to say"]],
    ["Parent / guardian name", "text", true],
    ["Parent / guardian contact number", "text", true],
    ["Home address", "paragraph", true],
    ["Enrollment status", "dropdown", true, ["New","Continuing","Returning","Transferee"]],
    ["School year", "text", true],
    ["Administrator / encoder name", "text", true]
  ];
  const requests = questions.map((q, index) => {
    const question = { required: q[2] };
    if (q[1] === "dropdown") {
      question.choiceQuestion = { type: "DROP_DOWN", options: q[3].map(value => ({ value })) };
    } else if (q[1] === "date") {
      question.dateQuestion = { includeTime: false };
    } else {
      question.textQuestion = { paragraph: q[1] === "paragraph" };
    }
    return {
      createItem: {
        item: { title: q[0], questionItem: { question } },
        location: { index }
      }
    };
  });
  const updateResponse = await fetch("https://forms.googleapis.com/v1/forms/" + form.formId + ":batchUpdate", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + accessToken,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ requests })
  });
  if (!updateResponse.ok) throw new Error("Google Forms API could not add the enrollment questions.");

  return {
    formUrl: form.responderUri,
    editUrl: "https://docs.google.com/forms/d/" + form.formId + "/edit"
  };
}

app.get("/auth/google/forms/callback", async (req, res, next) => {
  try {
    const oauth = endOAuth(req, "google_forms", req.query.state);
    const tokenSet = await googleClient.callback(
      BASE_URL + "/auth/google/forms/callback",
      req.query,
      { state: oauth.state, nonce: oauth.nonce }
    );
    const claims = tokenSet.claims();
    const email = String(claims.email || "").toLowerCase();
    if (!claims.email_verified || claims.hd !== GOOGLE_DOMAIN || !ADMIN_GOOGLE_ALIASES.has(email)) {
      throw new Error("Form creation is restricted to " + ADMIN_GOOGLE_EMAIL + ".");
    }
    if (!tokenSet.refresh_token) throw new Error("Google did not return a refresh token. Restart form authorization and choose the DepEd account.");
    const created = await createEnrollmentForm(tokenSet.refresh_token);
    delete req.session.oauth;
    req.session.save(error => {
      if (error) throw error;
      res.redirect(formsRedirect(req, created.formUrl, created.editUrl));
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
  if (req.path.startsWith("/auth/google/callback") || req.path.startsWith("/auth/google/forms/callback") || req.path.startsWith("/auth/microsoft/callback")) {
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
