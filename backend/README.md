# Kisandi portal authentication backend

This Node/Express service provides the secure OAuth code flow for:

- Administrator sign-in with a verified `@deped.gov.ph` Google Workspace account.
- Student sign-in with a Microsoft account from tenant `10acd7cc-8b0e-43e4-9c0a-e836d6406084` and domain `@r10.deped.gov.ph`.

The backend now provides authenticated grade routes for the private Google Sheet, with student access filtered through the active roster.

## Render setup

1. Create a new Render Web Service from this `backend` folder.
2. Use `npm install` as the build command and `npm start` as the start command.
3. Add all variables from `.env.example`.
4. Set `BASE_URL` to the Render HTTPS URL, such as `https://kisandi-auth.onrender.com`.
5. Set `FRONTEND_URL` to `https://315506-svg.github.io/kisandi-national-high-school-student-portal/kisandi_student_portal_with_campus_photo%20(1).html`.
6. Set `NODE_ENV=production`.
7. Generate `SESSION_SECRET` with a long random value.

## Google OAuth registration

In Google Cloud Console, create a Web application OAuth client. Add this authorized redirect URI:

`https://YOUR-RENDER-SERVICE.onrender.com/auth/google/callback`

Use the OAuth client ID and secret as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.

## Microsoft Entra registration

In Microsoft Entra ID, register a Web application for the `r10.deped.gov.ph` tenant. Add this redirect URI:

`https://YOUR-RENDER-SERVICE.onrender.com/auth/microsoft/callback`

Create a client secret. Use the application/client ID as `MICROSOFT_CLIENT_ID`, the secret as `MICROSOFT_CLIENT_SECRET`, and tenant ID `10acd7cc-8b0e-43e4-9c0a-e836d6406084`.

The Microsoft app registration must allow the `openid`, `profile`, and `email` scopes. The callback URL must use HTTPS.

## Google Forms

Create each enrollment/application form while signed in to the DepEd Google account that should own it. In Form Settings, restrict responses to the DepEd organization if that option is available. The form owner account should remain the designated DepEd account; all verified `@deped.gov.ph` accounts may open organization-restricted forms.

After the form exists, copy its share/open URL into the portal's administrator form-link configuration. A Google Form link does not require a custom API connection; access is controlled by the form's organization restriction and the signed-in Google account.


## Shared student grades in Google Sheets

The grade API uses two tabs in one private spreadsheet:

- `Students`: columns Aâ€“G are `Account Email`, `Full Name`, `Role`, `Student ID or Employee ID`, `Grade Level`, `Section`, `Status`.
- `Grades`: columns Aâ€“G are `Student ID`, `Student Name`, `Grade Level`, `Subject`, `Quarter`, `Grade`, `School Year`.

Share the spreadsheet with the service-account email as an Editor. Keep general access restricted. Student accounts are matched by their Microsoft sign-in email to an Active Student row, then grade rows are filtered by Student ID on the server.

For the Render backend, set these environment variables:

- `GOOGLE_SHEETS_ID`: the ID between `/spreadsheets/d/` and `/edit` in the spreadsheet URL.
- `GOOGLE_SERVICE_ACCOUNT_JSON`: the complete service-account JSON key, stored only as a Render secret environment variable. Never put it in the portal HTML, source control, or chat.

After setting the variables, redeploy the backend. The admin portal sends CSV imports to the backend; the student portal reads only the signed-in learner's grades. The service account needs access only to this spreadsheet.
