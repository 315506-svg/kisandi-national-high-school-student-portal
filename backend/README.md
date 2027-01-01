# Kisandi portal authentication backend

This Node/Express service provides the secure OAuth code flow for:

- Administrator sign-in with a verified `@deped.gov.ph` Google Workspace account.
- Student sign-in with a Microsoft account from tenant `10acd7cc-8b0e-43e4-9c0a-e836d6406084` and domain `@r10.deped.gov.ph`.

It does not replace the current localStorage grade demo. A live student information system still needs a secured shared database and server-side authorization rules.

## Render setup

1. Create a new Render Web Service from this `backend` folder.
2. Use `npm install` as the build command and `npm start` as the start command.
3. Add all variables from `.env.example`.
4. Set `BASE_URL` to the Render HTTPS URL, such as `https://kisandi-auth.onrender.com`.
5. Set `FRONTEND_URL` to `https://315506-svg.github.io`.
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
