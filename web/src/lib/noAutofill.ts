// Browser und Passwort-Manager sollen Passphrasen, API-Tokens und Schlüssel weder einfüllen noch speichern
// ("new-password" verhindert das Einfüllen des Login-Passworts; data-*-ignore gilt für 1Password, LastPass, Bitwarden).
export const secretInputProps = {
  autoComplete: "new-password",
  "data-1p-ignore": "true",
  "data-lpignore": "true",
  "data-bwignore": "true",
};

// Für normale Felder in Formularen mit Geheimnissen (z. B. Benutzername eines Connectors, Challenge-Zone).
export const plainInputProps = {
  autoComplete: "off",
  "data-1p-ignore": "true",
  "data-lpignore": "true",
  "data-bwignore": "true",
};
