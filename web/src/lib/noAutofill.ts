// Browsers and password managers must neither fill in nor save passphrases, API tokens and keys
// ("new-password" prevents filling in the login password; data-*-ignore applies to 1Password, LastPass, Bitwarden).
export const secretInputProps = {
  autoComplete: "new-password",
  "data-1p-ignore": "true",
  "data-lpignore": "true",
  "data-bwignore": "true",
};

// For normal fields in forms with secrets (e.g. user name of a connector, challenge zone).
export const plainInputProps = {
  autoComplete: "off",
  "data-1p-ignore": "true",
  "data-lpignore": "true",
  "data-bwignore": "true",
};
