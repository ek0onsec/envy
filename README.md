# envy

Encrypted environment variable manager. Secrets stored in a local vault (`~/.envy/vault.rdb`), isolated by project and profile. Nothing ever touches your repository.

## Install

```bash
cargo install --path envy-cli
```

## Usage

```bash
# Link current directory to a profile
envy init              # creates "default" profile
envy init prod         # creates "prod" profile

# Manage variables
envy set DB_URL=postgres://localhost/mydb
envy set API_KEY=abc123
envy get DB_URL
envy list              # keys visible, values masked
envy list --reveal     # show values
envy remove DB_URL

# Use secrets
envy run -- npm start           # inject into process
envy export > .env              # dump as .env file

# Compare profiles
envy diff dev prod

# Manage profiles
envy profiles          # list all profiles
envy delete prod       # remove a profile
```

## How it works

Each profile is independently encrypted with **Argon2id** (key derivation) + **XChaCha20-Poly1305** (authenticated encryption). A different password per profile means a compromised `staging` password doesn't expose `prod`.

The vault file is a binary blob — no profile can be read without its password.

## Project link file

`envy init` creates a `.envy` file in the current directory:

```
profile=dev
project=myapp
```

This file contains no secrets. You can commit it or ignore it — your choice.

## Security

- Argon2id: 64MB RAM, 3 iterations — makes brute-force expensive
- Each profile has its own random salt and nonce
- Keys are zeroed from memory after use (`zeroize`)
- `envy run` never logs variable values
