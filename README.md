# ansible-encyption-check

Pre-commit hook that verifies staged Ansible Vault files in the git index are fully encrypted before committing.

## Usage

By default, the hook checks `vars/vault.yaml` on every commit:

```yaml
repos:
  - repo: https://github.com/dinoschristou/ansible-encyption-check.git
    rev: <tag-or-sha>
    hooks:
      - id: ansible-encryption-check
```

To check custom or multiple vault paths, pass them via `args`:

```yaml
repos:
  - repo: https://github.com/dinoschristou/ansible-encyption-check.git
    rev: <tag-or-sha>
    hooks:
      - id: ansible-encryption-check
        args:
          - vars/vault.yaml
          - group_vars/prod/vault.yml
```
