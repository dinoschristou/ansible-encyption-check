#!/usr/bin/env bash
# shellcheck disable=SC2016 # literal $ANSIBLE_VAULT headers in test fixtures
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOK="$SCRIPT_DIR/hook.sh"

PASS_COUNT=0
FAIL_COUNT=0

TMP_ROOT="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

init_repo() {
  local dir="$1"
  mkdir -p "$dir/vars"
  git -C "$dir" init -q
  git -C "$dir" config user.email "test@example.com"
  git -C "$dir" config user.name "Test User"
}

run_case() {
  local name="$1"
  local expect="$2" # 0 or 1
  local workdir="$3"
  shift 3

  local rc=0
  (cd "$workdir" && "$HOOK" "$@") >/dev/null 2>&1 || rc=$?

  if [[ "$expect" == "0" && "$rc" -eq 0 ]] || [[ "$expect" == "1" && "$rc" -ne 0 ]]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    printf 'PASS: %s\n' "$name"
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf 'FAIL: %s (expected exit %s, got %d)\n' "$name" "$expect" "$rc" >&2
  fi
}

VALID_V11=$'$ANSIBLE_VAULT;1.1;AES256\n35613735633535303363373861376663\n64376132343339323765383837353162\n'
VALID_V12=$'$ANSIBLE_VAULT;1.2;AES256;prod\n35613735633535303363373861376663\n'
VALID_V12_SPACE=$'$ANSIBLE_VAULT;1.2;AES256;my prod\n35613735633535303363373861376663\n'
VALID_V10=$'$ANSIBLE_VAULT;1.0;AES\n35613735633535303363373861376663\n'

# 1. Basic valid formats (including unborn HEAD / initial commit)
r1="$TMP_ROOT/r1"
init_repo "$r1"
printf '%s' "$VALID_V11" > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "valid v1.1 on initial commit (unborn HEAD)" 0 "$r1"

git -C "$r1" commit -q -m "initial"
run_case "valid v1.1 after commit" 0 "$r1"

# Running from subdirectory
mkdir -p "$r1/playbooks"
run_case "valid v1.1 invoked from subdirectory" 0 "$r1/playbooks"

# Valid v1.2, v1.2 with space in vault_id, v1.0, CRLF, no trailing newline
printf '%s' "$VALID_V12" > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "valid v1.2 with vault_id" 0 "$r1"

printf '%s' "$VALID_V12_SPACE" > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "valid v1.2 with space in vault_id" 0 "$r1"

printf '%s' "$VALID_V10" > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "valid legacy v1.0 AES" 0 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256\r\n31323334\r\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "valid v1.1 with CRLF line endings" 0 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256\n31323334' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "valid v1.1 without trailing newline" 0 "$r1"

# 2. Security bypass regressions
printf 'db_password: supersecret\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject plaintext YAML" 1 "$r1"

printf 'db_password: supersecret\n# must start with $ANSIBLE_VAULT;1.1;AES256\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject plaintext with \$ANSIBLE_VAULT; on line 2 comment" 1 "$r1"

printf 'api_key: plaintext_leak\ndb_pass: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  31323334\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject partial inline vault mixed with plaintext" 1 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256\n31323334\napi_key: appended_plaintext\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject appended plaintext after valid vault header and hex" 1 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256\n<<<<<<< HEAD\n31323334\n=======\nsecret: foo\n>>>>>>> branch\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject git conflict markers in vault" 1 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject header-only vault with empty body" 1 "$r1"

: > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject empty file" 1 "$r1"

printf '   \n\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject whitespace-only file" 1 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256\n313\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject odd-length hex payload" 1 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256\n3132\000secret: hunter2\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject NUL-byte smuggled plaintext in body" 1 "$r1"

printf '$ANSIBLE_VAULT;1.2;AES256;prod\000secret\n31323334\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject NUL-byte in vault_id header" 1 "$r1"

printf '\357\273\277$ANSIBLE_VAULT;1.1;AES256\n31323334\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject UTF-8 BOM before header" 1 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256;extra\n31323334\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject v1.1 header with extra field" 1 "$r1"

printf '$ANSIBLE_VAULT;1.2;AES256;\n31323334\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject v1.2 header with empty vault_id" 1 "$r1"

printf '$ANSIBLE_VAULT;1.1;AES256 # comment\n31323334\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject trailing comment on header" 1 "$r1"

# 3. Staged index vs working tree separation
printf '%s' "$VALID_V11" > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
printf 'unstaged_plaintext: secret\n' > "$r1/vars/vault.yaml"
run_case "allow when staged index is encrypted even if working tree has unstaged plaintext" 0 "$r1"

printf 'staged_plaintext: secret\n' > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
printf '%s' "$VALID_V11" > "$r1/vars/vault.yaml"
run_case "reject when staged index is plaintext even if working tree is encrypted" 1 "$r1"

# 4. Large files (>128KB, exceeds pipe buffer to verify no false SIGPIPE under pipefail)
{
  printf '$ANSIBLE_VAULT;1.1;AES256\n'
  for _ in $(seq 1 2000); do
    printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n'
  done
} > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "allow large valid encrypted vault (>160KB, no SIGPIPE)" 0 "$r1"

{
  printf 'secret: plaintext\n'
  for _ in $(seq 1 2000); do
    printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
  done
} > "$r1/vars/vault.yaml"
git -C "$r1" add vars/vault.yaml
run_case "reject large plaintext file (>160KB)" 1 "$r1"

# 5. Multiple files, normalization, and special filenames
r2="$TMP_ROOT/r2"
init_repo "$r2"
mkdir -p "$r2/group_vars/prod"
printf '%s' "$VALID_V11" > "$r2/vars/vault.yaml"
printf '%s' "$VALID_V12" > "$r2/group_vars/prod/vault.yml"
printf '%s' "$VALID_V11" > "$r2/vars/my vault.yaml"
printf '%s' "$VALID_V11" > "$r2/-vault.yaml"
printf '%s' "$VALID_V11" > "$r2/vars/a:b[1]^2.yaml"
newline_file=$'vars/line1\nline2.yaml'
printf '%s' "$VALID_V11" > "$r2/$newline_file"
git -C "$r2" add -A

run_case "multiple valid vault files via args" 0 "$r2" vars/vault.yaml group_vars/prod/vault.yml
run_case "leading ./ normalization" 0 "$r2" ./vars/vault.yaml
run_case "absolute path inside repo" 0 "$r2" "$r2/vars/vault.yaml"
run_case "filename with spaces (encrypted)" 0 "$r2" "vars/my vault.yaml"
run_case "filename starting with dash (encrypted)" 0 "$r2" "-vault.yaml"
run_case "filename with colons/brackets/caret (encrypted)" 0 "$r2" "vars/a:b[1]^2.yaml"
run_case "filename with embedded newline (encrypted)" 0 "$r2" "$newline_file"

printf 'plaintext: oops\n' > "$r2/group_vars/prod/vault.yml"
printf 'plaintext: oops\n' > "$r2/vars/my vault.yaml"
printf 'plaintext: oops\n' > "$r2/-vault.yaml"
printf 'plaintext: oops\n' > "$r2/$newline_file"
git -C "$r2" add -A
run_case "multiple args fails when second file is plaintext" 1 "$r2" vars/vault.yaml group_vars/prod/vault.yml
run_case "filename with spaces (plaintext)" 1 "$r2" "vars/my vault.yaml"
run_case "filename starting with dash (plaintext)" 1 "$r2" "-vault.yaml"
run_case "filename with embedded newline (plaintext)" 1 "$r2" "$newline_file"
run_case "reject empty path argument" 1 "$r2" ""
run_case "reject directory path argument" 1 "$r2" "vars"
run_case "reject missing/untracked file" 1 "$r2" "vars/nonexistent.yaml"

# 6. Symlink attack (crafted multi-line symlink target mimicking vault header+hex)
r3="$TMP_ROOT/r3"
init_repo "$r3"
ln -s $'$ANSIBLE_VAULT;1.1;AES256\n31323334' "$r3/vars/vault.yaml"
git -C "$r3" add vars/vault.yaml
run_case "reject symlink in index even with vault-like target" 1 "$r3"

# 7. Unmerged merge conflict in index (stages 1/2/3)
r4="$TMP_ROOT/r4"
init_repo "$r4"
printf '%s' "$VALID_V11" > "$r4/vars/vault.yaml"
git -C "$r4" add vars/vault.yaml
git -C "$r4" commit -q -m "base"
git -C "$r4" checkout -q -b branch-a
printf '$ANSIBLE_VAULT;1.1;AES256\n41414141\n' > "$r4/vars/vault.yaml"
git -C "$r4" commit -q -am "branch-a"
git -C "$r4" checkout -q -
printf '$ANSIBLE_VAULT;1.1;AES256\n42424242\n' > "$r4/vars/vault.yaml"
git -C "$r4" commit -q -am "main-change"
git -C "$r4" merge -q branch-a >/dev/null 2>&1 || true
run_case "reject unmerged conflict stages in index" 1 "$r4"

# 8. Outside git repository
r5="$TMP_ROOT/not-a-repo"
mkdir -p "$r5"
run_case "reject execution outside git repository" 1 "$r5"

# 9. Real git commit -a integration test (GIT_INDEX_FILE temporary index)
r6="$TMP_ROOT/r6"
init_repo "$r6"
printf '%s' "$VALID_V11" > "$r6/vars/vault.yaml"
git -C "$r6" add vars/vault.yaml
git -C "$r6" commit -q -m "initial encrypted"
ln -s "$HOOK" "$r6/.git/hooks/pre-commit"

printf 'secret: leaked_via_commit_a\n' > "$r6/vars/vault.yaml"
if git -C "$r6" commit -q -a -m "should fail" >/dev/null 2>&1; then
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf 'FAIL: git commit -a should block plaintext vault\n' >&2
else
  PASS_COUNT=$((PASS_COUNT + 1))
  printf 'PASS: git commit -a blocks plaintext vault\n'
fi

printf '%s' "$VALID_V12" > "$r6/vars/vault.yaml"
if git -C "$r6" commit -q -a -m "should pass" >/dev/null 2>&1; then
  PASS_COUNT=$((PASS_COUNT + 1))
  printf 'PASS: git commit -a allows encrypted vault\n'
else
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf 'FAIL: git commit -a should allow encrypted vault\n' >&2
fi

# 10. Optional real ansible-vault integration test (when ansible-vault is installed)
if command -v ansible-vault >/dev/null 2>&1; then
  r7="$TMP_ROOT/r7"
  init_repo "$r7"
  passfile="$TMP_ROOT/vault-pass"
  printf 'dummy-test-password' > "$passfile"

  printf 'api_key: dummy\n' > "$r7/vars/vault.yaml"
  ansible-vault encrypt --vault-password-file "$passfile" "$r7/vars/vault.yaml" >/dev/null 2>&1
  git -C "$r7" add vars/vault.yaml
  run_case "real ansible-vault v1.1 encrypted file" 0 "$r7"

  printf 'api_key: dummy\n' > "$r7/vars/vault.yaml"
  ansible-vault encrypt --vault-id "prod@$passfile" --encrypt-vault-id prod "$r7/vars/vault.yaml" >/dev/null 2>&1
  git -C "$r7" add vars/vault.yaml
  run_case "real ansible-vault v1.2 encrypted file" 0 "$r7"

  : > "$r7/vars/vault.yaml"
  ansible-vault encrypt --vault-password-file "$passfile" "$r7/vars/vault.yaml" >/dev/null 2>&1
  git -C "$r7" add vars/vault.yaml
  run_case "real ansible-vault encrypted empty file" 0 "$r7"
fi

printf '\nResults: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
((FAIL_COUNT == 0))
