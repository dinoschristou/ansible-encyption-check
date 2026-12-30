#!/usr/bin/env bash
set -euo pipefail

GREEN=$'\033[38;5;108m'
ORANGE=$'\033[38;5;208m'
RESET=$'\033[0m'

repo_root="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  printf '%sNot inside a git repository.%s\n' "$ORANGE" "$RESET" >&2
  exit 1
}

if (($# == 0)); then
  files=("vars/vault.yaml")
else
  files=("$@")
fi

is_valid_ansible_vault() {
  local sha="$1"
  # Replace NUL bytes before awk so C-string awk implementations (such as
  # macOS BSD awk) cannot truncate lines at embedded NUL bytes.
  git -C "$repo_root" cat-file blob "$sha" \
    | LC_ALL=C tr '\0' '\001' \
    | LC_ALL=C awk '
      BEGIN {
        valid = 0
        hex_len = 0
      }
      {
        sub(/\r$/, "")
        if (NR == 1) {
          n = split($0, parts, ";")
          if (parts[1] != "$ANSIBLE_VAULT") {
            valid = 0
            exit 1
          }
          if (n == 3 && ((parts[2] == "1.1" && parts[3] == "AES256") || (parts[2] == "1.0" && parts[3] == "AES"))) {
            valid = 1
          } else if (n == 4 && parts[2] == "1.2" && parts[3] == "AES256" && parts[4] ~ /^[!-~]([ -~]*[!-~])?$/) {
            valid = 1
          } else {
            valid = 0
            exit 1
          }
        } else {
          if ($0 !~ /^[0-9a-fA-F]+$/) {
            valid = 0
            exit 1
          }
          hex_len += length($0)
        }
      }
      END {
        if (!valid || NR < 2 || hex_len == 0 || (hex_len % 2) != 0) {
          exit 1
        }
      }
    '
}

check_file() {
  local raw_file="$1"
  local normalized="$raw_file"

  if [[ "$normalized" == /* && "$normalized" != "$repo_root/"* ]]; then
    local dir_part="${normalized%/*}"
    local base_part="${normalized##*/}"
    if [[ -n "$dir_part" && -d "$dir_part" ]]; then
      local resolved_dir
      resolved_dir="$(cd -P "$dir_part" 2>/dev/null && pwd -P)" || resolved_dir=""
      if [[ -n "$resolved_dir" && "$resolved_dir/$base_part" == "$repo_root/"* ]]; then
        normalized="$resolved_dir/$base_part"
      fi
    fi
  fi

  if [[ "$normalized" == "$repo_root/"* ]]; then
    normalized="${normalized#"$repo_root/"}"
  fi
  while [[ "$normalized" == ./* ]]; do
    normalized="${normalized#./}"
  done

  if [[ -z "$normalized" ]]; then
    printf '%sInvalid empty vault file path.%s\n' "$ORANGE" "$RESET" >&2
    return 1
  fi

  local found_stage0=0
  local found_unmerged=0
  local file_mode=""
  local file_sha=""
  local entry meta entry_path mode sha stage

  while IFS= read -r -d '' entry; do
    meta="${entry%%$'\t'*}"
    entry_path="${entry#*$'\t'}"
    [[ "$entry_path" == "$normalized" ]] || continue
    IFS=' ' read -r mode sha stage <<< "$meta"
    if [[ "$stage" == "0" ]]; then
      found_stage0=1
      file_mode="$mode"
      file_sha="$sha"
    else
      found_unmerged=1
    fi
  done < <(git --literal-pathspecs -C "$repo_root" ls-files --stage -z -- "$normalized")

  if ((found_unmerged && !found_stage0)); then
    printf '%s%s: Vault file has unresolved merge conflicts in the git index.%s\n' "$ORANGE" "$normalized" "$RESET" >&2
    return 1
  fi

  if ((!found_stage0)); then
    printf '%s%s: Vault file is not staged/tracked in the git index.%s\n' "$ORANGE" "$normalized" "$RESET" >&2
    return 1
  fi

  if [[ "$file_mode" != "100644" && "$file_mode" != "100755" ]]; then
    printf '%s%s: Vault file is not a regular file in the git index (mode %s).%s\n' "$ORANGE" "$normalized" "$file_mode" "$RESET" >&2
    return 1
  fi

  if is_valid_ansible_vault "$file_sha"; then
    printf '%s%s: Vault Encrypted. Safe to commit.%s\n' "$GREEN" "$normalized" "$RESET"
    return 0
  fi

  printf "%s%s: Vault not encrypted! Run 'make encrypt' and try again.%s\n" "$ORANGE" "$normalized" "$RESET" >&2
  return 1
}

status=0
for file in "${files[@]}"; do
  if ! check_file "$file"; then
    status=1
  fi
done

exit "$status"
