#!/usr/bin/env bash
# ssh-key-audit.sh - read-only audit of one user's ~/.ssh folder and the SSH server config.
# Usage: ./ssh-key-audit.sh [--ssh-dir DIR] [--sshd-config FILE] [--output FILE] [--skip-sshd] [--min-rsa-bits N]
# The script changes nothing. It only prints fix commands.
set -u
VERSION=0.1.0
WORK=$(mktemp -d) || exit 2
trap 'rm -rf "$WORK"' EXIT
SSH_DIR=${HOME:-}/.ssh
SSHD_CONFIG=/etc/ssh/sshd_config
OUTPUT="" SKIP_SSHD=0 MIN_RSA_BITS=3072

usage() { echo "Usage: $0 [--ssh-dir DIR] [--sshd-config FILE] [--output FILE] [--skip-sshd] [--min-rsa-bits N]" >&2; }
die() { echo "error: $*" >&2; usage; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --ssh-dir) [ $# -ge 2 ] || die "--ssh-dir needs a directory"; SSH_DIR=$2; shift 2 ;;
    --sshd-config) [ $# -ge 2 ] || die "--sshd-config needs a file"; SSHD_CONFIG=$2; shift 2 ;;
    --output) [ $# -ge 2 ] || die "--output needs a file"; OUTPUT=$2; shift 2 ;;
    --skip-sshd) SKIP_SSHD=1; shift ;;
    --min-rsa-bits) { [ $# -ge 2 ] && [[ $2 =~ ^[0-9]+$ ]]; } || die "--min-rsa-bits needs a number"; MIN_RSA_BITS=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done
[ -d "$SSH_DIR" ] || die "SSH folder not found: $SSH_DIR"

FINDINGS=()   # sev|check|path|reason|fix
SKIPPED=()
INFO=()
finding() { FINDINGS+=("$1|$2|$3|$4|$5"); }

perm_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
gw_writable() { local m; m=$(perm_of "$1"); [ -n "$m" ] || return 1; m=$(printf '%03d' "$((10#$m))"); [[ ${m:1:1} =~ [2367] || ${m:2:1} =~ [2367] ]]; }

# K1 folder permissions
if gw_writable "$SSH_DIR"; then
  finding HIGH K1 "$SSH_DIR" "the folder is writable by group or others (mode $(perm_of "$SSH_DIR"))" "chmod 700 '$SSH_DIR'"
fi

# private key detection: a file whose first line is a private key header (content is not printed)
is_private_key() { local first; IFS= read -r first < "$1" 2>/dev/null || true; [[ ${first:-} == *"PRIVATE KEY-----"* ]]; }

PRIV_KEYS=()
shopt -s nullglob
for f in "$SSH_DIR"/*; do
  [ -f "$f" ] || continue
  case $(basename "$f") in *.pub|authorized_keys|authorized_keys2|known_hosts|known_hosts.old|config) continue ;; esac
  is_private_key "$f" && PRIV_KEYS+=("$f")
done

# K2 private key permissions
for f in "${PRIV_KEYS[@]}"; do
  m=$(perm_of "$f"); m=$(printf '%03d' "$((10#${m:-0}))")
  if [ "${m:1:2}" != "00" ]; then
    finding HIGH K2 "$f" "the private key is accessible by group or others (mode $m)" "chmod 600 '$f'"
  fi
done

# K3 authorized_keys
for ak in "$SSH_DIR/authorized_keys" "$SSH_DIR/authorized_keys2"; do
  [ -f "$ak" ] || continue
  if gw_writable "$ak"; then
    finding MEDIUM K3 "$ak" "authorized_keys is writable by group or others (mode $(perm_of "$ak"))" "chmod 600 '$ak'"
  fi
done

# K4 public keys and config
for f in "$SSH_DIR"/*.pub "$SSH_DIR/config"; do
  [ -f "$f" ] || continue
  if gw_writable "$f"; then
    finding LOW K4 "$f" "the file is writable by group or others (mode $(perm_of "$f"))" "chmod 644 '$f'"
  fi
done

# K5 key type and size, read from the public key text (works for legacy DSA too).
declare -A SEEN
key_info() { # pubfile -> "bits type"
  python3 - "$1" <<'PYEOF' 2>/dev/null
import base64, struct, sys
try:
    parts = open(sys.argv[1]).read().split()
    blob = base64.b64decode(parts[1])
    def take(b, o):
        n = struct.unpack(">I", b[o:o+4])[0]
        return b[o+4:o+4+n], o+4+n
    t, o = take(blob, 0)
    t = t.decode()
    if t == "ssh-rsa":
        _, o = take(blob, o)
        n, _ = take(blob, o)
        bits = (int.from_bytes(n, "big")).bit_length()
        print(bits, "RSA")
    elif t == "ssh-dss":
        print(1024, "DSA")
    else:
        print(0, t.upper())
except Exception:
    pass
PYEOF
}
check_key() { # pubfile label
  local info bits type
  info=$(key_info "$1"); [ -n "$info" ] || return 0
  read -r bits type <<< "$info"
  case $type in
    DSA) finding HIGH K5 "$2" "DSA keys are weak and legacy" "ssh-keygen -t ed25519 -f '$SSH_DIR/id_ed25519'  # then replace the DSA key" ;;
    RSA) if [ "$bits" -lt "$MIN_RSA_BITS" ]; then
           finding MEDIUM K5 "$2" "RSA key has $bits bits, below the minimum of $MIN_RSA_BITS" "ssh-keygen -t rsa -b $MIN_RSA_BITS -f '${2%.pub}_new'  # then replace the small RSA key"
         fi ;;
  esac
}
for f in "$SSH_DIR"/*.pub; do
  [ -f "$f" ] || continue
  SEEN[${f%.pub}]=1
  check_key "$f" "$f"
done
for f in "${PRIV_KEYS[@]}"; do
  [ -n "${SEEN[$f]:-}" ] && continue
  # no public key file: ask ssh-keygen -l for the type and size (public data only)
  info=$(ssh-keygen -l -f "$f" 2>/dev/null </dev/null | awk 'NR==1 {t=$NF; gsub(/[()]/,"",t); print $1, toupper(t)}')
  [ -n "$info" ] || continue
  read -r bits type <<< "$info"
  if [ "$type" = DSA ]; then
    finding HIGH K5 "$f" "DSA keys are weak and legacy" "ssh-keygen -t ed25519 -f '$SSH_DIR/id_ed25519'  # then replace the DSA key"
  elif [ "$type" = RSA ] && [ "$bits" -lt "$MIN_RSA_BITS" ]; then
    finding MEDIUM K5 "$f" "RSA key has $bits bits, below the minimum of $MIN_RSA_BITS" "ssh-keygen -t rsa -b $MIN_RSA_BITS -f '${f}_new'  # then replace the small RSA key"
  fi
done

# K6 unencrypted private keys. The public key output is discarded.
if command -v ssh-keygen >/dev/null 2>&1; then
  for f in "${PRIV_KEYS[@]}"; do
    cp "$f" "$WORK/key" 2>/dev/null && chmod 600 "$WORK/key" || continue
    if ssh-keygen -y -P '' -f "$WORK/key" >/dev/null 2>&1 </dev/null; then
      rm -f "$WORK/key"
      finding MEDIUM K6 "$f" "the private key has no passphrase" "ssh-keygen -p -f '$f'"
    fi
  done
else
  SKIPPED+=("K6: ssh-keygen is not installed")
fi

# K7, K8 server config
SSHD_SOURCE="not read"
declare -A EFF
read_sshd_file() { # file depth
  local file=$1 depth=$2 line key val pat inc in_match=0
  [ "$depth" -gt 8 ] && return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line#"${line%%[![:space:]]*}"}
    [[ -z $line || $line == \#* ]] && continue
    key=${line%%[[:space:]=]*}; val=${line#"$key"}; val=${val#[[:space:]=]*}; val=${val%%#*}
    val=${val%"${val##*[![:space:]]}"}; val=${val#\"}; val=${val%\"}
    case ${key,,} in
      match) in_match=1 ;;
      include)
        [ $in_match -eq 1 ] && continue
        shopt -u nullglob
        for pat in $val; do
          [[ $pat == /* ]] || pat="$(dirname "$file")/$pat"
          for inc in $pat; do [ -f "$inc" ] && read_sshd_file "$inc" $((depth+1)); done
        done
        shopt -s nullglob ;;
      passwordauthentication|permitrootlogin)
        if [ $in_match -eq 1 ]; then INFO+=("${key,,} $val in a Match block of $file (information only)")
        elif [ -z "${EFF[${key,,}]:-}" ]; then EFF[${key,,}]="${val,,}"; fi ;;
    esac
  done < "$file"
}
if [ $SKIP_SSHD -eq 1 ]; then
  SKIPPED+=("K7 K8: skipped by --skip-sshd")
  SSHD_SOURCE="skipped (--skip-sshd)"
else
  T_OUT=""
  if command -v sshd >/dev/null 2>&1 && T_OUT=$(sshd -T 2>/dev/null) && [ -n "$T_OUT" ]; then
    SSHD_SOURCE="sshd -T"
    EFF[passwordauthentication]=$(awk 'tolower($1)=="passwordauthentication" {print tolower($2); exit}' <<< "$T_OUT")
    EFF[permitrootlogin]=$(awk 'tolower($1)=="permitrootlogin" {print tolower($2); exit}' <<< "$T_OUT")
  elif [ -f "$SSHD_CONFIG" ] && [ -r "$SSHD_CONFIG" ]; then
    SSHD_SOURCE="file $SSHD_CONFIG"
    read_sshd_file "$SSHD_CONFIG" 0
  else
    SSHD_SOURCE="none"
    SKIPPED+=("K7 K8: no server config found or readable, and sshd -T is not available")
  fi
  if [[ $SSHD_SOURCE == sshd* || $SSHD_SOURCE == file* ]]; then
    pa=${EFF[passwordauthentication]:-yes}
    pr=${EFF[permitrootlogin]:-prohibit-password}
    if [ "$pa" = yes ]; then
      finding HIGH K7 "$SSHD_CONFIG" "PasswordAuthentication is yes" "set 'PasswordAuthentication no' in $SSHD_CONFIG, then reload sshd"
    fi
    case $pr in
      no|prohibit-password|without-password) ;;
      forced-commands-only) finding MEDIUM K8 "$SSHD_CONFIG" "PermitRootLogin is forced-commands-only" "set 'PermitRootLogin no' in $SSHD_CONFIG, then reload sshd" ;;
      *) finding HIGH K8 "$SSHD_CONFIG" "PermitRootLogin is $pr" "set 'PermitRootLogin no' in $SSHD_CONFIG, then reload sshd" ;;
    esac
  fi
fi

HIGH=0 MEDIUM=0 LOW=0
for e in "${FINDINGS[@]}"; do case ${e%%|*} in HIGH) HIGH=$((HIGH+1));; MEDIUM) MEDIUM=$((MEDIUM+1));; LOW) LOW=$((LOW+1));; esac; done

# shellcheck source=/dev/null
os=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"); os=${os:-$(uname -sr)}
report() {
  echo "SSH KEY AUDIT REPORT"
  echo "===================="
  printf '%-16s %s\n' "Host:" "$(hostname 2>/dev/null || uname -n)"
  printf '%-16s %s\n' "OS:" "$os"
  printf '%-16s %s\n' "User:" "$(id -un 2>/dev/null || echo unknown)"
  printf '%-16s %s\n' "Run time local:" "$(date '+%Y-%m-%d %H:%M:%S %z')"
  printf '%-16s %s\n' "Run time UTC:" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  printf '%-16s %s\n' "SSH folder:" "$SSH_DIR"
  printf '%-16s %s\n' "Server config:" "$SSHD_CONFIG"
  printf '%-16s %s\n' "Config read by:" "$SSHD_SOURCE"
  printf '%-16s %s\n' "Min RSA bits:" "$MIN_RSA_BITS"
  printf '%-16s %s\n' "Script version:" "$VERSION"
  echo; echo "SUMMARY"; echo "-------"
  echo "HIGH: $HIGH  MEDIUM: $MEDIUM  LOW: $LOW"
  echo; echo "FINDINGS"; echo "--------"
  if [ ${#FINDINGS[@]} -eq 0 ]; then echo "No findings."; fi
  local e sev chk path reason fix n=0
  for e in "${FINDINGS[@]}"; do
    n=$((n+1)); IFS='|' read -r sev chk path reason fix <<< "$e"
    echo "[$n] $sev  $chk"
    echo "    Path:   $path"
    echo "    Reason: $reason"
    echo "    Fix:"
    echo "    $fix"
  done
  if [ ${#INFO[@]} -gt 0 ]; then echo; echo "INFORMATION"; echo "-----------"; printf '%s\n' "${INFO[@]}"; fi
  echo; echo "SKIPPED"; echo "-------"
  if [ ${#SKIPPED[@]} -eq 0 ]; then echo "None."; else printf '%s\n' "${SKIPPED[@]}"; fi
  echo; echo "CAVEATS"; echo "-------"
  echo "- The script changes nothing. Apply each fix only with approval."
  echo "- The script never prints private key contents or passphrases."
  echo "- Settings in Match blocks are shown as information only."
  echo "- Without permission to run sshd -T, the script reads the config file. Defaults apply to unset keywords."
}
if [ -n "$OUTPUT" ]; then
  ( umask 077; : > "$OUTPUT" ) || die "cannot write output file: $OUTPUT"
  chmod 600 "$OUTPUT"
  report | LC_ALL=C tr -c '\11\12\40-\176' '?' > "$OUTPUT" || exit 2
else
  report | LC_ALL=C tr -c '\11\12\40-\176' '?'
fi
[ "$HIGH" -gt 0 ] && exit 1
exit 0
