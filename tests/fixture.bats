#!/usr/bin/env bats
# Fixture tests with synthetic ~/.ssh folders, sshd_config files with Include, and stub sshd -T.
setup() {
  PROJ="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
  WORK="$(mktemp -d)"
  cp -R "$PROJ/fixtures" "$WORK/fx"
  # Private test keys are made here, not stored in the repo.
  ssh-keygen -q -t ed25519 -N MARKERPASSPHRASE -C MARKERSECRET123 -f "$WORK/fx/ssh_bad/id_ed25519_enc"
  ssh-keygen -q -t ed25519 -N '' -C MARKERSECRET123 -f "$WORK/fx/ssh_bad/id_ed25519_plain"
  ssh-keygen -q -t rsa -b 2048 -N '' -C MARKERSECRET123 -f "$WORK/fx/ssh_bad/id_rsa_small"
  cp "$WORK/fx/ssh_bad/id_ed25519_enc" "$WORK/fx/ssh_bad/id_ed25519_enc.pub" "$WORK/fx/ssh_good/"
  chmod 770 "$WORK/fx/ssh_bad"; chmod 644 "$WORK/fx/ssh_bad/id_ed25519_plain"
  echo 'ssh-ed25519 AAAA alice@example.com' > "$WORK/fx/ssh_bad/authorized_keys"
  chmod 666 "$WORK/fx/ssh_bad/authorized_keys"; chmod 664 "$WORK/fx/ssh_bad/id_rsa_small.pub"
  chmod 700 "$WORK/fx/ssh_good"; chmod 600 "$WORK/fx/ssh_good/"*
  export PATH="$PROJ/tests/stubs:$PATH"
}
teardown() { rm -rf "$WORK"; }
no_sshd() {
  local d="$WORK/sysbin" c p
  mkdir -p "$d"
  for p in /usr/bin/* /bin/*; do c=$(basename "$p"); [ "$c" = sshd ] || ln -sf "$p" "$d/$c"; done
  echo "$PROJ/tests/stubs:$d"
}
secrets_absent() {
  ! grep -q 'MARKERSECRET123' "$@"
  ! grep -q 'PRIVATE KEY' "$@"
  ! grep -q 'MARKERPASSPHRASE' "$@"
}

@test "bad fixtures: K1-K8 findings, Include files, missing sshd, exit 1" {
  PATH="$(no_sshd)" run "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/fx/ssh_bad" --sshd-config "$WORK/fx/sshd_config_bad"
  [ "$status" -eq 1 ]
  [[ "$output" == *"HIGH  K1"* ]]
  [[ "$output" == *"HIGH  K2"* ]]
  [[ "$output" == *"MEDIUM  K3"* ]]
  [[ "$output" == *"LOW  K4"* ]]
  [[ "$output" == *"HIGH  K5"*"DSA"* ]]
  [[ "$output" == *"RSA key has 2048 bits"* ]]
  [[ "$output" == *"MEDIUM  K6"* ]]
  [[ "$output" == *"HIGH  K7"* ]]
  [[ "$output" == *"HIGH  K8"* ]]
  [[ "$output" == *"in a Match block"*"information only"* ]]
  [[ "$output" == *"Config read by:  file"* ]]
  [[ "$output" == *"chmod 700 '"* ]]
  [[ "$output" == *"ssh-keygen -p -f '"* ]]
}

@test "good fixtures: no findings, exit 0" {
  PATH="$(no_sshd)" run "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/fx/ssh_good" --sshd-config "$WORK/fx/sshd_config_good"
  [ "$status" -eq 0 ]
  [[ "$output" == *"HIGH: 0  MEDIUM: 0  LOW: 0"* ]]
}

@test "stub sshd -T is used when sshd is available" {
  SKA_SSHD_T="$PROJ/tests/sshd_T.txt" run "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/fx/ssh_good" --sshd-config "$WORK/fx/sshd_config_good"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Config read by:  sshd -T"* ]]
  [[ "$output" == *"HIGH  K7"* ]]
  [[ "$output" == *"HIGH  K8"* ]]
}

@test "missing sshd and missing config: K7 K8 SKIPPED" {
  PATH="$(no_sshd)" run "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/fx/ssh_good" --sshd-config "$WORK/none"
  [ "$status" -eq 0 ]
  [[ "$output" == *"K7 K8: no server config"* ]]
}

@test "--skip-sshd skips the server config; usage errors exit 2" {
  run "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/fx/ssh_good" --skip-sshd
  [ "$status" -eq 0 ]
  [[ "$output" == *"skipped by --skip-sshd"* ]]
  run "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/missing"
  [ "$status" -eq 2 ]
  run "$PROJ/ssh-key-audit.sh" --bogus
  [ "$status" -eq 2 ]
}

@test "no secret, private key content or passphrase in any output; output file mode 0600" {
  PATH="$(no_sshd)" run "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/fx/ssh_bad" --sshd-config "$WORK/fx/sshd_config_bad" --output "$WORK/r.txt"
  [ "$status" -eq 1 ]
  [ -z "$output" ]
  [ "$(stat -c %a "$WORK/r.txt")" = 600 ]
  secrets_absent "$WORK/r.txt"
  PATH="$(no_sshd)" "$PROJ/ssh-key-audit.sh" --ssh-dir "$WORK/fx/ssh_bad" --sshd-config "$WORK/fx/sshd_config_bad" > "$WORK/o.txt" 2> "$WORK/e.txt" || true
  secrets_absent "$WORK/o.txt" "$WORK/e.txt"
  grep -q MARKERSECRET123 "$WORK/fx/ssh_bad/id_ed25519_enc.pub"
}

@test "script does not run commands that change files" {
  ! grep -nE '^[[:space:]]*chmod[[:space:]]' "$PROJ/ssh-key-audit.sh" | grep -v 'chmod 600 "\$OUTPUT"\|chmod 600 "\$WORK/key"' | grep -q .
  ! grep -nE 'ssh-keygen -p' "$PROJ/ssh-key-audit.sh" | grep -v 'finding MEDIUM K6' | grep -q .
  ! grep -nE '^[[:space:]]*(chown|mv)[[:space:]]' "$PROJ/ssh-key-audit.sh" | grep -q .
}
