#!/usr/bin/env bash
# Dump every algorithm the local OpenSSL serves, one line per implementation:
#   <class>\t<provider>\t<name1:name2:...>
# Used to (re)generate and verify the lexcipher registry against real OpenSSL builds
#. Run on every supported OpenSSL version; output is diffed in CI.
set -euo pipefail
export OPENSSL_CONF=/dev/null
provs=(-provider default -provider base)
openssl list -providers -provider legacy >/dev/null 2>&1 && provs+=(-provider legacy)
[ -n "${INVENTORY_FIPS_CONF:-}" ] && { export OPENSSL_CONF=$INVENTORY_FIPS_CONF; provs=(); }

parse() { # class
  sed -E 's/^ *IDs: */  /' | grep -v -E '^ *(Name|Type|Description):' |
    sed -nE 's/^ *(\{ *)?([^}@]*[^ }@])( *\})? *@ *([A-Za-z0-9_-]+).*$/\4\t\2/p' |
    while IFS=$'\t' read -r prov names; do
      n=$(echo "$names" | sed -E 's/ *, */:/g; s/^ +//; s/ +$//')
      printf '%s\t%s\t%s\n' "$1" "$prov" "$n"
    done
}
for pair in digest:-digest-algorithms cipher:-cipher-algorithms mac:-mac-algorithms \
            kdf:-kdf-algorithms rand:-random-generators keymgmt:-key-managers \
            keyexch:-key-exchange-algorithms signature:-signature-algorithms \
            asym_cipher:-asymcipher-algorithms kem:-kem-algorithms skeymgmt:-skey-managers; do
  cls=${pair%%:*}; opt=${pair#*:}
  openssl list "$opt" "${provs[@]}" 2>/dev/null | parse "$cls" || true
done
openssl ecparam -list_curves 2>/dev/null | sed -nE 's/^ *([A-Za-z0-9_-]+) *:.*/curve\tlibcrypto\t\1/p'
openssl list -tls-groups -provider default 2>/dev/null | tr ':' '\n' | sed -nE 's/^ *([A-Za-z0-9_-]+) *$/tls_group\tlibssl\t\1/p' || true
openssl list -tls-signature-algorithms -provider default 2>/dev/null | tr ':' '\n' | sed -nE 's/^ *([A-Za-z0-9_.+-]+) *$/tls_sigalg\tlibssl\t\1/p' || true
