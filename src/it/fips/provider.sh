#!/usr/bin/env bash
# Builds OpenSSL's FIPS provider for the libcrypto in use, of the same version, into <dir> (default /opt/fips), with
# an openssl.cnf that loads it as the only provider for algorithms (the base provider only encodes and decodes keys).
# Run the tests with OPENSSL_CONF=<dir>/openssl.cnf and OPENSSL_MODULES=<dir>. Used by CI's FIPS job and by
# `just linux-fips`, on Ubuntu (root, as in the maven images). A <dir> that already has the provider for this version
# is kept, so CI can cache it. This is OpenSSL's provider built from source: not a validated module, and the tests make
# no FIPS 140 claim; they show what the library does where the FIPS provider is the only one.
set -euo pipefail

dir=${1:-/opt/fips}
# OpenSSL's release-signing certificates, as https://openssl-library.org/source/ names them: the current one, and the
# retired one that signed earlier releases. Their keys come from OpenSSL's own site, the release from GitHub, and only a
# valid signature by one of these fingerprints is taken.
signers="B146647E45A7B33947AB226B2A2C87D161692D40 BA5473A2B0587B07FB27CF2D216094DFD0CB81EF"
version=$(openssl version -v | sed -E 's/.*Library: OpenSSL ([0-9][0-9.]*).*/\1/; t; s/^OpenSSL ([0-9][0-9.]*).*/\1/')

if [ -f "$dir/fips.so" ] && [ "$(cat "$dir/version" 2>/dev/null)" = "$version" ]; then
    echo "FIPS provider $version: in $dir already"
    exit 0
fi

echo "FIPS provider $version: building into $dir"
apt-get update -qq >/dev/null
apt-get install -y -qq build-essential gnupg >/dev/null
work=$(mktemp -d)
cd "$work"
release="https://github.com/openssl/openssl/releases/download/openssl-$version"
curl -sSfLO "$release/openssl-$version.tar.gz"
curl -sSfLO "$release/openssl-$version.tar.gz.asc"
curl -sSfLO https://openssl-library.org/source/pubkeys.asc
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
# pubkeys.asc also holds revoked and superseded keys, which gpg reports on import; the signature check below decides.
gpg --batch --quiet --import pubkeys.asc 2>/dev/null || true
signer=$(gpg --batch --status-fd 1 --verify "openssl-$version.tar.gz.asc" "openssl-$version.tar.gz" 2>/dev/null \
    | awk '$2 == "VALIDSIG" {print $NF}') || true
case " $signers " in
    *" ${signer:-none} "*) echo "openssl-$version.tar.gz: signed by OpenSSL's release key $signer" ;;
    *) echo "openssl-$version.tar.gz: no valid signature by OpenSSL's release keys" >&2; exit 1 ;;
esac
gpgconf --kill all
tar xzf "openssl-$version.tar.gz"
cd "openssl-$version"
./Configure enable-fips --prefix="$work/o" --libdir=lib >/dev/null
make -j"$(nproc)" build_modules >/dev/null

# Emptied, not removed: <dir> may be a mount point (a Docker volume).
mkdir -p "$dir"
find "$dir" -mindepth 1 -delete
cp providers/fips.so "$dir/"
# The provider's self-tests run here, and the module's checksum is written to fipsmodule.cnf.
openssl fipsinstall -module "$dir/fips.so" -out "$dir/fipsmodule.cnf" -provider_name fips
cat > "$dir/openssl.cnf" <<CNF
config_diagnostics = 1
openssl_conf = openssl_init
.include $dir/fipsmodule.cnf

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithm_sect]
default_properties = fips=yes
CNF
echo "$version" > "$dir/version"
cd /
rm -rf "$work"
echo "FIPS provider $version: built"
OPENSSL_CONF="$dir/openssl.cnf" OPENSSL_MODULES="$dir" openssl list -providers
