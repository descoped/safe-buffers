#!/usr/bin/env bash
# Builds OpenSSL's FIPS provider for the libcrypto in use, of the same version, into <dir> (default /opt/fips), with
# an openssl.cnf that loads it as the only provider for algorithms (the base provider only encodes and decodes keys).
# Run the tests with OPENSSL_CONF=<dir>/openssl.cnf and OPENSSL_MODULES=<dir>. Used by CI's FIPS job and by
# `just linux-fips`, on Ubuntu (root, as in the maven images). A <dir> that already has the provider for this version
# is kept, so CI can cache it. This is OpenSSL's provider built from source: not a validated module, and the tests make
# no FIPS 140 claim; they show what the library does where the FIPS provider is the only one.
set -euo pipefail

dir=${1:-/opt/fips}
version=$(openssl version -v | sed -E 's/.*Library: OpenSSL ([0-9][0-9.]*).*/\1/; t; s/^OpenSSL ([0-9][0-9.]*).*/\1/')

if [ -f "$dir/fips.so" ] && [ "$(cat "$dir/version" 2>/dev/null)" = "$version" ]; then
    echo "FIPS provider $version: in $dir already"
    exit 0
fi

echo "FIPS provider $version: building into $dir"
apt-get update -qq >/dev/null
apt-get install -y -qq build-essential >/dev/null
work=$(mktemp -d)
cd "$work"
release="https://github.com/openssl/openssl/releases/download/openssl-$version"
curl -sSfLO "$release/openssl-$version.tar.gz"
curl -sSfLO "$release/openssl-$version.tar.gz.sha256"
# The checksum OpenSSL publishes beside the release: a download that does not match stops here.
sha256sum -c "openssl-$version.tar.gz.sha256"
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
