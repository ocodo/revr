# Local TLS certificates with OpenSSL

Revr reads a PEM certificate and private key from `tls.cert` and `tls.key`. For local names such as `books.hub`, create a certificate signed by a private CA and trust that CA on the devices that connect to Revr. A self-signed certificate by itself will encrypt traffic, but clients will still show a trust warning.

These steps and Revr's TLS checks require OpenSSL 1.1.1 or later on the Revr machine. Run them from the repository root. The private keys are secrets: do not commit them or make them readable to other users. The `certs/` directory is ignored by Git in this repository.

Revr can create and refresh a leaf certificate at startup when both `tls.ca_cert` and `tls.ca_key` are configured. The CA certificate must have `CA:TRUE` and a subject `CN` exactly matching `system.tld` (case-insensitive). If a key-usage extension is present, it must permit certificate signing. For compatibility with legacy local CAs, Revr accepts a certificate with no key-usage extension after confirming system trust and a matching private key, and prints an advisory warning that no immediate action is required. Revr also checks the CA's validity and system trust.

`revr --test` checks the configuration, certificate/key pair, route SANs, and whether the CA and leaf certificate validate through OpenSSL's default system trust store. It does not start listeners or write files. If the leaf certificate needs refreshing, test mode reports the problem; a normal Revr startup performs the refresh. This checks machine-wide trust as OpenSSL sees it, not per-application stores.

## Create a local CA

```sh
umask 077
mkdir -p certs

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -out certs/revr-local-ca.key
```

Replace `hub` below with the value of `system.tld` if it differs:

```sh
openssl req -x509 -new -key certs/revr-local-ca.key -sha256 -days 3650 \
  -subj "/CN=hub" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out certs/revr-local-ca.crt
```

When using automatic refresh, configure both CA paths:

```yaml
tls:
  cert: "./certs/revr-server.crt"
  key: "./certs/revr-server.key"
  ca_cert: "./certs/revr-local-ca.crt"
  ca_key: "./certs/revr-local-ca.key"
```

The CA subject `CN` must match `system.tld` (here, `hub`). Revr needs access to the CA private key to create future leaf certificates, so keep it protected and readable only by the Revr service user. With an encrypted CA key, Revr passes OpenSSL's passphrase prompt through when run interactively; unattended service startup requires a non-interactive key workflow. This is a convenience trade-off: if the CA key must remain offline, omit `ca_cert` and `ca_key` and create the leaf certificate manually as described below.

### Existing CA certificates

The existing `certs/ocodoCA.crt` is self-issued with `CN=hub` and `CA:TRUE`, but has no key-usage extension. Revr accepts it through the legacy-permissive path and prints an advisory warning; no immediate action is required. If updating the CA certificate later, adding `keyCertSign` removes the warning. This creates a new CA certificate using the existing key; do not overwrite a certificate already trusted by clients without installing the new certificate on those clients:

```sh
openssl req -x509 -new -key certs/ocodoCA.key -sha256 -days 3650 \
  -subj "/CN=hub" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out certs/ocodoCA-ca.crt
```

Use `certs/ocodoCA-ca.crt` as `tls.ca_cert` and `certs/ocodoCA.key` as `tls.ca_key`. Install the new CA certificate as a trusted root on clients.

## Create a server certificate with SANs

Generate a server key and certificate signing request:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -out certs/revr-server.key

openssl req -new -key certs/revr-server.key \
  -subj "/CN=books.hub" \
  -out certs/revr-server.csr
```

Create an extensions file listing every hostname clients will use:

```ini
[server_cert]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=@alt_names

[alt_names]
DNS.1=books.hub
DNS.2=music.hub
DNS.3=web.hub
```

Save this as `certs/revr-server.ext`, then sign the request with the local CA:

```sh
openssl x509 -req -in certs/revr-server.csr \
  -CA certs/revr-local-ca.crt \
  -CAkey certs/revr-local-ca.key \
  -CAcreateserial \
  -out certs/revr-server.crt \
  -days 365 -sha256 \
  -extfile certs/revr-server.ext \
  -extensions server_cert

chmod 600 certs/revr-local-ca.key certs/revr-server.key
```

The Subject Alternative Name (SAN) entries must match the hostnames in the URL. The Common Name in the request is not a substitute for SANs. If you add another service name to `revr.yaml`, add its full hostname here and issue a new server certificate.

You can use `DNS.1=*.hub` instead of listing each name if you want one wildcard entry. It matches one label such as `books.hub`, not `hub` itself or deeper names such as `books.archive.hub`.

If clients connect using the Revr machine's IP address rather than a hostname, add an IP SAN too, for example `IP.1=192.168.1.20`. For normal hostname access, resolve the `.hub` names to the Revr machine and use their DNS SANs.

## Configure Revr and trust the CA

Point Revr at the generated certificate and key:

```yaml
tls:
  cert: "./certs/revr-server.crt"
  key: "./certs/revr-server.key"
```

Install the CA certificate as a trusted root on the Revr machine and on each client device that should trust these local HTTPS sites. On Debian/Ubuntu, for example:

```sh
sudo install -m 0644 certs/revr-local-ca.crt /usr/local/share/ca-certificates/revr-local-ca.crt
sudo update-ca-certificates
```

Trust-store steps differ on other systems. Anyone with the CA private key could issue certificates trusted by those devices.

Firefox may use its own certificate store. If it does not trust the system-installed CA, open `about:config`, set `security.enterprise_roots.enabled` to `true`, and restart Firefox. Alternatively, import the CA certificate into Firefox's Authorities store. Revr does not check Firefox-specific trust settings.

To create a leaf certificate manually, verify that the CA and leaf are trusted through the system OpenSSL trust store, then inspect the SANs:

```sh
openssl verify certs/revr-local-ca.crt
openssl verify certs/revr-server.crt
openssl x509 -in certs/revr-server.crt -noout -ext subjectAltName
```

After the `.hub` names resolve to Revr and the client trusts the CA, test the system trust configuration:

```sh
curl https://books.hub/
```
