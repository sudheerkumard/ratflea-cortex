# Corporate / proxy CA certificates (optional)

If your build or runtime network uses a TLS-inspection proxy (you saw
`CERTIFICATE_VERIFY_FAILED: self-signed certificate in certificate chain`
when pip ran), drop the proxy's **root CA** here as a PEM file:

```
backend/certs/corp-ca.crt
```

The Docker build detects any `*.crt` in this folder and installs it into the
image's system trust store, so pip (and the running service) trust the proxy.
Leave this folder with only this README to build normally.

Get your root CA from IT, or export it from the chain, e.g.:
`openssl s_client -showcerts -connect pypi.org:443 </dev/null` (take the last/root cert).
