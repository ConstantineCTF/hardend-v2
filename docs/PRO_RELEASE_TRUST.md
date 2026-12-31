# HARDEND Pro 2.0.0 release verification

The official Linux customer packages are delivered only after authorized sign-in at https://hardend-pro.duckdns.org/delivery/. Community builds do not require a commercial license.

The existing Pro release-signing **public key** has this SHA-256 fingerprint, computed over its DER representation:

```text
d11733d7eb795bd6e7cfb58a2dff2a8a1473b982f3739050b1ddb868ac7b42fa
```

Compare this independently published fingerprint before trusting the public key supplied with a download. Verify the detached Ed25519 signature over `SHA256SUMS`, then verify your archive's checksum. Exact OpenSSL and installation commands are on the [official help page](https://hardend-pro.duckdns.org/delivery/help#verify). A checksum alone does not authenticate a release; do not run an archive after a verification failure.

This public fingerprint is not a signing secret. No private key, license, customer data or commercial source is published here. Existing signed 2.0.0 customer archives were not replaced by the website/portal rollout. The genuine paid-customer purchase-to-offline-activation journey remains unverified.
