# cert-manager-vercel

Zero-dependency cert-manager DNS-01 webhook for Vercel-managed DNS.

## Install

With cert-manager installed in the `cert-manager` namespace:

```sh
kubectl -n cert-manager create secret generic cert-manager-vercel \
  --from-literal=token="$VERCEL_TOKEN"
kubectl apply -f deploy.yaml
```

For team-owned domains, also set `--from-literal=team-id="$VERCEL_TEAM_ID"` when creating the secret. Restart the deployment after changing the credentials. Renewed serving certificates are picked up without a restart.

The Kubernetes front-proxy CA configuration is polled every five minutes. Keep old and new CAs trusted during rotation long enough for all components to refresh. Failed polls retain the last valid configuration, so requests may temporarily fail until a refresh succeeds.

## Issuer

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt
spec:
  acme:
    email: admin@example.com
    server: https://acme-v02.api.letsencrypt.org/directory
    privateKeySecretRef:
      name: letsencrypt-account
    solvers:
      - dns01:
          webhook:
            groupName: vercel.cert-manager.reb.gg
            solverName: vercel
```

The token is shared across issuers. Only install in clusters where certificate requests for the token's domains are trusted. Scope the token to the appropriate Vercel account/team.

## Build

`go test ./...` or `docker build -t cert-manager-vercel .`. Version tags (`v1.0.0`, etc.) publish Linux amd64/arm64 images to GHCR.
