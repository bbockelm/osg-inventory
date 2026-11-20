# Secrets for the Dependency-Track prototype

Create these in the target namespace and seal them with the cluster's certificate
(`tiger-cert.pem` in tiger-osg-config), as described in that repo's README. Replace
`NAMESPACE` with the namespace you deploy into (`osgdev` for manifests/development). Then add the
sealed files to `resources` in `kustomization.yaml`. The database password needs no secret:
the Postgres operator generates it.

## Key that encrypts the secrets DT stores

Dependency-Track encrypts what it stores in its database, such as a Slack webhook URL, with this key.
If the key is lost, those values cannot be read and must be entered again.

```bash
openssl rand -base64 32 | tr -d '\n' | kubectl create secret generic dependency-track-kek --namespace NAMESPACE \
  --dry-run=client --from-file=kek=/dev/stdin -o json \
  | kubeseal -o yaml --cert tiger-cert.pem > dependency-track-kek.sealed.yaml
```

## oauth2-proxy (CILogon client)

Register an OIDC client at https://cilogon.org/oauth2/register with the redirect URL
`https://dependency-track.osgdev.chtc.io/oauth2/callback` and the scopes
`openid email org.cilogon.userinfo`. One client may serve both sites, if you list both
redirect URLs (this one and the inventory's) when registering it. Give each site its own
cookie secret. The client needs the `groups` claim described in the inventory's
[`deploy/sealed-secrets.README.md`](../../../deploy/sealed-secrets.README.md).

```bash
kubectl create secret generic dependency-track-oauth2 --namespace NAMESPACE --dry-run=client \
  --from-literal=client-id="$CLIENT_ID" \
  --from-literal=client-secret="$CLIENT_SECRET" \
  --from-literal=cookie-secret="$(openssl rand -base64 32 | head -c 32)" -o json \
  | kubeseal -o yaml --cert tiger-cert.pem > dependency-track-oauth2.sealed.yaml
```

## API key for the inventory's push

The inventory's worker loads the inventory into Dependency-Track with the API key of a DT team
(step 5 of "Running it on tiger" in [`../README.md`](../README.md) lists its permissions). Copy the
key from the team's page in DT into a file of mode 600 outside any repository, then:

```bash
kubectl create secret generic dependency-track-push --namespace NAMESPACE --dry-run=client \
  --from-file=api-key=PATH-TO-KEY-FILE -o json \
  | kubeseal -o yaml --cert tiger-cert.pem > dependency-track-push.sealed.yaml
```

The worker reads it as `DT_API_KEY` (see the commented env in the inventory's
[`deploy/deployment.yaml`](../../../deploy/deployment.yaml)).

## Network egress

osgdev denies all pod traffic unless a policy allows it; [`networkpolicy.yaml`](networkpolicy.yaml)
opens what Dependency-Track needs. The API server gets HTTPS (443) to public IPv4 addresses, for:

- `nvd.nist.gov` (NVD feeds)
- `storage.googleapis.com` (OSV data, which includes the GitHub advisories)
- `epss.empiricalsecurity.com` (EPSS scores)
- `www.cisa.gov` and `raw.githubusercontent.com` (CISA and ENISA known-exploited lists)
- the alert destination, once there is one (Slack, Teams, ...)

The database pods get each other, DNS, and the Kubernetes API (a Calico policy, as
`base/topology-v2/networkpolicy.yaml` does for its database).
