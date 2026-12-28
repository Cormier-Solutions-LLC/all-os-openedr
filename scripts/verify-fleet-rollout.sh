#!/usr/bin/env bash
set -Eeuo pipefail

cluster_uid=${1:?Expected the verified local-proxmox kube-system UID}
digest=${2:?Expected a manager image digest}
[[ "$cluster_uid" =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ ]]
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
: "${KUBECONFIG:?Use a read-only kubeconfig for local-proxmox}"
image="ghcr.io/cormier-solutions-llc/openedr-manager@$digest"

# The verifier needs only an HTTPS endpoint, inline CA and scoped token.
# Reject executable credential providers and external files on the runner.
kubectl config view --minify -o json | jq -e '
  (.clusters | length == 1) and (.users | length == 1)
  and (.clusters[0].cluster |
       (.server | startswith("https://")) and has("certificate-authority-data")
       and (."insecure-skip-tls-verify" != true) and (has("proxy-url") | not))
  and (.users[0].user | keys == ["token"])
' >/dev/null
actual_uid=$(kubectl --request-timeout=10s get namespace kube-system -o jsonpath='{.metadata.uid}')
[[ "$actual_uid" == "$cluster_uid" ]] || { echo 'The kubeconfig does not identify the verified local-proxmox cluster.' >&2; exit 1; }

deadline=$((SECONDS + 600))
while (( SECONDS < deadline )); do
  if deployment=$(kubectl --request-timeout=5s -n openedr get deployment openedr-openedr --ignore-not-found -o json) &&
     [[ -n "$deployment" ]] &&
     jq -e --arg image "$image" '
       .spec.replicas as $desired
       | ($desired >= 2)
       and ([.spec.template.spec.containers[]
             | select(.name == "manager" and .image == $image and .readinessProbe.httpGet.path == "/readyz")]
            | length == 1)
       and (.status.observedGeneration == .metadata.generation)
       and (.status.replicas == $desired)
       and (.status.updatedReplicas == $desired)
       and (.status.readyReplicas == $desired)
       and (.status.availableReplicas == $desired)
       and ((.status.unavailableReplicas // 0) == 0)
     ' <<< "$deployment" >/dev/null; then
    printf 'The local Fleet deployment is ready at %s.\n' "$image"
    exit 0
  fi
  sleep 10
done

echo 'The expected manager digest did not reach readiness on local-proxmox.' >&2
exit 1
