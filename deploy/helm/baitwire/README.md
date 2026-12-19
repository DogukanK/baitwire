# The baitwire chart

Runs `baitwire serve` as a Deployment of its own in front of an app that is
in the cluster already. The plan and the secret are objects of your making,
from the two files `baitwire scan` wrote:

```sh
kubectl create configmap baitwire-plan --from-file=plan.json=baitwire-plan.json
kubectl create secret generic baitwire --from-file=secret=baitwire-secret
helm install baitwire . \
  --set upstream=http://shop.default.svc.cluster.local:3000 \
  --set publicURL=https://shop.example \
  --set 'trustedProxies={10.244.0.0/16}' \
  --set 'networkPolicy.from[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=traefik' \
  --set ingress.enabled=true --set ingress.className=traefik --set ingress.host=shop.example
```

[`values.yaml`](values.yaml) says what each value is for. The deploy guide
says [what each part does, what to check, and what was tried](../../../docs/deploy.md#on-kubernetes),
and has the other way to run it, [a sidecar in the app's pod](../../kubernetes/sidecar.yaml).

It takes Kubernetes 1.30 or later, for the wait before a pod stops.

**Sensor mode.** Where the whole site should not pass through baitwire, the chart sends it the trap
paths alone: the app's own Ingress or route stays, and the chart's holds each trap path as an exact
path. The chart cannot read the plan, so `baitwire edge` writes the paths as values:

```sh
baitwire edge --plan baitwire-plan.json --for helm > sensor-values.yaml
helm upgrade --install baitwire deploy/helm/baitwire -f values.yaml -f sensor-values.yaml
```

`serve` then blocks nobody and does not see a fake secret that is used against the app: the guide
says [what this gives up and what to know on a cluster](../../../docs/deploy.md#on-kubernetes-the-ingress-controller-as-the-edge).
Make the values again when the plan changes.

[`deploy/kubernetes/from-chart`](../../kubernetes/from-chart) has what the chart makes of the five
values files in [`ci`](ci), for reading and for a cluster without Helm. After a change to the chart,
`sh deploy/helm/render.sh` writes them again.
