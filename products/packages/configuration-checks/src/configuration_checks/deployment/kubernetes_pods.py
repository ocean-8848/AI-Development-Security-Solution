"""The pods that a Kubernetes manifest describes, at any depth and in any kind. A helper of the deployment check.

Manifests that a controller puts together are not merged here: when one changes the pods of another, a person looks at both. Known limits:
a step with a templateRef runs with the account and the pod labels of its own workflow, and is checked with those of the template. The token of the KServe workers
is checked only in a workerSpec that sets it or has containers. A Kustomization is not run: a local path that is not in the checked folder, a JSON patch in a file of its own,
a patch in a file of its own that changes only the account or the labels of a pod, and changes such as namespace or images are not seen."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import NamedTuple

import yaml

from inspection_runtime.finding_output import yaml_docs
from configuration_checks.model_upstreams import bare


class Pod(NamedTuple):
    where: str  # the place in the manifest, for example workerGroupSpecs[gpu]. "" when the manifest is one pod
    spec: dict
    labels: dict
    part: bool = False  # only some settings are here, so what is absent says nothing


# group/kind of manifests that start no container. Every other kind without a readable pod goes to a person.
# A group stands here as a whole only when none of its kinds starts containers. Not here, because they can: skaffold (verify, customActions, charts), eksctl (addons), kubeadm (the control plane), AnalysisTemplate (a job).
NO_PODS = re.compile(r"""(?x)
    /(ConfigMap|Secret|Service|ServiceAccount|Namespace|Node|PersistentVolume|PersistentVolumeClaim|Endpoints|Event|LimitRange|ResourceQuota|Config|Ingress|NetworkPolicy|Role|RoleBinding|ClusterRole|ClusterRoleBinding)
    |extensions/(Ingress|NetworkPolicy)
    |(autoscaling|(rbac\.authorization|networking|gateway\.networking|inference\.networking|storage|snapshot\.storage|scheduling|apiregistration|node|coordination|certificates|discovery|events|resource|autoscaling|flowcontrol\.apiserver|kubelet\.config|apiserver\.config|audit)\.k8s\.io|(inference\.networking|kueue|kind)\.x-k8s\.io)/.*
    |(cert-manager\.io|([\w-]+\.)?external-secrets\.io|bitnami\.com|cilium\.io|(crd\.)?projectcalico\.org|(networking|security|telemetry|extensions)\.istio\.io|(networking|extensions)\.higress\.io|traefik\.io)/.*
    |(([\w-]+\.)?backstage\.io|source\.toolkit\.fluxcd\.io|secrets-store\.csi\.x-k8s\.io|secrets\.hashicorp\.com|elbv2\.k8s\.aws|networking\.gke\.io|configuration\.konghq\.com)/.*
    |cloud\.google\.com/BackendConfig|projectcontour\.io/(HTTPProxy|TLSCertificateDelegation|ExtensionService)|route\.openshift\.io/Route
    |gateway\.envoyproxy\.io/(ClientTrafficPolicy|BackendTrafficPolicy|SecurityPolicy|HTTPRouteFilter|Backend)|gateway\.kgateway\.dev/(TrafficPolicy|HTTPListenerPolicy|BackendConfigPolicy|DirectResponse)
    |metallb\.io/(IPAddressPool|L2Advertisement|BGPAdvertisement|BGPPeer|BFDProfile|Community)|grafana\.integreatly\.org/Grafana(Dashboard|Datasource|Folder)
    |monitoring\.coreos\.com/(ServiceMonitor|PodMonitor|Probe|PrometheusRule|ScrapeConfig|AlertmanagerConfig)
    |keda\.sh/(ScaledObject|(Cluster)?TriggerAuthentication)|argoproj\.io/AppProject""")
# These hold the schema or the pattern of a pod, not a pod
RULES = re.compile(r"(policy|apiextensions\.k8s\.io|admissionregistration\.k8s\.io|kyverno\.io|([\w-]+\.)*gatekeeper\.sh)")
RUNTIMES = ("ServingRuntime", "ClusterServingRuntime")
LIBRARIES = {"WorkflowTemplate", "ClusterWorkflowTemplate", *RUNTIMES}  # other manifests take their containers from these
# The label with the name of the object that a controller adds to its pods. Policies select by it.
NAME_LABEL = {"RayCluster": "ray.io/cluster", "InferenceService": "serving.kserve.io/inferenceservice", "Workflow": "workflows.argoproj.io/workflow",
              **{k: "training.kubeflow.org/job-name" for k in ("PyTorchJob", "TFJob", "MPIJob", "XGBoostJob", "PaddleJob", "JAXJob")}}
HOST = ("hostNetwork", "hostPID", "hostIPC")
IN_POD = ("containers", "initContainers", "ephemeralContainers", "volumes")
IN_ARGO = ("container", "script", "containerSet", "sidecars", "initContainers", "volumes")
ARGO_ELSEWHERE = {"steps", "dag", "suspend", "http", "data", "template", "templateRef", "specRef"}  # no container of its own, or it is found further down
# What a workflow sets for the pods of a template from another manifest
ARGO_CHANGES = ("podSpecPatch", "templateDefaults", "podMetadata", "serviceAccountName", "automountServiceAccountToken", "securityContext")
TEMPLATE = re.compile(r"(?i)^template$|(pod|job|leader|worker)Template$")  # the name of a place with a pod in its spec
POD_SETTINGS = {"automountServiceAccountToken", "serviceAccountName", "serviceAccount", "securityContext"}  # a patch can set these for the whole pod and name no container
KUSTOMIZE = "kustomize.config.k8s.io"
REMOTE = re.compile(r"://|^git(@|::)|^(www\.)?(github|gitlab|bitbucket)\.(com|org)[/:]|\?(ref|version)=|\w//|\.git(/|$)|^[\w.@-]+:[\w~]")
NO_POD = "没有读到 Pod 规格"
MOST = 500  # pods in one manifest. More comes from a file that repeats itself, and would stall the check
MOST_TEXT = 1_000_000  # characters of all patches of a Kustomization, written out: a few aliases stand for a very long text


def group(d: dict) -> str:
    return str(d.get("apiVersion") or "").rpartition("/")[0]


def library(d: dict) -> tuple[str, str | None, str] | None:
    """(kind, namespace, name) of a manifest from which others take containers. None as the namespace: for the whole cluster."""
    meta = d.get("metadata") or {}
    return (d["kind"], None if d["kind"].startswith("Cluster") else meta.get("namespace", "default"), str(meta.get("name"))) if str(d.get("kind")) in LIBRARIES else None


def name_label(d: dict) -> dict:
    """The label that the controller of this kind adds, with the name of the object."""
    name = (d.get("metadata") or {}).get("name")
    return {NAME_LABEL[d["kind"]]: name} if str(d.get("kind")) in NAME_LABEL and name else {}


def _on_host(n: dict) -> bool:
    return any(n.get(k) is True for k in HOST) or any(isinstance(v, dict) and v.get("hostPath") for v in (n["volumes"] if isinstance(n.get("volumes"), list) else []))


@lru_cache(maxsize=16)  # a small file can repeat one patch many times
def _patch(text: str) -> tuple[dict | None, int]:
    """A patch that stands as text in a manifest, and its length when every alias is written out. None: it cannot be read here, or it removes settings, so what is left is not known."""
    try:
        docs = yaml_docs(text)
    except yaml.YAMLError:
        return None, len(text)
    if len(docs) != 1 or any(not isinstance(k, str) for k in docs[0]):
        return None, len(text)
    whole = json.dumps(docs[0], default=str)
    return None if re.search(r': null|"\$patch"', whole) else docs[0], len(whole)


def _merge(low: dict, high: dict) -> dict:
    return {**low, **{k: _merge(low[k], v) if isinstance(v, dict) and isinstance(low.get(k), dict) else v for k, v in high.items()}}


def _argo(flow: dict, raw: dict) -> tuple[dict, dict, list[str]]:
    """The pod of one Argo template, with what the whole workflow sets, its labels, and what could not be read."""
    t, gaps = _merge(flow.get("templateDefaults") or {}, raw), []
    pod = {k: v for k in ("automountServiceAccountToken", "serviceAccountName", "securityContext", *HOST) if (v := t[k] if t.get(k) is not None else flow.get(k)) is not None}
    pod["containers"] = [{**t[k], "name": t[k].get("name") or "main"} for k in ("container", "script") if raw.get(k)] + list((t.get("containerSet") or {}).get("containers") or [])
    pod["initContainers"] = [*(t.get("initContainers") or []), *(t.get("sidecars") or [])]
    pod["volumes"] = [*(flow.get("volumes") or []), *(t.get("volumes") or [])]
    for patch in filter(None, (flow.get("podSpecPatch"), t.get("podSpecPatch"))):
        if (change := _patch(str(patch))[0]) is None:  # {{a parameter}} is known only when the workflow runs
            gaps.append("podSpecPatch 不能解析，或者它删除了设置")
            continue
        pod = _merge(pod, {k: v for k, v in change.items() if k not in IN_POD})
        for k in IN_POD:  # a patch names a container again and has no image, so only what it sets is reported
            pod[k] = [*(pod.get(k) or []), *(change.get(k) or [])]
    return pod, ((flow.get("podMetadata") or {}).get("labels") or {}) | ((t.get("metadata") or {}).get("labels") or {}), gaps


def _elsewhere(p: Pod, own: dict) -> list[str]:
    """What this patch of a pod changes and what only the other manifests can judge: the rights of the account, and the policies that select the labels.
    `own`: the label that the controller adds, which is no change."""
    account = p.spec.get("automountServiceAccountToken") is None and (p.spec.get("serviceAccountName") or p.spec.get("serviceAccount"))
    return ["账号"] * bool(account) + ["标签"] * bool(p.labels.keys() - own.keys())


def _kustomization(d: dict) -> tuple[list[Pod], list[tuple[str, str]]]:
    """What a Kustomization adds to the files next to it. Local files are read by themselves; what comes from elsewhere is not here to be checked."""
    pods, gaps = [], []
    for key in ("resources", "bases", "components", "generators", "transformers"):
        for x in map(str, d.get(key) or []):
            if "\n" in x or REMOTE.search(x):
                gaps.append((key, "写在文件内的内容" if "\n" in x else f"来自远程 {bare(x)}，不在检查的文件中"))
    for key in ("helmCharts", "helmChartInflationGenerator"):
        gaps += [(key, f"Helm chart {x.get('name') or x.get('chartName')} 渲染以后才有容器") for x in d.get(key) or []]
    patches = [(f"patches[{i}]", x["patch"]) for i, x in enumerate(d.get("patches") or []) if x.get("patch")]
    patches += [(f"patchesStrategicMerge[{i}]", x) for i, x in enumerate(d.get("patchesStrategicMerge") or []) if "\n" in str(x)]
    patches += [(f"patchesJson6902[{i}]", x.get("patch")) for i, x in enumerate(d.get("patchesJson6902") or [])]  # with a path too: no check reads a JSON patch
    length = 0
    for where, text in patches:
        if len(pods) + len(gaps) > MOST:
            return pods[:MOST], [("", f"补丁中的 Pod 和没有读出的内容超过 {MOST} 个，没有全部检查")]
        change, size = _patch(str(text))
        if (length := length + size) > MOST_TEXT:
            return pods, [*gaps, ("patches", "补丁的内容太多，没有全部检查")]
        # A Kustomization in a patch is not opened: each level can repeat the next one, and the work would have no end
        if not change or not change.get("kind") or group(change) == KUSTOMIZE or change["kind"] in ("NetworkPolicy", "ServiceAccount", "RoleBinding", "ClusterRoleBinding"):  # these decide about the pods of other manifests
            gaps.append((where, "补丁改变的内容没有检查"))
            continue
        more, odd, _ = pods_of(change)
        pods += [p._replace(where=f"{where}{' ' * bool(p.where)}{p.where}", part=True) for p in more]
        gaps += [(where, why) for _, why in odd if why != NO_POD]
        gaps += [(f"{where}{' ' * bool(p.where)}{p.where}", f"补丁改变 Pod 的{what}，合起来的结果没有检查") for p in more for what in _elsewhere(p, name_label(change))]
        if not more and group(change) == "argoproj.io" and (sets := [k for k in ARGO_CHANGES if k in str(change.get("spec"))]):
            gaps.append((where, f"补丁中的 {'、'.join(sets)} 会改变 Pod，合起来的结果没有检查"))
    return pods, gaps


def _place(path: tuple) -> str:
    return ".".join(p for p in path if p not in ("spec", "template", "jobTemplate"))


class _Search:
    """One manifest, and what the walk through it has found so far."""

    def __init__(self, d: dict, libraries: frozenset | set):
        self.kind, self.api, self.libraries, self.library = str(d.get("kind")), group(d), libraries, library(d)
        self.pods: list[Pod] = []
        self.gaps: list[tuple[str, str]] = []
        self.uses: list[tuple] = []
        self.whole, self.over = 0, False  # how many pods are not a part. Counted, because a sum at every place takes quadratic time
        self.meta = d.get("metadata") or {}
        # A template for the whole cluster has no namespace: what it takes from a namespace depends on who runs it
        self.ns, self.own = None if self.kind.startswith("Cluster") else self.meta.get("namespace", "default"), name_label(d)
        self.calm = False  # the manifest was understood, and its containers are in another one

    def add(self, where: str, spec: dict, labels: dict, part: bool = False) -> None:
        self.whole += not part
        self.pods.append(Pod(where, spec, labels, part))

    def component(self, n: dict, path: tuple) -> None:
        """KServe: a predictor is a pod. `model` and the older `sklearn` and others are a container without that word."""
        short = {k: v for k, v in n.items() if isinstance(v, dict) and k != "logger" and (k == "model" or v.keys() & {"storageUri", "storage", "modelFormat", "runtime", "runtimeVersion", "protocolVersion"})}
        boxes = [*(n.get("containers") or []), *({"name": k, **v} for k, v in short.items())]
        labels = (self.meta.get("labels") or {}) | (n.get("labels") or {}) | self.own
        for k, v in short.items():
            if not {("ServingRuntime", self.ns, str(v.get("runtime"))), ("ClusterServingRuntime", None, str(v.get("runtime")))} & self.libraries:
                self.gaps.append((f"{_place(path)}.{k}", f"容器由 ServingRuntime {v.get('runtime') or '（自动选择）'} 决定，检查的文件中没有它"))
        if boxes:
            self.add(_place(path), {**n, "containers": boxes}, labels)
        else:
            self.add(_place(path), n, labels, True)
            self.gaps.append((_place(path), NO_POD))
        if isinstance(n.get("workerSpec"), dict):  # without containers it changes the workers of the runtime
            self.add(_place((*path, "workerSpec")), n["workerSpec"], labels, not n["workerSpec"].get("containers"))

    def other(self, ref: dict, key: str, path: tuple, around: dict) -> None:
        """Argo: a template from another manifest. `around`: the workflow that uses it and can change its pods."""
        lib = ("ClusterWorkflowTemplate", None, str(ref.get("name"))) if ref.get("clusterScope") is True else ("WorkflowTemplate", self.ns, str(ref.get("name")))
        if lib == self.library:  # a step of its own: nothing comes from another manifest
            return
        self.uses.append(lib)
        if lib not in self.libraries:
            self.gaps.append((_place((*path, key)), f"引用的 {lib[0]} {lib[2]} 不在检查的文件中"))
            return
        sets = [k for k in ARGO_CHANGES if around.get(k) and not (k == "securityContext" and isinstance(around[k], dict) and around[k].get("runAsNonRoot") is True)]
        if key == "templateRef" and _on_host(around):  # with workflowTemplateRef these are found as settings of their own
            sets.append("主机命名空间或主机路径")
        if sets:
            self.gaps.append((_place((*path, key)), f"这里的 {'、'.join(sets)} 会改变 {lib[0]} {lib[2]} 的 Pod，合起来的结果没有检查"))

    def templates(self, found: list, path: tuple) -> None:
        """Argo: the templates of a workflow that start no container here. The walk finds the pods of the others."""
        for i, t in enumerate(found):
            keys = t.keys() if isinstance(t, dict) else set()
            self.calm |= bool(keys & ARGO_ELSEWHERE)
            if what := [k for k in ("resource", "plugin") if k in keys]:
                self.gaps.append((_place((*path, f"templates[{t.get('name', i)}]")), f"{what[0]} 模板创建的内容"))
            elif not keys & ({"container", "script", "containerSet"} | ARGO_ELSEWHERE):
                self.gaps.append((_place((*path, f"templates[{t.get('name', i) if keys else i}]")), NO_POD))

    def walk(self, n, path: tuple = (), labels: dict | None = None, flow: dict | None = None, expects: bool = False) -> None:
        """`flow`: the Argo workflow around this place. `expects`: the name of this place says that a pod is here."""
        kind, api, own = self.kind, self.api, self.own
        if self.over or len(self.pods) + len(self.gaps) > MOST:
            self.over = True
            return
        if isinstance(n, list):
            for i, x in enumerate(n):
                name = (x.get("name") or x.get("groupName") or (x.get("metadata") or {}).get("name")) if isinstance(x, dict) else None
                self.walk(x, (*path[:-1], f"{path[-1]}[{i if name is None else name}]"), None, flow, expects)
            return
        if not isinstance(n, dict):
            return
        if path and "spec" not in n and TEMPLATE.search(path[-1]) and n.get("metadata"):  # only the labels of the pod
            n = {**n, "spec": {}}
        in_pod = path[-1:] == ("spec",) and (TEMPLATE.search(path[-2]) if len(path) > 1 else kind == "Pod")
        before, skip = len(self.gaps) + self.whole, ("status", "metadata", "templateDefaults") if not path or flow else ()
        if api == "argoproj.io" and isinstance(n.get("templates"), list):
            flow, skip = n, ("templateDefaults", "volumes", "metadata")
            self.templates(n["templates"], path)
        elif flow and any(isinstance(n.get(k), dict) for k in ("container", "script", "containerSet")):
            pod, tags, more = _argo(flow, n)
            self.add(_place(path), pod, tags | own)
            self.gaps.extend((_place(path), why) for why in more)
            skip = IN_ARGO
        elif kind == "InferenceService" and len(path) == 2 and path[1] in ("predictor", "transformer", "explainer"):
            return self.component(n, path)
        elif isinstance(n.get("containers"), list) and n["containers"]:
            self.add(_place(path), n, {**(labels or {}), **own})
            skip = IN_POD
        elif _on_host(n) or isinstance(n.get("initContainers"), list) or in_pod and (labels or n.keys() & POD_SETTINGS):
            self.add(_place(path), n, {**(labels or {}), **own}, True)
            skip = IN_POD
        elif isinstance(n.get("image"), str) or isinstance(n.get("securityContext"), dict) and n["securityContext"].get("privileged"):  # a container that a controller adds, for example the autoscaler of Ray
            self.add(_place(path), {"containers": [{"name": path[-1] if path else kind, **n}]}, {}, True)
        for key, v in n.items():
            if key in skip:
                continue
            key = str(key)
            if api == "argoproj.io" and key in ("templateRef", "workflowTemplateRef") and isinstance(v, dict):
                self.calm = True
                self.other(v, key, path, n if key == "workflowTemplateRef" else flow or {})
                continue
            sibling = (n.get("metadata") or {}).get("labels") if key == "spec" and (path or kind == "Pod") and isinstance(n.get("metadata") or {}, dict) else None
            self.walk(v, (*path, key), sibling, flow, bool(re.search(r"^template$|(pod|job|leader|worker)Template$|GroupSpecs?$", key, re.I)) or bool(path) and path[-1].endswith("ReplicaSpecs"))
        if expects and before == len(self.gaps) + self.whole:
            self.gaps.append((_place(path), NO_POD))


def pods_of(d: dict, libraries: frozenset | set = frozenset()) -> tuple[list[Pod], list[tuple[str, str]], list[tuple]]:
    """(every pod in this manifest, (place, reason) for what a person has to look at, the libraries that it takes containers from).
    It looks for the shape of a pod and not for a list of kinds: a new kind must not pass because nobody has added it."""
    if RULES.fullmatch(group(d)):
        return [], [], []
    if group(d) == KUSTOMIZE:
        return *_kustomization(d), []
    s = _Search(d, libraries)
    s.walk(d)
    if s.over:
        return s.pods[:MOST], [("", f"Pod 超过 {MOST} 个，没有全部检查")], s.uses
    if NO_PODS.fullmatch(f"{s.api}/{s.kind}"):
        return [p for p in s.pods if not p.part], [], []
    if not s.gaps and not s.calm and not s.whole:
        s.gaps.append(("", NO_POD))
    return s.pods, s.gaps, s.uses
