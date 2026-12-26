"""The pods that a Kubernetes manifest describes, at any depth and in any kind. A helper of the deployment check."""
from __future__ import annotations

import re
from typing import NamedTuple

import yaml

from inspection_runtime.finding_output import yaml_docs


class Pod(NamedTuple):
    where: str  # the place in the manifest, for example workerGroupSpecs[gpu]. "" when the manifest is one pod
    spec: dict
    labels: dict
    part: bool = False  # only some settings are here, so what is absent says nothing


# group/kind of manifests that start no container. Every other kind without a readable pod goes to a person.
NO_PODS = re.compile(r"""(?x)
    /(ConfigMap|Secret|Service|ServiceAccount|Namespace|Node|PersistentVolume|PersistentVolumeClaim|Endpoints|Event|LimitRange|ResourceQuota|Config|Ingress|NetworkPolicy|Role|RoleBinding|ClusterRole|ClusterRoleBinding)
    |extensions/(Ingress|NetworkPolicy)
    |(autoscaling|(rbac\.authorization|networking|gateway\.networking|inference\.networking|storage|snapshot\.storage|scheduling|apiregistration|node|coordination|certificates|discovery|events|resource|autoscaling|flowcontrol\.apiserver|kustomize\.config)\.k8s\.io|(inference\.networking|kueue|kind)\.x-k8s\.io)/.*
    |(cert-manager\.io|([\w-]+\.)?external-secrets\.io|bitnami\.com|cilium\.io|(crd\.)?projectcalico\.org|(networking|security|telemetry|extensions)\.istio\.io|(networking|extensions)\.higress\.io|traefik\.io)/.*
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
NO_POD = "没有读到 Pod 规格"


def group(d: dict) -> str:
    return str(d.get("apiVersion") or "").rpartition("/")[0]


def library(d: dict) -> tuple[str | None, str] | None:
    """(namespace, name) of a manifest from which others take containers. None as the namespace: for the whole cluster."""
    meta = d.get("metadata") or {}
    return (None if str(d["kind"]).startswith("Cluster") else meta.get("namespace", "default"), str(meta.get("name"))) if d.get("kind") in LIBRARIES else None


def _merge(low: dict, high: dict) -> dict:
    return {**low, **{k: _merge(low[k], v) if isinstance(v, dict) and isinstance(low.get(k), dict) else v for k, v in high.items()}}


def _argo(flow: dict, raw: dict) -> tuple[dict, list[str]]:
    """The pod of one Argo template, with what the whole workflow sets, and what could not be read."""
    t, gaps = _merge(flow.get("templateDefaults") or {}, raw), []
    pod = {k: v for k in ("automountServiceAccountToken", "serviceAccountName", "securityContext", *HOST) if (v := t[k] if t.get(k) is not None else flow.get(k)) is not None}
    pod["containers"] = [{**t[k], "name": t[k].get("name") or "main"} for k in ("container", "script") if raw.get(k)] + list((t.get("containerSet") or {}).get("containers") or [])
    pod["initContainers"] = [*(t.get("initContainers") or []), *(t.get("sidecars") or [])]
    pod["volumes"] = [*(flow.get("volumes") or []), *(t.get("volumes") or [])]
    for patch in filter(None, (flow.get("podSpecPatch"), t.get("podSpecPatch"))):
        try:
            docs = yaml_docs(str(patch))
        except yaml.YAMLError:
            docs = []
        if not docs or any(not isinstance(k, str) for k in docs[0]):  # {{a parameter}} is known only when the workflow runs
            gaps.append("podSpecPatch 不能解析")
            continue
        pod |= {k: v for k, v in docs[0].items() if k not in IN_POD}
        for k in IN_POD:  # a patch names a container again and has no image, so only what it sets is reported
            pod[k] = [*(pod.get(k) or []), *(docs[0].get(k) or [])]
    return pod, gaps


def pods_of(d: dict, libraries: frozenset | set = frozenset()) -> tuple[list[Pod], list[tuple[str, str]]]:
    """(every pod in this manifest, (place, reason) for what a person has to look at).
    It looks for the shape of a pod and not for a list of kinds: a new kind must not pass because nobody has added it."""
    kind, api = str(d.get("kind")), group(d)
    if RULES.fullmatch(api):
        return [], []
    pods: list[Pod] = []
    gaps: list[tuple[str, str]] = []
    meta = d.get("metadata") or {}
    ns, own = meta.get("namespace", "default"), {NAME_LABEL[kind]: meta["name"]} if kind in NAME_LABEL and meta.get("name") else {}
    calm = False  # the manifest was understood, and its containers are in another one

    def there(name) -> bool:
        return (ns, str(name)) in libraries or (None, str(name)) in libraries

    def place(path: tuple) -> str:
        return ".".join(p for p in path if p not in ("spec", "template", "jobTemplate"))

    def component(n: dict, path: tuple) -> None:
        """KServe: a predictor is a pod. `model` and the older `sklearn` and others are a container without that word."""
        short = {k: v for k, v in n.items() if isinstance(v, dict) and k != "logger" and (k == "model" or v.keys() & {"storageUri", "storage", "modelFormat", "runtime", "runtimeVersion", "protocolVersion"})}
        boxes = [*(n.get("containers") or []), *({"name": k, **v} for k, v in short.items())]
        labels = (meta.get("labels") or {}) | (n.get("labels") or {}) | own
        for k, v in short.items():
            if not there(v.get("runtime")):
                gaps.append((f"{place(path)}.{k}", f"容器由 ServingRuntime {v.get('runtime') or '（自动选择）'} 决定，检查的文件中没有它"))
        if boxes:
            pods.append(Pod(place(path), {**n, "containers": boxes}, labels))
        else:
            gaps.append((place(path), NO_POD))
        if isinstance(n.get("workerSpec"), dict) and n["workerSpec"].get("containers"):
            pods.append(Pod(place((*path, "workerSpec")), n["workerSpec"], labels))

    def walk(n, path: tuple = (), labels: dict | None = None, flow: dict | None = None, expects: bool = False) -> None:
        """`flow`: the Argo workflow around this place. `expects`: the name of this place says that a pod is here."""
        nonlocal calm
        if isinstance(n, list):
            for i, x in enumerate(n):
                name = (x.get("name") or x.get("groupName") or (x.get("metadata") or {}).get("name")) if isinstance(x, dict) else None
                walk(x, (*path[:-1], f"{path[-1]}[{i if name is None else name}]"), None, flow, expects)
            return
        if not isinstance(n, dict):
            return
        before, skip = len(gaps) + sum(not p.part for p in pods), ("status", "metadata", "templateDefaults") if not path or flow else ()
        if api == "argoproj.io" and isinstance(n.get("templates"), list):
            flow, skip = n, ("templateDefaults", "volumes", "metadata")
            for i, t in enumerate(n["templates"]):
                keys = t.keys() if isinstance(t, dict) else set()
                calm |= bool(keys & ARGO_ELSEWHERE)
                if what := [k for k in ("resource", "plugin") if k in keys]:
                    gaps.append((place((*path, f"templates[{t.get('name', i)}]")), f"{what[0]} 模板创建的内容"))
                elif not keys & ({"container", "script", "containerSet"} | ARGO_ELSEWHERE):
                    gaps.append((place((*path, f"templates[{t.get('name', i) if keys else i}]")), NO_POD))
        elif flow and any(isinstance(n.get(k), dict) for k in ("container", "script", "containerSet")):
            pod, more = _argo(flow, n)
            pods.append(Pod(place(path), pod, ((flow.get("podMetadata") or {}).get("labels") or {}) | ((n.get("metadata") or {}).get("labels") or {}) | own))
            gaps.extend((place(path), why) for why in more)
            skip = IN_ARGO
        elif kind == "InferenceService" and len(path) == 2 and path[1] in ("predictor", "transformer", "explainer"):
            return component(n, path)
        elif isinstance(n.get("containers"), list) and n["containers"]:
            pods.append(Pod(place(path), n, {**(labels or {}), **own}))
            skip = IN_POD
        elif any(n.get(k) is True for k in HOST) or isinstance(n.get("initContainers"), list) or any(isinstance(v, dict) and v.get("hostPath") for v in (n["volumes"] if isinstance(n.get("volumes"), list) else [])):
            pods.append(Pod(place(path), n, {**(labels or {}), **own}, True))
            skip = IN_POD
        elif isinstance(n.get("image"), str) or isinstance(n.get("securityContext"), dict) and n["securityContext"].get("privileged"):  # a container that a controller adds, for example the autoscaler of Ray
            pods.append(Pod(place(path), {"containers": [{"name": path[-1] if path else kind, **n}]}, {}, True))
        for key, v in n.items():
            if key in skip:
                continue
            key = str(key)
            if api == "argoproj.io" and key in ("templateRef", "workflowTemplateRef") and isinstance(v, dict):
                calm = True
                if not there(v.get("name")):
                    gaps.append((place((*path, key)), f"引用的 WorkflowTemplate {v.get('name')} 不在检查的文件中"))
                continue
            sibling = (n.get("metadata") or {}).get("labels") if key == "spec" and (path or kind == "Pod") and isinstance(n.get("metadata") or {}, dict) else None
            walk(v, (*path, key), sibling, flow, bool(re.search(r"^template$|(pod|job)Template$|GroupSpecs?$", key, re.I)) or bool(path) and path[-1].endswith("ReplicaSpecs"))
        if expects and before == len(gaps) + sum(not p.part for p in pods):
            gaps.append((place(path), NO_POD))

    walk(d)
    if NO_PODS.fullmatch(f"{api}/{kind}"):
        return [p for p in pods if not p.part], []
    if not gaps and not calm and all(p.part for p in pods):
        gaps.append(("", NO_POD))
    return pods, gaps
