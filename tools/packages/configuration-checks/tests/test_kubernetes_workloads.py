"""K26 every pod that a manifest describes is checked, whatever the kind is called. A kind that cannot be read goes to a person."""
import json

import pytest
import yaml

from configuration_checks import deployment_boundary, repository_review
from inspection_runtime.finding_output import MED

SAFE = {"securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]}}, "resources": {"limits": {"cpu": "1"}}}
BAD = {"securityContext": {"privileged": True}}
box = lambda name="c", change=None: {"name": name, "image": "x/app:1.2.3", **SAFE, **(change or {})}
spec = lambda change=None, **pod: {"automountServiceAccountToken": False, **pod, "containers": [box(change=change)]}
template = lambda change=None, **pod: {"metadata": {"labels": {"app": "a"}}, "spec": spec(change, **pod)}
doc = lambda api, kind, body, **meta: {"apiVersion": api, "kind": kind, "metadata": {"name": "w", **meta}, "spec": body}
POLICY = doc("networking.k8s.io/v1", "NetworkPolicy", {"podSelector": {}, "policyTypes": ["Egress"], "egress": []})


def check(tmp_path, *docs):
    (tmp_path / "all.yaml").write_text(yaml.safe_dump_all(docs, sort_keys=False))
    return deployment_boundary.check(tmp_path)[0]


ray = lambda c=None, **pod: {"headGroupSpec": {"template": template()}, "workerGroupSpecs": [{"groupName": "cpu", "template": template()}, {"groupName": "gpu", "template": template(c, **pod)}]}
flow = lambda c=None, **more: {"entrypoint": "a", "automountServiceAccountToken": False, "podMetadata": {"labels": {"app": "a"}}, "templates": [{"name": "a", "steps": [[{"name": "s", "template": "build"}]]}, {"name": "build", "container": box("", c)}], **more}
replicas = lambda field: lambda c=None, **pod: {field: {"Master": {"template": template()}, "Worker": {"replicas": 2, "template": template(c, **pod)}}}
# (apiVersion, kind, spec with a container setting, the place that a finding must name)
KINDS = [
    ("ray.io/v1", "RayCluster", ray, "workerGroupSpecs[gpu]"),
    ("ray.io/v1", "RayJob", lambda c=None, **pod: {"rayClusterSpec": ray(c, **pod)}, "rayClusterSpec.workerGroupSpecs[gpu]"),
    ("ray.io/v1", "RayService", lambda c=None, **pod: {"rayClusterConfig": ray(c, **pod)}, "rayClusterConfig.workerGroupSpecs[gpu]"),
    ("kubeflow.org/v1", "PyTorchJob", replicas("pytorchReplicaSpecs"), "pytorchReplicaSpecs.Worker"),
    ("kubeflow.org/v1", "TFJob", replicas("tfReplicaSpecs"), "tfReplicaSpecs.Worker"),
    ("kubeflow.org/v2beta1", "MPIJob", replicas("mpiReplicaSpecs"), "mpiReplicaSpecs.Worker"),
    ("serving.kserve.io/v1beta1", "InferenceService", lambda c=None, **pod: {"predictor": spec(), "transformer": spec(c, **pod)}, "transformer"),
    ("argoproj.io/v1alpha1", "Workflow", lambda c=None, **pod: flow(c) | pod, "templates[build]"),
    ("argoproj.io/v1alpha1", "WorkflowTemplate", lambda c=None, **pod: flow(c) | pod, "templates[build]"),
    ("argoproj.io/v1alpha1", "CronWorkflow", lambda c=None, **pod: {"schedule": "* * * * *", "workflowSpec": flow(c) | pod}, "workflowSpec.templates[build]"),
    ("example.com/v1", "Crew", lambda c=None, **pod: {"a": {"b": [{"name": "x", "podTemplate": template(c, **pod)}]}}, "a.b[x].podTemplate"),
]
ids = [k for _, k, *_ in KINDS]


@pytest.mark.parametrize("api,kind,body,place", KINDS, ids=ids)
def test_a_dangerous_pod_in_any_kind_is_found_once_and_named(tmp_path, api, kind, body, place):
    found = [f for f in check(tmp_path, doc(api, kind, body(BAD)), POLICY) if f.rule == "B010"]
    assert len(found) == 1 and f"{kind}/w {place}: " in found[0].evidence
    pod = check(tmp_path, doc(api, kind, body(hostNetwork=True, volumes=[{"name": "s", "hostPath": {"path": "/var/run/docker.sock"}}])), POLICY)
    assert {"B011", "B013"} <= {f.rule for f in pod if place in f.evidence}


@pytest.mark.parametrize("api,kind,body,place", KINDS, ids=ids)
def test_a_safe_pod_in_any_kind_passes_and_the_policy_is_matched(tmp_path, api, kind, body, place):
    d = doc(api, kind, body())
    assert check(tmp_path, d, POLICY) == []
    assert {f.rule for f in check(tmp_path, d)} == {"B017"}
    by_label = lambda v: doc("networking.k8s.io/v1", "NetworkPolicy", {"podSelector": {"matchLabels": {"app": v}}, "policyTypes": ["Egress"]})
    assert "B017" in {f.rule for f in check(tmp_path, d, by_label("other"))}
    if kind not in ("InferenceService",):  # its labels stand in another place, see below
        assert check(tmp_path, d, by_label("a")) == []


def test_every_worker_group_is_checked_and_not_only_the_first():
    d = doc("ray.io/v1", "RayCluster", {"headGroupSpec": {"template": template(BAD)}, "workerGroupSpecs": [{"groupName": g, "template": template(BAD)} for g in ("a", "b")]})
    got = [f.evidence for f in deployment_boundary.kubernetes([(d, "f", "")]) if f.rule == "B010"]
    assert got == ["RayCluster/w headGroupSpec: c", "RayCluster/w workerGroupSpecs[a]: c", "RayCluster/w workerGroupSpecs[b]: c"]


# ---------- KServe ----------

RUNTIME = doc("serving.kserve.io/v1alpha1", "ServingRuntime", {"containers": [box("kserve-container")]}, name="vllm")
isvc = lambda model, **more: doc("serving.kserve.io/v1beta1", "InferenceService", {"predictor": {"automountServiceAccountToken": False, "model": {"modelFormat": {"name": "hf"}, **model}, **more}})


def test_the_short_form_of_kserve_is_a_container(tmp_path):
    assert {"B010", "B015"} <= {f.rule for f in check(tmp_path, isvc({"runtime": "vllm", **BAD, "env": [{"name": "API_KEY", "value": "Zq7Kf93LmXw2"}]}), RUNTIME, POLICY)}
    assert "B011" in {f.rule for f in check(tmp_path, isvc({"runtime": "vllm"}, hostNetwork=True), RUNTIME, POLICY)}
    old = doc("serving.kserve.io/v1beta1", "InferenceService", {"predictor": {"sklearn": {"storageUri": "s3://a/b", **BAD}}})
    assert "B010" in {f.rule for f in check(tmp_path, old, POLICY)}


def test_a_serving_runtime_is_checked_or_goes_to_a_person(tmp_path):
    assert check(tmp_path, isvc({"runtime": "vllm"}), RUNTIME, POLICY) == []
    for d in (isvc({"runtime": "vllm"}), isvc({})):
        assert [(f.rule, f.severity) for f in check(tmp_path, d, POLICY)] == [("B028", MED)]
    bad = doc("serving.kserve.io/v1alpha1", "ClusterServingRuntime", {"containers": [box(change=BAD)]}, name="vllm")
    assert {f.rule for f in check(tmp_path, isvc({"runtime": "vllm"}), bad, POLICY)} == {"B006", "B010", "B022"}


def test_kserve_labels_select_the_pod(tmp_path):
    by = lambda labels: doc("networking.k8s.io/v1", "NetworkPolicy", {"podSelector": {"matchLabels": labels}, "policyTypes": ["Egress"]})
    d = isvc({"runtime": "vllm"}, labels={"tier": "gpu"})
    assert check(tmp_path, d, RUNTIME, by({"tier": "gpu"})) == [] and check(tmp_path, d, RUNTIME, by({"serving.kserve.io/inferenceservice": "w"})) == []
    assert {f.rule for f in check(tmp_path, d, RUNTIME, by({"serving.kserve.io/inferenceservice": "other"}))} == {"B017"}


# ---------- Argo ----------

argo = lambda t, **more: doc("argoproj.io/v1alpha1", "Workflow", {"automountServiceAccountToken": False, "templates": [{"name": "t", **t}], **more})


@pytest.mark.parametrize("t", [
    {"script": {**box(), "source": "x", **BAD}}, {"containerSet": {"containers": [box("a"), box("b", BAD)]}}, {"container": box(), "initContainers": [box("i", BAD)]},
    {"container": box(), "sidecars": [box("s", BAD)]}, {"container": box(), "podSpecPatch": json.dumps({"containers": [{"name": "main", **BAD}]})},
    {"steps": [[{"name": "s", "inline": {"container": box("", BAD)}}]]}, {"dag": {"tasks": [{"name": "s", "inline": {"script": box("", BAD)}}]}},
], ids=["script", "containerSet", "initContainers", "sidecars", "podSpecPatch", "steps", "dag"])
def test_every_container_of_an_argo_template_is_checked(tmp_path, t):
    found = [f for f in check(tmp_path, argo(t), POLICY) if f.rule == "B010"]
    assert len(found) == 1 and "templates[t]" in found[0].evidence


def test_a_setting_of_the_whole_workflow_reaches_the_pod(tmp_path):
    bare = {k: v for k, v in box().items() if k != "securityContext"} | {"securityContext": {k: v for k, v in SAFE["securityContext"].items() if k != "runAsNonRoot"}}
    assert check(tmp_path, argo({"container": bare}, securityContext={"runAsNonRoot": True}), POLICY) == []
    assert check(tmp_path, argo({"container": bare}, templateDefaults={"securityContext": {"runAsNonRoot": True}}), POLICY) == []
    assert {f.rule for f in check(tmp_path, argo({"container": bare}), POLICY)} == {"B006"}
    assert "B011" in {f.rule for f in check(tmp_path, argo({"container": box()}, podSpecPatch="hostNetwork: true"), POLICY)}


@pytest.mark.parametrize("t,says", [
    ({"resource": {"action": "create", "manifest": "kind: Pod\n"}}, "resource"), ({"plugin": {"x": {}}}, "plugin"), ({"steps": [[{"name": "s", "templateRef": {"name": "lib", "template": "b"}}]]}, "lib"),
    ({"container": box(), "podSpecPatch": "{{inputs.parameters.p}}"}, "podSpecPatch"), ({"new": {}}, "templates[t]")])
def test_what_an_argo_workflow_takes_from_elsewhere_goes_to_a_person(tmp_path, t, says):
    f = [f for f in check(tmp_path, argo(t), POLICY)]
    assert [(x.rule, x.severity) for x in f] == [("B028", MED)] and "Workflow/w" in f[0].evidence and says in f[0].evidence


def test_a_workflow_template_that_is_there_is_not_missing(tmp_path):
    lib = doc("argoproj.io/v1alpha1", "WorkflowTemplate", flow(), name="lib")
    uses = doc("argoproj.io/v1alpha1", "Workflow", {"workflowTemplateRef": {"name": "lib"}})
    assert check(tmp_path, uses, lib, POLICY) == [] and [f.rule for f in check(tmp_path, uses, POLICY)] == ["B028"]
    assert [f.rule for f in check(tmp_path, uses, lib | {"metadata": {"name": "lib", "namespace": "other"}}, POLICY | {"metadata": {"name": "p", "namespace": "other"}})] == ["B028"]


# ---------- what cannot be read ----------

@pytest.mark.parametrize("d", [
    doc("example.com/v1", "AgentFleet", {"size": 3}), doc("tekton.dev/v1", "Task", {"steps": [{"name": "a", "image": "x/y:1.0.0"}]}), doc("apps/v1", "Deployment", {"replicas": 2}),
    doc("apps/v1", "Deployment", {"template": {"spec": {"containers": []}}}), doc("v1", "Pod", []), doc("argoproj.io/v1alpha1", "Application", {"source": {"repoURL": "https://x.example"}}),
    doc("ray.io/v1", "RayCluster", {"headGroupSpec": {"template": template()}, "workerGroupSpecs": [{"groupName": "gpu"}]}), doc("ray.io/v1", "RayJob", {"clusterSelector": {"a": "b"}})],
    ids=lambda d: d["kind"])
def test_a_kind_that_cannot_be_read_is_named_and_goes_to_a_person(tmp_path, d):
    f = check(tmp_path, d, POLICY)
    assert [(x.rule, x.severity) for x in f] == [("B028", MED)] and f"{d['kind']}/w" in f[0].evidence


def test_a_setting_next_to_the_pods_is_checked_too(tmp_path):
    d = doc("ray.io/v1", "RayCluster", ray() | {"enableInTreeAutoscaling": True, "autoscalerOptions": {"image": "x/auto:1.0.0", **BAD}})
    assert [(f.rule, "autoscalerOptions" in f.evidence) for f in check(tmp_path, d, POLICY)] == [("B010", True)]
    assert {"B010", "B028"} == {f.rule for f in check(tmp_path, doc("tekton.dev/v1", "Task", {"steps": [{"name": "a", "image": "x/y:1.0.0", **BAD}]}), POLICY)}


def test_harmless_kinds_make_no_noise(tmp_path):
    crd = doc("apiextensions.k8s.io/v1", "CustomResourceDefinition", {"versions": [{"schema": {"openAPIV3Schema": {"properties": {"template": {"type": "object"}, "containers": [{"image": "x"}]}}}}]})
    kyverno = doc("kyverno.io/v1", "ClusterPolicy", {"rules": [{"validate": {"pattern": {"spec": {"containers": [{"image": "*:*"}]}}}}]})
    kinds = [("v1", "ConfigMap"), ("v1", "Secret"), ("v1", "Service"), ("v1", "Namespace"), ("v1", "ServiceAccount"), ("v1", "PersistentVolumeClaim"), ("rbac.authorization.k8s.io/v1", "Role"),
             ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"), ("networking.k8s.io/v1", "Ingress"), ("autoscaling/v2", "HorizontalPodAutoscaler"), ("policy/v1", "PodDisruptionBudget"), ("storage.k8s.io/v1", "StorageClass"),
             ("gateway.networking.k8s.io/v1", "HTTPRoute"), ("monitoring.coreos.com/v1", "ServiceMonitor"), ("cert-manager.io/v1", "Certificate"), ("external-secrets.io/v1", "ExternalSecret"), ("keda.sh/v1alpha1", "ScaledObject")]
    secret = doc("external-secrets.io/v1", "ExternalSecret", {"target": {"template": {"metadata": {}}}})
    assert check(tmp_path, crd, kyverno, secret, *(doc(a, k, {}) for a, k in kinds)) == []


def test_a_patch_of_a_workload_that_was_read_is_quiet_and_what_it_sets_is_reported(tmp_path):
    base = doc("apps/v1", "Deployment", {"template": template()})
    assert check(tmp_path, base, doc("apps/v1", "Deployment", {"replicas": 3}), POLICY) == []
    assert [f.rule for f in check(tmp_path, base, doc("apps/v1", "Deployment", {"template": {"spec": {"hostNetwork": True}}}), POLICY)] == ["B011"]


def test_a_typed_list_is_a_list(tmp_path):
    items = [{"metadata": {"name": "p", "labels": {"app": "a"}}, "spec": spec(BAD)}]
    assert [f.evidence for f in check(tmp_path, {"apiVersion": "v1", "kind": "PodList", "items": items}, POLICY) if f.rule == "B010"] == ["Pod/p: c"]


def test_the_repository_check_reads_the_same_kinds_and_their_versions(tmp_path):
    d = doc("ray.io/v1", "RayCluster", {"headGroupSpec": {"template": template(BAD | {"image": "vllm/vllm-openai:v0.6.0"})}})
    (tmp_path / "r.yaml").write_text(yaml.safe_dump_all([d, doc("example.com/v1", "AgentFleet", {"size": 3})]))
    r = repository_review.scan(tmp_path)
    assert {"B010", "B028", "V001"} <= {f["rule"] for f in r["findings"]} and r["unchecked"] == []


def test_a_shape_that_no_check_expects_does_not_hide_the_other_files(tmp_path):
    for i, change in enumerate([{"templates": 5}, {"templates": [1]}, {"templates": [{"container": 1}]}, {"templates": [{"container": {"env": 7}}]}, {"podMetadata": "x", "templates": [{"container": box()}]}]):
        (tmp_path / f"odd{i}.yaml").write_text(yaml.safe_dump(doc("argoproj.io/v1alpha1", "Workflow", change)))
    f = check(tmp_path, doc("ray.io/v1", "RayCluster", ray(BAD)), POLICY)
    assert {x.file for x in f if x.rule in ("B000", "B028")} == {f"odd{i}.yaml" for i in range(5)} and any(x.rule == "B010" and x.file == "all.yaml" for x in f)


def test_pod_of_still_gives_one_pod():
    assert deployment_boundary.pod_of(doc("apps/v1", "Deployment", {"template": template()})) == (spec(), {"app": "a"})
    assert deployment_boundary.pod_of({"kind": "ConfigMap"}) == ({}, {})
    assert deployment_boundary.pod_of(doc("ray.io/v1", "RayCluster", ray()))[0]["containers"]
