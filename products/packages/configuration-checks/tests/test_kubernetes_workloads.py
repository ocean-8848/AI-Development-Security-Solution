"""K26 every pod that a manifest describes is checked, whatever the kind is called. A kind that cannot be read goes to a person."""
import json
import time

import pytest
import yaml

from configuration_checks.deployment import deployment_boundary, kubernetes_pods
from configuration_checks.repository import repository_review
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


# ---------- what one manifest changes in the pods of another ----------

def test_the_workers_of_kserve_are_checked_without_containers_of_their_own(tmp_path):
    runtime = RUNTIME | {"spec": {**RUNTIME["spec"], "workerSpec": spec()}}
    of = lambda **worker: check(tmp_path, isvc({"runtime": "vllm"}, workerSpec=worker), runtime, POLICY)
    assert of() == [] and of(automountServiceAccountToken=False) == []
    assert {f.rule for f in of(hostNetwork=True, volumes=[{"name": "r", "hostPath": {"path": "/"}}])} == {"B011", "B013"}
    assert [(f.rule, "predictor.workerSpec" in f.evidence) for f in of(initContainers=[{"name": "i", "image": "x/i:1.0.0", **BAD}])] == [("B010", True)]
    assert [f.rule for f in of(automountServiceAccountToken=True)] == ["B020"]
    assert "B010" in {f.rule for f in of(containers=[box(change=BAD)])}


LIB = doc("argoproj.io/v1alpha1", "WorkflowTemplate", flow(), name="lib")
CLUSTER_LIB = doc("argoproj.io/v1alpha1", "ClusterWorkflowTemplate", flow(), name="lib")
uses_lib = lambda ref=None, meta=None, **more: doc("argoproj.io/v1alpha1", "Workflow", {"workflowTemplateRef": {"name": "lib", **(ref or {})}, **more}, **(meta or {}))


@pytest.mark.parametrize("more", [{"podSpecPatch": '{"hostPID":true}'}, {"templateDefaults": {"podSpecPatch": '{"hostPID":true}'}}, {"serviceAccountName": "admin"}, {"automountServiceAccountToken": True},
                                  {"podMetadata": {"labels": {"app": "other"}}}, {"securityContext": {"runAsUser": 0}}], ids=lambda m: next(iter(m)))
def test_a_workflow_that_changes_the_pods_of_a_template_goes_to_a_person(tmp_path, more):
    by_step = argo({"steps": [[{"name": "s", "templateRef": {"name": "lib", "template": "build"}}]]}, **more)
    for d in (uses_lib(**more), by_step):
        f = check(tmp_path, d, LIB, POLICY)
        assert [(x.rule, x.severity) for x in f] == [("B028", MED)] and next(iter(more)) in f[0].evidence and "lib" in f[0].evidence


def test_a_workflow_that_only_uses_a_template_passes(tmp_path):
    assert check(tmp_path, uses_lib(automountServiceAccountToken=False, securityContext={"runAsNonRoot": True}, arguments={"parameters": [{"name": "a", "value": "b"}]}, volumes=[{"name": "v", "emptyDir": {}}]), LIB, POLICY) == []


def test_a_step_from_a_template_gets_the_host_settings_of_the_workflow(tmp_path):
    of = lambda **more: [f.rule for f in check(tmp_path, argo({"steps": [[{"name": "s", "templateRef": {"name": "lib", "template": "build"}}]]}, **more), LIB, POLICY)]
    assert of(hostNetwork=True) == ["B028"] and of(volumes=[{"name": "v", "hostPath": {"path": "/"}}]) == ["B028"] and of(volumes=[{"name": "v", "emptyDir": {}}]) == []


def test_a_cluster_template_is_checked_in_the_namespace_that_runs_it(tmp_path):
    prod = uses_lib({"clusterScope": True}, {"namespace": "prod"})
    there = POLICY | {"metadata": {"name": "p", "namespace": "prod"}}
    f = check(tmp_path, CLUSTER_LIB, prod, POLICY)
    assert [(x.rule, "prod" in x.evidence) for x in f] == [("B017", True)]
    assert check(tmp_path, CLUSTER_LIB, prod, there) == []
    # another template between the two
    middle = doc("argoproj.io/v1alpha1", "ClusterWorkflowTemplate", {"templates": [{"name": "m", "steps": [[{"name": "s", "templateRef": {"name": "lib", "template": "build", "clusterScope": True}}]]}]}, name="mid")
    through = uses_lib({"name": "mid", "clusterScope": True}, {"namespace": "prod"})
    assert {x.rule for x in check(tmp_path, CLUSTER_LIB, middle, through, POLICY)} == {"B017"} and check(tmp_path, CLUSTER_LIB, middle, through, there) == []
    assert [(x.rule, "ClusterWorkflowTemplate/lib" in x.evidence) for x in check(tmp_path, CLUSTER_LIB, POLICY)] == [("B028", True)]  # nobody says where it runs


def test_a_reference_is_met_only_by_the_kind_that_it_names(tmp_path):
    assert [f.rule for f in check(tmp_path, uses_lib({"clusterScope": True}), LIB, POLICY)] == ["B028"]
    assert "B028" in {f.rule for f in check(tmp_path, uses_lib(), CLUSTER_LIB, POLICY)}
    assert [f.rule for f in check(tmp_path, isvc({"runtime": "lib"}), LIB, POLICY)] == ["B028"]


def test_a_patch_that_weakens_a_container_is_reported(tmp_path):
    of = lambda p, **more: {f.rule for f in check(tmp_path, argo({"container": box("main")}, podSpecPatch=p if isinstance(p, str) else json.dumps(p), **more), POLICY)}
    main = lambda **sc: {"containers": [{"name": "main", "securityContext": sc}]}
    assert of(main(runAsNonRoot=False)) == of(main(runAsUser=0)) == {"B006"} and of(main(allowPrivilegeEscalation=True)) == {"B022"} and of(main(readOnlyRootFilesystem=False)) == {"B024"}
    assert of({"containers": [{"name": "main", "securityContext": None}]}) == of('{"containers":[{"name":"main","$patch":"delete"}]}') == {"B028"}
    assert of({"containers": [{"name": "main", "resources": {"limits": {"memory": "1Gi"}}, "securityContext": {"runAsUser": 1000}}]}) == set()


def test_a_container_that_takes_back_what_the_pod_requires_is_found(tmp_path):
    c = box(change={"securityContext": SAFE["securityContext"] | {"runAsNonRoot": False}})
    d = doc("v1", "Pod", {"automountServiceAccountToken": False, "securityContext": {"runAsNonRoot": True}, "containers": [c]})
    assert [f.rule for f in check(tmp_path, d, POLICY)] == ["B006"]


def test_normal_forms_of_argo_have_no_finding_that_is_not_true(tmp_path):
    by = lambda labels: doc("networking.k8s.io/v1", "NetworkPolicy", {"podSelector": {"matchLabels": labels}, "policyTypes": ["Egress"]})
    assert check(tmp_path, argo({"container": box()}, templateDefaults={"metadata": {"labels": {"app": "a"}}}), by({"app": "a"})) == []
    bare = box(change={"securityContext": {k: v for k, v in SAFE["securityContext"].items() if k != "runAsNonRoot"}})
    assert check(tmp_path, argo({"container": bare}, securityContext={"runAsNonRoot": True}, podSpecPatch='{"securityContext":{"fsGroup":1}}'), POLICY) == []
    assert check(tmp_path, uses_lib(), LIB, by({"workflows.argoproj.io/workflow": "w"})) == []
    assert [f.rule for f in check(tmp_path, uses_lib(), LIB, by({"workflows.argoproj.io/workflow": "other"}))] == ["B017"]


@pytest.mark.parametrize("api,kind,body,label", [("ray.io/v1", "RayCluster", ray(), "ray.io/cluster"), ("kubeflow.org/v1", "PyTorchJob", replicas("pytorchReplicaSpecs")(), "training.kubeflow.org/job-name"),
                                                ("argoproj.io/v1alpha1", "Workflow", flow(), "workflows.argoproj.io/workflow")], ids=["ray", "kubeflow", "argo"])
def test_a_policy_can_select_by_the_label_of_the_controller(tmp_path, api, kind, body, label):
    by = lambda name: doc("networking.k8s.io/v1", "NetworkPolicy", {"podSelector": {"matchLabels": {label: name}}, "policyTypes": ["Egress"]})
    assert check(tmp_path, doc(api, kind, body), by("w")) == [] and {f.rule for f in check(tmp_path, doc(api, kind, body), by("other"))} == {"B017"}


def test_ephemeral_containers_and_the_volumes_of_an_argo_template_are_checked(tmp_path):
    d = doc("v1", "Pod", spec() | {"ephemeralContainers": [box("debug", BAD)]})
    assert [f.rule for f in check(tmp_path, d, POLICY) if "debug" in f.evidence and f.rule == "B010"] == ["B010"]
    assert [f.rule for f in check(tmp_path, argo({"container": box(), "volumes": [{"name": "v", "hostPath": {"path": "/"}}]}), POLICY)] == ["B013"]


# Whoever refers to a template may be the template itself, or another one that it refers to
def looping(name, to, **more):
    return doc("argoproj.io/v1alpha1", "WorkflowTemplate", flow(**more) | {"templates": [{"name": "loop", "steps": [[{"name": "s", "templateRef": {"name": to, "template": "build"}}]]}, {"name": "build", "container": box("")}]}, name=name)


@pytest.mark.parametrize("names", [["lib"], ["a", "b"], ["a", "b", "c"]], ids=["itself", "two", "three"])
def test_templates_that_only_refer_to_each_other_run_in_their_own_namespace(tmp_path, names):
    ring = lambda **more: [looping(n, to, podMetadata=None, **more) for n, to in zip(names, [*names[1:], names[0]])]
    assert check(tmp_path, *ring(), POLICY) == []
    assert [(x.rule, "default" in x.evidence) for x in check(tmp_path, *ring())] == [("B017", True)] * len(names)
    f = [x for x in check(tmp_path, *ring(automountServiceAccountToken=True), POLICY) if x.rule == "B020"]
    assert len(f) == len(names)


def test_a_template_that_refers_to_itself_changes_no_other_pods(tmp_path):
    assert check(tmp_path, looping("lib", "lib"), POLICY) == []
    # a cluster template is used by a template that refers to itself, and by a workflow in another namespace
    both = looping("lib", "lib") | {"metadata": {"name": "lib", "namespace": "x"}}
    both["spec"]["templates"].append({"name": "c", "steps": [[{"name": "s", "templateRef": {"name": "shared", "template": "build", "clusterScope": True}}]]})
    both["spec"].pop("podMetadata"), both["spec"].pop("automountServiceAccountToken")
    f = check(tmp_path, both, CLUSTER_LIB | {"metadata": {"name": "shared"}}, uses_lib({"name": "shared", "clusterScope": True}, {"namespace": "y"}))
    assert {x.evidence.split()[-1] for x in f if x.rule == "B017" and "/shared" in x.evidence} == {"x", "y"}


# ---------- limits, and the files next to the workloads ----------

def test_a_small_file_that_repeats_its_pods_does_not_stall_the_check(tmp_path):
    lines = ["a0: &a0 {containers: [{image: 'x/y:1', name: a}]}", *(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]" for i in range(1, 15))]
    (tmp_path / "bomb.yaml").write_text("\n".join(["apiVersion: example.com/v1", "kind: X", "metadata: {name: b}", *lines]))
    f = deployment_boundary.check(tmp_path)[0]
    assert len(f) < 5000 and [x.evidence for x in f if x.rule == "B028"] == [f"X/b: Pod 超过 {kubernetes_pods.MOST} 个，没有全部检查"]


def test_many_workflows_with_many_policies_do_not_stall_the_check():
    lib = doc("argoproj.io/v1alpha1", "WorkflowTemplate", flow() | {"templates": [{"name": f"t{i}", "container": box("")} for i in range(100)]}, name="lib")
    users = [doc("argoproj.io/v1alpha1", "Workflow", {"workflowTemplateRef": {"name": "lib"}}, name=f"w{i}") for i in range(300)]
    policies = [doc("networking.k8s.io/v1", "NetworkPolicy", {"podSelector": {}, "policyTypes": ["Egress"], "egress": []}, name=f"p{i}") for i in range(300)]
    start = time.perf_counter()
    assert deployment_boundary.kubernetes([(d, "f", "") for d in (lib, *users, *policies)]) == []
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("field", ["leaderTemplate", "workerTemplate"])
def test_an_empty_pod_next_to_a_readable_one_is_named(tmp_path, field):
    both = {"leaderTemplate": template(), "workerTemplate": template()}
    d = lambda **more: doc("leaderworkerset.x-k8s.io/v1", "LeaderWorkerSet", {"leaderWorkerTemplate": both | more})
    assert check(tmp_path, d(), POLICY) == []
    f = check(tmp_path, d(**{field: {"spec": {}}}), POLICY)
    assert [x.rule for x in f] == ["B028"] and field in f[0].evidence


QUIET = ["backstage.io/v1alpha1 Component", "kubelet.config.k8s.io/v1beta1 KubeletConfiguration", "apiserver.config.k8s.io/v1 EncryptionConfiguration", "audit.k8s.io/v1 Policy", "source.toolkit.fluxcd.io/v1 GitRepository",
         "source.toolkit.fluxcd.io/v1 HelmRepository", "secrets-store.csi.x-k8s.io/v1 SecretProviderClass", "secrets.hashicorp.com/v1beta1 VaultStaticSecret", "elbv2.k8s.aws/v1beta1 TargetGroupBinding",
         "networking.gke.io/v1 ManagedCertificate", "cloud.google.com/v1 BackendConfig", "configuration.konghq.com/v1 KongPlugin", "projectcontour.io/v1 HTTPProxy", "gateway.envoyproxy.io/v1alpha1 BackendTrafficPolicy",
         "gateway.kgateway.dev/v1alpha1 TrafficPolicy", "metallb.io/v1beta1 IPAddressPool", "route.openshift.io/v1 Route", "grafana.integreatly.org/v1beta1 GrafanaDashboard"]
# The same groups or tools, and these start containers or name them
LOUD = ["projectcontour.io/v1alpha1 ContourDeployment", "gateway.envoyproxy.io/v1alpha1 EnvoyProxy", "gateway.kgateway.dev/v1alpha1 GatewayParameters", "metallb.io/v1beta1 MetalLB", "grafana.integreatly.org/v1beta1 Grafana",
        "helm.toolkit.fluxcd.io/v2 HelmRelease", "kustomize.toolkit.fluxcd.io/v1 Kustomization", "skaffold/v4beta11 Config", "eksctl.io/v1alpha5 ClusterConfig", "argoproj.io/v1alpha1 AnalysisTemplate"]


def test_common_files_that_start_no_container_are_quiet_and_their_neighbours_are_not(tmp_path):
    assert check(tmp_path, *(doc(*x.split(), {}) for x in QUIET)) == []
    f = check(tmp_path, *(doc(*x.split(), {}) for x in LOUD))
    assert [(x.rule, x.evidence.split("/")[0]) for x in f] == [("B028", x.split()[1]) for x in LOUD]


kustomization = lambda **more: {"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization", **more}
DEPLOYMENT = doc("apps/v1", "Deployment", {"template": template()})
inline = lambda change: yaml.safe_dump(doc("apps/v1", "Deployment", change))


@pytest.mark.parametrize("more,says", [
    ({"resources": ["https://user:Zq7Kf93LmXw2@x.example/y"]}, "x.example"), ({"resources": ["github.com/org/repo//deploy?ref=v1"]}, "github.com"), ({"components": ["git@git.example.com:a/b.git"]}, "components"),
    ({"helmCharts": [{"name": "redis", "repo": "https://x.example"}]}, "redis"), ({"helmChartInflationGenerator": [{"chartName": "redis"}]}, "redis"), ({"generators": ["apiVersion: builtin\nkind: X\n"]}, "generators"),
    ({"patches": [{"target": {"kind": "Deployment"}, "patch": '[{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true}]'}]}, "patches[0]"),
    ({"patches": [{"patch": inline({"template": {"spec": {"securityContext": None}}})}]}, "patches[0]"), ({"patches": [{"patch": yaml.safe_dump(POLICY)}]}, "patches[0]"),
    ({"patchesJson6902": [{"target": {"kind": "Deployment"}, "path": "p.yaml"}]}, "patchesJson6902[0]")])
def test_what_kustomize_adds_from_elsewhere_goes_to_a_person(tmp_path, more, says):
    f = [x for x in check(tmp_path, kustomization(**more), DEPLOYMENT, POLICY) if x.rule != "SEC-url_password"]  # the check for secrets reads every file
    assert [(x.rule, x.severity) for x in f] == [("B028", MED)] and says in f[0].evidence and "Zq7Kf93LmXw2" not in f[0].evidence


def test_a_kustomization_with_local_files_is_quiet_and_an_inline_patch_is_read(tmp_path):
    local = kustomization(resources=["all.yaml", "../base", "base.d/a.yaml"], images=[{"name": "x/app", "newTag": "1.2.4"}], patches=[{"path": "p.yaml"}, {"patch": inline({"replicas": 3})}],
                          patchesStrategicMerge=["q.yaml", inline({"template": {"spec": {"containers": [{"name": "c", "resources": {"limits": {"cpu": "2"}}}]}}})])
    assert check(tmp_path, local, DEPLOYMENT, POLICY) == []
    bad = kustomization(patches=[{"patch": inline({"template": {"spec": {"hostNetwork": True, "containers": [{"name": "c", **BAD}]}}})}])
    f = check(tmp_path, bad, DEPLOYMENT, POLICY)
    assert {x.rule for x in f} == {"B010", "B011"} and all("patches[0]" in x.evidence for x in f)


@pytest.mark.parametrize("name", ["kustomization.yaml", "kustomization.yml"])
def test_a_kustomization_does_not_have_to_name_its_kind(tmp_path, name):
    (tmp_path / name).write_text(yaml.safe_dump({"resources": ["https://x.example/y"], "helmCharts": [{"name": "r"}]}))
    assert [f.rule for f in deployment_boundary.check(tmp_path)[0]] == ["B028", "B028"]
    assert [f["rule"] for f in repository_review.scan(tmp_path)["findings"]] == ["B028", "B028"]


@pytest.mark.parametrize("change", [{"podSelector": "x"}, {"podSelector": {"matchLabels": {"app": "a"}}, "egress": [5]}, {"podSelector": {"matchLabels": "x"}}], ids=["selector", "egress", "labels"])
def test_a_policy_of_another_shape_does_not_end_the_check(tmp_path, change):
    (tmp_path / "odd.yaml").write_text(yaml.safe_dump(doc("networking.k8s.io/v1", "NetworkPolicy", {"policyTypes": ["Egress"], **change}, namespace="x")))
    f = check(tmp_path, doc("apps/v1", "Deployment", {"template": template(BAD)}, namespace="x"))
    assert [x.file for x in f if x.rule == "B000"] == ["odd.yaml"] and "B010" in {x.rule for x in f}
    r = repository_review.scan(tmp_path)
    assert "B010" in {x["rule"] for x in r["findings"]} and "odd.yaml" in str(r["unchecked"])


def test_a_kustomization_in_a_kustomization_is_not_opened(tmp_path):
    text = yaml.safe_dump(kustomization(patches=[{"patch": inline({"template": template(BAD)})}]))
    for _ in range(7):
        rows = ["- patch: &a |", *("    " + line for line in text.splitlines()), *["- patch: *a"] * 6]
        text = "\n".join(["apiVersion: kustomize.config.k8s.io/v1beta1", "kind: Kustomization", "patches:", *rows, ""])
    (tmp_path / "kustomization.yaml").write_text(text)
    start = time.perf_counter()
    f = deployment_boundary.check(tmp_path)[0]
    assert time.perf_counter() - start < 2 and [(x.rule, x.severity) for x in f if x.rule[0] == "B"] == [("B028", MED)] * 7


def test_the_patches_of_a_kustomization_have_a_limit(tmp_path):
    change = "\n".join("    " + x for x in inline({"template": {"spec": {"containers": [{"name": f"c{i}", **BAD} for i in range(20)]}}}).splitlines())
    (tmp_path / "kustomization.yaml").write_text("\n".join(["patches:", "- patch: &a |", change, *["- patch: *a"] * 3000]))
    start = time.perf_counter()
    f = deployment_boundary.check(tmp_path)[0]
    assert time.perf_counter() - start < 5 and [f"超过 {kubernetes_pods.MOST} 个" in x.evidence for x in f if x.rule == "B028"] == [True] and "B010" in {x.rule for x in f}


ROOT = {"securityContext": {"runAsNonRoot": False, "runAsUser": 0}}


@pytest.mark.parametrize("pod,rule", [({"automountServiceAccountToken": True}, "B020"), ({"serviceAccountName": "admin"}, "B028"), ({"serviceAccount": "admin"}, "B028"), (ROOT, "B006"), ({"securityContext": {"runAsUser": 0}}, "B006")])
@pytest.mark.parametrize("more", [{}, {"containers": [{"name": "c"}]}], ids=["", "container"])
def test_a_patch_of_the_settings_of_a_pod_is_reported(tmp_path, pod, rule, more):
    for change in (inline({"template": {"spec": pod | more}}), yaml.safe_dump(doc("v1", "Pod", pod | more)), yaml.safe_dump(doc("batch/v1", "CronJob", {"jobTemplate": {"spec": {"template": {"spec": pod | more}}}})),
                   yaml.safe_dump(doc("serving.kserve.io/v1beta1", "InferenceService", {"predictor": pod | more}))):
        f = check(tmp_path, kustomization(patches=[{"patch": change}]), DEPLOYMENT, POLICY)
        assert [x.rule for x in f] == [rule] and "patches[0]" in f[0].evidence


@pytest.mark.parametrize("change", [{"template": {"metadata": {"labels": {"app": "b"}}}}, {"template": {"metadata": {"labels": {"app": "b"}}, "spec": {"containers": [{"name": "c"}]}}}])
def test_a_patch_of_the_labels_of_a_pod_goes_to_a_person(tmp_path, change):
    assert [x.rule for x in check(tmp_path, kustomization(patches=[{"patch": inline(change)}]), DEPLOYMENT, POLICY)] == ["B028"]


def test_a_patch_of_the_settings_of_a_workflow_goes_to_a_person(tmp_path):
    of = lambda change: [x.rule for x in check(tmp_path, kustomization(patches=[{"patch": yaml.safe_dump(doc("argoproj.io/v1alpha1", "Workflow", change))}]), DEPLOYMENT, POLICY)]
    assert of({"serviceAccountName": "admin"}) == of({"podSpecPatch": "hostNetwork: true"}) == ["B028"] and of({"ttlStrategy": {"secondsAfterCompletion": 60}}) == []


@pytest.mark.parametrize("change", [
    {"automountServiceAccountToken": False}, {"automountServiceAccountToken": False, "serviceAccountName": "web"}, {"securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "fsGroup": 1000}},
    {"nodeSelector": {"disk": "ssd"}}, {"containers": [{"name": "c", "image": "x/app:1.2.4"}]}], ids=["token", "account", "user", "node", "image"])
def test_a_patch_that_weakens_nothing_is_quiet(tmp_path, change):
    d = {"template": {"metadata": {"annotations": {"a": "b"}}, "spec": change}}
    assert check(tmp_path, kustomization(patches=[{"patch": inline(d)}]), DEPLOYMENT, POLICY) == []


def test_the_workers_of_kserve_as_root_are_reported(tmp_path):
    runtime = RUNTIME | {"spec": {**RUNTIME["spec"], "workerSpec": spec()}}
    assert [(x.rule, "predictor.workerSpec" in x.evidence) for x in check(tmp_path, isvc({"runtime": "vllm"}, workerSpec=ROOT), runtime, POLICY)] == [("B006", True)]


def doubling(n, text=""):
    return "\n".join([f"    apiVersion: apps/v1\n    kind: Deployment\n    metadata: {{name: w{text}}}\n    a0: &a0 []", *[f"    a{i + 1}: &a{i + 1} [*a{i}, *a{i}]" for i in range(n)]])


@pytest.mark.parametrize("rows", [["- &p", "  patch: |", doubling(15), *["- *p"] * 400], [x for i in range(100) for x in ("- patch: |", doubling(14, i))]])
def test_patches_without_a_pod_do_not_stall_the_check(tmp_path, rows):
    (tmp_path / "kustomization.yaml").write_text("\n".join(["patches:", *rows, ""]))
    start = time.perf_counter()
    f = deployment_boundary.check(tmp_path)[0]
    assert time.perf_counter() - start < 10 and any("没有全部检查" in x.evidence for x in f if x.rule == "B028")


def test_fifty_ordinary_patches_are_all_read(tmp_path):
    (tmp_path / "kustomization.yaml").write_text(yaml.safe_dump({"patches": [{"patch": inline({"replicas": i})} for i in range(50)]}))
    assert deployment_boundary.check(tmp_path)[0] == []


@pytest.mark.parametrize("egress", ["x", 5, [{"to": "x"}]])
def test_a_bad_policy_does_not_hide_a_workload_in_the_same_file(tmp_path, egress):
    odd = doc("networking.k8s.io/v1", "NetworkPolicy", {"podSelector": {"matchLabels": {"no": "one"}}, "policyTypes": ["Egress"], "egress": egress}, namespace="x")
    f = check(tmp_path, odd, doc("apps/v1", "Deployment", {"template": template(BAD)}, namespace="x"))
    assert {"B000", "B010"} <= {x.rule for x in f}


@pytest.mark.parametrize("entry,far", [("gitlab.corp.example/a/b.git", True), ("git.example.com/a/b//base", True), ("host.example:a/b.git", True), ("../base", False), ("./a.b/c.yaml", False), ("deploy.yaml", False)])
def test_a_resource_on_another_git_host_goes_to_a_person(tmp_path, entry, far):
    (tmp_path / "kustomization.yaml").write_text(yaml.safe_dump({"resources": [entry]}))
    assert [x.rule for x in deployment_boundary.check(tmp_path)[0]] == ["B028"] * far
