"""Red-blue round 3: each attack the red team reproduced, and the normal use the fix must still let through."""
import pytest

from component_trust import model_file_scan


# ---------- 1. K03 chat templates: filters with positional arguments ----------

@pytest.mark.parametrize("template", [
    "{{ [()]|map('attr', '_'~'_class_'~'_')|map('attr', '_'~'_base_'~'_')|list }}",
    "{{ [()]|groupby('_'~'_class_'~'_')|list }}",
    "{{ [()]|selectattr('_'~'_class_'~'_')|list }}",
    "{{ [()]|map('attr', 'role')|list }}",
    "{{ [()]|sort(attribute='__class__')|list }}",
    "{{ [()]|rejectattr('__class__')|list }}",
    "{{ [()]|map(*['attr', '__class__'])|list }}",
    "{{ [()]|map(**{'attribute': '__class__'})|list }}",
    "{{ x|unknownfilter }}",
    "{% if x is unknowntest %}{% endif %}",
])
def test_filter_arguments_cannot_reach_python_internals(template):
    assert model_file_scan.template_issue(template)


@pytest.mark.parametrize("template", [
    "{{ messages|map(attribute='content')|join('\\n') }}",
    "{{ messages|selectattr('role', 'equalto', 'user')|list|length }}",
    "{{ messages|rejectattr('role', 'equalto', 'system')|map(attribute='content')|list }}",
    "{% for g in messages|groupby('role') %}{{ g.grouper }}{% endfor %}",
    "{{ tools|sort(attribute='name')|map('tojson')|join(',') }}",
    "{{ messages|map('trim')|map('upper')|list }}",
    "{% if messages[0].content is string and messages is defined %}{{ messages[0].content|trim }}{% endif %}",
])
def test_normal_template_filters_pass(template):
    assert model_file_scan.template_issue(template) is None
