"""K03 chat templates: filters and methods that reach the inside of Python. Each attack here used to work. The normal use beside it must still pass."""

import pytest

from component_trust import model_file_scan


# ---------- K03 chat templates: filters with positional arguments ----------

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


# ---------- K03 chat templates: str.format and map with keywords ----------

@pytest.mark.parametrize("template", [
    "{{ ('{0.' ~ '_' ~ '_class_' ~ '_' ~ '.' ~ '_' ~ '_base_' ~ '_}').format(()) }}",
    "{{ ('{0.' ~ '_' ~ '_globals_' ~ '_}').format(fn) }}",
    "{{ [()]|map('groupby', 'mro', case_sensitive=False)|list }}",
    "{{ 'x'.format }}",
    "{{ x.format_map(y) }}",
    "{{ x['format'](1) }}",
    "{{ (x.y)(1) }}",
    "{{ x.y()() }}",
    "{{ raise_exception(*a) }}",
    "{{ [()]|map('attr', 'mro', default=1)|list }}",
])
def test_format_and_map_keyword_tricks(template):
    assert model_file_scan.template_issue(template)


@pytest.mark.parametrize("template", [
    "{{ message.content.split('</think>')[-1].lstrip('\\n') }}",
    "{% if message.content.startswith('<tool') and message.content.endswith('>') %}x{% endif %}",
    "{% for k, v in tool.function.parameters.properties.items() %}{{ k }}{% endfor %}",
    "{{ raise_exception('roles must alternate') }}",
    "{{ strftime_now('%d %b %Y') }}",
    "{% set ns = namespace(found=false) %}{{ loop.cycle('a', 'b') if loop is defined }}",
    "{{ messages|map(attribute='content')|map('trim')|join(' ') }}",
    "{{ message.get('content', '').strip().replace('\\r', '') }}",
])
def test_normal_method_calls_pass(template):
    assert model_file_scan.template_issue(template) is None
