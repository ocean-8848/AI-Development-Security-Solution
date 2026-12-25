"""Red-blue round 4: each attack the red team reproduced, and the normal use the fix must still let through."""
import pytest

from component_trust import model_file_scan


# ---------- 2. K03 chat templates: str.format and map with keywords ----------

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
