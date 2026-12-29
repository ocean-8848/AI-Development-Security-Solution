import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// The repository catalog intentionally uses a small, regular YAML subset.
// Keeping this reader local avoids adding a second site-builder dependency.
const entries = text =>
  text.split('\n').flatMap(line => {
    const m = line.match(/^\s*- \{([^}]+)\}\s*$/);
    if (!m) return [];
    const fields = {};
    for (const part of m[1].split(/,\s*(?=\w+:)/)) {
      const i = part.indexOf(':');
      if (i < 0) continue;
      fields[part.slice(0, i).trim()] = part
        .slice(i + 1)
        .trim()
        .replace(/^['"]|['"]$/g, '');
    }
    return [fields];
  });

export function loadCatalog(root) {
  const components = entries(readFileSync(join(root, 'catalog/components.yaml'), 'utf8'));
  const tools = entries(readFileSync(join(root, 'catalog/tools.yaml'), 'utf8'));
  return {
    components: Object.fromEntries(components.map(x => [x.id, x.name])),
    componentTools: Object.fromEntries(components.map(x => [x.id, x.tool])),
    tools: Object.fromEntries(tools.map(x => [x.name, x.purpose])),
  };
}
