#!/usr/bin/env python3
"""Offline AST outbound review guard. No application imports or network access.

Policy lives in the Markdown inventory: exact module/function/primitive keys,
not occurrence counts. This is a review tripwire, not a Python sandbox.
"""
import argparse
import ast
from dataclasses import dataclass
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / 'docs/proxy-slots-outbound-inventory.md'


@dataclass(frozen=True)
class Site:
    module: str
    function: str
    primitive: str
    line: int

    @property
    def key(self):
        return (self.module, self.function, self.primitive)


def scan_source(source, module):
    tree = ast.parse(source, filename=module)
    sites = []

    class Visitor(ast.NodeVisitor):
        def __init__(self):
            self.scope = []
            self.aliases = {}

        def name(self, node):
            if isinstance(node, ast.Name):
                return self.aliases.get(node.id, node.id)
            if isinstance(node, ast.Attribute):
                return self.name(node.value) + '.' + node.attr
            if isinstance(node, ast.Call):
                return self.name(node.func) + '()'
            return ''

        def emit(self, node, primitive):
            sites.append(Site(module, '.'.join(self.scope) or '<module>', primitive, node.lineno))

        def visit_Import(self, node):
            for item in node.names:
                self.aliases[item.asname or item.name.split('.')[0]] = item.name if item.asname else item.name.split('.')[0]
                if 'runtime_info' in item.name or 'runtimeinfo' in item.name:
                    self.emit(node, 'runtime-info-import')

        def visit_ImportFrom(self, node):
            for item in node.names:
                name = (node.module or '') + '.' + item.name
                self.aliases[item.asname or item.name] = name
                if 'runtime_info' in name or 'runtimeinfo' in name:
                    self.emit(node, 'runtime-info-import')
                if item.name == '*' and (node.module or '').startswith(('urllib', 'socket', 'http', 'subprocess')):
                    self.emit(node, 'opaque-network-import')

        def scoped(self, node):
            old = self.aliases.copy()
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()
            self.aliases = old

        visit_FunctionDef = scoped
        visit_AsyncFunctionDef = scoped
        visit_ClassDef = scoped

        def visit_Assign(self, node):
            name = self.name(node.value)
            if name:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.aliases[target.id] = name
            self.generic_visit(node)

        def visit_Call(self, node):
            name = self.name(node.func)
            tail = name.rsplit('.', 1)[-1]
            primitive = None
            if name.startswith('urllib.request.') and tail in ('urlopen', 'build_opener', 'install_opener'):
                primitive = 'urllib.' + tail
            elif name.startswith('socket.') and tail in ('socket', 'create_connection', 'getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr'):
                primitive = name
            elif name.startswith('http.client.'):
                primitive = name
            elif name.startswith('subprocess.') and tail in ('run', 'Popen', 'call', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'):
                primitive = name
            elif tail in ('http_json', '_http_json', 'open_url', 'system_open', 'run_runtime_info'):
                primitive = 'seam.' + tail
            elif isinstance(node.func, ast.Name) and node.func.id == 'opener':
                primitive = 'opener.invoke'
            elif tail == 'open' and (('opener' in name.lower()) or name.startswith('_opener_for_request')):
                primitive = 'opener.open'
            elif tail in ('connect', 'connect_ex', 'sendto', 'sendmsg', 'request', 'urlopen'):
                primitive = 'candidate.' + tail
            if primitive:
                self.emit(node, primitive)
            self.generic_visit(node)

    Visitor().visit(tree)
    return sorted(sites, key=lambda s: (s.module, s.line, s.primitive))


def scan_tree(root):
    # Includes future production modules/subdirectories, excludes developer tools/tests.
    paths = sorted(root.rglob('*.py'))
    for path in paths:
        relative = path.relative_to(root)
        if any(part.startswith('.') or part in ('tests', 'scripts', '__pycache__', 'node_modules', 'venv') for part in relative.parts):
            continue
        if path.name.startswith('_test'):
            continue
        yield from scan_source(path.read_text(encoding='utf-8'), relative.as_posix())


def load_policy(path):
    policy = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if not line.startswith('| `'):
            continue
        cells = [cell.strip().strip('`') for cell in line.strip('|').split('|')]
        if len(cells) == 4:
            key = tuple(cells[:3])
            if key in policy:
                raise ValueError('duplicate inventory key: %r' % (key,))
            if cells[3] not in ('account', 'login', 'system', 'external-pinned', 'external', 'transport', 'opaque-runtime', 'developer'):
                raise ValueError('invalid classification: ' + cells[3])
            policy[key] = cells[3]
    return policy


def unclassified(sites, policy):
    return [site for site in sites if site.key not in policy]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--policy', type=Path, default=POLICY)
    parser.add_argument('--list', action='store_true', help='show every discovered callsite')
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        sites = list(scan_tree(args.root))
    except (OSError, SyntaxError, ValueError) as exc:
        print('Inventory error: %s' % exc, file=sys.stderr)
        return 2
    unknown = unclassified(sites, policy)
    for site in sites if args.list else unknown:
        print('%s:%d %s %s [%s]' % (site.module, site.line, site.function, site.primitive, policy.get(site.key, 'UNCLASSIFIED')))
    print('%d callsites; %d unclassified' % (len(sites), len(unknown)))
    return 1 if unknown else 0


if __name__ == '__main__':
    sys.exit(main())
