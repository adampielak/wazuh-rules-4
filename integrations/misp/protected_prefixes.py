"""Protected address space: strict loader and fail-closed membership checks.

CLI: protected_prefixes.py --drop FILE      stdin addresses -> stdout without protected ones
     protected_prefixes.py --white-list FILE  <white_list> lines for ossec.conf
Exit 2 and empty stdout when FILE cannot be loaded.
"""
import ipaddress
import sys


def load(path):
    nets = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            s = line.split('#', 1)[0].strip()
            if s:
                try:
                    nets.append(ipaddress.ip_network(s, strict=True))
                except ValueError as e:
                    raise ValueError(f'{path}:{n}: {e}')
    if not nets:
        raise ValueError(f'{path}: no prefixes')
    return nets


def is_protected(value, nets):
    # unparseable input is treated as protected (fail-closed)
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in nets)


def overlaps_protected(value, nets):
    """CIDR or 'a-b' range overlapping protected space; otherwise a single-address check."""
    try:
        if '-' in value and '/' not in value:
            a, b = (ipaddress.ip_address(x.strip()) for x in value.split('-', 1))
            cand = list(ipaddress.summarize_address_range(a, b))
        elif '/' in value:
            cand = [ipaddress.ip_network(value, strict=False)]
        else:
            return is_protected(value, nets)
    except (ValueError, TypeError):
        return True
    return any(c.version == n.version and c.overlaps(n) for c in cand for n in nets)


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] not in ('--drop', '--white-list'):
        sys.exit('usage: protected_prefixes.py --drop|--white-list PREFIXFILE')
    try:
        nets = load(sys.argv[2])
    except (OSError, ValueError) as e:
        print(f'protected_prefixes: {e}', file=sys.stderr)
        sys.exit(2)
    if sys.argv[1] == '--white-list':
        for n in nets:
            print(f'<white_list>{n}</white_list>')
    else:
        dropped = 0
        for line in sys.stdin:
            v = line.rstrip('\n')
            if not v:
                continue
            if overlaps_protected(v, nets):
                dropped += 1
            else:
                print(v)
        print(f'protected_prefixes: dropped {dropped}', file=sys.stderr)
