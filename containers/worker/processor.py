"""Fixed offline preview processor; never executes input instructions or code."""
import json
import sys

LIMIT = 256 * 1024


def reject(_):
    raise ValueError


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def main():
    payload = sys.stdin.buffer.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError
    depth = 0
    quoted = escaped = False
    for char in payload:
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char in (91, 123):
            depth += 1
            if depth > 17:
                raise ValueError
        elif char in (93, 125):
            depth -= 1
    value = json.loads(payload.decode('utf-8'), object_pairs_hook=unique, parse_constant=reject)
    if type(value) is not list or not 1 <= len(value) <= 128:
        raise ValueError
    compact = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    # UTF-8 encoding rejects lone surrogates, including escaped JSON surrogates.
    if len(compact.encode('utf-8')) > LIMIT:
        raise ValueError
    output = json.dumps({'version': '0.1', 'value': {'preview': compact[:4096]}},
                        ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')
    if len(output) > LIMIT:
        raise ValueError
    sys.stdout.buffer.write(output)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.exit(1)
