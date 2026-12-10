"""Decision sequence shared by the isolated CrowdSec acceptance runs."""
import json


def decision_ids(value, reason):
    if isinstance(value, dict):
        if value.get('scenario') == reason and 'id' in value:
            yield value['id']
        for child in value.values():
            yield from decision_ids(child, reason)
    elif isinstance(value, list):
        for child in value:
            yield from decision_ids(child, reason)


def check_duplicate_decisions(cli, pull, wait_banned, wait_allowed, ip, reason):
    """Each pull mode uses its own key, distinct from the plugin's key."""
    def add(duration):
        cli('decisions', 'add', '--ip', ip, '--duration', duration, '--reason', reason)

    def stream(stage, startup, default_new=(), default_deleted=(), new=(), deleted=()):
        def select(response, field):
            return sorted(row['id'] for row in response[field] if row['scenario'] == reason)

        for dedup in (True, False):
            response = pull(startup, dedup)
            actual = {field: select(response, field) for field in ('new', 'deleted')}
            print(f'Decision stream {stage} startup={startup} dedup={dedup}: {json.dumps(actual)}', flush=True)
            # Since v1.7.8 repeats deletions for a two-second overlap, a later
            # poll can re-deliver a previously observed ID.
            expected_new = default_new if dedup else new
            expected_deleted = default_deleted if dedup else deleted
            assert actual['new'] == sorted(expected_new), (stage, dedup, actual)
            assert set(expected_deleted) <= set(actual['deleted']), (stage, dedup, actual)
            if stage == 'delete older ID':
                assert actual['deleted'] == sorted(expected_deleted), (stage, dedup, actual)

    def ids():
        return set(decision_ids(json.loads(cli('decisions', 'list', '-o', 'json')), reason))

    stream('initial', True)
    add('5m')
    a, = ids()
    stream('first', False, default_new=(a,), new=(a,))
    wait_banned({a})

    add('10m')
    b, = ids() - {a}
    stream('second', False, default_new=(b,), new=(b,))
    stream('both active', True, default_new=(b,), new=(a, b))
    wait_banned({a, b})

    cli('decisions', 'delete', '--id', str(a))
    stream('delete older ID', False, deleted=(a,))
    assert ids() == {b}
    wait_banned({b})

    cli('decisions', 'delete', '--ip', ip)
    stream('delete by IP', False, default_deleted=(b,), deleted=(b,))
    assert not ids()
    wait_allowed()

    # Reverse the order to detect a cache that only stores the latest BAN.
    # The two observers already proved the new/deleted wire-level difference.
    add('5m')
    a, = ids()
    wait_banned({a})
    add('10m')
    b, = ids() - {a}
    wait_banned({a, b})
    cli('decisions', 'delete', '--id', str(b))
    wait_banned({a})
    cli('decisions', 'delete', '--ip', ip)
    wait_allowed()
