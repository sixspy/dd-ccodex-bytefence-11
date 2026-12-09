from backend.bytefence.cut_registry import MODULES, all_cuts
from backend.bytefence.codec.pad_lie import canonical_pad_lie_hex


def test_fifteen_cuts_registered():
    book = all_cuts()
    assert len(book) == 15
    assert [item["cut"] for item in book] == list(range(1, 16))


def test_each_cut_pending(authed):
    client, headers = authed
    for mod in MODULES:
        if mod.CUT_NO == 15:
            response = client.post(mod.PATH, headers=headers, json={})
        elif mod.CUT_NO == 10:
            response = client.post(mod.PATH, headers=headers, json={"session_code": "DEC-2508A"})
        elif mod.CUT_NO == 14:
            response = client.post(
                mod.PATH,
                headers=headers,
                json={"session_code": "DEC-2508A", "last_block": 2},
            )
        elif mod.CUT_NO in (12, 13):
            response = client.post(
                mod.PATH,
                headers=headers,
                json={"session_code": "DEC-2508A", "stream_id": "cut-test"},
            )
        elif mod.CUT_NO == 2:
            response = client.post(
                mod.PATH,
                headers=headers,
                json={"session_code": "DEC-2508A", "hex_body": "42414430"},
            )
        elif mod.CUT_NO == 11:
            # 切口 11 已落地为甲路径守卫：不再是 pending 空桩。
            response = client.post(
                mod.PATH,
                headers=headers,
                json={"session_code": "DEC-2508A", "hex_body": canonical_pad_lie_hex()},
            )
            assert response.status_code == 200, mod.PATH
            data = response.json()
            assert data.get("pending") is False
            assert data.get("wrote") is False
            assert data.get("lane") == "A"
            assert data.get("outcome") == "REFUSED_IN_PLACE"
            assert data.get("jump_allowed") is False
            assert data["official_delta"] == 0
            continue
        else:
            response = client.post(
                mod.PATH,
                headers=headers,
                json={"session_code": "DEC-2508A", "hex_body": "424630320100"},
            )
        assert response.status_code == 200, mod.PATH
        data = response.json()
        assert data.get("pending") is True
        assert data.get("wrote") is False