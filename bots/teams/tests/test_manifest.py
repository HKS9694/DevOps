import json
import zipfile

import pytest

from make_manifest import build_manifest, main

APP = "22222222-2222-2222-2222-222222222222"
ARGS = dict(developer="Acme IT", website="https://acme.example", privacy="https://acme.example/p",
            terms="https://acme.example/t")


def test_manifest_is_a_personal_scope_bot_with_the_customers_app_id():
    m = build_manifest(APP.upper(), **ARGS)
    assert m["id"] == APP and m["bots"][0]["botId"] == APP
    assert m["bots"][0]["scopes"] == ["personal"]                # no channels, no group chats
    assert m["manifestVersion"] == "1.17" and m["icons"] == {"outline": "outline.png", "color": "color.png"}
    assert "webApplicationInfo" not in m and m["validDomains"] == []
    assert "{{" not in json.dumps(m)


def test_values_cannot_break_the_json():
    m = build_manifest(APP, developer='Acme "IT" \\ Ltd', website="https://a.example",
                       privacy="https://a.example/p", terms="https://a.example/t")
    assert m["developer"]["name"] == 'Acme "IT" \\ Ltd'


@pytest.mark.parametrize("kw", [dict(app_id="not-a-guid"), dict(app_id=APP, website="http://insecure.example"),
                                dict(app_id=APP, privacy="javascript:alert(1)")])
def test_bad_inputs_are_refused(kw):
    args = {**ARGS, **{k: v for k, v in kw.items() if k != "app_id"}}
    with pytest.raises(ValueError):
        build_manifest(kw["app_id"], **args)


def test_package_contains_manifest_and_valid_png_icons(tmp_path):
    out = tmp_path / "pkg.zip"
    assert main(["--app-id", APP, "--developer", "Acme", "--website", "https://a.example",
                 "--privacy", "https://a.example/p", "--terms", "https://a.example/t",
                 "--out", str(out)]) == 0
    with zipfile.ZipFile(out) as z:
        assert sorted(z.namelist()) == ["color.png", "manifest.json", "outline.png"]
        assert json.loads(z.read("manifest.json"))["id"] == APP
        for name, size in (("color.png", 192), ("outline.png", 32)):
            data = z.read(name)
            assert data[:8] == b"\x89PNG\r\n\x1a\n" and int.from_bytes(data[16:20], "big") == size
