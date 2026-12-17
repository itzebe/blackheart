"""Web bug classes: each rule fires on its twin and stays clean on the guarded form.

This is the acceptance bar for :mod:`blackheart.scan.web_packs`. The pack adds the
classes a Google-VRP-style web bounty pays for (XSS, CRLF/header injection, XXE,
prototype pollution, mass assignment, reflected CORS origins, JWT algorithm
confusion) on top of the per-language shapes the scanner already carries.
"""

import pytest

from blackheart.objectives import _OBJECTIVE_CATALOG
from blackheart.scan import rules_for, scan_text
from blackheart.scan.web_packs import WEB_RULES

# language, vulnerable twin, guarded twin, rule name
CASES = [
    ("JavaScript/TypeScript", "el.innerHTML = req.query.q;",
     "el.innerHTML = DOMPurify.sanitize(req.query.q);", "js-xss-innerhtml"),
    ("JavaScript/TypeScript", "document.write(location.search);",
     "document.write(encodeURIComponent(location.search));", "js-xss-document-write"),
    ("JavaScript/TypeScript", 'res.setHeader("X", req.headers.x);',
     'res.setHeader("X", encodeURIComponent(req.headers.x));', "js-crlf-header"),
    ("JavaScript/TypeScript", "_.merge({}, req.body);",
     "_.merge({}, req.body, { __proto__: null });", "js-prototype-pollution"),
    ("JavaScript/TypeScript", "Object.assign(user, req.body);",
     "Object.assign(user, req.body, { schema: s });", "js-mass-assignment"),
    ("JavaScript/TypeScript", 'res.setHeader("Access-Control-Allow-Origin", req.headers.origin);',
     'res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");',
     "js-cors-reflected-origin"),
    ("JavaScript/TypeScript", 'jwt.verify(t, k, { algorithms: ["none"] });',
     'jwt.verify(t, k, { algorithms: ["HS256"] });', "js-jwt-alg-none"),
    ("PHP", 'echo $_GET["x"];', 'echo htmlspecialchars($_GET["x"]);', "php-xss-echo"),
    ("PHP", 'header("Location: " . $url);', 'header("Location: " . urlencode($url));',
     "php-crlf-header"),
    ("PHP", "libxml_disable_entity_loader(false);", "libxml_disable_entity_loader(true);",
     "php-xxe"),
    ("Python", "jwt.decode(token, verify=False)",
     'jwt.decode(token, options={"verify_signature": True})', "py-jwt-no-verify"),
    ("Python", "etree.parse(x, resolve_entities=True)", "etree.parse(x)", "py-xxe"),
]


@pytest.mark.parametrize("language,vuln,guarded,rule", CASES)
def test_web_rule_fires_and_guarded_is_clean(language, vuln, guarded, rule):
    fired = {flag.rule for flag in scan_text(vuln, "x", language)}
    assert rule in fired, f"{rule} did not fire on the vulnerable twin"
    assert rule not in {flag.rule for flag in scan_text(guarded, "x", language)}, (
        f"{rule} fired on the guarded twin"
    )


def test_every_web_rule_is_registered_and_maps_to_a_category():
    for language, rules in WEB_RULES.items():
        registered = {rule.name for rule in rules_for(language)}
        for rule in rules:
            assert rule.name in registered, f"{rule.name} not in the {language} pack"
            assert rule.category in _OBJECTIVE_CATALOG


def test_web_pack_appends_to_the_existing_language_rules():
    names = {rule.name for rule in rules_for("JavaScript/TypeScript")}
    assert "js-sql-injection" in names  # an existing rule is preserved
    assert "js-xss-innerhtml" in names  # the web pack is appended, not replacing
