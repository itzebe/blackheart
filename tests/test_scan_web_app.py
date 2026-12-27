"""The wider web-application rule pack: every rule fires on its twin, not the guard.

Each case is a real source shape. The guarded twin differs only in the control
the rule names, so a rule that fires on both is a false positive and a rule that
fires on neither is a dead rule -- both fail here.
"""

from __future__ import annotations

import pytest

from blackheart.languages import names as language_names
from blackheart.objectives import _OBJECTIVE_CATALOG
from blackheart.scan.engine import scan_text
from blackheart.scan.web_app_packs import EXTRA_WEB_RULES

# (rule, language, vulnerable source, guarded source)
CASES: tuple[tuple[str, str, str, str], ...] = (
    ("js-dangerously-set-innerhtml", "JavaScript/TypeScript",
     "const a = <div dangerouslySetInnerHTML={{__html: bio}} />;",
     "const a = <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(bio)}} />;"),
    ("js-ssrf-fetch-user-url", "JavaScript/TypeScript",
     "const r = await fetch(req.query.url);",
     "const r = await fetch(new URL(req.query.url, base));"),
    ("js-path-traversal-fs", "JavaScript/TypeScript",
     "fs.readFile(req.query.path, cb);",
     "fs.readFile(path.basename(req.query.path), cb);"),
    ("js-nosql-injection", "JavaScript/TypeScript",
     "User.find({ $where: req.body.q });",
     "User.find({ $where: sanitize(req.body.q) });"),
    ("js-open-redirect-res", "JavaScript/TypeScript",
     "res.redirect(req.query.next);",
     "res.redirect('/home');"),
    ("js-eval-user-input", "JavaScript/TypeScript",
     "eval(req.body.code);",
     "JSON.parse(req.body.code);"),
    ("php-command-injection", "PHP",
     "system($_GET['cmd']);",
     "system(escapeshellarg($_GET['cmd']));"),
    ("php-sql-concat", "PHP",
     '$r = mysqli_query($c, "SELECT * FROM u WHERE id=" . $_GET[\'id\']);',
     '$stmt = $pdo->prepare("SELECT * FROM u WHERE id=?");'),
    ("php-file-include", "PHP",
     "include $_GET['page'];",
     "include basename($_GET['page']);"),
    ("php-unserialize-request", "PHP",
     "$o = unserialize($_POST['data']);",
     "$o = json_decode($_POST['data']);"),
    ("php-ssrf", "PHP",
     "$x = file_get_contents($_GET['url']);",
     "$x = file_get_contents('https://api.example/fixed');"),
    ("py-command-injection", "Python",
     "os.system(request.args['cmd'])",
     "os.system(shlex.quote(request.args['cmd']))"),
    ("py-sql-concat", "Python",
     'cur.execute("SELECT * FROM u WHERE id = \'%s\'" % uid)',
     'cur.execute("SELECT * FROM u WHERE id = %s", (uid,))'),
    ("py-path-from-request", "Python",
     "open(request.args['f'])",
     "open(secure_filename(request.args['f']))"),
    ("py-pickle-loads", "Python",
     "pickle.loads(blob)",
     "pickle.loads(blob, verify)"),
    ("py-yaml-unsafe-load", "Python",
     "yaml.load(doc)",
     "yaml.load(doc, Loader=yaml.SafeLoader)"),
    ("py-requests-verify-false", "Python",
     "requests.get(url, verify=False)",
     "requests.get(url, verify=True)"),
    ("py-ssti", "Python",
     "render_template_string(tpl)",
     "render_template('index.html', tpl=tpl)"),
    ("py-open-redirect", "Python",
     "return redirect(request.args['next'])",
     "return redirect(url_has_allowed_host(request.args['next']))"),
    ("java-objectinputstream", "Java",
     "ObjectInputStream in = new ObjectInputStream(req.getInputStream());",
     "ObjectInputStream in = new ObjectInputStream(new ValidatingObjectInputStream(req.getInputStream()));"),
    ("java-sql-concat", "Java",
     'stmt.executeQuery("SELECT * FROM u WHERE id=" + id);',
     'PreparedStatement ps = conn.prepareStatement("SELECT * FROM u WHERE id=?");'),
    ("java-xxe", "Java",
     "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();",
     'DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); f.setFeature("disallow-doctype-decl", true);'),
    ("java-command-injection", "Java",
     "Runtime.getRuntime().exec(cmd);",
     'new ProcessBuilder(List.of("ls"));'),
    ("java-path-traversal", "Java",
     'File f = new File(base + request.getParameter("f"));',
     'String p = new File(base + request.getParameter("f")).getCanonicalPath();'),
    ("ruby-command-injection", "Ruby",
     'system("ls #{params[:dir]}")',
     "system(Shellwords.escape(params[:dir]))"),
    ("ruby-sql-interpolation", "Ruby",
     'User.where("name = \'#{params[:n]}\'")',
     'User.where("name = ?", params[:n])'),
    ("ruby-yaml-load", "Ruby",
     "YAML.load(input)",
     "YAML.safe_load(input)"),
    ("ruby-mass-assignment", "Ruby",
     "params.require(:user).permit!",
     "params.require(:user).permit(:name)"),
    ("cs-sql-concat", "C#",
     'var cmd = new SqlCommand("SELECT * FROM u WHERE id=" + Request["id"], conn);',
     'cmd.Parameters.Add(new SqlParameter("@id", id));'),
    ("cs-deserialization", "C#",
     "var f = new BinaryFormatter();",
     "var f = new JsonSerializer();"),
    ("cs-path-traversal", "C#",
     'var p = Path.Combine(root, Request["file"]);',
     'var p = Path.Combine(root, Path.GetFileName(Request["file"]));'),
    ("cs-command-injection", "C#",
     'Process.Start(Request["cmd"]);',
     'Process.Start(new ProcessStartInfo("ls"));'),
    ("go-sql-concat", "Go",
     'db.Query(fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))',
     'db.Query("SELECT * FROM u WHERE id=?", id)'),
    ("go-command-injection", "Go",
     'exec.Command(r.URL.Query().Get("cmd"))',
     'exec.Command("ls", "-l")'),
    ("go-path-traversal", "Go",
     'os.Open(r.URL.Query().Get("f"))',
     'os.Open(filepath.Base(r.URL.Query().Get("f")))'),
    ("go-ssrf", "Go",
     'http.Get(r.URL.Query().Get("u"))',
     'http.Get("https://api.example/fixed")'),
    ("html-template-safe-filter", "HTML/Templates",
     "{{ user.bio | safe }}",
     "{{ user.bio | escape }}"),
    ("html-jinja-autoescape-off", "HTML/Templates",
     "env = Environment(autoescape=False)",
     "env = Environment(autoescape=True)"),
    ("html-blade-unescaped", "HTML/Templates",
     "{!! $bio !!}",
     "{{ $bio }}"),
    ("html-erb-raw", "HTML/Templates",
     "<%= raw @bio %>",
     "<%= h @bio %>"),
    ("html-ruby-html-safe", "HTML/Templates",
     "<%= @bio.html_safe %>",
     "<%= sanitize(@bio) %>"),
    ("html-razor-raw", "HTML/Templates",
     "@Html.Raw(Model.Bio)",
     "@Html.Encode(Model.Bio)"),
    ("html-go-template-html", "HTML/Templates",
     "t := template.HTML(bio)",
     "t := template.HTMLEscapeString(bio)"),
    ("html-django-mark-safe", "HTML/Templates",
     "mark_safe(bio)",
     "escape(bio)"),
    ("html-angular-bypass", "HTML/Templates",
     "this.sanitizer.bypassSecurityTrustHtml(html)",
     "this.sanitizer.sanitize(html)"),
    ("html-vue-v-html", "HTML/Templates",
     '<div v-html="bio"></div>',
     '<div v-text="bio"></div>'),
    ("html-handlebars-triple", "HTML/Templates",
     "<div>{{{bio}}}</div>",
     "<div>{{bio}}</div>"),
    ("html-jsp-scriptlet-request", "HTML/Templates",
     '<%= request.getParameter("q") %>',
     '<c:out value="${param.q}"/>'),
)


@pytest.mark.parametrize("rule,language,vulnerable,guarded", CASES)
def test_the_rule_fires_on_the_vulnerable_twin_and_not_the_guard(
        rule, language, vulnerable, guarded):
    fired = {flag.rule for flag in scan_text(vulnerable, f"fixture{_ext(language)}", language)}
    assert rule in fired, f"{rule} did not fire on {vulnerable!r}"
    clean = {flag.rule for flag in scan_text(guarded, f"fixture{_ext(language)}", language)}
    assert rule not in clean, f"{rule} fired on the guarded twin {guarded!r}"


def _ext(language: str) -> str:
    return {
        "JavaScript/TypeScript": ".js", "PHP": ".php", "Python": ".py",
        "Java": ".java", "Ruby": ".rb", "C#": ".cs", "Go": ".go",
        "HTML/Templates": ".html",
    }[language]


def test_every_extra_rule_is_covered_by_a_case():
    covered = {rule for rule, *_ in CASES}
    declared = {rule.name for rules in EXTRA_WEB_RULES.values() for rule in rules}
    assert declared == covered


def test_every_rule_maps_to_a_modelled_category_and_a_registered_language():
    registered = set(language_names())
    for language, rules in EXTRA_WEB_RULES.items():
        assert language in registered, f"{language} has no registry entry"
        for rule in rules:
            assert rule.category in _OBJECTIVE_CATALOG, rule.name
            assert rule.languages == (language,), rule.name


def test_a_template_file_is_scanned_as_a_template_not_as_generic_text(tmp_path):
    from blackheart.scan.engine import scan_tree

    (tmp_path / "page.html").write_text("<div>{{{bio}}}</div>\n", encoding="utf-8")
    report = scan_tree(tmp_path)
    rules = {flag.rule for flag in report.flags}
    assert "html-handlebars-triple" in rules
    assert "HTML/Templates" in report.scanned_languages
