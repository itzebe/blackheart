"""Execute a declarative reproduction in a breadth language's own runtime.

The JS/TS path derives a model and a witness; the other breadth languages get a
*declarative* reproduction instead (the shape ``fork-repro`` already uses): the
operator supplies the source, the class and the steps, and this adapter renders
a harness in the language's own runtime, runs it, and reports whether the
invariant that fired (``sum(balances) == total`` for ``conservation``, or supply
inflation for ``supply-authorization``) breaks. A class whose constructor
requires arguments is constructed with defaults, and the total field is
auto-detected (``total``/``total_supply``/``totalSupply``/``supply``).

It is honest about every way it can fail:

* ``UNAVAILABLE``  -- the language runtime is not installed on this host.
* ``UNMODELLED``   -- the source is missing or the spec names no class.
* ``INCOMPLETE``   -- the runtime ran but produced no verdict.
* ``REPRODUCED``   -- the real class broke the invariant that fired.
* ``FAIL``         -- the real class held the invariant.

A ``REPRODUCED`` here is a reproduction on the source, not a priced finding.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LANGUAGES = ("python", "ruby", "php", "java", "csharp", "cairo", "move")
_RUNTIMES = {"python": ("python3", "python"), "ruby": ("ruby",), "php": ("php",),
             "java": ("java",), "csharp": ("mono",)}
_EXT = {"python": ".py", "ruby": ".rb", "php": ".php", "java": ".java",
        "csharp": ".cs"}


@dataclass(frozen=True)
class LanguageReproSpec:
    language: str
    source: str
    class_name: str
    steps: tuple[dict[str, Any], ...] = ()
    accounts: tuple[str, ...] = ("alice", "bob")
    initial: int = 100
    balances_field: str = "balances"
    total_field: str = "total"
    invariant: str = "conservation"
    dialect: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LanguageReproSpec":
        steps = tuple({"action": str(s.get("action", "")),
                       "args": list(s.get("args", []))}
                      for s in data.get("steps", []))
        language = str(data.get("language", "")).lower()
        dialect = str(data.get("dialect", "")).lower()
        # ``sui`` is a dialect of Move, not a language of its own; a spec may spell
        # either the language or the dialect.
        if language == "sui":
            language, dialect = "move", "sui"
        return cls(
            language=language,
            source=str(data.get("source", "")),
            class_name=str(data.get("class_name") or data.get("class") or ""),
            steps=steps,
            accounts=tuple(data.get("accounts") or ("alice", "bob")),
            initial=int(data.get("initial", 100)),
            balances_field=str(data.get("balances_field", "balances")),
            total_field=str(data.get("total_field", "total")),
            invariant=str(data.get("invariant", "conservation")),
            dialect=dialect,
        )

    def to_dict(self) -> dict:
        return {"language": self.language, "source": self.source,
                "class_name": self.class_name, "steps": list(self.steps),
                "dialect": self.dialect,
                "accounts": list(self.accounts), "initial": self.initial,
                "balances_field": self.balances_field,
                "total_field": self.total_field, "invariant": self.invariant}


@dataclass
class LangReproOutcome:
    status: str
    detail: str = ""
    observed: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail,
                "observed": dict(self.observed)}


_PY = """\
import importlib.util, json, sys, inspect
SOURCE = __SOURCE__
CLASS = __CLASS__
ACCOUNTS = __ACCOUNTS__
INITIAL = __INITIAL__
BAL = __BAL__
TOT = __TOT__
INVARIANT = __INVARIANT__
STEPS = __STEPS__
spec = importlib.util.spec_from_file_location("target", SOURCE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
Cls = getattr(mod, CLASS, None)
if Cls is None:
    print("ERROR class " + CLASS + " is not exported"); sys.exit(3)

def _construct(cls):
    try:
        return cls()
    except TypeError:
        args = []
        for p in list(inspect.signature(cls.__init__).parameters.values())[1:]:
            if p.default is not inspect._empty or p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
                continue
            args.append("" if getattr(p, "annotation", None) is str else 0)
        return cls(*args)

inst = _construct(Cls)

def _pick(obj, names):
    for name in names:
        try:
            value = getattr(obj, name)
        except Exception:
            continue
        if not callable(value):
            return name
    return None

BALN = _pick(inst, (BAL, "balances"))
if BALN is None:
    print("ERROR no reachable balances field"); sys.exit(3)
TOTN = _pick(inst, (TOT, "total", "total_supply", "totalSupply", "supply"))
b = getattr(inst, BALN)
if not isinstance(b, dict):
    print("ERROR balances field is not a dict"); sys.exit(3)
b.clear()
for a in ACCOUNTS:
    b[a] = INITIAL
if TOTN is not None:
    try:
        setattr(inst, TOTN, INITIAL * len(ACCOUNTS))
    except Exception:
        pass

def _total():
    return getattr(inst, TOTN) if TOTN else None

before = sum(getattr(inst, BALN).values())
before_total = _total()
for op in STEPS:
    fn = getattr(inst, op["action"], None)
    if fn is None:
        print("ERROR method " + op["action"] + " is not defined"); sys.exit(3)
    try:
        fn(*op["args"])
    except Exception:
        pass
after = sum(getattr(inst, BALN).values())
after_total = _total()
if INVARIANT.startswith("supply"):
    broke = (after_total is not None and before_total is not None
             and after_total != before_total)
else:
    broke = after_total is not None and after != after_total
payload = json.dumps({"before": before, "after": after, "total": after_total,
                      "invariant": INVARIANT})
print(("REPRODUCED " if broke else "FAIL ") + payload)
"""

_RB = """\
require 'json'
require __SOURCE__
Cls = Object.const_get(__CLASS__)
BAL = __BAL__
TOT = __TOT__
INVARIANT = __INVARIANT__
ACCOUNTS = __ACCOUNTS__
INITIAL = __INITIAL__
STEPS = __STEPS__

TOTAL_CANDIDATES = [TOT, "total", "total_supply", "totalSupply", "supply"]

def ivar(inst, name)
  inst.instance_variable_defined?("@#{name}") ? inst.instance_variable_get("@#{name}") : nil
end

def total_field(inst)
  TOTAL_CANDIDATES.each do |f|
    return f if inst.instance_variable_defined?("@#{f}")
  end
  nil
end

inst = begin
  Cls.new
rescue ArgumentError
  begin
    Cls.new("", 0, 0)
  rescue ArgumentError
    Cls.new("", 0)
  end
end
b = ivar(inst, BAL)
if b.nil?
  puts "ERROR no reachable balances field"
  exit 3
end
ACCOUNTS.each { |a| b[a] = INITIAL }
tf = total_field(inst)
inst.instance_variable_set("@#{tf}", INITIAL * ACCOUNTS.length) unless tf.nil?
before = b.values.sum
before_total = tf.nil? ? nil : ivar(inst, tf)
STEPS.each do |op|
  begin
    inst.send(op["action"], *op["args"])
  rescue StandardError
  end
end
after = ivar(inst, BAL).values.sum
after_total = tf.nil? ? nil : ivar(inst, tf)
if INVARIANT.start_with?("supply")
  broke = !after_total.nil? && !before_total.nil? && after_total != before_total
else
  broke = !after_total.nil? && after != after_total
end
payload = JSON.generate({"before" => before, "after" => after, "total" => after_total, "invariant" => INVARIANT})
puts((broke ? "REPRODUCED " : "FAIL ") + payload)
"""

_PHP = """\
<?php
require __SOURCE__;
$cls = __CLASS__;
$bal = __BAL__;
$tot = __TOT__;
$invariant = __INVARIANT__;
$accounts = __ACCOUNTS__;
$initial = __INITIAL__;
$steps = __STEPS__;

function total_field($inst, $tot) {
    foreach (array($tot, "total", "total_supply", "totalSupply", "supply") as $f) {
        if (property_exists($inst, $f)) return $f;
    }
    return null;
}

$rc = new ReflectionClass($cls);
$ctor = $rc->getConstructor();
if ($ctor !== null && $ctor->getNumberOfRequiredParameters() > 0) {
    $args = array();
    foreach ($ctor->getParameters() as $p) {
        if ($p->isOptional()) continue;
        $t = $p->hasType() ? (string) $p->getType() : "";
        $args[] = ($t === "string") ? "" : 0;
    }
    $inst = $rc->newInstanceArgs($args);
} else {
    $inst = $rc->newInstance();
}
if (!property_exists($inst, $bal)) {
    echo "ERROR no reachable balances field\\n";
    exit(3);
}
$inst->$bal = array();
foreach ($accounts as $a) {
    $inst->$bal[$a] = $initial;
}
$tf = total_field($inst, $tot);
if ($tf !== null) {
    $inst->$tf = $initial * count($accounts);
}
$before = array_sum($inst->$bal);
$before_total = $tf === null ? null : $inst->$tf;
foreach ($steps as $op) {
    try {
        call_user_func_array(array($inst, $op["action"]), $op["args"]);
    } catch (Throwable $e) {
    }
}
$after = array_sum($inst->$bal);
$after_total = $tf === null ? null : $inst->$tf;
if (strpos($invariant, "supply") === 0) {
    $broke = $after_total !== null && $before_total !== null && $after_total != $before_total;
} else {
    $broke = $after_total !== null && $after != $after_total;
}
$payload = json_encode(array("before" => $before, "after" => $after, "total" => $after_total, "invariant" => $invariant));
echo ($broke ? "REPRODUCED " : "FAIL ") . $payload . "\\n";
"""


def _render(template: str, **values: str) -> str:
    for key, value in values.items():
        template = template.replace(f"__{key}__", value)
    return template


def _ruby_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    return "nil"


def _ruby_steps(steps) -> str:
    return "[" + ", ".join(
        '{"action" => ' + json.dumps(op["action"]) + ', "args" => ['
        + ", ".join(_ruby_value(a) for a in op["args"]) + "]}"
        for op in steps) + "]"


def _php_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    return "null"


def _php_array(values) -> str:
    return "array(" + ", ".join(_php_value(v) for v in values) + ")"


def _php_steps(steps) -> str:
    return "array(" + ", ".join(
        'array("action" => ' + json.dumps(op["action"]) + ', "args" => '
        + _php_array(op["args"]) + ")"
        for op in steps) + ")"


def _java_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    return "null"


def _java_steps(steps) -> str:
    return "new Object[][] {" + ", ".join(
        'new Object[] {' + json.dumps(op["action"]) + ', new Object[] {'
        + ", ".join(_java_value(a) for a in op["args"]) + "}}"
        for op in steps) + "}"


def render_harness(spec: LanguageReproSpec) -> str:
    """Render the harness that replays ``spec.steps`` in ``spec.language``."""
    source = Path(spec.source).expanduser().resolve()
    if not source.is_file():
        raise ValueError(f"source file not found: {spec.source!r}")
    source_lit = json.dumps(str(source))
    class_lit = json.dumps(spec.class_name)
    common = dict(SOURCE=source_lit, CLASS=class_lit, INITIAL=str(spec.initial),
                  BAL=json.dumps(spec.balances_field),
                  TOT=json.dumps(spec.total_field),
                  INVARIANT=json.dumps(spec.invariant))
    if spec.language == "python":
        return _render(_PY, ACCOUNTS=json.dumps(list(spec.accounts)),
                       STEPS=json.dumps(list(spec.steps)), **common)
    if spec.language == "ruby":
        return _render(_RB, ACCOUNTS=json.dumps(list(spec.accounts)),
                       STEPS=_ruby_steps(spec.steps), **common)
    if spec.language == "php":
        return _render(_PHP, ACCOUNTS=_php_array(spec.accounts),
                       STEPS=_php_steps(spec.steps), **common)
    if spec.language == "java":
        return _render(_JAVA,
                       ACCOUNTS="new String[] {" + ", ".join(
                           json.dumps(a) for a in spec.accounts) + "}",
                       OPS=_java_steps(spec.steps), **common)
    if spec.language == "csharp":
        return _render(_CS,
                       ACCOUNTS="new string[] {" + ", ".join(
                           json.dumps(a) for a in spec.accounts) + "}",
                       OPS=_java_steps(spec.steps), **common)
    raise ValueError(
        f"unsupported language {spec.language!r}; supported: {list(LANGUAGES)}")


def _runtime(language: str) -> str:
    """The interpreter for a language, installed if the policy allows.

    A missing runtime is the same setup fact as a missing engine: install it
    through the toolchain recipe (apt for the distro runtimes) and carry on,
    rather than returning UNAVAILABLE for a reason the operator must fix by hand.
    """
    for name in _RUNTIMES[language]:
        path = shutil.which(name)
        if path:
            return path
    from ..toolchain.ensure import auto_install_enabled, ensure_tool

    if not auto_install_enabled():
        return ""
    for name in _RUNTIMES[language]:
        if ensure_tool(name)["present"]:
            path = shutil.which(name)
            if path:
                return path
    return ""


def run_language_repro(spec: LanguageReproSpec, *, timeout: int = 30) -> LangReproOutcome:
    """Render and run a declarative reproduction in the language's runtime."""
    if spec.language not in LANGUAGES:
        return LangReproOutcome(
            "UNAVAILABLE",
            f"no reproduction adapter for {spec.language!r}; "
            f"supported: {list(LANGUAGES)}")
    if not spec.source or not spec.class_name:
        return LangReproOutcome("UNMODELLED", "the spec names no source or class")
    if spec.language == "java":
        return _run_java(spec, timeout=timeout)
    if spec.language == "csharp":
        return _run_csharp(spec, timeout=timeout)
    if spec.language == "cairo":
        from .cairo import run_cairo_repro

        return run_cairo_repro(spec)
    if spec.language == "move":
        from .move import run_move_repro

        return run_move_repro(spec)
    runtime = _runtime(spec.language)
    if not runtime:
        return LangReproOutcome(
            "UNAVAILABLE",
            f"the {spec.language} runtime is not installed on this host")
    try:
        harness = render_harness(spec)
    except ValueError as exc:
        return LangReproOutcome("UNMODELLED", str(exc))

    from ..ingest.source_model import source_authority

    with source_authority():
        with tempfile.TemporaryDirectory(prefix="blackheart-lang-repro-") as tmp:
            path = Path(tmp) / ("repro" + _EXT[spec.language])
            path.write_text(harness, encoding="utf-8")
            try:
                proc = subprocess.run([runtime, str(path)], capture_output=True,
                                      text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return LangReproOutcome("INCOMPLETE",
                                        f"{spec.language} timed out after {timeout}s")
            except OSError as exc:
                return LangReproOutcome("UNAVAILABLE",
                                        f"{spec.language} could not start: {exc}")

    return _outcome(spec.language, proc)


def parse_repro_output(label: str, proc: Any) -> LangReproOutcome:
    """Parse a harness's stdout into an outcome (REPRODUCED/FAIL/ERROR/INCOMPLETE)."""
    return _outcome(label, proc)


def _outcome(language: str, proc: Any) -> LangReproOutcome:
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    first = out.splitlines()[0] if out else ""
    if first.startswith("REPRODUCED"):
        return LangReproOutcome("REPRODUCED", first, _observed(first, "REPRODUCED"))
    if first.startswith("FAIL"):
        return LangReproOutcome("FAIL", first, _observed(first, "FAIL"))
    if first.startswith("ERROR"):
        return LangReproOutcome("UNMODELLED", first)
    return LangReproOutcome(
        "INCOMPLETE",
        f"{language} exited {proc.returncode}: "
        f"{(err or out or 'no output')[:300]}")


def _run_java(spec: LanguageReproSpec, *, timeout: int = 30) -> LangReproOutcome:
    javac = shutil.which("javac")
    java = shutil.which("java")
    if not javac or not java:
        return LangReproOutcome(
            "UNAVAILABLE", "the JDK (javac/java) is not installed on this host")
    source = Path(spec.source).expanduser().resolve()
    if not source.is_file():
        return LangReproOutcome("UNMODELLED",
                                f"source file not found: {spec.source!r}")
    try:
        harness = render_harness(spec)
    except ValueError as exc:
        return LangReproOutcome("UNMODELLED", str(exc))

    from ..ingest.source_model import source_authority

    with source_authority():
        with tempfile.TemporaryDirectory(prefix="blackheart-java-repro-") as tmp:
            root = Path(tmp)
            (root / "Repro.java").write_text(harness, encoding="utf-8")
            classes = root / "classes"
            classes.mkdir()
            try:
                comp = subprocess.run(
                    [javac, "-d", str(classes), str(source), str(root / "Repro.java")],
                    capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return LangReproOutcome("INCOMPLETE",
                                        f"javac timed out after {timeout}s")
            except OSError as exc:
                return LangReproOutcome("UNAVAILABLE", f"javac could not start: {exc}")
            if comp.returncode != 0:
                return LangReproOutcome(
                    "UNMODELLED",
                    f"javac failed: {(comp.stderr or comp.stdout or '')[:300]}")
            try:
                proc = subprocess.run([java, "-cp", str(classes), "Repro"],
                                      capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return LangReproOutcome("INCOMPLETE",
                                        f"java timed out after {timeout}s")
            except OSError as exc:
                return LangReproOutcome("UNAVAILABLE", f"java could not start: {exc}")
    return _outcome("java", proc)


def _run_csharp(spec: LanguageReproSpec, *, timeout: int = 30) -> LangReproOutcome:
    mcs = shutil.which("mcs") or shutil.which("csc")
    mono = shutil.which("mono")
    if not mcs or not mono:
        return LangReproOutcome(
            "UNAVAILABLE",
            "the C# toolchain (mcs/csc + mono) is not installed on this host")
    source = Path(spec.source).expanduser().resolve()
    if not source.is_file():
        return LangReproOutcome("UNMODELLED",
                                f"source file not found: {spec.source!r}")
    try:
        harness = render_harness(spec)
    except ValueError as exc:
        return LangReproOutcome("UNMODELLED", str(exc))

    from ..ingest.source_model import source_authority

    with source_authority():
        with tempfile.TemporaryDirectory(prefix="blackheart-csharp-repro-") as tmp:
            root = Path(tmp)
            (root / "Repro.cs").write_text(harness, encoding="utf-8")
            exe = root / "repro.exe"
            try:
                comp = subprocess.run(
                    [mcs, "-out:" + str(exe), str(source), str(root / "Repro.cs")],
                    capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return LangReproOutcome("INCOMPLETE",
                                        f"mcs timed out after {timeout}s")
            except OSError as exc:
                return LangReproOutcome("UNAVAILABLE", f"mcs could not start: {exc}")
            if comp.returncode != 0:
                return LangReproOutcome(
                    "UNMODELLED",
                    f"mcs failed: {(comp.stderr or comp.stdout or '')[:300]}")
            try:
                proc = subprocess.run([mono, str(exe)], capture_output=True,
                                      text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return LangReproOutcome("INCOMPLETE",
                                        f"mono timed out after {timeout}s")
            except OSError as exc:
                return LangReproOutcome("UNAVAILABLE", f"mono could not start: {exc}")
    return _outcome("csharp", proc)


def _observed(line: str, prefix: str) -> dict[str, Any]:
    try:
        return json.loads(line[len(prefix):].strip())
    except (ValueError, TypeError):
        return {}


_JAVA = """\
import java.lang.reflect.*;
import java.util.*;

public class Repro {
    static final String[] ACCOUNTS = __ACCOUNTS__;
    static final long INITIAL = __INITIAL__;
    static final String INVARIANT = __INVARIANT__;
    static final Object[][] OPS = __OPS__;

    static long sum(Object b) {
        if (b instanceof Map) {
            long s = 0;
            for (Object v : ((Map<?, ?>) b).values()) s += ((Number) v).longValue();
            return s;
        }
        throw new IllegalStateException("balances is not a Map");
    }

    static Method find(Class<?> cls, String name, int arity) {
        for (Method m : cls.getMethods()) {
            if (m.getName().equals(name) && m.getParameterCount() == arity) return m;
        }
        return null;
    }

    static Object[] coerce(Method m, Object[] args) {
        Class<?>[] types = m.getParameterTypes();
        Object[] out = new Object[args.length];
        for (int i = 0; i < args.length; i++) {
            Object a = args[i];
            Class<?> t = types[i];
            if (a instanceof Number) {
                if (t == int.class || t == Integer.class) out[i] = ((Number) a).intValue();
                else if (t == long.class || t == Long.class) out[i] = ((Number) a).longValue();
                else if (t == double.class || t == Double.class) out[i] = ((Number) a).doubleValue();
                else out[i] = a;
            } else {
                out[i] = a;
            }
        }
        return out;
    }

    static Object construct(Class<?> cls) throws Exception {
        try {
            return cls.getDeclaredConstructor().newInstance();
        } catch (NoSuchMethodException e) {
            Constructor<?> ctor = cls.getDeclaredConstructors()[0];
            ctor.setAccessible(true);
            Class<?>[] types = ctor.getParameterTypes();
            Object[] args = new Object[types.length];
            for (int i = 0; i < types.length; i++) {
                if (types[i] == String.class) args[i] = "";
                else if (types[i] == long.class || types[i] == Long.class) args[i] = 0L;
                else if (types[i] == double.class || types[i] == Double.class) args[i] = 0.0;
                else if (types[i] == boolean.class || types[i] == Boolean.class) args[i] = false;
                else args[i] = 0;
            }
            return ctor.newInstance(args);
        }
    }

    static Field totalField(Class<?> cls) {
        for (String cand : new String[]{__TOT__, "total", "total_supply", "totalSupply", "supply"}) {
            try {
                Field f = cls.getDeclaredField(cand);
                f.setAccessible(true);
                return f;
            } catch (NoSuchFieldException e) {
            }
        }
        return null;
    }

    static void seed(Field f, Object inst) throws Exception {
        if (f == null) return;
        Class<?> t = f.getType();
        if (t == long.class || t == Long.class) f.set(inst, (long) (INITIAL * ACCOUNTS.length));
        else f.set(inst, (int) (INITIAL * ACCOUNTS.length));
    }

    static long read(Field f, Object inst) throws Exception {
        return f == null ? Long.MIN_VALUE : ((Number) f.get(inst)).longValue();
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] a) throws Exception {
        Class<?> cls = Class.forName(__CLASS__);
        Object inst = construct(cls);
        Field bf = cls.getDeclaredField(__BAL__);
        bf.setAccessible(true);
        Object b = bf.get(inst);
        if (!(b instanceof Map)) {
            System.out.println("ERROR no reachable Map balances field");
            System.exit(3);
        }
        Map<Object, Object> m = (Map<Object, Object>) b;
        for (String acc : ACCOUNTS) m.put(acc, (int) INITIAL);
        Field tf = totalField(cls);
        seed(tf, inst);
        long before = sum(b);
        long beforeTotal = read(tf, inst);
        for (Object[] op : OPS) {
            String name = (String) op[0];
            Object[] args = (Object[]) op[1];
            Method mm = find(cls, name, args.length);
            if (mm == null) {
                System.out.println("ERROR method " + name + " is not defined");
                System.exit(3);
            }
            try {
                mm.invoke(inst, coerce(mm, args));
            } catch (InvocationTargetException e) {
            }
        }
        long after = sum(b);
        long afterTotal = read(tf, inst);
        boolean broke;
        if (INVARIANT.startsWith("supply")) {
            broke = tf != null && afterTotal != beforeTotal;
        } else {
            broke = tf != null && after != afterTotal;
        }
        String payload = "{\\"before\\":" + before + ",\\"after\\":" + after
                + ",\\"total\\":" + (tf != null ? String.valueOf(afterTotal) : "null")
                + ",\\"invariant\\":\\"" + INVARIANT + "\\"}";
        System.out.println((broke ? "REPRODUCED " : "FAIL ") + payload);
    }
}
"""

_CS = """\
using System;
using System.Collections;
using System.Reflection;

public class Repro {
    static readonly string[] ACCOUNTS = __ACCOUNTS__;
    static readonly long INITIAL = __INITIAL__;
    static readonly string INVARIANT = __INVARIANT__;
    static readonly object[][] OPS = __OPS__;

    static long Sum(object b) {
        long s = 0;
        foreach (object v in ((IDictionary)b).Values) s += Convert.ToInt64(v);
        return s;
    }

    static MethodInfo Find(Type t, string name, int arity) {
        foreach (MethodInfo m in t.GetMethods()) {
            if (m.Name == name && m.GetParameters().Length == arity) return m;
        }
        return null;
    }

    static object[] Coerce(MethodInfo m, object[] args) {
        ParameterInfo[] ps = m.GetParameters();
        object[] outp = new object[args.Length];
        for (int i = 0; i < args.Length; i++) {
            object a = args[i];
            Type t = ps[i].ParameterType;
            if (a is IConvertible && (t == typeof(int) || t == typeof(long)
                    || t == typeof(double) || t == typeof(decimal))) {
                outp[i] = Convert.ChangeType(a, t);
            } else {
                outp[i] = a;
            }
        }
        return outp;
    }

    static object Construct(Type cls) {
        try { return Activator.CreateInstance(cls); }
        catch (Exception) {
            ConstructorInfo ctor = null;
            foreach (ConstructorInfo c in cls.GetConstructors()) { ctor = c; break; }
            ParameterInfo[] ps = ctor.GetParameters();
            object[] args = new object[ps.Length];
            for (int i = 0; i < ps.Length; i++) {
                Type t = ps[i].ParameterType;
                if (t == typeof(string)) args[i] = "";
                else if (t == typeof(long)) args[i] = 0L;
                else if (t == typeof(double)) args[i] = 0.0;
                else args[i] = 0;
            }
            return ctor.Invoke(args);
        }
    }

    static FieldInfo TotalField(Type cls) {
        foreach (string cand in new string[] { __TOT__, "total", "total_supply", "totalSupply", "supply" }) {
            FieldInfo f = cls.GetField(cand,
                BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
            if (f != null) return f;
        }
        return null;
    }

    public static void Main() {
        Type cls = Type.GetType(__CLASS__);
        if (cls == null) {
            Console.WriteLine("ERROR class " + __CLASS__ + " is not exported");
            Environment.Exit(3);
        }
        object inst = Construct(cls);
        FieldInfo bf = cls.GetField(__BAL__,
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
        if (bf == null) {
            Console.WriteLine("ERROR no reachable balances field");
            Environment.Exit(3);
        }
        object b = bf.GetValue(inst);
        if (!(b is IDictionary)) {
            Console.WriteLine("ERROR no reachable IDictionary balances field");
            Environment.Exit(3);
        }
        IDictionary dict = (IDictionary)b;
        foreach (string acc in ACCOUNTS) dict[acc] = (int)INITIAL;
        FieldInfo tf = TotalField(cls);
        if (tf != null) {
            try { tf.SetValue(inst, (int)(INITIAL * ACCOUNTS.Length)); }
            catch (Exception) {}
        }
        long before = Sum(b);
        long beforeTotal = tf != null ? Convert.ToInt64(tf.GetValue(inst)) : long.MinValue;
        foreach (object[] op in OPS) {
            string name = (string)op[0];
            object[] args = (object[])op[1];
            MethodInfo mm = Find(cls, name, args.Length);
            if (mm == null) {
                Console.WriteLine("ERROR method " + name + " is not defined");
                Environment.Exit(3);
            }
            try { mm.Invoke(inst, Coerce(mm, args)); }
            catch (TargetInvocationException) {}
        }
        long after = Sum(b);
        long afterTotal = tf != null ? Convert.ToInt64(tf.GetValue(inst)) : long.MinValue;
        bool broke;
        if (INVARIANT.StartsWith("supply")) {
            broke = tf != null && afterTotal != beforeTotal;
        } else {
            broke = tf != null && after != afterTotal;
        }
        string payload = "{\\"before\\":" + before + ",\\"after\\":" + after
                + ",\\"total\\":" + (tf != null ? afterTotal.ToString() : "null")
                + ",\\"invariant\\":\\"" + INVARIANT + "\\"}";
        Console.WriteLine((broke ? "REPRODUCED " : "FAIL ") + payload);
    }
}
"""


_PY_SNAPSHOT = """\
import importlib.util, json, sys, inspect
SOURCE = __SOURCE__
CLASS = __CLASS__
ACCOUNTS = __ACCOUNTS__
INITIAL = __INITIAL__
STEPS = __STEPS__
spec = importlib.util.spec_from_file_location("target", SOURCE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
Cls = getattr(mod, CLASS, None)
if Cls is None:
    print("ERROR class " + CLASS + " is not exported"); sys.exit(3)

def _construct(cls):
    try:
        return cls()
    except TypeError:
        args = []
        for p in list(inspect.signature(cls.__init__).parameters.values())[1:]:
            if p.default is not inspect._empty or p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
                continue
            args.append("" if getattr(p, "annotation", None) is str else 0)
        return cls(*args)

inst = _construct(Cls)
bal = getattr(inst, "balances", None)
if not isinstance(bal, dict):
    print("ERROR no reachable balances field"); sys.exit(3)
bal.clear()
for a in ACCOUNTS:
    bal[a] = INITIAL
tot_name = None
for n in ("total", "total_supply", "totalSupply", "supply"):
    if hasattr(inst, n) and not callable(getattr(inst, n)):
        tot_name = n; break
if tot_name is not None:
    try:
        setattr(inst, tot_name, INITIAL * len(ACCOUNTS))
    except Exception:
        pass

def snap():
    return {"balances": dict(getattr(inst, "balances")),
            "total": (getattr(inst, tot_name) if tot_name else None)}

snaps = [snap()]
for op in STEPS:
    fn = getattr(inst, op["action"], None)
    if fn is None:
        print("ERROR method " + op["action"] + " is not defined"); sys.exit(3)
    try:
        fn(*op["args"])
    except Exception:
        pass
    snaps.append(snap())
print("SNAPSHOTS " + json.dumps({"snapshots": snaps}))
"""


def run_python_snapshot(spec: LanguageReproSpec, *, timeout: int = 30) -> LangReproOutcome:
    """Replay a witness on a real Python class and return per-step snapshots.

    The relation engine evaluates its own predicate over these snapshots, so the
    source is judged by the model's relation rather than a re-implemented
    assertion. Only Python is implemented; every other language is ``UNMODELLED``
    (never a silent pass), so a caller knows the lift did not happen.
    """
    if spec.language != "python":
        return LangReproOutcome(
            "UNMODELLED", f"snapshot replay is not implemented for {spec.language!r}")
    runtime = _runtime("python")
    if not runtime:
        return LangReproOutcome("UNAVAILABLE",
                                "the python runtime is not installed on this host")
    source = Path(spec.source).expanduser().resolve()
    if not source.is_file():
        return LangReproOutcome("UNMODELLED", f"source file not found: {spec.source!r}")
    harness = _PY_SNAPSHOT
    for key, value in {
        "SOURCE": json.dumps(str(source)),
        "CLASS": json.dumps(spec.class_name),
        "ACCOUNTS": json.dumps(list(spec.accounts)),
        "INITIAL": str(spec.initial),
        "STEPS": json.dumps([{"action": s["action"], "args": list(s["args"])}
                             for s in spec.steps]),
    }.items():
        harness = harness.replace(f"__{key}__", value)

    from ..ingest.source_model import source_authority

    with source_authority():
        with tempfile.TemporaryDirectory(prefix="blackheart-py-snap-") as tmp:
            path = Path(tmp) / "repro.py"
            path.write_text(harness, encoding="utf-8")
            try:
                proc = subprocess.run([runtime, str(path)], capture_output=True,
                                      text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return LangReproOutcome("INCOMPLETE",
                                        f"python timed out after {timeout}s")
            except OSError as exc:
                return LangReproOutcome("UNAVAILABLE", f"python could not start: {exc}")
    out = (proc.stdout or "").strip()
    first = out.splitlines()[0] if out else ""
    if first.startswith("SNAPSHOTS"):
        return LangReproOutcome("SNAPSHOTS", "snapshots captured",
                                _observed(first, "SNAPSHOTS"))
    if first.startswith("ERROR"):
        return LangReproOutcome("UNMODELLED", first)
    return LangReproOutcome(
        "INCOMPLETE",
        f"python exited {proc.returncode}: "
        f"{((proc.stderr or '').strip() or out or 'no output')[:300]}")
