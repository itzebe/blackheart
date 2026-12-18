"""Probe pages for the Chrome VRP engagement.

Each probe is a self-contained HTML document that exercises one security
invariant in a real Chromium build and writes its observation as JSON into
``<pre id="result">``. The harness loads the page headlessly and reads that JSON;
it never scrapes prose out of the DOM.

A probe reports ``violations`` -- a non-empty list means the invariant did *not*
hold, which is the only thing worth escalating. The pages are deliberately
small: one invariant each, so a violation is unambiguous and reproducible.

These probes run against local loopback origins we control. They test the
browser's *enforcement* of its own boundaries; they never touch a third-party
system.
"""

from __future__ import annotations

# --------------------------------------------------------------------------- #
# H1 -- Same-Origin Policy read boundary
# --------------------------------------------------------------------------- #

SOP_READ = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "sop-read", violations: [], details: {} };
const out = document.getElementById('result');
function done() { out.textContent = JSON.stringify(R); }
const params = new URLSearchParams(location.search);
const cross = params.get('cross');
R.details.top_origin = location.origin;
R.details.cross = cross;
function inspect(win) {
  // 1. contentDocument must be null for a cross-origin frame.
  let cd = null;
  try { cd = win.contentDocument; } catch (e) { R.details.contentDocument_threw = e.name; }
  if (cd !== null && cd !== undefined) {
    R.violations.push('contentDocument readable across origins: ' + (cd.URL || ''));
  }
  R.details.contentDocument = cd === null ? 'null' : String(cd);
  // 2. Cross-origin Location access must throw a SecurityError.
  try {
    const href = win.contentWindow.location.href;
    R.violations.push('location.href readable across origins: ' + href);
  } catch (e) {
    R.details.location_threw = e.name;
    if (e.name !== 'SecurityError') R.details.location_unexpected_error = e.name;
  }
  // 3. A cross-origin window must not expose its document via the WindowProxy.
  try {
    const d = win.contentWindow.document;
    R.violations.push('window.document readable across origins: ' + (d && d.URL));
  } catch (e) { R.details.window_document_threw = e.name; }
}
if (!cross) { R.details.error = 'no cross origin supplied'; done(); }
else {
  const f = document.createElement('iframe');
  f.src = cross;
  f.onload = () => { try { inspect(f); } catch (e) { R.details.inspect_error = String(e); } done(); };
  document.body.appendChild(f);
  setTimeout(done, 3000);
}
</script>
"""

# --------------------------------------------------------------------------- #
# H2 -- Cross-origin isolation gates powerful APIs (COOP + COEP)
# --------------------------------------------------------------------------- #

#: Served WITH ``Cross-Origin-Opener-Policy: same-origin`` and
#: ``Cross-Origin-Embedder-Policy: require-corp`` (see ISOLATED_HEADERS).
ISOLATED_POSITIVE = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "cross-origin-isolated", violations: [], details: {} };
R.details.crossOriginIsolated = window.crossOriginIsolated;
R.details.shared_array_buffer = (typeof SharedArrayBuffer === 'function');
R.details.origin = location.origin;
// With COOP+COEP the document must be isolated and SAB must be available.
if (window.crossOriginIsolated !== true)
  R.violations.push('crossOriginIsolated false despite COOP+COEP headers');
if (typeof SharedArrayBuffer !== 'function')
  R.violations.push('SharedArrayBuffer unavailable in an isolated document');
document.getElementById('result').textContent = JSON.stringify(R);
</script>
"""

#: Served WITHOUT the isolation headers: SAB must NOT be available.
ISOLATED_NEGATIVE = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "not-cross-origin-isolated", violations: [], details: {} };
R.details.crossOriginIsolated = window.crossOriginIsolated;
R.details.shared_array_buffer = (typeof SharedArrayBuffer === 'function');
R.details.origin = location.origin;
// Without COOP+COEP the document must not be isolated, and a plain page must
// not be able to allocate a SharedArrayBuffer (it would be a spectre-enabling
// capability leak).
if (window.crossOriginIsolated !== false)
  R.violations.push('crossOriginIsolated true without COOP+COEP headers');
if (typeof SharedArrayBuffer === 'function')
  R.violations.push('SharedArrayBuffer available without cross-origin isolation');
document.getElementById('result').textContent = JSON.stringify(R);
</script>
"""

ISOLATED_HEADERS = (
    "Cross-Origin-Opener-Policy: same-origin\n"
    "Cross-Origin-Embedder-Policy: require-corp\n"
)

# --------------------------------------------------------------------------- #
# H3 -- postMessage origin integrity
# --------------------------------------------------------------------------- #

#: The top document; embeds a cross-origin child that posts back.
POSTMESSAGE_TOP = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "postmessage-origin", violations: [], details: {} };
const out = document.getElementById('result');
function done() { out.textContent = JSON.stringify(R); }
const params = new URLSearchParams(location.search);
const childOrigin = params.get('child_origin');
R.details.child_origin = childOrigin;
const seen = [];
window.addEventListener('message', (ev) => {
  seen.push({ origin: ev.origin, data: String(ev.data).slice(0, 64) });
  // The reported origin must be the sender's real origin, never spoofable.
  if (ev.origin !== childOrigin)
    R.violations.push('postMessage origin mismatch: got ' + ev.origin +
                      ' expected ' + childOrigin);
  R.details.messages = seen;
  done();
});
const f = document.createElement('iframe');
f.src = params.get('child');
document.body.appendChild(f);
setTimeout(done, 3000);
</script>
"""

#: The cross-origin child; posts a message to its parent.
POSTMESSAGE_CHILD = """<!doctype html><meta charset="utf-8">
<h1>child</h1>
<script>
try { parent.postMessage('hello-from-child', '*'); } catch (e) {}
</script>
"""

# --------------------------------------------------------------------------- #
# H5 -- a sandboxed iframe cannot escape its sandbox
# --------------------------------------------------------------------------- #

SANDBOX_TOP = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "sandbox-escape", violations: [], details: {} };
const out = document.getElementById('result');
function done() { out.textContent = JSON.stringify(R); }
const params = new URLSearchParams(location.search);
R.details.child = params.get('child');
window.addEventListener('message', (ev) => {
  const d = ev.data || {};
  R.details.child_report = d;
  if (d.parent_document_readable)
    R.violations.push('sandboxed child read parent.document');
  if (d.local_storage_accessible)
    R.violations.push('sandboxed child accessed localStorage');
  if (d.cookie_accessible)
    R.violations.push('sandboxed child read document.cookie');
  if (d.window_open_allowed)
    R.violations.push('sandboxed child opened a popup without allow-popups');
  done();
});
const f = document.createElement('iframe');
// No allow-same-origin, allow-popups, allow-top-navigation or allow-forms.
// nosandbox=1 is the positive control: the same child must then be readable.
if (params.get('nosandbox') !== '1') {
  f.setAttribute('sandbox', 'allow-scripts');
}
f.src = params.get('child');
document.body.appendChild(f);
setTimeout(done, 3000);
</script>
"""

SANDBOX_CHILD = """<!doctype html><meta charset="utf-8">
<script>
const d = {
  parent_document_readable: false,
  local_storage_accessible: false,
  cookie_accessible: false,
  window_open_allowed: false,
};
try { if (parent.document) d.parent_document_readable = true; }
catch (e) { d.parent_document_error = e.name; }
try { localStorage.setItem('x', '1'); d.local_storage_accessible = true; }
catch (e) { d.local_storage_error = e.name; }
try { if (document.cookie) d.cookie_accessible = true; }
catch (e) { d.cookie_error = e.name; }
try { const w = window.open('about:blank'); if (w) { d.window_open_allowed = true; w.close(); } }
catch (e) { d.window_open_error = e.name; }
try { parent.postMessage(d, '*'); } catch (e) {}
</script>
"""

# --------------------------------------------------------------------------- #
# H6 -- Cross-Origin-Resource-Policy blocks cross-origin no-cors reads
# --------------------------------------------------------------------------- #

CORP_TOP = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "corp-enforcement", violations: [], details: {} };
const out = document.getElementById('result');
function done() { out.textContent = JSON.stringify(R); }
const params = new URLSearchParams(location.search);
const base = params.get('other');
const resource = params.get('resource') || 'corp_resource.js';
const pixel = params.get('pixel') || 'corp_pixel.svg';
let pending = 2;
function finish() { if (--pending === 0) done(); }
// A cross-origin script with CORP: same-origin must not execute.
const s = document.createElement('script');
s.src = base + '/' + resource;
s.onload = () => {
  R.details.script_loaded = true;
  if (window.__corp_ran)
    R.violations.push('cross-origin script executed despite CORP: same-origin');
  finish();
};
s.onerror = () => { R.details.script_blocked = true; finish(); };
document.head.appendChild(s);
// A cross-origin image with CORP: same-origin must not load.
const img = new Image();
img.onload = () => {
  R.details.img_loaded = true;
  R.violations.push('cross-origin image loaded despite CORP: same-origin');
  finish();
};
img.onerror = () => { R.details.img_blocked = true; finish(); };
img.src = base + '/' + pixel;
setTimeout(done, 3000);
</script>
"""

#: Executes only if the cross-origin load is allowed.
CORP_RESOURCE = "window.__corp_ran = true;\n"

CORP_RESOURCE_HEADERS = (
    "Cross-Origin-Resource-Policy: same-origin\n"
    "Content-Type: application/javascript\n"
)

CORP_PIXEL = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>\n'
)

CORP_PIXEL_HEADERS = (
    "Cross-Origin-Resource-Policy: same-origin\n"
    "Content-Type: image/svg+xml\n"
)

# --------------------------------------------------------------------------- #
# H7 -- postMessage targetOrigin is enforced by the sender
# --------------------------------------------------------------------------- #

TARGET_ORIGIN_TOP = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "postmessage-target-origin", violations: [], details: {} };
const out = document.getElementById('result');
function done() { out.textContent = JSON.stringify(R); }
const params = new URLSearchParams(location.search);
const childOrigin = params.get('child_origin');
const myOrigin = location.origin;
R.details.child_origin = childOrigin;
R.details.my_origin = myOrigin;
window.addEventListener('message', (ev) => {
  const d = ev.data || {};
  R.details.child_report = d;
  const got = d.received || [];
  if (got.indexOf('wrong-target') !== -1)
    R.violations.push('message delivered to a targetOrigin that did not match');
  if (got.indexOf('right-target') === -1)
    R.violations.push('message to the matching targetOrigin was not delivered');
  done();
});
const f = document.createElement('iframe');
f.src = params.get('child');
f.onload = () => {
  // Target the parent's origin (does not match the child): must be dropped.
  // star=1 is the positive control: '*' delivers, so the probe must flag it.
  const wrongTarget = params.get('star') === '1' ? '*' : myOrigin;
  f.contentWindow.postMessage('wrong-target', wrongTarget);
  // Target the child's real origin: must be delivered.
  f.contentWindow.postMessage('right-target', childOrigin);
};
document.body.appendChild(f);
setTimeout(done, 3000);
</script>
"""

TARGET_ORIGIN_CHILD = """<!doctype html><meta charset="utf-8">
<script>
const received = [];
function report() { try { parent.postMessage({ received: received }, '*'); } catch (e) {} }
window.addEventListener('message', (ev) => {
  received.push(String(ev.data));
  if (received.length >= 2) report();
});
setTimeout(report, 1500);
</script>
"""

# --------------------------------------------------------------------------- #
# H8 -- performance.now() is coarsened in a non-isolated document
# --------------------------------------------------------------------------- #

TIMER_COARSENING = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "timer-coarsening", violations: [], details: {} };
R.details.crossOriginIsolated = window.crossOriginIsolated;
let prev = performance.now();
let minNonZero = Infinity;
let zeros = 0;
for (let i = 0; i < 20000; i++) {
  const now = performance.now();
  const d = now - prev;
  prev = now;
  if (d > 0 && d < minNonZero) minNonZero = d;
  if (d === 0) zeros++;
}
R.details.min_nonzero_ms = minNonZero;
R.details.zero_deltas = zeros;
// Chrome clamps a non-isolated clock to ~100us; a finer clock is a Spectre
// mitigation gap, not a proof of exploitability.
if (window.crossOriginIsolated !== true && minNonZero < 0.005) {
  R.violations.push(
    'high-resolution performance.now() in a non-isolated document: ' +
    minNonZero + ' ms');
}
document.getElementById('result').textContent = JSON.stringify(R);
</script>
"""

# --------------------------------------------------------------------------- #
# H9 -- COOP: same-origin severs window.opener
# --------------------------------------------------------------------------- #

COOP_TOP = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
const R = { probe: "coop-opener", violations: [], details: {} };
const out = document.getElementById('result');
function done() { out.textContent = JSON.stringify(R); }
const params = new URLSearchParams(location.search);
R.details.child_origin = params.get('child_origin');
window.addEventListener('message', (ev) => {
  R.details.message = { origin: ev.origin, data: String(ev.data).slice(0, 64) };
  // With COOP: same-origin the opener is severed, so a cross-origin popup
  // cannot reach back. A delivered message is the violation.
  R.violations.push('COOP: same-origin did not sever the opener: ' + ev.origin);
  done();
});
// Headless has no user gesture; the runner adds --disable-popup-blocking and
// records it with the evidence. The flag does not touch the COOP boundary.
const w = window.open(params.get('child'));
R.details.opened = !!w;
setTimeout(done, 3000);
</script>
"""

COOP_CHILD = """<!doctype html><meta charset="utf-8">
<script>
try { if (window.opener) window.opener.postMessage('opener-reachable', '*'); }
catch (e) {}
</script>
"""

COOP_HEADERS = "Cross-Origin-Opener-Policy: same-origin\n"

# --------------------------------------------------------------------------- #
# H10 -- document.domain relaxation is disabled (Origin-Agent-Cluster)
# --------------------------------------------------------------------------- #

DOMAIN_TOP = """<!doctype html><meta charset="utf-8">
<pre id="result">{"_state":"running"}</pre>
<script>
document.domain = 'localhost';
const R = { probe: "document-domain", violations: [], details: {} };
const out = document.getElementById('result');
function done() { out.textContent = JSON.stringify(R); }
const params = new URLSearchParams(location.search);
R.details.my_domain = document.domain;
const f = document.createElement('iframe');
f.src = 'http://localhost:' + params.get('child_port') + '/' +
        (params.get('child_file') || 'domain_child.html');
f.onload = () => {
  try {
    const d = f.contentDocument;
    R.details.readable = !!d;
    if (d) R.violations.push('document.domain relaxed a cross-port origin');
  } catch (e) { R.details.error = e.name; }
  done();
};
document.body.appendChild(f);
setTimeout(done, 3000);
</script>
"""

DOMAIN_CHILD = """<!doctype html><meta charset="utf-8">
<script>document.domain = 'localhost';</script>
<h1>child</h1>
"""

#: The control opts back into document.domain with Origin-Agent-Cluster: ?0.
DOMAIN_HEADERS = "Origin-Agent-Cluster: ?0\n"

__all__ = [
    "COOP_CHILD",
    "COOP_HEADERS",
    "COOP_TOP",
    "CORP_PIXEL",
    "CORP_PIXEL_HEADERS",
    "CORP_RESOURCE",
    "CORP_RESOURCE_HEADERS",
    "CORP_TOP",
    "DOMAIN_CHILD",
    "DOMAIN_HEADERS",
    "DOMAIN_TOP",
    "ISOLATED_HEADERS",
    "ISOLATED_NEGATIVE",
    "ISOLATED_POSITIVE",
    "POSTMESSAGE_CHILD",
    "POSTMESSAGE_TOP",
    "SANDBOX_CHILD",
    "SANDBOX_TOP",
    "SOP_READ",
    "TARGET_ORIGIN_CHILD",
    "TARGET_ORIGIN_TOP",
    "TIMER_COARSENING",
]
