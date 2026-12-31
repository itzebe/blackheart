"""Acceptance bar: object-level authorization (IDOR) is executable.

A route that addresses one record by an identifier from the request and looks it
up **by id alone** lets any authenticated actor reach another actor's record. The
model is the same Phoenix state machine with a second invariant:
`object-authorization` over owners x access.

What is pinned:

* an unscoped lookup breaks `object-authorization`, and the witness carries the
  id of a record the actor does not own;
* a lookup scoped to the session (`Repo.get_by(..., user_id: current_user...)`)
  holds;
* the scoping may live in a same-module helper the action calls;
* a record route with no auth plug is public by design and is **named**, not
  modelled as an IDOR;
* a route without an identifier is not an object-level operation.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.js_ts_synth import ACCOUNTS
from blackheart.ingest.phoenix import synthesize_phoenix

FIXTURES = Path(__file__).parent / "fixtures"


def _certificate(tree: Path, depth_bound: int = 3):
    target, report = synthesize_phoenix(tree)
    assert target is not None, report.notes
    return certify_exhaustive(target, max_depth=depth_bound), report


def test_an_unscoped_lookup_breaks_object_authorization():
    certificate, report = _certificate(FIXTURES / "phoenix_idor" / "vulnerable")
    assert certificate.invariant_id == "object-authorization"
    steps = certificate.witness
    record_steps = [step for step in steps if step.action.startswith("InvoiceController.")]
    assert record_steps
    record = record_steps[0].params["id"]
    # record_0 belongs to the first account; the witness actor is another one.
    assert record == f"record_{0}"
    assert record_steps[0].actor != ACCOUNTS[0]
    assert any("looked up by id alone" in note for note in report.notes)


def test_a_lookup_scoped_to_the_session_holds():
    certificate, report = _certificate(FIXTURES / "phoenix_idor" / "guarded")
    assert certificate.invariant_id == ""
    assert not any("looked up by id alone" in note for note in report.notes)


def test_scoping_through_a_same_module_helper_counts(tmp_path):
    base = tmp_path / "lib" / "shop_web" / "controllers"
    base.mkdir(parents=True)
    (tmp_path / "lib" / "shop_web" / "router.ex").write_text("""
defmodule ShopWeb.Router do
  pipeline :authenticated do
    plug ShopWeb.RequireUser
  end

  scope "/", ShopWeb do
    pipe_through [:authenticated]
    get "/orders/:id", OrderController, :show
    post "/session", SessionController, :create
  end
end
""", encoding="utf-8")
    (base / "order_controller.ex").write_text("""
defmodule ShopWeb.OrderController do
  def show(conn, %{"id" => id}) do
    order = fetch_owned(conn, id)
    json(conn, %{id: order.id})
  end

  defp fetch_owned(conn, id) do
    Repo.get_by(Order, id: id, user_id: current_user(conn).id)
  end
end
""", encoding="utf-8")
    (base / "session_controller.ex").write_text("""
defmodule ShopWeb.SessionController do
  def create(conn, params) do
    put_session(conn, :user_id, params["user_id"])
  end
end
""", encoding="utf-8")
    (tmp_path / "lib" / "shop_web" / "plugs").mkdir(parents=True)
    (tmp_path / "lib" / "shop_web" / "plugs" / "require_user.ex").write_text("""
defmodule ShopWeb.RequireUser do
  def call(conn, _opts) do
    if conn.assigns[:current_user] do
      conn
    else
      halt(conn)
    end
  end
end
""", encoding="utf-8")
    certificate, report = _certificate(tmp_path)
    assert certificate.invariant_id == "", report.notes


def test_a_public_record_route_is_named_not_modelled(tmp_path):
    base = tmp_path / "lib" / "api_web"
    (base / "controllers").mkdir(parents=True)
    (base / "router.ex").write_text("""
defmodule ApiWeb.Router do
  scope "/", ApiWeb do
    get "/blocks/:id", BlockController, :show
  end
end
""", encoding="utf-8")
    (base / "controllers" / "block_controller.ex").write_text("""
defmodule ApiWeb.BlockController do
  def show(conn, %{"id" => id}) do
    block = Repo.get(Block, id)
    json(conn, %{number: block.number})
  end
end
""", encoding="utf-8")
    target, report = synthesize_phoenix(tmp_path)
    assert target is None or all(
        not op.name.startswith("BlockController.") for op in target.ops())
    assert any("public record route" in note for note in report.notes)


def test_a_route_without_an_identifier_is_not_an_object_operation():
    target, _ = synthesize_phoenix(FIXTURES / "phoenix_idor" / "vulnerable")
    assert target is not None
    assert all("index" not in op.name for op in target.ops())


def test_a_context_that_scopes_internally_counts():
    """The scoping may live in the context the action calls, not the action."""
    certificate, report = _certificate(FIXTURES / "phoenix_idor" / "context_scoped")
    assert certificate.invariant_id == "", report.notes
    target, _ = synthesize_phoenix(FIXTURES / "phoenix_idor" / "context_scoped")
    route = [r for r in target_route_names(target)]
    assert "InvoiceController.show" in route


def target_route_names(target):
    return [op.name for op in target.ops()]


def test_a_context_that_does_not_scope_is_still_a_witness():
    certificate, report = _certificate(FIXTURES / "phoenix_idor" / "context_unscoped")
    assert certificate.invariant_id == "object-authorization"
    assert any("looked up by id alone" in note for note in report.notes)
