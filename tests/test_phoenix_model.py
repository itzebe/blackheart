"""Acceptance bar: a Phoenix app's request authorization is executable.

The class is the one a web program pays for: a mutating route that runs without an
authentication gate. It is a state machine, not a static check -- an
unauthenticated write is a reachable state, and the guarded twin holds because
its route sits behind an auth plug.

What is pinned:

* an unguarded `create`/`delete` breaks `request-authorization`, and the witness
  is the mutating action, never `login`;
* the same tree behind a router pipeline that carries the auth plug is clean;
* the auth plug is recognised **by structure** (it halts while reading the
  session), not by its name;
* a controller `plug ... when action in [...]` guards only those actions;
* a tree with no login action says so instead of reporting a vacuous clean.
"""

from __future__ import annotations

from pathlib import Path

from blackheart import depth, languages
from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.phoenix import synthesize_phoenix
from blackheart.ingest.source_model import derive_model_target

FIXTURES = Path(__file__).parent / "fixtures"


def _certificate(tree: Path, depth_bound: int = 2):
    target, report = synthesize_phoenix(tree)
    assert target is not None, report.notes
    return certify_exhaustive(target, max_depth=depth_bound), report


def test_an_unguarded_mutating_route_breaks_request_authorization():
    certificate, report = _certificate(FIXTURES / "phoenix_blog" / "vulnerable")
    assert certificate.invariant_id == "request-authorization"
    actions = [step.action for step in certificate.witness]
    assert actions and all(a.startswith("PostController.") for a in actions), actions
    assert "login" not in actions
    assert any("unguarded mutating action" in note for note in report.notes)


def test_the_guarded_twin_holds():
    certificate, report = _certificate(FIXTURES / "phoenix_blog" / "guarded")
    assert certificate.invariant_id == ""
    assert not any("unguarded" in note for note in report.notes)


def test_the_auth_plug_is_recognised_by_structure_not_by_name():
    _, report = synthesize_phoenix(FIXTURES / "phoenix_blog" / "guarded")
    # The module is named RequireUser, but what makes it an auth plug is that it
    # halts while reading the session -- the reader never matches the name.
    assert "RequireUser" in report.auth_plugs
    assert report.pipelines["authenticated"] == ("BlogWeb.RequireUser",)


def test_a_controller_plug_scoped_to_one_action_guards_only_that_action(tmp_path):
    base = tmp_path / "lib" / "shop_web" / "controllers"
    base.mkdir(parents=True)
    (tmp_path / "lib" / "shop_web" / "router.ex").write_text("""
defmodule ShopWeb.Router do
  scope "/", ShopWeb do
    post "/items", ItemController, :create
    delete "/items/:id", ItemController, :delete
    post "/session", SessionController, :create
  end
end
""", encoding="utf-8")
    (base / "item_controller.ex").write_text("""
defmodule ShopWeb.ItemController do
  plug :require_user when action in [:delete]

  def require_user(conn, _opts) do
    if conn.assigns[:current_user] do
      conn
    else
      halt(conn)
    end
  end

  def create(conn, params) do
    Shop.Repo.insert(%Shop.Item{})
    json(conn, %{ok: true})
  end

  def delete(conn, params) do
    Shop.Repo.delete(%Shop.Item{})
    json(conn, %{ok: true})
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
    certificate, report = _certificate(tmp_path)
    assert certificate.invariant_id == "request-authorization"
    assert [step.action for step in certificate.witness] == ["ItemController.create"]
    assert any("ItemController.create" in note and "delete" not in note
               for note in report.notes)


def test_no_login_action_is_named_instead_of_a_vacuous_clean(tmp_path):
    base = tmp_path / "lib" / "api_web"
    (base / "controllers").mkdir(parents=True)
    (base / "router.ex").write_text("""
defmodule ApiWeb.Router do
  scope "/", ApiWeb do
    post "/items", ItemController, :create
  end
end
""", encoding="utf-8")
    (base / "controllers" / "item_controller.ex").write_text("""
defmodule ApiWeb.ItemController do
  def create(conn, params) do
    Api.Repo.insert(%Api.Item{})
  end
end
""", encoding="utf-8")
    _, report = synthesize_phoenix(tmp_path)
    assert any("no login action" in note for note in report.notes)


def test_the_source_model_tries_the_next_family_and_elixir_stays_deep():
    assert "request-authorization" in languages.get("Elixir").models
    derived = derive_model_target(str(FIXTURES / "phoenix_blog" / "vulnerable"))
    assert derived.target.name.startswith("phoenix:")
    assert depth.scan(FIXTURES / "phoenix_blog").verdict == depth.DEEP
