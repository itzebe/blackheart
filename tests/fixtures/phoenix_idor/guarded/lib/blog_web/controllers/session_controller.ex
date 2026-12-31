defmodule BlogWeb.SessionController do
  use BlogWeb, :controller

  def create(conn, params) do
    conn = put_session(conn, :user_id, params["user_id"])
    json(conn, %{ok: true})
  end
end
