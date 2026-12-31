defmodule BlogWeb.RequireUser do
  import Plug.Conn

  def call(conn, _opts) do
    if conn.assigns[:current_user] do
      conn
    else
      conn |> put_status(401) |> halt()
    end
  end
end
